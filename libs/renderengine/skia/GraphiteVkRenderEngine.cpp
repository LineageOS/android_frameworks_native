/*
 * Copyright 2024 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "vulkan/vulkan_core.h"
#define ATRACE_TAG ATRACE_TAG_GRAPHICS

#include "GraphiteVkRenderEngine.h"

#include "SerializedPipelineKeyCache.h"
#include "ShaderCache.h"

#include <include/gpu/GpuTypes.h>
#include <include/gpu/graphite/BackendSemaphore.h>
#include <include/gpu/graphite/Context.h>
#include <include/gpu/graphite/PrecompileContext.h>
#include <include/gpu/graphite/Recording.h>
#include <include/gpu/graphite/vk/VulkanGraphiteTypes.h>

#include <android-base/properties.h>
#include <android-base/stringprintf.h>
#include <log/log_main.h>
#include <sync/sync.h>

#include <memory>
#include <vector>

#include <common/FlagManager.h>
#include <common/Panopticon.h>
#include <common/ThreadStateCrashLogger.h>
#include <common/trace.h>
#include <ftl/concat.h>
#include "compat/GraphitePipelineManager.h"

namespace android::renderengine::skia {

using base::StringAppendF;

GraphiteVkRenderEngine::GraphiteVkRenderEngine(const RenderEngineCreationArgs& args)
      : SkiaVkRenderEngine(args) {
    // GraphiteVk is the first RenderEngine implementation to switch from the default cache
    // management strategy of CacheManagementPolicy::kUponContextSwitch. Eventually, it would be
    // ideal for all RenderEngine backends to align on the CacheManagementPolicy for protected
    // contexts (kClearStaleResourcesPostRender) and, independently, the CacheManagementPolicy
    // for unprotected contexts.
    mUnprotectedCachePolicy = CacheManagementPolicy::kClearStaleResourcesPostRender;
    mProtectedCachePolicy = CacheManagementPolicy::kClearStaleResourcesPostRender;

    mSupportsProtectedContextRecovery = args.enableProtectedContextRecovery;
    mAllowExternalFormatsInPrecompilation = args.allowExternalFormatsInPrecompilation;

    mEnableGpuStats = FlagManager::getInstance().renderengine_gpu_stats() &&
            FlagManager::getInstance().renderengine_gpu_stats_desktop_rollout();
}

std::unique_ptr<GraphiteVkRenderEngine> GraphiteVkRenderEngine::create(
        const RenderEngineCreationArgs& args) {
    std::unique_ptr<GraphiteVkRenderEngine> engine(new GraphiteVkRenderEngine(args));
    engine->ensureContextsCreated();

    if (engine->getVulkanDevice(false).isInitialized()) {
        ALOGD("GraphiteVkRenderEngine::%s: successfully initialized GraphiteVkRenderEngine",
              __func__);
        return engine;
    } else {
        ALOGE("GraphiteVkRenderEngine::%s: could not create GraphiteVkRenderEngine. "
              "Likely insufficient Vulkan support",
              __func__);
        return {};
    }
}

GraphiteVkRenderEngine::~GraphiteVkRenderEngine() {
    // Ensure precompilation has finished accessing resources (e.g. context, RuntimeEffectManager).
    // TODO(b/380159947): interrupt precompilation loop on destruction, instead of waiting for it to
    // finish?
    if (mPrecompilePipelinesTask.joinable()) {
        mPrecompilePipelinesTask.join();
    }
}

std::future<void> GraphiteVkRenderEngine::primeCache(PrimeCacheConfig config) {
    std::future<void> ret = {};

    if (mUnprotectedPipelineCallbackHandler->hasSerializedKeysFromDisk() ||
        mProtectedPipelineCallbackHandler->hasSerializedKeysFromDisk()) {
        std::unique_ptr<graphite::PrecompileContext> unprotectedPrecompileContext =
                mContext->graphiteContext()->makePrecompileContext();

        std::unique_ptr<graphite::PrecompileContext> protectedPrecompileContext = mProtectedContext
                ? mProtectedContext->graphiteContext()->makePrecompileContext()
                : nullptr;

        // The PipelineCallbackHandlers are owned by the GraphiteVkRenderEngine which
        // joins this thread before destruction. Additionally, the serialized keys
        // are only modified during GraphiteVkRenderEngine initialization - so the
        // serialized keys are safe.
        //
        // The PrecompileContexts ref all the objects they require from their
        // originating Context - so they are also safe.
        mPrecompilePipelinesTask =
                std::thread(GraphitePipelineManager::PrecompileSerializedKeys,
                            std::move(unprotectedPrecompileContext),
                            mUnprotectedPipelineCallbackHandler->serializedKeysFromDisk(),
                            std::move(protectedPrecompileContext),
                            mProtectedPipelineCallbackHandler->serializedKeysFromDisk());
        return ret;
    }

    // Note: this sysprop is for local debugging only! Legacy draw-based prewarming remains enabled
    // for Graphite TEMPORARILY, and this switch may be removed in the future without warning.
    // TODO(b/380159947): remove this option, and force just precompilation to always be enabled.
    if (base::GetBoolProperty("debug.renderengine.graphite.prewarm", true)) {
        mUnprotectedPipelineCallbackHandler->beginWarmup();
        mProtectedPipelineCallbackHandler->beginWarmup();

        // Despite this returning a future, it is actually synchronous. This allows us to surround
        // it with begin/end-Warmup calls in order to mark the warmed up Pipelines.
        ret = SkiaVkRenderEngine::primeCache(config);

        mUnprotectedPipelineCallbackHandler->endWarmup();
        mProtectedPipelineCallbackHandler->endWarmup();
    }

    // Note: this sysprop is for local debugging only! Graphite's precompilation should stay
    // ENABLED, and this switch may be removed in the future without warning.
    if (base::GetBoolProperty("debug.renderengine.graphite.precompile", true)) {
        std::unique_ptr<graphite::PrecompileContext> precompileContext =
                mContext->graphiteContext()->makePrecompileContext();
        mPrecompilePipelinesTask =
                std::thread(GraphitePipelineManager::PrecompilePipelines,
                            std::move(precompileContext), std::ref(mRuntimeEffectManager));
    } else {
        ALOGW("Graphite's background shader / pipeline precompilation was disabled!");
    }

    return ret;
}

// Graphite-specific function signature for fFinishedProc callback.
static void unref_semaphore(void* semaphore, skgpu::CallbackResult result) {
    if (result != skgpu::CallbackResult::kSuccess) {
        ALOGE("Graphite submission of work to GPU failed, check for Skia errors");
    }
    SkiaVkRenderEngine::DestroySemaphoreInfo* info =
            reinterpret_cast<SkiaVkRenderEngine::DestroySemaphoreInfo*>(semaphore);
    info->unref();
}

static void unref_semaphore_with_stats(void* semaphore, skgpu::CallbackResult result,
                                       const skgpu::GpuStats& stats) {
    if (result == skgpu::CallbackResult::kSuccess) {
        SkiaVkRenderEngine::DestroySemaphoreInfo* info =
                reinterpret_cast<SkiaVkRenderEngine::DestroySemaphoreInfo*>(semaphore);
        const std::string& outputName = info->getOutputName();
        const auto elapsedTimeName = ftl::Concat("ElapsedTime_", ftl::truncated<32>(outputName));
        const auto occlusionPassName =
                ftl::Concat("OcclusionPass_", ftl::truncated<32>(outputName));

        SFTRACE_INT64(elapsedTimeName.c_str(), stats.elapsedTime);
        SFTRACE_INT64(occlusionPassName.c_str(), stats.numOcclusionPassSamples);
    }
    unref_semaphore(semaphore, result);
}

std::unique_ptr<SkiaGpuContext> GraphiteVkRenderEngine::createContext(VulkanDevice& vulkanDevice,
                                                                      bool makeProtected) {
    uint32_t driverVersion = vulkanDevice.driverVersion();
    graphite::PersistentPipelineStorage* persistentStorage =
            graphitePersistentPipelineStorage(&driverVersion, sizeof(driverVersion),
                                              vulkanDevice.isProtected());
    PipelineCallbackHandler* pipelineCallbackHandler =
            graphiteSerializedPipelineKeyCache(driverVersion, vulkanDevice.isProtected());
    // In theory, the same PipelineCallbackHandler could be passed to different
    // Contexts. The hash values used by the CallbackHandler are specific to a
    // given Context so we must clear out any left over from a prior usage.
    pipelineCallbackHandler->reset();

    std::unique_ptr<SkiaGpuContext> context =
            SkiaGpuContext::MakeVulkan_Graphite(vulkanDevice.createSkiaVulkanBackendContext(
                                                        /*threadSafeVma=*/true, makeProtected),
                                                persistentStorage,
                                                SkSpan(mRuntimeEffectManager.mKnownEffects.data(),
                                                       mRuntimeEffectManager.mKnownEffects.size()),
                                                pipelineCallbackHandler);
    context->setSupportsProtectedContextRecovery(mSupportsProtectedContextRecovery);

    pipelineCallbackHandler->prepopulate(context->graphiteContext()->makePrecompileContext());

    return context;
}

void GraphiteVkRenderEngine::waitFenceImpl(SkiaGpuContext* context, base::borrowed_fd fenceFd,
                                           const ftl::Flags<DrawingOptions> options) {
    const bool canDropGpuWork = options.test(DrawingOptions::CanDropGpuWork);
    if (mWaitFenceCanDropGpuWork.has_value()) {
        LOG_THREAD_STATE_AND_CRASH_IF(canDropGpuWork != mWaitFenceCanDropGpuWork.value(),
                                      "Calls to waitFence(...) between flushAndSubmit(...) calls "
                                      "must set the same value for DrawingOptions::CanDropGpuWork");
    }
    mWaitFenceCanDropGpuWork = canDropGpuWork;
    if (canDropGpuWork) {
        return;
    }

    VkSemaphore waitSemaphore = importSemaphoreOrSyncWait(getVulkanDevice(context), fenceFd);
    if (waitSemaphore != VK_NULL_HANDLE) {
        auto beSemaphore = graphite::BackendSemaphores::MakeVulkan(waitSemaphore);
        mStagedWaitSemaphores.push_back(beSemaphore);
    }
}

base::expected<base::unique_fd, status_t> GraphiteVkRenderEngine::flushAndSubmit(
        SkiaGpuContext* context, const std::string& outputName,
        const ftl::Flags<DrawingOptions> options) {
    std::unique_ptr<graphite::Recording> recording = context->graphiteRecorder()->snap();

    // Skip insertRecording/submit, if possible (e.g. during pipeline prewarming).
    const bool canDropGpuWork = options.test(DrawingOptions::CanDropGpuWork);
    if (mWaitFenceCanDropGpuWork.has_value()) {
        LOG_THREAD_STATE_AND_CRASH_IF(canDropGpuWork != mWaitFenceCanDropGpuWork.value(),
                                      "Calls to flushAndSubmit(...) must pass the same "
                                      "DrawingOptions::CanDropGpuWork value previously given to "
                                      "waitFence(...)");
        mWaitFenceCanDropGpuWork.reset();
    }
    if (canDropGpuWork) {
        // Invariant: mStagedWaitSemaphores.empty() (no semaphore cleanup necessary)
        return base::unique_fd();
    }

    // Ensures previously collected (non-zero) pipeline usage & memory stats are present in traces.
    // Specifically called *before* other non-trivial submit work to establish a baseline, so that
    // subsequent incremental changes can be correlated against trace slices. Always trace stats for
    // both contexts (if supported), as unfreed remnants of e.g. past protected usage may still be
    // contributing to memory usage.
    mUnprotectedPipelineCallbackHandler->traceAllUsageStats();
    mProtectedPipelineCallbackHandler->traceAllUsageStats();
    getVulkanDevice(/*protectedContext=*/false).traceMemoryStats();
    if (supportsProtectedContent()) {
        getVulkanDevice(/*protectedContext=*/true).traceMemoryStats();
    }

    // Minimal Recording setup. Required even if there are no incoming semaphores to wait on, and if
    // creating the outgoing signaling semaphore fails.
    graphite::InsertRecordingInfo insertInfo;
    insertInfo.fRecording = recording.get();

    VulkanDevice& vulkanDevice = getVulkanDevice(isProtected());
    // This "signal" semaphore is called after rendering, but it is cleaned up in the same mechanism
    // as "wait" semaphores from waitFenceImpl.
    VkSemaphore vkSignalSemaphore = vulkanDevice.createExportableSemaphore();
    auto backendSignalSemaphore = graphite::BackendSemaphores::MakeVulkan(vkSignalSemaphore);

    // Collect all Vk semaphores that DestroySemaphoreInfo needs to own and delete after GPU work.
    std::vector<VkSemaphore> vkSemaphoresToCleanUp;
    if (vkSignalSemaphore != VK_NULL_HANDLE) {
        vkSemaphoresToCleanUp.push_back(vkSignalSemaphore);
    }
    for (auto backendWaitSemaphore : mStagedWaitSemaphores) {
        vkSemaphoresToCleanUp.push_back(
            graphite::BackendSemaphores::GetVkSemaphore(backendWaitSemaphore));
    }

    DestroySemaphoreInfo* destroySemaphoreInfo = nullptr;
    if (vkSemaphoresToCleanUp.size() > 0) {
        destroySemaphoreInfo =
                new DestroySemaphoreInfo(vulkanDevice, std::move(vkSemaphoresToCleanUp),
                                         outputName);

        insertInfo.fNumWaitSemaphores = mStagedWaitSemaphores.size();
        insertInfo.fWaitSemaphores = mStagedWaitSemaphores.data();
        insertInfo.fNumSignalSemaphores = 1;
        insertInfo.fSignalSemaphores = &backendSignalSemaphore;

        if (SFTRACE_ENABLED() && mEnableGpuStats) {
            insertInfo.fGpuStatsFlags = skgpu::GpuStatsFlags::kElapsedTime |
                    skgpu::GpuStatsFlags::kOcclusionPassSamples;
            insertInfo.fFinishedWithStatsProc = unref_semaphore_with_stats;
        } else {
            insertInfo.fFinishedProc = unref_semaphore;
        }
        insertInfo.fFinishedContext = destroySemaphoreInfo;
    }

    const bool inserted = context->graphiteContext()->insertRecording(insertInfo);
    LOG_THREAD_STATE_AND_CRASH_IF(!inserted,
                                  "graphite::Context::insertRecording(...) failed, check for Skia "
                                  "errors");
    auto slice = panopticon::slice(panopticon::SliceType::CG_Skia_submit);
    const bool submitted = context->graphiteContext()->submit(graphite::SyncToCpu::kNo);

    base::expected<base::unique_fd, status_t> drawFenceFd = base::unique_fd(-1);
    if (!submitted) {
        if (isProtected() && isProtectedContextInTeardown()) {
            // Return an unexpected error so signal rendering failed to submit
            vkSignalSemaphore = VK_NULL_HANDLE;
            drawFenceFd = base::unexpected(NO_INIT);
        } else {
            LOG_THREAD_STATE_AND_CRASH("graphite::Context::submit(...) failed, check for Skia "
                                       "errors");
        }
    }

    // Skia's "backend" semaphores can be deleted immediately after inserting the recording; only
    // the underlying VK semaphores need to be kept until GPU work is complete.
    mStagedWaitSemaphores.clear();

    if (vkSignalSemaphore != VK_NULL_HANDLE) {
        drawFenceFd->reset(vulkanDevice.exportSemaphoreSyncFd(vkSignalSemaphore));
    }
    // Now that drawFenceFd has been created, we can delete RE's reference to this semaphore, as
    // another reference is still held until fFinishedProc is called after completion of GPU work.
    if (destroySemaphoreInfo) {
        destroySemaphoreInfo->unref();
    }
    ShaderCache::get(SkiaBackend::Graphite).onGraphiteVkFrameFlushed(context->graphiteContext());
    return drawFenceFd;
}

class GraphitePipelineDiskStorage : public skgpu::graphite::PersistentPipelineStorage {
public:
    GraphitePipelineDiskStorage(bool isProtected) : mIsProtected(isProtected) {}

    // This is only called when the Graphite Context is being created
    sk_sp<SkData> load() override {
        ++mNumLoads;

        uint32_t key = mIsProtected ? kGraphiteKeyProtected : kGraphiteKeyUnprotected;
        sk_sp<SkData> keyData = SkData::MakeWithoutCopy(&key, sizeof(uint32_t));

        sk_sp<SkData> result = ShaderCache::get(RenderEngine::SkiaBackend::Graphite).load(*keyData);
        if (result) {
            mLastLoadSize = result->size();
        }
        return result;
    }
    void store(const SkData& data) override {
        ++mNumStores;
        mLastStoreSize = data.size();

        uint32_t key = mIsProtected ? kGraphiteKeyProtected : kGraphiteKeyUnprotected;
        sk_sp<SkData> keyData = SkData::MakeWithoutCopy(&key, sizeof(uint32_t));

        ShaderCache::get(RenderEngine::SkiaBackend::Graphite)
                .graphiteStore(*keyData, data, mIsProtected);
    }
    void report(std::string& result) const {
        base::StringAppendF(&result,
                            "GraphitePipelineDiskStorage: %s numLoads %d lastLoad %zu numStores %d "
                            "lastStore %zu\n",
                            mIsProtected ? "Protected" : "Unprotected", mNumLoads, mLastLoadSize,
                            mNumStores, mLastStoreSize);
    }

private:
    static constexpr uint32_t kGraphiteKeyUnprotected = 987654321;
    static constexpr uint32_t kGraphiteKeyProtected = 123456789;

    const bool mIsProtected;

    int mNumLoads = 0;
    size_t mLastLoadSize = 0;
    int mNumStores = 0;
    size_t mLastStoreSize = 0;
};

skgpu::graphite::PersistentPipelineStorage*
GraphiteVkRenderEngine::graphitePersistentPipelineStorage(const void* identity, ssize_t size,
                                                          bool isProtected) {
    if (!mInitializedGraphiteDiskCache) {
        ShaderCache::get(RenderEngine::SkiaBackend::Graphite).initShaderDiskCache(identity, size);
        mUnprotectedPersistentPipelineStorage =
                std::make_unique<GraphitePipelineDiskStorage>(/* isProtected= */ false);
        mProtectedPersistentPipelineStorage =
                std::make_unique<GraphitePipelineDiskStorage>(/* isProtected= */ true);
        mInitializedGraphiteDiskCache = true;
    }

    return isProtected ? mProtectedPersistentPipelineStorage.get()
                       : mUnprotectedPersistentPipelineStorage.get();
}

PipelineCallbackHandler* GraphiteVkRenderEngine::graphiteSerializedPipelineKeyCache(
        uint32_t driverVersion, bool isProtected) {
    if (!mInitializedGraphiteSerializedPipelineKeyCache) {
        SerializedPipelineKeyCache::SetDriverVersion(driverVersion);

        GraphitePipelineManager::SetAllowExtFormatsInPrecompilation(
                mAllowExternalFormatsInPrecompilation);

        uint32_t unprotectedEpochOfSave = 0, protectedEpochOfSave = 0;
        std::vector<PipelineCallbackHandler::SerializedKeyInfo> unprotectedKeys, protectedKeys;

        if (GraphitePipelineManager::SentinelFileExists()) {
            // If we can remove the (presumably corrupted) serialized key file we want to
            // reallow future precompilations (i.e., remove the sentinel file). Otherwise,
            // we just want to keep serialized key precompilation disabled.
            if (SerializedPipelineKeyCache::RemoveSerializedKeyCacheFile()) {
                // If we can't remove the sentinel file the worst that will happen is
                // that serialized-key precompilation will be blocked. Although not
                // ideal, this won't be catastrophic.
                if (!GraphitePipelineManager::RemoveSentinelFile()) {
                    ALOGE("GraphiteVkRenderEngine::graphiteSerializedPipelineKeyCache: failed "
                          "to remove precompilation sentinel file");
                }
            } else {
                ALOGE("GraphiteVkRenderEngine::graphiteSerializedPipelineKeyCache: failed to "
                      "remove serialized key file");
            }
        } else {
            SerializedPipelineKeyCache::Load(&unprotectedEpochOfSave, &unprotectedKeys,
                                             &protectedEpochOfSave, &protectedKeys);
        }

        mUnprotectedPipelineCallbackHandler =
                std::make_unique<PipelineCallbackHandler>(/* isProtected= */ false,
                                                          /* storeSerializedKeys= */ true,
                                                          unprotectedEpochOfSave,
                                                          std::move(unprotectedKeys));

        mProtectedPipelineCallbackHandler =
                std::make_unique<PipelineCallbackHandler>(/* isProtected= */ true,
                                                          /* storeSerializedKeys= */ true,
                                                          protectedEpochOfSave,
                                                          std::move(protectedKeys));

        mInitializedGraphiteSerializedPipelineKeyCache = true;
    }

    return isProtected ? mProtectedPipelineCallbackHandler.get()
                       : mUnprotectedPipelineCallbackHandler.get();
}

void GraphiteVkRenderEngine::appendBackendSpecificInfoToDump(
        std::string& result, const ftl::Flags<DumpOptions> options) {
    StringAppendF(&result, "\n ------------RE Vulkan (Graphite)----------\n");
    SkiaVkRenderEngine::appendBackendSpecificInfoToDump(result, options);

    if (!options.test(DumpOptions::Succinct)) {
        mUnprotectedPipelineCallbackHandler->report("Unprotected", result);
        mProtectedPipelineCallbackHandler->report("Protected", result);

        if (mUnprotectedPersistentPipelineStorage) {
            static_cast<GraphitePipelineDiskStorage*>(mUnprotectedPersistentPipelineStorage.get())
                    ->report(result);
        }
        if (mProtectedPersistentPipelineStorage) {
            static_cast<GraphitePipelineDiskStorage*>(mProtectedPersistentPipelineStorage.get())
                    ->report(result);
        }
    }
}

bool GraphiteVkRenderEngine::supportsProtectedContextCaching() const {
    // Assert that we use the same VulkanDevice for unprotected and protected contexts, allowing
    // us to share Vulkan handles between the contexts since they are on the same device.
    return &this->getVulkanDevice(/*protectedContext=*/false)
                == &this->getVulkanDevice(/*protectedContext=*/true);
};

} // namespace android::renderengine::skia
