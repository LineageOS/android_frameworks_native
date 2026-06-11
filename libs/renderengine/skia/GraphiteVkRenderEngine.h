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

#pragma once

#include "SkiaVkRenderEngine.h"

#include <include/gpu/graphite/BackendSemaphore.h>
#include <optional>

#include "compat/PipelineCallbackHandler.h"

namespace android::renderengine::skia {

class GraphiteVkRenderEngine : public SkiaVkRenderEngine {
public:
    static std::unique_ptr<GraphiteVkRenderEngine> create(const RenderEngineCreationArgs& args);

    ~GraphiteVkRenderEngine() override;
    std::future<void> primeCache(PrimeCacheConfig config) override;

protected:
    std::unique_ptr<SkiaGpuContext> createContext(VulkanInterface& vulkanInterface) override;
    // The value of DrawingOptions::canDropGpuWork MUST match the value of canDropGpuWork given to
    // the next flushAndSubmit(...) call, otherwise access violations or an intentional crash may
    // occur.
    void waitFenceImpl(SkiaGpuContext* context, base::borrowed_fd fenceFd,
                       const ftl::Flags<DrawingOptions> options) override;
    // If DrawingOptions::canDropGpuWork is set, this will only snap a recording. This executes most
    // of the CPU work required for a draw (including preparing resources like pipelines), without
    // actually submitting the GPU work. This optimization should be used during prewarming.
    base::expected<base::unique_fd, status_t> flushAndSubmit(
            SkiaGpuContext* context, const std::string& outputName,
            const ftl::Flags<DrawingOptions> options) override;
    void appendBackendSpecificInfoToDump(std::string& result,
                                         ftl::Flags<DumpOptions> options) override;

private:
    friend class GraphiteVkRenderEngineTestUtils;

    GraphiteVkRenderEngine(const RenderEngineCreationArgs& args);

    SkiaBackend backend() const override { return SkiaBackend::Graphite; }

    skgpu::graphite::PersistentPipelineStorage* graphitePersistentPipelineStorage(
            const void* identity, ssize_t size, bool isProtected);
    PipelineCallbackHandler* graphiteSerializedPipelineKeyCache(uint32_t driverVersion,
                                                                bool isProtected);

    std::thread mPrecompilePipelinesTask;
    std::vector<graphite::BackendSemaphore> mStagedWaitSemaphores;
    std::optional<bool> mWaitFenceCanDropGpuWork;

    std::unique_ptr<PipelineCallbackHandler> mUnprotectedPipelineCallbackHandler;
    std::unique_ptr<PipelineCallbackHandler> mProtectedPipelineCallbackHandler;

    std::unique_ptr<skgpu::graphite::PersistentPipelineStorage>
            mUnprotectedPersistentPipelineStorage;
    std::unique_ptr<skgpu::graphite::PersistentPipelineStorage> mProtectedPersistentPipelineStorage;

    bool mInitializedGraphiteDiskCache = false;
    bool mInitializedGraphiteSerializedPipelineKeyCache = false;

    bool mEnableGpuStats = false;
    bool mAllowExternalFormatsInPrecompilation = false;

    // This static member can be used to override when the serialized pipeline
    // key cache is enabled - particularly for testing. If changed dynamically
    // it should be altered before RenderEngine is created otherwise it will have
    // no effect.
    static bool mForceOnStoreSerializedKeys;
};

} // namespace android::renderengine::skia
