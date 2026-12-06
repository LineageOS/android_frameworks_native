/*
 * Copyright 2022 The Android Open Source Project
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

// #define LOG_NDEBUG 0
#define ATRACE_TAG ATRACE_TAG_GRAPHICS

#include "SkiaVkRenderEngine.h"

#include "GaneshVkRenderEngine.h"
#include "compat/SkiaGpuContext.h"

#include <include/gpu/ganesh/GrBackendSemaphore.h>
#include <include/gpu/ganesh/GrContextOptions.h>
#include <include/gpu/ganesh/GrDirectContext.h>
#include <include/gpu/ganesh/vk/GrVkBackendSemaphore.h>
#include <include/gpu/ganesh/vk/GrVkDirectContext.h>
#include <include/gpu/ganesh/vk/GrVkTypes.h>

#include <android-base/stringprintf.h>
#include <common/trace.h>
#include <sync/sync.h>

#include <chrono>
#include <cinttypes>
#include <memory>
#include <string>
#include <thread>

#include <common/FlagManager.h>
#include <vulkan/vulkan.h>
#include "log/log_main.h"

namespace android {
namespace renderengine {

using VulkanDeviceQueueOption = skia::VulkanDevice::VulkanDeviceQueueOption;

static skia::VulkanInstance sVulkanInstance;
static skia::VulkanDevice   sVulkanDevice(&sVulkanInstance);
static skia::VulkanDevice   sProtectedContentVulkanDevice(&sVulkanInstance);

static void teardownProtectedDevice() {
     sProtectedContentVulkanDevice.teardown();
}

static void recoverProtectedDevice() {
    if (!sProtectedContentVulkanDevice.isInitialized()) {
        sProtectedContentVulkanDevice.init(
                VulkanDeviceQueueOption::ProtectedSingleQueueWithDeviceRecovery);
        LOG_ALWAYS_FATAL_IF(!sProtectedContentVulkanDevice.isInitialized(),
                            "Could not recover protected content Vulkan RenderEngine.");
    }
}

namespace skia {

using base::StringAppendF;

SkiaVkRenderEngine::SkiaVkRenderEngine(const RenderEngineCreationArgs& args)
      : SkiaRenderEngine(args.threaded, static_cast<PixelFormat>(args.pixelFormat),
                         args.blurAlgorithm) {}

SkiaVkRenderEngine::~SkiaVkRenderEngine() {
    finishRenderingAndAbandonContexts();
    // Teardown of VulkanDevices must occur after Skia contexts have been abandoned
    if (sVulkanDevice.isInitialized()) {
        sVulkanDevice.teardown();
        ALOGD("Tearing down the unprotected VulkanDevice.");
    }
    if (sProtectedContentVulkanDevice.isInitialized()) {
        sProtectedContentVulkanDevice.teardown();
        ALOGD("Tearing down the protected VulkanDevice.");
    }
}

void SkiaVkRenderEngine::setupVulkanInstanceAndDevices() {
    // Some Vulkan commands required by init can fail during early stages of driver initialization
    // on some devices, so we're aggressive about ensuring successful initialization (we trust that
    // the caller knows the device meets our minimum Vulkan requirements). Does NOT use exponential
    // backoff, as failures here are unlikely a resource contention issue, so fixed delays minimize
    // wait time.
    const uint32_t kMaxInitRetries = 10;
    const chrono::milliseconds kInitRetryDelay = 25ms;
    mVulkanInitRetries = 0;

    const auto logAndSleepRetry = [&]() {
        mVulkanInitRetries++;
        ALOGE("Vulkan RenderEngine initialization attempt %" PRIu32
            " failed! Retrying in %lld ms.",
            mVulkanInitRetries,
            std::chrono::duration_cast<std::chrono::milliseconds>(kInitRetryDelay).count());
        this_thread::sleep_for((kInitRetryDelay));
    };

    const bool useSingleDeviceWithMultiQueue
            = FlagManager::getInstance().renderengine_vulkan_single_device_with_multi_queue()
                    && !mSupportsProtectedContextRecovery;

    while ((!sVulkanInstance.isInitialized() || !sVulkanDevice.isInitialized())
                && mVulkanInitRetries < kMaxInitRetries) {
        if (!sVulkanInstance.isInitialized()) {
            sVulkanInstance.init();
            if (!sVulkanInstance.isInitialized()) {
                logAndSleepRetry();
                // VulkanInstance must be initialized before we attempt to
                // initialize a VulkanDevice.
                continue;
            }
        }

        sVulkanDevice.init(
                useSingleDeviceWithMultiQueue
                        ? VulkanDeviceQueueOption::ProtectedMultiQueue
                        : VulkanDeviceQueueOption::UnprotectedSingleQueue);
        if (!sVulkanDevice.isInitialized()) {
            logAndSleepRetry();
        }
    }

    // We will have to abort if VkInstance creation fails (then nothing works).
    LOG_ALWAYS_FATAL_IF(!sVulkanInstance.isInitialized(),
                        "Could not initialize Vulkan RenderEngine Instance after %" PRIu32
                        " attempts! Check for driver support or initialization issues.",
                        mVulkanInitRetries);
    // We will have to abort if non-protected VkDevice creation fails (then nothing works).
    LOG_ALWAYS_FATAL_IF(!sVulkanDevice.isInitialized(),
                        "Could not initialize Vulkan RenderEngine Device after %" PRIu32
                        " attempts! Check for driver support or initialization issues.",
                        mVulkanInitRetries);

    // Even with `useSingleDeviceWithMultiQueue` enabled, if we failed to create multiple queues
    // due to a limit of one queue per queue family, use the separate device approach.
    if (!sProtectedContentVulkanDevice.isInitialized()
            && sVulkanInstance.supportsProtectedMemory()
            && (!useSingleDeviceWithMultiQueue || !sVulkanDevice.isProtected())) {
        sProtectedContentVulkanDevice.init(
                mSupportsProtectedContextRecovery
                    ? VulkanDeviceQueueOption::ProtectedSingleQueueWithDeviceRecovery
                    : VulkanDeviceQueueOption::ProtectedSingleQueue);
        if (!sProtectedContentVulkanDevice.isInitialized()) {
            ALOGE("Could not initialize protected content Vulkan RenderEngine.");
        }
    }
}

SkiaRenderEngine::Contexts SkiaVkRenderEngine::createContexts() {
    setupVulkanInstanceAndDevices();
    // More work would need to be done in order to have multiple RenderEngine instances. In
    // particular, they would not be able to share the same VulkanDevice(s).
    LOG_ALWAYS_FATAL_IF(!sVulkanDevice.takeOwnership(),
                        "SkiaVkRenderEngine couldn't take ownership of existing unprotected "
                        "VulkanDevice! Only one SkiaVkRenderEngine instance may exist at a time.");
    if (sProtectedContentVulkanDevice.isInitialized()) {
        // takeOwnership fails on an uninitialized VulkanDevice, but protected content support is
        // optional.
        LOG_ALWAYS_FATAL_IF(!sProtectedContentVulkanDevice.takeOwnership(),
                            "SkiaVkRenderEngine couldn't take ownership of existing protected "
                            "VulkanDevice! Only one SkiaVkRenderEngine instance may exist at a "
                            "time.");
    }

    SkiaRenderEngine::Contexts contexts;
    contexts.first = createContext(sVulkanDevice, /*makeProtected=*/false);
    if (supportsProtectedContentImpl()) {
        contexts.second = createContext(this->getVulkanDevice(/*protectedContext=*/true),
                                         /*makeProtected=*/true);
    }

    return contexts;
}

bool SkiaVkRenderEngine::supportsProtectedContentImpl() const {
    return this->getVulkanDevice(/*protectedContext=*/true).isProtected();
}

bool SkiaVkRenderEngine::useProtectedContextImpl(GrProtected) {
    return true;
}

bool SkiaVkRenderEngine::isProtectedContextInTeardownImpl() const {
    return sProtectedContentVulkanDevice.isProtectedInTeardown();
}

void SkiaVkRenderEngine::teardownProtectedContext() {
    abandonProtectedContext();
    teardownProtectedDevice();
    mProtectedContextLostTime = systemTime();
}

void SkiaVkRenderEngine::recoverProtectedContext() {
    std::unique_ptr<SkiaGpuContext> protectedContext;

    recoverProtectedDevice();
    protectedContext = createContext(sProtectedContentVulkanDevice, /*makeProtected=*/true);
    LOG_ALWAYS_FATAL_IF(!protectedContext,
                        "Could not recover protected content Vulkan context.");
    setRecoveredProtectedContext(std::move(protectedContext));
    mProtectedContextLostTime = 0;
}

VulkanDevice& SkiaVkRenderEngine::getVulkanDevice(bool protectedContext) const {
    if (protectedContext && sProtectedContentVulkanDevice.isInitialized()) {
        return sProtectedContentVulkanDevice;
    }
    return sVulkanDevice;
}

VkSemaphore SkiaVkRenderEngine::importSemaphoreOrSyncWait(VulkanDevice& device,
                                                          base::borrowed_fd fenceFd) {
    if (fenceFd.get() < 0) {
        return VK_NULL_HANDLE;
    }

    int dupedFd = dup(fenceFd.get());
    if (dupedFd < 0) {
        ALOGE("failed to create duplicate fence fd: %d", dupedFd);
        sync_wait(fenceFd.get(), -1);
        return VK_NULL_HANDLE;
    }

    if (sVulkanInstance.areSemaphoresEmulated()) {
        SFTRACE_NAME("Emulated importSemaphoreFromSyncFd");
        if (sync_wait(dupedFd, -1) < 0) {
            ALOGE("%s: sync_wait failed for fd %d: %s (%d)", __func__, dupedFd, strerror(errno),
                  errno);
        }
        close(dupedFd);
        return VK_NULL_HANDLE;
    } else {
        // importSemaphoreFromSyncFd(...) takes ownership of dupedFd
        return device.importSemaphoreFromSyncFd(dupedFd);
    }
}

int SkiaVkRenderEngine::getContextPriority() {
    // EGL_CONTEXT_PRIORITY_REALTIME_NV
    constexpr int kRealtimePriority = 0x3357;
    if (sVulkanInstance.isRealtimePriority()) {
        return kRealtimePriority;
    } else {
        return 0;
    }
}

void SkiaVkRenderEngine::appendBackendSpecificInfoToDump(
        std::string& result, const ftl::Flags<DumpOptions> /*options*/) {
    // Subclasses will prepend a backend-specific name / section header
    StringAppendF(&result, "Vulkan device initialized: %d\n", sVulkanDevice.isInitialized());
    if (mVulkanInitRetries > 0) {
        StringAppendF(&result,
                      " - WARNING: Vulkan initialization had to be retried %" PRIu32
                      " time%s! Please report this issue directly to your device's manufacturer.\n",
                      mVulkanInitRetries, mVulkanInitRetries > 1 ? "s" : "");
    }
    StringAppendF(&result, "Vulkan protected device initialized: %d\n",
                  sProtectedContentVulkanDevice.isInitialized());

    if (sVulkanInstance.isInitialized()) {
        sVulkanInstance.appendVulkanInfoToDump(result);
    }
    if (sVulkanDevice.isInitialized()) {
        sVulkanDevice.appendMemoryReportToDump(result);
    }
    if (sProtectedContentVulkanDevice.isInitialized()) {
        sProtectedContentVulkanDevice.appendMemoryReportToDump(result);
    }
}

bool SkiaVkRenderEngine::bufferDataspaceChangesRequireRemap() const {
    return true;
}

} // namespace skia
} // namespace renderengine
} // namespace android
