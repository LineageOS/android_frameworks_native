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

#include <vulkan/vulkan.h>
#include "log/log_main.h"

namespace android {
namespace renderengine {

using VulkanInterfaceOptions = skia::VulkanInterface::VulkanInterfaceOptions;

static skia::VulkanInstance  sVulkanInstance;
static skia::VulkanInterface sVulkanInterface(&sVulkanInstance);
static skia::VulkanInterface sProtectedContentVulkanInterface(&sVulkanInstance);

static void teardownProtectedInterface() {
     sProtectedContentVulkanInterface.teardown();
}

static void recoverProtectedInterface() {
    if (!sProtectedContentVulkanInterface.isInitialized()) {
        sProtectedContentVulkanInterface.init({
             VulkanInterfaceOptions::ProtectedContentEnabled,
             VulkanInterfaceOptions::ProtectedInterfaceRecoverable});
        LOG_ALWAYS_FATAL_IF(!sProtectedContentVulkanInterface.isInitialized(),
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
    // Teardown of VulkanInterfaces must occur after Skia contexts have been abandoned
    if (sVulkanInterface.isInitialized()) {
        sVulkanInterface.teardown();
        ALOGD("Tearing down the unprotected VulkanInterface.");
    }
    if (sProtectedContentVulkanInterface.isInitialized()) {
        sProtectedContentVulkanInterface.teardown();
        ALOGD("Tearing down the protected VulkanInterface.");
    }
}

void SkiaVkRenderEngine::setupVulkanInstanceAndInterfaces() {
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

    while ((!sVulkanInstance.isInitialized() || !sVulkanInterface.isInitialized())
                && mVulkanInitRetries < kMaxInitRetries) {
        if (!sVulkanInstance.isInitialized()) {
            sVulkanInstance.init();
            if (!sVulkanInstance.isInitialized()) {
                logAndSleepRetry();
                // VulkanInstance must be initialized before we attempt to
                // initialize a VulkanInterface.
                continue;
            }
        }

        sVulkanInterface.init(VulkanInterfaceOptions::None);
        if (!sVulkanInterface.isInitialized()) {
            logAndSleepRetry();
        }
    }

    // We will have to abort if VkInstance creation fails (then nothing works).
    LOG_ALWAYS_FATAL_IF(!sVulkanInstance.isInitialized(),
                        "Could not initialize Vulkan RenderEngine Instance after %" PRIu32
                        " attempts! Check for driver support or initialization issues.",
                        mVulkanInitRetries);
    // We will have to abort if non-protected VkDevice creation fails (then nothing works).
    LOG_ALWAYS_FATAL_IF(!sVulkanInterface.isInitialized(),
                        "Could not initialize Vulkan RenderEngine Interface after %" PRIu32
                        " attempts! Check for driver support or initialization issues.",
                        mVulkanInitRetries);

    if (!sProtectedContentVulkanInterface.isInitialized()) {
        ftl::Flags<VulkanInterfaceOptions> options =
                VulkanInterfaceOptions::ProtectedContentEnabled;
        if (mSupportsProtectedContextRecovery) {
            options |= VulkanInterfaceOptions::ProtectedInterfaceRecoverable;
        }

        sProtectedContentVulkanInterface.init(options);
        if (!sProtectedContentVulkanInterface.isInitialized()) {
            ALOGE("Could not initialize protected content Vulkan RenderEngine.");
        }
    }
}

SkiaRenderEngine::Contexts SkiaVkRenderEngine::createContexts() {
    setupVulkanInstanceAndInterfaces();
    // More work would need to be done in order to have multiple RenderEngine instances. In
    // particular, they would not be able to share the same VulkanInterface(s).
    LOG_ALWAYS_FATAL_IF(!sVulkanInterface.takeOwnership(),
                        "SkiaVkRenderEngine couldn't take ownership of existing unprotected "
                        "VulkanInterface! Only one SkiaVkRenderEngine instance may exist at a "
                        "time.");
    if (sProtectedContentVulkanInterface.isInitialized()) {
        // takeOwnership fails on an uninitialized VulkanInterface, but protected content support is
        // optional.
        LOG_ALWAYS_FATAL_IF(!sProtectedContentVulkanInterface.takeOwnership(),
                            "SkiaVkRenderEngine couldn't take ownership of existing protected "
                            "VulkanInterface! Only one SkiaVkRenderEngine instance may exist at a "
                            "time.");
    }

    SkiaRenderEngine::Contexts contexts;
    contexts.first = createContext(sVulkanInterface);
    if (supportsProtectedContentImpl()) {
        contexts.second = createContext(sProtectedContentVulkanInterface);
    }

    return contexts;
}

bool SkiaVkRenderEngine::supportsProtectedContentImpl() const {
    return sProtectedContentVulkanInterface.isInitialized();
}

bool SkiaVkRenderEngine::useProtectedContextImpl(GrProtected) {
    return true;
}

bool SkiaVkRenderEngine::isProtectedContextInTeardownImpl() const {
    return sProtectedContentVulkanInterface.isProtectedInTeardown();
}

void SkiaVkRenderEngine::teardownProtectedContext() {
    abandonProtectedContext();
    teardownProtectedInterface();
    mProtectedContextLostTime = systemTime();
}

void SkiaVkRenderEngine::recoverProtectedContext() {
    std::unique_ptr<SkiaGpuContext> protectedContext;

    recoverProtectedInterface();
    protectedContext = createContext(sProtectedContentVulkanInterface);
    LOG_ALWAYS_FATAL_IF(!protectedContext,
                        "Could not recover protected content Vulkan context.");
    setRecoveredProtectedContext(std::move(protectedContext));
    mProtectedContextLostTime = 0;
}

VulkanInterface& SkiaVkRenderEngine::getVulkanInterface(bool protectedContext) {
    if (protectedContext) {
        return sProtectedContentVulkanInterface;
    }
    return sVulkanInterface;
}

VkSemaphore SkiaVkRenderEngine::importSemaphoreOrSyncWait(VulkanInterface& interface,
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
        return interface.importSemaphoreFromSyncFd(dupedFd);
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
    StringAppendF(&result, "Vulkan device initialized: %d\n", sVulkanInterface.isInitialized());
    if (mVulkanInitRetries > 0) {
        StringAppendF(&result,
                      " - WARNING: Vulkan initialization had to be retried %" PRIu32
                      " time%s! Please report this issue directly to your device's manufacturer.\n",
                      mVulkanInitRetries, mVulkanInitRetries > 1 ? "s" : "");
    }
    StringAppendF(&result, "Vulkan protected device initialized: %d\n",
                  sProtectedContentVulkanInterface.isInitialized());

    if (sVulkanInstance.isInitialized()) {
        sVulkanInstance.appendVulkanInfoToDump(result);
    }
    if (sVulkanInterface.isInitialized()) {
        sVulkanInterface.appendMemoryReportToDump(result);
    }
    if (sProtectedContentVulkanInterface.isInitialized()) {
        sProtectedContentVulkanInterface.appendMemoryReportToDump(result);
    }
}

bool SkiaVkRenderEngine::bufferDataspaceChangesRequireRemap() const {
    return true;
}

} // namespace skia
} // namespace renderengine
} // namespace android
