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

#include <include/gpu/vk/VulkanBackendContext.h>
#include <include/gpu/vk/VulkanExtensions.h>
#include <include/gpu/vk/VulkanPreferredFeatures.h>
#include <include/gpu/vk/VulkanTypes.h>

#include <vulkan/vulkan.h>

#include "VulkanInstance.h"
#include "VulkanMemoryTracker.h"

#include <ftl/flags.h>

using namespace skgpu;

namespace android {
namespace renderengine {
namespace skia {

class VulkanDevice {
public:
    // Creates an uninitialized device. Initialize with `init`.
    explicit VulkanDevice(const VulkanInstance*);
    ~VulkanDevice() = default;
    VulkanDevice(const VulkanDevice&) = delete;
    VulkanDevice& operator=(const VulkanDevice&) = delete;
    VulkanDevice& operator=(VulkanDevice&&) = delete;

    enum class VulkanDeviceQueueOption {
        // Creates a VulkanDevice with only an unprotected queue.
        UnprotectedSingleQueue,
        // Creates a VulkanDevice with only a protected queue.
        ProtectedSingleQueue,
        // Creates a VulkanDevice with only a protected queue and also enables recovery of the
        // protected device if a VK_ERROR_DEVICE_LOST is encountered.
        ProtectedSingleQueueWithDeviceRecovery,
        // Creates a VulkanDevice with both an unprotected and protected queue, falls back to only
        // an unprotected queue if protected memory is unsupported or the graphics queue family
        // only supports a single queue.
        ProtectedMultiQueue,
    };

    void init(VulkanDeviceQueueOption option);
    // Returns true and marks this VulkanDevice as "owned" if it is initialized but unused by any
    // RenderEngine instances. Returns false if already owned, indicating that it must not be used
    // by a new RE instance.
    bool takeOwnership();
    void teardown();
    void setProtectedInTeardown();

    VulkanBackendContext createSkiaVulkanBackendContext(bool threadSafeVMA, bool makeProtected);
    VkSemaphore createExportableSemaphore();
    // Takes ownership of syncFd, closes it on failure. If ownership transfer is not desired,
    // duplicate and release it first. syncFd MUST be > 0
    VkSemaphore importSemaphoreFromSyncFd(int syncFd);
    int exportSemaphoreSyncFd(VkSemaphore semaphore);
    void destroySemaphore(VkSemaphore semaphore);

    bool isInitialized() const { return mInitialized; }
    bool isProtected() const { return mProtectedQueue != VK_NULL_HANDLE; }
    bool isProtectedInTeardown() const { return mIsProtectedInTeardown; }
    bool isProtectedDeviceRecoverable() const { return mIsProtectedDeviceRecoverable; }

    uint32_t driverVersion() const { return mInstance->driverVersion(); }

    void appendMemoryReportToDump(std::string& result) const;
    void traceMemoryStats() const;

private:
    VkSemaphore createSemaphore(const void* pNext = nullptr, const char* label = nullptr);

    struct VulkanFuncs {
        PFN_vkCreateSemaphore vkCreateSemaphore = nullptr;
        PFN_vkImportSemaphoreFdKHR vkImportSemaphoreFdKHR = nullptr;
        PFN_vkGetSemaphoreFdKHR vkGetSemaphoreFdKHR = nullptr;
        PFN_vkDestroySemaphore vkDestroySemaphore = nullptr;

        PFN_vkQueueWaitIdle vkQueueWaitIdle = nullptr;
        PFN_vkDeviceWaitIdle vkDeviceWaitIdle = nullptr;
        PFN_vkDestroyDevice vkDestroyDevice = nullptr;
    };

    static void onVkDeviceFault(void* callbackContext, const std::string& description,
                                const std::vector<VkDeviceFaultAddressInfoEXT>& addressInfos,
                                const std::vector<VkDeviceFaultVendorInfoEXT>& vendorInfos,
                                const std::vector<std::byte>& vendorBinaryData);

    // mInstance is created with a static lifetime defined before this VulkanDevice so it must
    // always be a valid non-null ptr.
    const VulkanInstance* mInstance;

    // Note: keep all field defaults in sync with teardown()
    bool mInitialized = false;
    bool mIsOwned = false;

    VkDevice mDevice = VK_NULL_HANDLE;
    VkQueue mQueue = VK_NULL_HANDLE;
    VkQueue mProtectedQueue = VK_NULL_HANDLE;
    bool mIsProtectedDeviceRecoverable = false;
    bool mIsProtectedInTeardown = false;

    VulkanFuncs mFuncs;

    sk_sp<skgpu::VulkanMemoryAllocator> mSkiaVma;
    std::unique_ptr<VulkanMemoryTracker> mMemoryTracker;
};

} // namespace skia
} // namespace renderengine
} // namespace android
