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

#include "VulkanMemoryTracker.h"

#include <ftl/flags.h>

using namespace skgpu;

namespace android {
namespace renderengine {
namespace skia {

class VulkanInterface {
public:
    // Create an uninitialized interface. Initialize with `init`.
    VulkanInterface() = default;
    ~VulkanInterface() = default;
    VulkanInterface(const VulkanInterface&) = delete;
    VulkanInterface& operator=(const VulkanInterface&) = delete;
    VulkanInterface& operator=(VulkanInterface&&) = delete;

    enum class VulkanInterfaceOptions : uint32_t {
        None = 0,
        ProtectedContentEnabled = 1 << 1,
        ProtectedInterfaceRecoverable = 1 << 2,

        ftl_last = ProtectedInterfaceRecoverable
    };

    void init(ftl::Flags<VulkanInterfaceOptions> options = VulkanInterfaceOptions::None);
    // Returns true and marks this VulkanInterface as "owned" if it is initialized but unused by any
    // RenderEngine instances. Returns false if already owned, indicating that it must not be used
    // by a new RE instance.
    bool takeOwnership();
    void teardown();
    void setProtectedInTeardown();

    VulkanBackendContext createSkiaVulkanBackendContext(bool threadSafeVMA);
    VkSemaphore createExportableSemaphore();
    // Takes ownership of syncFd, closes it on failure. If ownership transfer is not desired,
    // duplicate and release it first. syncFd MUST be > 0
    VkSemaphore importSemaphoreFromSyncFd(int syncFd);
    int exportSemaphoreSyncFd(VkSemaphore semaphore);
    void destroySemaphore(VkSemaphore semaphore);

    bool areSemaphoresEmulated() const { return mSemaphoresEmulated; }
    bool isInitialized() const { return mInitialized; }
    bool isProtected() const { return mIsProtected; }
    bool isProtectedInTeardown() const { return mIsProtectedInTeardown; }
    bool isProtectedInterfaceRecoverable() const { return mIsProtectedInterfaceRecoverable; }
    bool isRealtimePriority() const { return mIsRealtimePriority; }
    bool isVirtualDevice() const;

    uint32_t driverVersion() const { return mPhysicalDeviceProperties.driverVersion; }

    void appendVulkanInfoToDump(std::string& result) const;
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
        PFN_vkDestroyInstance vkDestroyInstance = nullptr;
    };

    static void onVkDeviceFault(void* callbackContext, const std::string& description,
                                const std::vector<VkDeviceFaultAddressInfoEXT>& addressInfos,
                                const std::vector<VkDeviceFaultVendorInfoEXT>& vendorInfos,
                                const std::vector<std::byte>& vendorBinaryData);

    // Note: keep all field defaults in sync with teardown()
    bool mInitialized = false;
    bool mIsOwned = false;
    bool mSemaphoresEmulated = false;
    VkInstance mInstance = VK_NULL_HANDLE;
    VkPhysicalDevice mPhysicalDevice = VK_NULL_HANDLE;
    VkDevice mDevice = VK_NULL_HANDLE;
    VkQueue mQueue = VK_NULL_HANDLE;
    int mQueueIndex = 0;
    uint32_t mTargetApiVersion = 0;
    skgpu::VulkanExtensions mVulkanExtensions;
    skgpu::VulkanPreferredFeatures mVulkanFeatures;
    VkPhysicalDeviceFeatures2 mPhysicalDeviceFeatures2 = {};
    VkPhysicalDeviceProperties mPhysicalDeviceProperties = {};
    VkPhysicalDeviceMemoryProperties mPhysicalDeviceMemoryProperties = {};
    VkPhysicalDeviceProtectedMemoryFeatures mProtectedMemoryFeatures = {};
    VkPhysicalDeviceFaultFeaturesEXT mDeviceFaultFeatures = {};
    VkPhysicalDeviceDeviceMemoryReportFeaturesEXT mMemoryReportFeatures = {};
    VkDeviceDeviceMemoryReportCreateInfoEXT mMemoryCallbackInfo = {};
    skgpu::VulkanGetProc mGrGetProc = nullptr;
    bool mIsProtected = false;
    bool mIsProtectedInterfaceRecoverable = false;
    bool mIsProtectedInTeardown = false;
    bool mIsRealtimePriority = false;

    VulkanFuncs mFuncs;

    std::vector<std::string> mEnabledInstanceExtNames;
    std::vector<std::string> mEnabledDeviceExtNames;

    sk_sp<skgpu::VulkanMemoryAllocator> mSkiaVma;
    std::unique_ptr<VulkanMemoryTracker> mMemoryTracker;
};

} // namespace skia
} // namespace renderengine
} // namespace android
