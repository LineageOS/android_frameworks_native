/*
 * Copyright 2026 The Android Open Source Project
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

#include <include/gpu/vk/VulkanExtensions.h>
#include <include/gpu/vk/VulkanPreferredFeatures.h>

#include <vulkan/vulkan.h>
#include <span>
#include <string>
#include <vector>

namespace android {
namespace renderengine {
namespace skia {

class VulkanInstance {
public:
    VulkanInstance() = default;
    ~VulkanInstance();
    VulkanInstance(const VulkanInstance&) = delete;
    VulkanInstance& operator=(const VulkanInstance&) = delete;

    void init();
    void teardown();

    VkInstance vkInstance() const { return mInstance; }
    VkPhysicalDevice vkPhysicalDevice() const { return mPhysicalDevice; }

    const skgpu::VulkanExtensions& vulkanExtensions() const { return mVulkanExtensions; }
    const std::span<const std::string> enabledDeviceExtensions() const {
        return std::span(mEnabledDeviceExtNames);
    }

    bool isInitialized() const { return mInitialized; }
    uint32_t queueFamilyIndex() const { return mQueueFamilyIndex; }
    const VkQueueFamilyProperties& queueFamilyProperties() const { return mQueueFamilyProperties; }
    VkQueueGlobalPriorityKHR queuePriority() const { return mQueuePriority; }
    bool isRealtimePriority() const { return mIsRealtimePriority; }
    bool isVirtualDevice() const;
    bool areSemaphoresEmulated() const { return mSemaphoresEmulated; };
    uint32_t driverVersion() const { return mPhysicalDeviceProperties.driverVersion; }
    uint32_t targetApiVersion() const { return mTargetApiVersion; }
    bool supportsProtectedMemory() const {
        return mPhysicalDeviceProtectedMemoryFeatures.protectedMemory;
    }

    const VkPhysicalDeviceProperties& physicalDeviceProperties() const {
        return mPhysicalDeviceProperties;
    }
    const VkPhysicalDeviceFeatures2& physicalDeviceFeatures() const {
        return mPhysicalDeviceFeatures2;
    }
    const VkPhysicalDeviceDeviceMemoryReportFeaturesEXT& physicalDeviceMemoryReportFeatures()
        const { return mPhysicalDeviceMemoryReportFeatures; }
    const VkPhysicalDeviceMemoryProperties& physicalDeviceMemoryProperties() const {
        return mPhysicalDeviceMemoryProperties;
    }

    void appendVulkanInfoToDump(std::string& result) const;

    static skgpu::VulkanGetProc GetProc() { return VulkanInstance::GetProcImpl; }

private:
    static PFN_vkVoidFunction GetProcImpl(const char* proc_name, VkInstance, VkDevice);

    VkInstance mInstance = VK_NULL_HANDLE;
    PFN_vkDestroyInstance mVkDestroyInstance = nullptr;

    VkPhysicalDevice mPhysicalDevice = VK_NULL_HANDLE;
    VkPhysicalDeviceProperties mPhysicalDeviceProperties = {};
    VkPhysicalDeviceFeatures2 mPhysicalDeviceFeatures2 = {};
    VkPhysicalDeviceMemoryProperties mPhysicalDeviceMemoryProperties = {};
    VkPhysicalDeviceProtectedMemoryFeatures mPhysicalDeviceProtectedMemoryFeatures = {};
    VkPhysicalDeviceFaultFeaturesEXT mPhysicalDeviceFaultFeatures = {};
    VkPhysicalDeviceDeviceMemoryReportFeaturesEXT mPhysicalDeviceMemoryReportFeatures = {};

    std::vector<std::string> mEnabledInstanceExtNames;
    std::vector<std::string> mEnabledDeviceExtNames;

    skgpu::VulkanExtensions mVulkanExtensions;
    skgpu::VulkanPreferredFeatures mVulkanFeatures;

    bool mInitialized = false;
    bool mIsRealtimePriority = false;
    bool mSemaphoresEmulated = false;
    uint32_t mTargetApiVersion = 0;
    uint32_t mQueueFamilyIndex = static_cast<uint32_t>(-1);
    VkQueueFamilyProperties mQueueFamilyProperties = {};
    VkQueueGlobalPriorityKHR mQueuePriority = VK_QUEUE_GLOBAL_PRIORITY_MEDIUM_KHR;
};

} // namespace skia
} // namespace renderengine
} // namespace android
