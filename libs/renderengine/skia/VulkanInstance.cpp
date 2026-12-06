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

#include "VulkanInstance.h"

#include <include/gpu/vk/VulkanPreferredFeatures.h>

#include <android-base/properties.h>
#include <android-base/stringprintf.h>
#include <common/FlagManager.h>
#include <log/log_main.h>
#include <utils/Timers.h>

#include <cinttypes>

namespace android {
namespace renderengine {
namespace skia {

using base::StringAppendF;

#define BAIL(fmt, ...)                                          \
    {                                                           \
        teardown();                                             \
        ALOGE("%s: " fmt ", bailing", __func__, ##__VA_ARGS__); \
        return;                                                 \
    }

#define CHECK_NONNULL(expr)       \
    if ((expr) == nullptr) {      \
        BAIL("[%s] null", #expr); \
    }

#define VK_CHECK(expr)                                    \
    if (VkResult result = (expr); result != VK_SUCCESS) { \
        BAIL("[%s] failed. err = %d", #expr, result);     \
    }

#define VK_GET_PROC(F)                                                           \
    PFN_vk##F vk##F = (PFN_vk##F)vkGetInstanceProcAddr(VK_NULL_HANDLE, "vk" #F); \
    CHECK_NONNULL(vk##F)
#define VK_GET_INST_PROC(instance, F)                                      \
    PFN_vk##F vk##F = (PFN_vk##F)vkGetInstanceProcAddr(instance, "vk" #F); \
    CHECK_NONNULL(vk##F)

namespace {

template <typename VulkanStruct1, typename VulkanStruct2>
void prependToChain(VulkanStruct1* chainStart, VulkanStruct2* ptr) {
    // Make sure this function is not called with `&pointer` instead of `pointer`.
    static_assert(!std::is_pointer<VulkanStruct1>::value);
    static_assert(!std::is_pointer<VulkanStruct2>::value);

    LOG_ALWAYS_FATAL_IF(ptr->pNext != nullptr);

    VkBaseOutStructure* localPtr = reinterpret_cast<VkBaseOutStructure*>(chainStart);
    ptr->pNext = localPtr->pNext;
    localPtr->pNext = reinterpret_cast<VkBaseOutStructure*>(ptr);
}

} // namespace

VulkanInstance::~VulkanInstance() {
    teardown();
}

bool VulkanInstance::isVirtualDevice() const {
    if (mPhysicalDeviceProperties.deviceType == VK_PHYSICAL_DEVICE_TYPE_CPU) {
        return true;
    }
    const static bool virtualDeviceSysProp =
            android::base::GetBoolProperty("ro.hardware.virtual_device", false);
    return virtualDeviceSysProp;
}


void VulkanInstance::init() {
    if (isInitialized()) {
        ALOGW("Called init on already initialized VulkanInstance");
        return;
    }

    const nsecs_t timeBefore = systemTime();

    VK_GET_PROC(EnumerateInstanceVersion);
    uint32_t instanceVersion;
    VK_CHECK(vkEnumerateInstanceVersion(&instanceVersion));

    if (instanceVersion < VK_API_VERSION_1_1) {
        BAIL("Vulkan instance API version %" PRIu32 ".%" PRIu32 ".%" PRIu32 " < 1.1.0",
             VK_VERSION_MAJOR(instanceVersion), VK_VERSION_MINOR(instanceVersion),
             VK_VERSION_PATCH(instanceVersion));
    }

    const VkApplicationInfo appInfo = {
            VK_STRUCTURE_TYPE_APPLICATION_INFO, nullptr, "surfaceflinger", 0, "android platform", 0,
            VK_API_VERSION_1_1,
    };


    // Initialize Skia's VulkanPreferredFeatures.
    mVulkanFeatures.init(appInfo.apiVersion);

    // Query available instance extensions
    VK_GET_PROC(EnumerateInstanceExtensionProperties);
    uint32_t extCount = 0;
    VK_CHECK(vkEnumerateInstanceExtensionProperties(nullptr, &extCount, nullptr));
    std::vector<VkExtensionProperties> availInstanceExts(extCount);
    VK_CHECK(vkEnumerateInstanceExtensionProperties(nullptr, &extCount, availInstanceExts.data()));

    // Let Skia add to the list of enabled instance extensions. RenderEngine does not use any, so
    // just pass in the empty enabledInstanceExtensionNames (but with ample space reserved for any
    // extensions Skia might add).
    std::vector<const char*> enabledInstanceExtensionNames;
    enabledInstanceExtensionNames.reserve(availInstanceExts.size());
    mVulkanFeatures.addToInstanceExtensions(availInstanceExts.data(), availInstanceExts.size(),
                                            enabledInstanceExtensionNames);

    const VkInstanceCreateInfo instanceCreateInfo = {
            VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
            nullptr,
            0,
            &appInfo,
            0,
            nullptr,
            static_cast<uint32_t>(enabledInstanceExtensionNames.size()),
            enabledInstanceExtensionNames.data(),
    };

    VK_GET_PROC(CreateInstance);
    VK_CHECK(vkCreateInstance(&instanceCreateInfo, nullptr, &mInstance));

    VK_GET_INST_PROC(mInstance, DestroyInstance);
    mVkDestroyInstance = vkDestroyInstance;

    VK_GET_INST_PROC(mInstance, EnumeratePhysicalDevices);
    VK_GET_INST_PROC(mInstance, EnumerateDeviceExtensionProperties);
    VK_GET_INST_PROC(mInstance, GetPhysicalDeviceExternalSemaphoreProperties);
    VK_GET_INST_PROC(mInstance, GetPhysicalDeviceFeatures2);
    VK_GET_INST_PROC(mInstance, GetPhysicalDeviceMemoryProperties);
    VK_GET_INST_PROC(mInstance, GetPhysicalDeviceProperties2);
    VK_GET_INST_PROC(mInstance, GetPhysicalDeviceQueueFamilyProperties2);

    uint32_t physdevCount;
    VK_CHECK(vkEnumeratePhysicalDevices(mInstance, &physdevCount, nullptr));
    if (physdevCount == 0) {
        BAIL("Could not find any physical devices");
    }

    physdevCount = 1;
    VkResult enumeratePhysDevsErr =
            vkEnumeratePhysicalDevices(mInstance, &physdevCount, &mPhysicalDevice);
    if (enumeratePhysDevsErr != VK_SUCCESS && VK_INCOMPLETE != enumeratePhysDevsErr) {
        BAIL("vkEnumeratePhysicalDevices failed with non-VK_INCOMPLETE error: %d",
             enumeratePhysDevsErr);
    }

    VkPhysicalDeviceProperties2 physDevProps = {
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2,
            0,
            {},
    };
    vkGetPhysicalDeviceProperties2(mPhysicalDevice, &physDevProps);
    mPhysicalDeviceProperties = physDevProps.properties;

    const uint32_t physicalDeviceApiVersion = physDevProps.properties.apiVersion;
    if (physicalDeviceApiVersion < VK_MAKE_VERSION(1, 1, 0)) {
        BAIL("Vulkan physical device API version %" PRIu32 ".%" PRIu32 ".%" PRIu32 " < 1.1.0",
             VK_VERSION_MAJOR(physicalDeviceApiVersion), VK_VERSION_MINOR(physicalDeviceApiVersion),
             VK_VERSION_PATCH(physicalDeviceApiVersion));
    }

    vkGetPhysicalDeviceMemoryProperties(mPhysicalDevice, &mPhysicalDeviceMemoryProperties);

    // Check for syncfd support. Bail if we cannot both import and export them.
    VkPhysicalDeviceExternalSemaphoreInfo semInfo = {
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_SEMAPHORE_INFO,
            nullptr,
            VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_SYNC_FD_BIT,
    };
    VkExternalSemaphoreProperties semProps = {
            VK_STRUCTURE_TYPE_EXTERNAL_SEMAPHORE_PROPERTIES, nullptr, 0, 0, 0,
    };
    vkGetPhysicalDeviceExternalSemaphoreProperties(mPhysicalDevice, &semInfo, &semProps);

    bool sufficientSemaphoreSyncFdSupport = (semProps.exportFromImportedHandleTypes &
                                             VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_SYNC_FD_BIT) &&
            (semProps.compatibleHandleTypes & VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_SYNC_FD_BIT) &&
            (semProps.externalSemaphoreFeatures & VK_EXTERNAL_SEMAPHORE_FEATURE_EXPORTABLE_BIT) &&
            (semProps.externalSemaphoreFeatures & VK_EXTERNAL_SEMAPHORE_FEATURE_IMPORTABLE_BIT);

    if (!sufficientSemaphoreSyncFdSupport) {
        if (isVirtualDevice()) {
            ALOGW("Vulkan device lacks external semaphore sync fd features, but virtual device "
                  "detected. Enabling emulated semaphore synchronization.");
            mSemaphoresEmulated = true;
        } else {
            BAIL("Vulkan device does not support sufficient external semaphore sync fd features. "
                 "exportFromImportedHandleTypes 0x%x (needed 0x%x) "
                 "compatibleHandleTypes 0x%x (needed 0x%x) "
                 "externalSemaphoreFeatures 0x%x (needed 0x%x) ",
                 semProps.exportFromImportedHandleTypes,
                 VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_SYNC_FD_BIT, semProps.compatibleHandleTypes,
                 VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_SYNC_FD_BIT, semProps.externalSemaphoreFeatures,
                 VK_EXTERNAL_SEMAPHORE_FEATURE_EXPORTABLE_BIT |
                         VK_EXTERNAL_SEMAPHORE_FEATURE_IMPORTABLE_BIT);
        }
    } else {
        mSemaphoresEmulated = false;
        ALOGD("Vulkan device supports sufficient external semaphore sync fd features. "
              "exportFromImportedHandleTypes 0x%x (needed 0x%x) "
              "compatibleHandleTypes 0x%x (needed 0x%x) "
              "externalSemaphoreFeatures 0x%x (needed 0x%x) ",
              semProps.exportFromImportedHandleTypes, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_SYNC_FD_BIT,
              semProps.compatibleHandleTypes, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_SYNC_FD_BIT,
              semProps.externalSemaphoreFeatures,
              VK_EXTERNAL_SEMAPHORE_FEATURE_EXPORTABLE_BIT |
                      VK_EXTERNAL_SEMAPHORE_FEATURE_IMPORTABLE_BIT);
    }

    uint32_t queueFamilyCount;
    vkGetPhysicalDeviceQueueFamilyProperties2(mPhysicalDevice, &queueFamilyCount, nullptr);
    if (queueFamilyCount == 0) {
        BAIL("Could not find queues for physical device");
    }

    std::vector<VkQueueFamilyProperties2> queueFamilyProps(queueFamilyCount);
    std::vector<VkQueueFamilyGlobalPriorityPropertiesEXT>
                                          queueFamilyPriorityProps(queueFamilyCount);

    for (uint32_t i = 0; i < queueFamilyCount; ++i) {
        queueFamilyPriorityProps[i].sType
                = VK_STRUCTURE_TYPE_QUEUE_FAMILY_GLOBAL_PRIORITY_PROPERTIES_EXT;
        queueFamilyPriorityProps[i].pNext = nullptr;
        queueFamilyProps[i].sType = VK_STRUCTURE_TYPE_QUEUE_FAMILY_PROPERTIES_2;
        queueFamilyProps[i].pNext = &queueFamilyPriorityProps[i];
    }
    vkGetPhysicalDeviceQueueFamilyProperties2(mPhysicalDevice, &queueFamilyCount,
                                              queueFamilyProps.data());

    int queueFamilyIndex = -1;
    for (uint32_t i = 0; i < queueFamilyCount; ++i) {
        if (queueFamilyProps[i].queueFamilyProperties.queueFlags & VK_QUEUE_GRAPHICS_BIT) {
            // Find highest queue priority supported by the queue family.
            for (uint32_t j = 0; j < queueFamilyPriorityProps[i].priorityCount; j++) {
                if (queueFamilyPriorityProps[i].priorities[j] > mQueuePriority) {
                    mQueuePriority = queueFamilyPriorityProps[i].priorities[j];
                }
            }
            queueFamilyIndex = i;
            break;
        }
    }

    if (queueFamilyIndex == -1) {
        BAIL("Could not find a graphics queue family");
    }

    mPhysicalDeviceProtectedMemoryFeatures = {
            .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROTECTED_MEMORY_FEATURES,
    };
    mPhysicalDeviceFeatures2 = {};
    mPhysicalDeviceFeatures2.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2;
    mPhysicalDeviceFeatures2.pNext = &mPhysicalDeviceProtectedMemoryFeatures;

    // Query available device extensions
    uint32_t deviceExtCount;
    VK_CHECK(vkEnumerateDeviceExtensionProperties(mPhysicalDevice, nullptr, &deviceExtCount,
                                                  nullptr));
    std::vector<VkExtensionProperties> availDeviceExts(deviceExtCount);
    VK_CHECK(vkEnumerateDeviceExtensionProperties(mPhysicalDevice, nullptr, &deviceExtCount,
                                                  availDeviceExts.data()));

    // Device extensions that RenderEngine utilizes
    std::vector<const char*> renderEngineDesiredDevExtNames = {
            VK_EXT_DEVICE_FAULT_EXTENSION_NAME,
            VK_EXT_GLOBAL_PRIORITY_EXTENSION_NAME,
    };
    if (!mSemaphoresEmulated) {
        renderEngineDesiredDevExtNames.push_back(VK_KHR_EXTERNAL_SEMAPHORE_FD_EXTENSION_NAME);
    }

    const bool tryTrackingVulkanGpuMemory =
            FlagManager::getInstance().renderengine_track_vulkan_gpu_memory();
    if (tryTrackingVulkanGpuMemory) {
        renderEngineDesiredDevExtNames.push_back(VK_EXT_DEVICE_MEMORY_REPORT_EXTENSION_NAME);
    }
    // Helper to check whether an extension should be enabled
    auto shouldEnableExtension = [renderEngineDesiredDevExtNames](const char* extensionName) {
        for (const auto& renderEngineDevExtName : renderEngineDesiredDevExtNames) {
            if (!strcmp(renderEngineDevExtName, extensionName)) {
                return true;
            }
        }
        return false;
    };
    // Add any requested and available extensions to the list of enabled extensions
    std::vector<const char*> enabledDeviceExtensionNames;
    enabledDeviceExtensionNames.reserve(availDeviceExts.size());
    for (const auto& devExt : availDeviceExts) {
        if (shouldEnableExtension(devExt.extensionName)) {
            enabledDeviceExtensionNames.push_back(devExt.extensionName);

            // Initialize device fault extension attributes if VK_EXT_DEVICE_FAULT is found
            if (!strcmp(VK_EXT_DEVICE_FAULT_EXTENSION_NAME, devExt.extensionName)) {
                mPhysicalDeviceFaultFeatures = {
                        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FAULT_FEATURES_EXT,
                };
                prependToChain(&mPhysicalDeviceFeatures2, &mPhysicalDeviceFaultFeatures);
                continue;
            }
            if (!strcmp(VK_EXT_DEVICE_MEMORY_REPORT_EXTENSION_NAME, devExt.extensionName) &&
                tryTrackingVulkanGpuMemory) {
                mPhysicalDeviceMemoryReportFeatures = {
                        .sType =
                                VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DEVICE_MEMORY_REPORT_FEATURES_EXT,
                };
                prependToChain(&mPhysicalDeviceFeatures2, &mPhysicalDeviceMemoryReportFeatures);
                continue;
            }
        }
    }

    // After RenderEngine has added its own, allow Skia to add features + device extension
    // availabilities to be queried.
    mVulkanFeatures.addFeaturesToQuery(availDeviceExts.data(), availDeviceExts.size(),
                                       mPhysicalDeviceFeatures2);

    vkGetPhysicalDeviceFeatures2(mPhysicalDevice, &mPhysicalDeviceFeatures2);
    // Robust buffer access can reduce performance on some platforms. It is not needed by
    // RenderEngine.
    mPhysicalDeviceFeatures2.features.robustBufferAccess = VK_FALSE;

    // Let Skia enable extensions and features. Any enabled features will be appended on to
    // enabledDeviceExtensionNames.
    mVulkanFeatures.addFeaturesToEnable(enabledDeviceExtensionNames, mPhysicalDeviceFeatures2);

    mVulkanExtensions.init(VulkanInstance::GetProc(), mInstance, mPhysicalDevice,
                           enabledInstanceExtensionNames.size(),
                           enabledInstanceExtensionNames.data(),
                           enabledDeviceExtensionNames.size(),
                           enabledDeviceExtensionNames.data());

    // Copy extension names to locally-stored list whose lifetime matches that of this class
    mEnabledInstanceExtNames.reserve(enabledInstanceExtensionNames.size());
    for (const char* instExt : enabledInstanceExtensionNames) {
        mEnabledInstanceExtNames.push_back(instExt);
    }
    mEnabledDeviceExtNames.reserve(enabledDeviceExtensionNames.size());
    for (const char* devExt : enabledDeviceExtensionNames) {
        mEnabledDeviceExtNames.push_back(devExt);
    }

    if (!mSemaphoresEmulated &&
        !mVulkanExtensions.hasExtension(VK_KHR_EXTERNAL_SEMAPHORE_FD_EXTENSION_NAME, 1)) {
        BAIL("Vulkan driver lacks external semaphore fd support, and they're not allowed to be "
             "emulated on physical devices");
    }

    // mInstance is populated by vkCreateInstance.
    // mVkDestroyInstance is populated right after vkCreateInstance.

    // mPhysicalDevice is populated in call to vkEnumeratePhysicalDevices.
    // mPhysicalDeviceProperties is populated above next to call to vkGetPhysicalDeviceProperties2.
    // mPhysicalDeviceFeatures2 is populated above.
    // mPhysicalDeviceMemoryProperties is populated in call to vkGetPhysicalDeviceMemoryProperties.
    //
    // mPhysicalDeviceProtectedMemoryFeatures is populated by vkGetPhysicalDeviceFeatures2
    // via mPhysicalDeviceFeatures2's pNext chain.
    //
    // mPhysicalDeviceFaultFeatures is populated by vkGetPhysicalDeviceFeatures2
    // via mPhysicalDeviceFeatures2's pNext chain.
    //
    // mPhysicalDeviceMemoryReportFeatures is populated by vkGetPhysicalDeviceFeatures2
    // via mPhysicalDeviceFeatures2's pNext chain.

    mInitialized = true;
    mIsRealtimePriority = mQueuePriority == VK_QUEUE_GLOBAL_PRIORITY_REALTIME_KHR;
    // mSemaphoresEmulated is set above when querying external semaphore support.
    mTargetApiVersion = std::min(physicalDeviceApiVersion, appInfo.apiVersion);
    mQueueFamilyIndex = static_cast<uint32_t>(queueFamilyIndex);
    mQueueFamilyProperties = queueFamilyProps[queueFamilyIndex].queueFamilyProperties;
    // mQueuePriority is set above when finding the highest queue priority supported.

    const nsecs_t timeAfter = systemTime();
    const float initTimeMs = static_cast<float>(timeAfter - timeBefore) / 1.0E6;
    ALOGD("VulkanInstance::init(): Success init Vulkan instance in %f ms", initTimeMs);
}

void VulkanInstance::teardown() {
    if (mInstance != VK_NULL_HANDLE) {
        mVkDestroyInstance(mInstance, nullptr);
        mInstance = VK_NULL_HANDLE;
    }
    mVkDestroyInstance = nullptr;

    mPhysicalDevice = VK_NULL_HANDLE;
    mPhysicalDeviceProperties = {};
    mPhysicalDeviceFeatures2 = {};
    mPhysicalDeviceMemoryProperties = {};
    mPhysicalDeviceProtectedMemoryFeatures = {};
    mPhysicalDeviceFaultFeatures = {};
    mPhysicalDeviceMemoryReportFeatures = {};

    mEnabledInstanceExtNames.clear();
    mEnabledDeviceExtNames.clear();

    mVulkanExtensions = {};
    mVulkanFeatures = {};

    mInitialized = false;
    mIsRealtimePriority = false;
    mSemaphoresEmulated = false;
    mTargetApiVersion = 0;
    mQueueFamilyIndex = -1;
    mQueueFamilyProperties = {};
    mQueuePriority = VK_QUEUE_GLOBAL_PRIORITY_MEDIUM_KHR;
}

void VulkanInstance::appendVulkanInfoToDump(std::string& result) const {
    StringAppendF(&result, "Device properties: [\n");
    StringAppendF(&result, "  Name: %s\n", mPhysicalDeviceProperties.deviceName);
    StringAppendF(&result, "  Type: %" PRIu32 "\n", mPhysicalDeviceProperties.deviceType);
    StringAppendF(&result, "  Driver version: %" PRIu32 "\n",
                  mPhysicalDeviceProperties.driverVersion);
    StringAppendF(&result, "  Supported API version: %" PRIu32 ".%" PRIu32 ".%" PRIu32 "\n",
                  VK_VERSION_MAJOR(mPhysicalDeviceProperties.apiVersion),
                  VK_VERSION_MINOR(mPhysicalDeviceProperties.apiVersion),
                  VK_VERSION_PATCH(mPhysicalDeviceProperties.apiVersion));
    StringAppendF(&result, "]\n");

    StringAppendF(&result, "Enabled instance extensions: [%s",
                  mEnabledInstanceExtNames.empty() ? "" : "\n");
    for (const auto& name : mEnabledInstanceExtNames) {
        StringAppendF(&result, "  %s\n", name.c_str());
    }
    StringAppendF(&result, "]\n");

    StringAppendF(&result, "Enabled device extensions: [%s",
                  mEnabledDeviceExtNames.empty() ? "" : "\n");
    for (const auto& name : mEnabledDeviceExtNames) {
        StringAppendF(&result, "  %s\n", name.c_str());
    }
    StringAppendF(&result, "]\n");
}

PFN_vkVoidFunction VulkanInstance::GetProcImpl(const char* proc_name,
                                               VkInstance instance,
                                               VkDevice device) {
    if (device != VK_NULL_HANDLE) {
        return vkGetDeviceProcAddr(device, proc_name);
    }
    return vkGetInstanceProcAddr(instance, proc_name);
};

} // namespace skia
} // namespace renderengine
} // namespace android
