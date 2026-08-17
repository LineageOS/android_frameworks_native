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

#include "VulkanInterface.h"

#include <include/android/vk/AndroidVulkanMemoryAllocator.h>
#include <include/gpu/GpuTypes.h>
#include <include/gpu/vk/VulkanBackendContext.h>
#include <include/gpu/vk/VulkanMemoryAllocator.h>

#include <android-base/properties.h>
#include <android-base/stringprintf.h>
#include <common/FlagManager.h>
#include <common/ThreadStateCrashLogger.h>
#include <common/trace.h>
#include <log/log_main.h>
#include <sync/sync.h>
#include <unistd.h>
#include <utils/Timers.h>

#include <cerrno>
#include <cinttypes>
#include <cstring>
#include <sstream>

#include "skia/VulkanMemoryTracker.h"

namespace android {
namespace renderengine {
namespace skia {

using base::StringAppendF;

VulkanInterface::VulkanInterface(const VulkanInstance* instance) : mInstance(instance) {}

VulkanBackendContext VulkanInterface::createSkiaVulkanBackendContext(bool threadSafeVMA) {
    VulkanBackendContext backendContext;
    backendContext.fInstance = mInstance->vkInstance();
    backendContext.fPhysicalDevice = mInstance->vkPhysicalDevice();
    backendContext.fDevice = mDevice;
    backendContext.fQueue = mQueue;
    backendContext.fGraphicsQueueIndex = mInstance->queueFamilyIndex();
    backendContext.fMaxAPIVersion = mInstance->targetApiVersion();
    backendContext.fVkExtensions = &mInstance->vulkanExtensions();
    backendContext.fDeviceFeatures2 = &mInstance->physicalDeviceFeatures();
    backendContext.fGetProc = VulkanInstance::GetProc();
    backendContext.fProtectedContext = mIsProtected ? Protected::kYes : Protected::kNo;
    backendContext.fDeviceLostContext = this; // VulkanInterface is long-lived
    backendContext.fDeviceLostProc = onVkDeviceFault;

    if (!mSkiaVma) {
        SkiaVMA::Options opts{.fThreadSafe = threadSafeVMA};
        mSkiaVma = SkiaVMA::Make(backendContext, opts);
    }
    backendContext.fMemoryAllocator = mSkiaVma;

    return backendContext;
};

VkSemaphore VulkanInterface::createSemaphore(const void* pNext, const char* label) {
    VkSemaphoreCreateInfo semaphoreInfo{
            .sType = VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO,
            .pNext = pNext,
            .flags = 0,
    };
    VkSemaphore semaphore = VK_NULL_HANDLE;
    VkResult err = mFuncs.vkCreateSemaphore(mDevice, &semaphoreInfo, nullptr, &semaphore);
    if (err != VK_SUCCESS) {
        ALOGE("%s: failed to create semaphore (%s). err %d\n", __func__, label ? label : "", err);
        return VK_NULL_HANDLE;
    }
    if (label) {
        mMemoryTracker->setVkObjectLabel(semaphore, label);
    }
    return semaphore;
}

VkSemaphore VulkanInterface::createExportableSemaphore() {
    if (mInstance->areSemaphoresEmulated()) {
        SFTRACE_NAME("Emulated createExportableSemaphore");
        return createSemaphore(nullptr, "EmulatedExportedSemaphore");
    }

    VkExportSemaphoreCreateInfo exportInfo{
            .sType = VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_CREATE_INFO,
            .pNext = nullptr,
            .handleTypes = VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_SYNC_FD_BIT,
    };
    return createSemaphore(&exportInfo, "ExportedSemaphore");
}

// syncFd cannot be <= 0
VkSemaphore VulkanInterface::importSemaphoreFromSyncFd(int syncFd) {
    VkSemaphore semaphore = createSemaphore(nullptr, "ImportedSemaphore");
    if (semaphore == VK_NULL_HANDLE) {
        close(syncFd);
        return VK_NULL_HANDLE;
    }

    VkImportSemaphoreFdInfoKHR importInfo{
            .sType = VK_STRUCTURE_TYPE_IMPORT_SEMAPHORE_FD_INFO_KHR,
            .pNext = nullptr,
            .semaphore = semaphore,
            .flags = VK_SEMAPHORE_IMPORT_TEMPORARY_BIT,
            .handleType = VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_SYNC_FD_BIT,
            .fd = syncFd,
    };

    VkResult err = mFuncs.vkImportSemaphoreFdKHR(mDevice, &importInfo);
    if (VK_SUCCESS != err) {
        mFuncs.vkDestroySemaphore(mDevice, semaphore, nullptr);
        ALOGE("%s: failed to import semaphore. err %d\n", __func__, err);
        close(syncFd);
        return VK_NULL_HANDLE;
    }

    return semaphore;
}

int VulkanInterface::exportSemaphoreSyncFd(VkSemaphore semaphore) {
    if (mInstance->areSemaphoresEmulated()) {
        SFTRACE_NAME("Emulated exportSemaphoreSyncFd");
        mFuncs.vkQueueWaitIdle(mQueue);
        return -1;
    }

    int res;

    VkSemaphoreGetFdInfoKHR getFdInfo;
    getFdInfo.sType = VK_STRUCTURE_TYPE_SEMAPHORE_GET_FD_INFO_KHR;
    getFdInfo.pNext = nullptr;
    getFdInfo.semaphore = semaphore;
    getFdInfo.handleType = VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_SYNC_FD_BIT;
    VkResult err = mFuncs.vkGetSemaphoreFdKHR(mDevice, &getFdInfo, &res);
    if (VK_SUCCESS != err) {
        ALOGE("%s: failed to export semaphore, err: %d", __func__, err);
        return -1;
    }
    return res;
}

void VulkanInterface::destroySemaphore(VkSemaphore semaphore) {
    mMemoryTracker->unsetVkObjectLabel(semaphore);
    mFuncs.vkDestroySemaphore(mDevice, semaphore, nullptr);
}

void VulkanInterface::onVkDeviceFault(void* callbackContext, const std::string& description,
                                      const std::vector<VkDeviceFaultAddressInfoEXT>& addressInfos,
                                      const std::vector<VkDeviceFaultVendorInfoEXT>& vendorInfos,
                                      const std::vector<std::byte>& vendorBinaryData) {
    VulkanInterface* interface = static_cast<VulkanInterface*>(callbackContext);
    // TODO(b/404524722): Check vendorFaultCode to differentiate the fault is due to a protected
    // context teardown.
    if (interface->mIsProtected && interface->isProtectedInterfaceRecoverable()) {
        interface->setProtectedInTeardown();
        ALOGI("Attempting to recovery from device fault");
        return;
    }
    const std::string protectedStr = interface->mIsProtected ? "protected" : "non-protected";
    // The final crash string should contain as much differentiating info as possible, up to 1024
    // bytes. As this final message is constructed, the same information is also dumped to the logs
    // but in a more verbose format. Building the crash string is unsightly, so the clearer logging
    // statement is always placed first to give context.
    ALOGE("VK_ERROR_DEVICE_LOST (%s context): %s", protectedStr.c_str(), description.c_str());
    std::stringstream crashMsg;
    crashMsg << "VK_ERROR_DEVICE_LOST (" << protectedStr;

    if (!addressInfos.empty()) {
        ALOGE("%zu VkDeviceFaultAddressInfoEXT:", addressInfos.size());
        crashMsg << ", " << addressInfos.size() << " address info (";
        for (VkDeviceFaultAddressInfoEXT addressInfo : addressInfos) {
            ALOGE(" addressType:       %d", (int)addressInfo.addressType);
            ALOGE("  reportedAddress:  %" PRIu64, addressInfo.reportedAddress);
            ALOGE("  addressPrecision: %" PRIu64, addressInfo.addressPrecision);
            crashMsg << addressInfo.addressType << ":" << addressInfo.reportedAddress << ":"
                     << addressInfo.addressPrecision << ", ";
        }
        crashMsg.seekp(-2, crashMsg.cur); // Move back to overwrite trailing ", "
        crashMsg << ")";
    }

    if (!vendorInfos.empty()) {
        ALOGE("%zu VkDeviceFaultVendorInfoEXT:", vendorInfos.size());
        crashMsg << ", " << vendorInfos.size() << " vendor info (";
        for (VkDeviceFaultVendorInfoEXT vendorInfo : vendorInfos) {
            ALOGE(" description:      %s", vendorInfo.description);
            ALOGE("  vendorFaultCode: %" PRIu64, vendorInfo.vendorFaultCode);
            ALOGE("  vendorFaultData: %" PRIu64, vendorInfo.vendorFaultData);
            // Omit descriptions for individual vendor info structs in the crash string, as the
            // fault code and fault data fields should be enough for clustering, and the verbosity
            // isn't worth it. Additionally, vendors may just set the general description field of
            // the overall fault to the description of the first element in this list, and that
            // overall description will be placed at the end of the crash string.
            crashMsg << vendorInfo.vendorFaultCode << ":" << vendorInfo.vendorFaultData << ", ";
        }
        crashMsg.seekp(-2, crashMsg.cur); // Move back to overwrite trailing ", "
        crashMsg << ")";
    }

    if (!vendorBinaryData.empty()) {
        // TODO: b/322830575 - Log in base64, or dump directly to a file that gets put in bugreports
        ALOGE("%zu bytes of vendor-specific binary data (please notify Android's Core Graphics"
              " Stack team if you observe this message).",
              vendorBinaryData.size());
        crashMsg << ", " << vendorBinaryData.size() << " bytes binary";
    }

    crashMsg << "): " << description;
    LOG_THREAD_STATE_AND_CRASH("%s", crashMsg.str().c_str());
};

#define BAIL(fmt, ...)                                          \
    {                                                           \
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
        return;                                           \
    }

#define VK_GET_INST_PROC(instance, F)                                      \
    PFN_vk##F vk##F = (PFN_vk##F)vkGetInstanceProcAddr(instance, "vk" #F); \
    CHECK_NONNULL(vk##F)
#define VK_GET_DEV_PROC(device, F)                                     \
    PFN_vk##F vk##F = (PFN_vk##F)vkGetDeviceProcAddr(device, "vk" #F); \
    CHECK_NONNULL(vk##F)

void VulkanInterface::init(const ftl::Flags<VulkanInterfaceOptions> options) {
    if (isInitialized()) {
        ALOGW("Called init on already initialized VulkanInterface");
        return;
    }

    if (!mInstance->isInitialized()) {
        BAIL("Cannot initialize VulkanInterface if VulkanInstance is not initialized");
    }

    const nsecs_t timeBefore = systemTime();

    const bool protectedContent =
        options.test(VulkanInterfaceOptions::ProtectedContentEnabled);
    const bool protectedInterfaceRecoverable =
        options.test(VulkanInterfaceOptions::ProtectedInterfaceRecoverable);

    VkInstance instance = mInstance->vkInstance();
    VK_GET_INST_PROC(instance, CreateDevice);

    const bool tryTrackingVulkanGpuMemory =
            FlagManager::getInstance().renderengine_track_vulkan_gpu_memory();

    VkDeviceDeviceMemoryReportCreateInfoEXT deviceMemoryReportCreateInfo = {};
    const void* deviceInfoPtrNext = &mInstance->physicalDeviceFeatures();
    if (tryTrackingVulkanGpuMemory
            && mInstance->physicalDeviceMemoryReportFeatures().deviceMemoryReport) {
        mMemoryTracker = std::make_unique<VulkanMemoryTracker>(
                            /*isLabelTrackingEnabled=*/true,
                            protectedContent,
                            &mInstance->physicalDeviceMemoryProperties());
        deviceMemoryReportCreateInfo = {
                .sType = VK_STRUCTURE_TYPE_DEVICE_DEVICE_MEMORY_REPORT_CREATE_INFO_EXT,
                .pNext = deviceInfoPtrNext,
                .flags = 0,
                .pfnUserCallback = VulkanMemoryTracker::DeviceMemoryReportCallback,
                .pUserData = mMemoryTracker.get(),
        };
        deviceInfoPtrNext = &deviceMemoryReportCreateInfo;
    } else {
        // mMemoryTracker still needs to be initialized so that callers don't need to check, but if
        // !deviceMemoryReport then label tracking is unnecessary.
        mMemoryTracker = std::make_unique<VulkanMemoryTracker>(
                            /*isLabelTrackingEnabled=*/false,
                            protectedContent,
                            &mInstance->physicalDeviceMemoryProperties());
    }

    if (protectedContent && !mInstance->supportsProtectedMemory()) {
        BAIL("Protected memory not supported");
    }

    float queuePriorities[1] = {0.0f};
    void* queueNextPtr = nullptr;

    VkDeviceQueueGlobalPriorityCreateInfoEXT queuePriorityCreateInfo = {
            .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_GLOBAL_PRIORITY_CREATE_INFO_EXT,
            .pNext = nullptr,
            // If queue priority is supported, RE should always have realtime priority.
            .globalPriority = mInstance->queuePriority(),
    };

    if (mInstance->vulkanExtensions().hasExtension(VK_EXT_GLOBAL_PRIORITY_EXTENSION_NAME, 2)) {
        queueNextPtr = &queuePriorityCreateInfo;
    }

    VkDeviceQueueCreateFlags deviceQueueCreateFlags =
            (VkDeviceQueueCreateFlags)(protectedContent ? VK_DEVICE_QUEUE_CREATE_PROTECTED_BIT : 0);

    const VkDeviceQueueCreateInfo queueInfo = {
            VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
            queueNextPtr,
            deviceQueueCreateFlags,
            mInstance->queueFamilyIndex(),
            1,
            queuePriorities,
    };

    std::vector<const char*> enabledDeviceExtensions;
    enabledDeviceExtensions.reserve(mInstance->enabledDeviceExtensions().size());
    for (const std::string& extName: mInstance->enabledDeviceExtensions()) {
        enabledDeviceExtensions.push_back(extName.c_str());
    }
    const VkDeviceCreateInfo deviceInfo = {
            VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
            deviceInfoPtrNext,
            0,
            1,
            &queueInfo,
            0,
            nullptr,
            static_cast<uint32_t>(enabledDeviceExtensions.size()),
            enabledDeviceExtensions.data(),
            nullptr,
    };

    ALOGD("Trying to create Vk device with protectedContent=%d", protectedContent);
    VkDevice device;
    VK_CHECK(vkCreateDevice(mInstance->vkPhysicalDevice(), &deviceInfo, nullptr, &device));
    ALOGD("Trying to create Vk device with protectedContent=%d (success)", protectedContent);

    VkQueue graphicsQueue;
    VK_GET_DEV_PROC(device, GetDeviceQueue2);
    const VkDeviceQueueInfo2 deviceQueueInfo2 = {VK_STRUCTURE_TYPE_DEVICE_QUEUE_INFO_2, nullptr,
                                                 deviceQueueCreateFlags,
                                                 mInstance->queueFamilyIndex(), 0};
    vkGetDeviceQueue2(device, &deviceQueueInfo2, &graphicsQueue);

    VK_GET_DEV_PROC(device, DeviceWaitIdle);
    VK_GET_DEV_PROC(device, DestroyDevice);
    mFuncs.vkDeviceWaitIdle = vkDeviceWaitIdle;
    mFuncs.vkDestroyDevice = vkDestroyDevice;

    VK_GET_DEV_PROC(device, QueueWaitIdle);
    mFuncs.vkQueueWaitIdle = vkQueueWaitIdle;

    VK_GET_DEV_PROC(device, CreateSemaphore);
    if (!mInstance->areSemaphoresEmulated()) {
        VK_GET_DEV_PROC(device, ImportSemaphoreFdKHR);
        VK_GET_DEV_PROC(device, GetSemaphoreFdKHR);
        mFuncs.vkImportSemaphoreFdKHR = vkImportSemaphoreFdKHR;
        mFuncs.vkGetSemaphoreFdKHR = vkGetSemaphoreFdKHR;
    }
    VK_GET_DEV_PROC(device, DestroySemaphore);
    mFuncs.vkCreateSemaphore = vkCreateSemaphore;
    mFuncs.vkDestroySemaphore = vkDestroySemaphore;

    mInitialized = true;
    mDevice = device;
    mQueue = graphicsQueue;
    mIsProtected = protectedContent;
    mIsProtectedInterfaceRecoverable = protectedInterfaceRecoverable;
    mIsProtectedInTeardown = false;

    // Assign debug names to underlying GPU memory objects.
    mMemoryTracker->setVkObjectLabel(mInstance->vkInstance(), "VkInstance");
    mMemoryTracker->setVkObjectLabel(mInstance->vkPhysicalDevice(), "VkPhysicalDevice");
    mMemoryTracker->setVkObjectLabel(mDevice, "VkDevice");
    mMemoryTracker->setVkObjectLabel(mQueue, "VkQueue");

    const nsecs_t timeAfter = systemTime();
    const float initTimeMs = static_cast<float>(timeAfter - timeBefore) / 1.0E6;
    ALOGD("VulkanInterface::init(): Success init Vulkan interface in %f ms", initTimeMs);
}

bool VulkanInterface::takeOwnership() {
    if (!isInitialized() || mIsOwned) {
        return false;
    }
    mIsOwned = true;
    return true;
}

void VulkanInterface::teardown() {
    // Release VMA resources before destroying any Vulkan objects.
    mSkiaVma.reset();

    // Core resources that must be destroyed using Vulkan functions.
    if (mDevice != VK_NULL_HANDLE) {
        mFuncs.vkDeviceWaitIdle(mDevice);
        mFuncs.vkDestroyDevice(mDevice, nullptr);
        mDevice = VK_NULL_HANDLE;
    }

    // Misc. fields that can be trivially reset without special deletion:
    mInitialized = false;
    mIsOwned = false;
    mQueue = VK_NULL_HANDLE;          // Implicitly destroyed by destroying mDevice.
    mIsProtected = false;

    mFuncs = VulkanFuncs();

    // Destroy VulkanMemoryTracker after any possibility of other GPU frees causing callbacks.
    mMemoryTracker.reset();
}

void VulkanInterface::setProtectedInTeardown() {
     mIsProtectedInTeardown = true;
     mInitialized = false;
}

void VulkanInterface::appendMemoryReportToDump(std::string& result) const {
    if (isInitialized()) {
        mMemoryTracker->appendMemoryReportToDump(result, mSkiaVma.get());
    }
}

void VulkanInterface::traceMemoryStats() const {
    if (isInitialized()) {
        mMemoryTracker->traceTotalBytesPerHeap(mSkiaVma.get());
    }
}

} // namespace skia
} // namespace renderengine
} // namespace android
