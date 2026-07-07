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

#include <cstring>
#include <mutex>
#include <unordered_map>

#ifdef __ANDROID__
#include <android/log.h>
#else
#include <cstdio>
#endif
#include <vulkan/vk_layer.h>
#include <vulkan/vulkan.hpp>

#include "perfetto/tracing.h"

#define LAYER_NAME "VK_LAYER_ANDROID_device_memory_report"
#define LAYER_DESCRIPTION "Android Vulkan Device Memory Report Layer"

#define LOG_TAG "VkDevMemReportLayer"
#ifdef __ANDROID__
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)
#else
#define LOGI(...)                    \
    do {                             \
        printf(LOG_TAG " [INFO]: "); \
        printf(__VA_ARGS__);         \
        printf("\n");                \
    } while (0)
#define LOGE(...)                              \
    do {                                       \
        fprintf(stderr, LOG_TAG " [ERROR]: "); \
        fprintf(stderr, __VA_ARGS__);          \
        fprintf(stderr, "\n");                 \
    } while (0)
#endif

#define VK_LAYER_EXPORT __attribute__((visibility("default"))) extern "C"
#define GETPROCADDR(func)                \
    if (!std::strcmp(pName, "vk" #func)) \
        return (PFN_vkVoidFunction) & vk##func;
#define GETLAYERPROCADDR(func)           \
    if (!std::strcmp(pName, "vk" #func)) \
        return (PFN_vkVoidFunction) & VkDevMemReportLayer_##func;

PERFETTO_DEFINE_CATEGORIES(
    perfetto::Category("vulkan").SetDescription("Vulkan Memory Events"));

PERFETTO_TRACK_EVENT_STATIC_STORAGE();

struct InstanceData {
    PFN_vkGetInstanceProcAddr getInstanceProcAddr;
    PFN_vkDestroyInstance destroyInstance;
    PFN_vkEnumerateDeviceExtensionProperties enumerateDeviceExtensionProperties;
    PFN_vkEnumeratePhysicalDevices enumeratePhysicalDevices;
};

struct DeviceData {
    PFN_vkGetDeviceProcAddr getDeviceProcAddr;
    PFN_vkDestroyDevice destroyDevice;
};

static std::mutex g_lock;
static std::unordered_map<void*, InstanceData> g_instance_data;
static std::unordered_map<void*, DeviceData> g_device_data;
static std::unordered_map<void*, void*> g_phys_device_to_instance;
static std::unordered_map<vk::ObjectType, int64_t> g_type_memory_usage;

// Helper to get the dispatch key from a Vulkan object
template <typename T>
void* GetKey(T object) {
    return *reinterpret_cast<void**>(object);
}

// Callback for VK_EXT_device_memory_report
static void VKAPI_PTR DeviceMemoryReportCallback(
    const VkDeviceMemoryReportCallbackDataEXT* pCallbackData,
    void* /*pUserData*/) {
    int64_t sizeDelta = 0;

    auto reportType =
        static_cast<vk::DeviceMemoryReportEventTypeEXT>(pCallbackData->type);
    auto objectType = static_cast<vk::ObjectType>(pCallbackData->objectType);

    switch (reportType) {
        case vk::DeviceMemoryReportEventTypeEXT::eAllocate:
            sizeDelta = static_cast<int64_t>(pCallbackData->size);
            break;
        case vk::DeviceMemoryReportEventTypeEXT::eFree:
            sizeDelta = -static_cast<int64_t>(pCallbackData->size);
            break;
        case vk::DeviceMemoryReportEventTypeEXT::eImport:
            sizeDelta = static_cast<int64_t>(pCallbackData->size);
            break;
        case vk::DeviceMemoryReportEventTypeEXT::eUnimport:
            sizeDelta = -static_cast<int64_t>(pCallbackData->size);
            break;
        case vk::DeviceMemoryReportEventTypeEXT::eAllocationFailed:
            break;
        default:
            LOGE("Unknown event: %d", reportType);
            return;
    }

    std::string reportTypeName = vk::to_string(reportType);
    std::string objectTypeName = vk::to_string(objectType);

    LOGI("Event: %s, Size: %llu, ObjectType: %s, MemoryObjectId: %llu",
         reportTypeName.c_str(),
         static_cast<unsigned long long>(pCallbackData->size),
         objectTypeName.c_str(),
         static_cast<unsigned long long>(pCallbackData->memoryObjectId));

    // Update and emit counter for memory usage per object type
    if (sizeDelta != 0) {
        {
            std::scoped_lock lock(g_lock);
            int64_t currentUsage =
                (g_type_memory_usage[objectType] += sizeDelta);

            // Counter name example: "Vulkan Mem: Image"
            std::string counterName =
                std::string("Vulkan Mem: ") + objectTypeName;
            TRACE_COUNTER("vulkan", perfetto::DynamicString(counterName),
                          currentUsage);
        }
    }
}

bool supportsRequiredExtensions(VkPhysicalDevice physicalDevice,
                                PFN_vkGetInstanceProcAddr gipa) {
    std::vector<const char*> requiredExtensions;
    // VK_EXT_device_memory_report required on new 64-bit, non-Go devices with
    // new chipsets starting with Android 12 (API level 31)
    requiredExtensions.push_back(vk::EXTDeviceMemoryReportExtensionName);

    LOGI("Required extensions:");
    for (const auto& requiredExtension : requiredExtensions) {
        LOGI("\t%s", requiredExtension);
    }

    VkInstance instance = VK_NULL_HANDLE;
    {
        std::scoped_lock lock(g_lock);
        if (const auto it_phys =
                g_phys_device_to_instance.find(GetKey(physicalDevice));
            it_phys != g_phys_device_to_instance.end()) {
            instance = reinterpret_cast<VkInstance>(it_phys->second);
        } else {
            LOGE("Failed to get instance for physical device!");
            return false;
        }
    }

    auto enumDeviceExts =
        reinterpret_cast<PFN_vkEnumerateDeviceExtensionProperties>(
            gipa(instance, "vkEnumerateDeviceExtensionProperties"));
    if (!enumDeviceExts) {
        LOGE("Failed to get vkEnumerateDeviceExtensionProperties() address!");
        return false;
    }

    uint32_t extCount = 0;
    VkResult result =
        enumDeviceExts(physicalDevice, nullptr, &extCount, nullptr);
    if (result != VK_SUCCESS) {
        LOGE("vkEnumerateDeviceExtensionProperties() error: %d", result);
        return false;
    }
    std::vector<VkExtensionProperties> availableExts(extCount);
    result = enumDeviceExts(physicalDevice, nullptr, &extCount,
                            availableExts.data());
    if (result != VK_SUCCESS) {
        LOGE("vkEnumerateDeviceExtensionProperties() error: %d", result);
        return false;
    }

    const auto unsupportedPropertyIt = std::ranges::find_if(
        requiredExtensions, [&availableExts](auto const& requiredExtension) {
            return std::ranges::none_of(
                availableExts,
                [requiredExtension](auto const& extensionProperty) {
                    return strcmp(extensionProperty.extensionName,
                                  requiredExtension) == 0;
                });
        });
    if (unsupportedPropertyIt != requiredExtensions.end()) {
        LOGI("Required extension not supported: '%s'", *unsupportedPropertyIt);
        return false;
    }

    return true;
}

VK_LAYER_EXPORT VKAPI_ATTR VkResult VKAPI_CALL
vkCreateDevice(VkPhysicalDevice physicalDevice,
               const VkDeviceCreateInfo* pCreateInfo,
               const VkAllocationCallbacks* pAllocator,
               VkDevice* pDevice) {
    PFN_vkGetInstanceProcAddr gipa = nullptr;
    PFN_vkGetDeviceProcAddr gdpa = nullptr;

    auto* layerCreateInfo = reinterpret_cast<VkLayerDeviceCreateInfo*>(
        const_cast<void*>(pCreateInfo->pNext));
    while (layerCreateInfo &&
           (layerCreateInfo->sType !=
                VK_STRUCTURE_TYPE_LOADER_DEVICE_CREATE_INFO ||
            layerCreateInfo->function != VK_LAYER_LINK_INFO)) {
        layerCreateInfo = reinterpret_cast<VkLayerDeviceCreateInfo*>(
            const_cast<void*>(layerCreateInfo->pNext));
    }

    // Vulkan device layers were deprecated "Early in Vulkan’s life". However,
    // Android does not populate VkLayerDeviceCreateInfo unless the layer has
    // advertised itself as both a device and instance layer. Alternatively, use
    // this workaround to get the
    // PFN_vkGetInstanceProcAddr/PFN_vkGetInstanceProcAddr for the VkInstance
    // associated with this VkPhysicalDevice.
    if (layerCreateInfo == nullptr) {
        LOGE("VkLayerDeviceCreateInfo not found in pNext.");
        return VK_ERROR_INITIALIZATION_FAILED;
    }

    gipa = layerCreateInfo->u.pLayerInfo->pfnNextGetInstanceProcAddr;
    gdpa = layerCreateInfo->u.pLayerInfo->pfnNextGetDeviceProcAddr;
    layerCreateInfo->u.pLayerInfo = layerCreateInfo->u.pLayerInfo->pNext;

    if (gipa == nullptr || gdpa == nullptr) {
        LOGE("Failed to find valid procurement functions for next layer");
        return VK_ERROR_INITIALIZATION_FAILED;
    }

    if (!supportsRequiredExtensions(physicalDevice, gipa)) {
        LOGE("Required extensions not supported by the device!");
        return VK_ERROR_INITIALIZATION_FAILED;
    }

    VkDeviceCreateInfo modifiedCreateInfo = *pCreateInfo;
    std::vector<const char*> enabledExtensions;
    bool extEnabled = false;
    for (uint32_t i = 0; i < pCreateInfo->enabledExtensionCount; ++i) {
        enabledExtensions.push_back(pCreateInfo->ppEnabledExtensionNames[i]);
        if (std::strcmp(pCreateInfo->ppEnabledExtensionNames[i],
                        vk::EXTDeviceMemoryReportExtensionName) == 0) {
            extEnabled = true;
            break;
        }
    }

    if (!extEnabled) {
        enabledExtensions.push_back(vk::EXTDeviceMemoryReportExtensionName);
        modifiedCreateInfo.enabledExtensionCount =
            static_cast<uint32_t>(enabledExtensions.size());
        modifiedCreateInfo.ppEnabledExtensionNames = enabledExtensions.data();
    }

    vk::DeviceDeviceMemoryReportCreateInfoEXT reportCreateInfo;
    // This layer's callback won't interfere with the app's callback (if it
    // registers one as well), because multiple
    // VkDeviceDeviceMemoryReportCreateInfoEXT structs can be included in the
    // pNext chain of the VkDeviceCreateInfo struct.
    reportCreateInfo.setPfnUserCallback(
        reinterpret_cast<vk::PFN_DeviceMemoryReportCallbackEXT>(
            DeviceMemoryReportCallback));
    reportCreateInfo.setPUserData(nullptr);
    reportCreateInfo.setPNext(modifiedCreateInfo.pNext);
    modifiedCreateInfo.pNext = &reportCreateInfo;

    // Enable the device memory report feature, if it's not already. We cannot
    // unconditionally add a new instance of the
    // PhysicalDeviceDeviceMemoryReportFeaturesEXT structure due to:
    // • VUID-VkDeviceCreateInfo-sType-unique
    //   The sType value of each structure in the pNext chain must be unique,
    //   with the exception of structures of type
    //   VkDeviceDeviceMemoryReportCreateInfoEXT or
    //   VkDevicePrivateDataCreateInfo
    bool featureEnabled = false;
    const auto* current =
        static_cast<const VkBaseInStructure*>(modifiedCreateInfo.pNext);
    while (
        current != nullptr &&
        current->sType !=
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DEVICE_MEMORY_REPORT_FEATURES_EXT) {
        current = current->pNext;
    }
    if (current != nullptr) {
        const auto* pddmrf = reinterpret_cast<
            const VkPhysicalDeviceDeviceMemoryReportFeaturesEXT*>(current);
        if (pddmrf->deviceMemoryReport == true) {
            featureEnabled = true;
        } else {
            LOGE("Device memory report feature disabled!");
            return VK_ERROR_INITIALIZATION_FAILED;
        }
    }
    vk::PhysicalDeviceDeviceMemoryReportFeaturesEXT reportFeatures;
    if (!featureEnabled) {
        reportFeatures.setDeviceMemoryReport(VK_TRUE);
        // The Vulkan spec declares
        // VkPhysicalDeviceDeviceMemoryReportFeaturesEXT.pNext as non-const, so
        // we need to drop the const-qualifier to add it to the chain.
        reportFeatures.setPNext(const_cast<void*>(modifiedCreateInfo.pNext));
        modifiedCreateInfo.pNext = &reportFeatures;
    }

    LOGI("Enabling VK_EXT_device_memory_report and feature for device");

    auto createDevice = reinterpret_cast<PFN_vkCreateDevice>(
        gipa(VK_NULL_HANDLE, "vkCreateDevice"));
    VkResult result =
        createDevice(physicalDevice, &modifiedCreateInfo, pAllocator, pDevice);

    if (result != VK_SUCCESS) {
        LOGE("createDevice() error: %s",
             vk::to_string(vk::Result(result)).c_str());
        return result;
    }

    DeviceData data{};
    data.getDeviceProcAddr = reinterpret_cast<PFN_vkGetDeviceProcAddr>(
        gdpa(*pDevice, "vkGetDeviceProcAddr"));
    data.destroyDevice = reinterpret_cast<PFN_vkDestroyDevice>(
        gdpa(*pDevice, "vkDestroyDevice"));

    {
        std::scoped_lock lock(g_lock);
        g_device_data[GetKey(*pDevice)] = data;
    }

    LOGI("Device initialized successfully. Layer initialization complete.");
    return result;
}

VKAPI_ATTR void VKAPI_CALL
VkDevMemReportLayer_DestroyDevice(VkDevice device,
                                  const VkAllocationCallbacks* pAllocator) {
    PFN_vkDestroyDevice destroyDevice = nullptr;
    {
        std::scoped_lock lock(g_lock);
        auto it = g_device_data.find(GetKey(device));
        if (it != g_device_data.end()) {
            destroyDevice = it->second.destroyDevice;
            g_device_data.erase(it);
        }
    }
    if (destroyDevice) {
        destroyDevice(device, pAllocator);
    }
}

VK_LAYER_EXPORT VKAPI_ATTR VkResult VKAPI_CALL
VkDevMemReportLayer_EnumeratePhysicalDevices(
    VkInstance instance,
    uint32_t* pPhysicalDeviceCount,
    VkPhysicalDevice* pPhysicalDevices) {
    PFN_vkEnumeratePhysicalDevices enumPhys = nullptr;
    {
        std::scoped_lock lock(g_lock);
        enumPhys = g_instance_data[GetKey(instance)].enumeratePhysicalDevices;
    }

    VkResult result =
        enumPhys(instance, pPhysicalDeviceCount, pPhysicalDevices);

    if (result >= VK_SUCCESS && pPhysicalDevices && pPhysicalDeviceCount) {
        std::scoped_lock lock(g_lock);
        for (uint32_t i = 0; i < *pPhysicalDeviceCount; ++i) {
            g_phys_device_to_instance[GetKey(pPhysicalDevices[i])] = instance;
        }
    }
    return result;
}

VK_LAYER_EXPORT VKAPI_ATTR VkResult VKAPI_CALL
vkCreateInstance(const VkInstanceCreateInfo* pCreateInfo,
                 const VkAllocationCallbacks* pAllocator,
                 VkInstance* pInstance) {
    auto* layerCreateInfo = reinterpret_cast<VkLayerInstanceCreateInfo*>(
        const_cast<void*>(pCreateInfo->pNext));
    while (layerCreateInfo &&
           (layerCreateInfo->sType !=
                VK_STRUCTURE_TYPE_LOADER_INSTANCE_CREATE_INFO ||
            layerCreateInfo->function != VK_LAYER_LINK_INFO)) {
        layerCreateInfo = reinterpret_cast<VkLayerInstanceCreateInfo*>(
            const_cast<void*>(layerCreateInfo->pNext));
    }

    if (layerCreateInfo == nullptr) {
        LOGE("VkLayerInstanceCreateInfo not found in pNext chain.");
        return VK_ERROR_INITIALIZATION_FAILED;
    }

    PFN_vkGetInstanceProcAddr gipa =
        layerCreateInfo->u.pLayerInfo->pfnNextGetInstanceProcAddr;
    layerCreateInfo->u.pLayerInfo = layerCreateInfo->u.pLayerInfo->pNext;

    auto createInstance = reinterpret_cast<PFN_vkCreateInstance>(
        gipa(VK_NULL_HANDLE, "vkCreateInstance"));
    VkResult result = createInstance(pCreateInfo, pAllocator, pInstance);

    if (result == VK_SUCCESS) {
        LOGI("Establishing Perfetto connection");
        static std::once_flag g_perfetto_init_flag;
        std::call_once(g_perfetto_init_flag, []() {
            perfetto::TracingInitArgs args;
            args.backends |= perfetto::kSystemBackend;
            perfetto::Tracing::Initialize(args);
            perfetto::TrackEvent::Register();
        });

        InstanceData data{};
        data.getInstanceProcAddr = gipa;
        data.destroyInstance = reinterpret_cast<PFN_vkDestroyInstance>(
            gipa(*pInstance, "vkDestroyInstance"));
        data.enumerateDeviceExtensionProperties =
            reinterpret_cast<PFN_vkEnumerateDeviceExtensionProperties>(
                gipa(*pInstance, "vkEnumerateDeviceExtensionProperties"));
        data.enumeratePhysicalDevices =
            reinterpret_cast<PFN_vkEnumeratePhysicalDevices>(
                gipa(*pInstance, "vkEnumeratePhysicalDevices"));

        {
            std::scoped_lock lock(g_lock);
            g_instance_data[GetKey(*pInstance)] = data;
        }
        LOGI("Instance initialized successfully.");
    } else {
        LOGE("createInstance() error: %s",
             vk::to_string(vk::Result(result)).c_str());
    }

    return result;
}

VKAPI_ATTR void VKAPI_CALL
VkDevMemReportLayer_DestroyInstance(VkInstance instance,
                                    const VkAllocationCallbacks* pAllocator) {
    PFN_vkDestroyInstance destroyInstance = nullptr;
    {
        std::scoped_lock lock(g_lock);
        auto it = g_instance_data.find(GetKey(instance));
        if (it != g_instance_data.end()) {
            destroyInstance = it->second.destroyInstance;
            g_instance_data.erase(it);
        }
        auto pit = g_phys_device_to_instance.begin();
        while (pit != g_phys_device_to_instance.end()) {
            if (pit->second == instance) {
                pit = g_phys_device_to_instance.erase(pit);
            } else {
                ++pit;
            }
        }
    }
    if (destroyInstance) {
        destroyInstance(instance, pAllocator);
    }
}

extern "C" {
VK_LAYER_EXPORT VKAPI_ATTR VkResult VKAPI_CALL
vkEnumerateDeviceLayerProperties(VkPhysicalDevice /*physicalDevice*/,
                                 uint32_t* pPropertyCount,
                                 VkLayerProperties* pProperties) {
    // Vulkan device layers were deprecated "Early in Vulkan’s life". However,
    // Android does not set up the layer correctly and populate
    // VkLayerDeviceCreateInfo unless the layer has advertised itself as both a
    // device and instance layer.
    if (pPropertyCount != nullptr) {
        *pPropertyCount = 1;
    }

    if (pProperties != nullptr) {
        std::strcpy(pProperties->layerName, LAYER_NAME);
        pProperties->specVersion = VK_API_VERSION_1_4;
        pProperties->implementationVersion = 1;
        std::strcpy(pProperties->description, LAYER_DESCRIPTION);
    }

    return VK_SUCCESS;
}

VK_LAYER_EXPORT VKAPI_ATTR VkResult VKAPI_CALL
vkEnumerateDeviceExtensionProperties(VkPhysicalDevice physicalDevice,
                                     const char* pLayerName,
                                     uint32_t* pPropertyCount,
                                     VkExtensionProperties* pProperties) {
    // Android is super weird about layers exposing extensions. pLayerName ==
    // null and we're expected to filter or splice the extension list from the
    // next layer (or the driver if we're the last layer)
    if (pLayerName == nullptr || strcmp(pLayerName, LAYER_NAME)) {
        if (physicalDevice == nullptr) {
            LOGI("No physical device: Android quirk");
            return VK_SUCCESS;
        }
        // otherwise call down.
        PFN_vkEnumerateDeviceExtensionProperties pfn;
        {
            std::scoped_lock lock(g_lock);
            auto it = g_instance_data.find(GetKey(physicalDevice));
            if (it == g_instance_data.end()) {
                LOGI("Not a real instance!? No idea what to call");
                return VK_SUCCESS;
            }
            pfn = it->second.enumerateDeviceExtensionProperties;
        }
        VkResult res =
            pfn(physicalDevice, pLayerName, pPropertyCount, pProperties);
        return res;
    }
    *pPropertyCount = 0u;
    return VK_SUCCESS;
}

VK_LAYER_EXPORT VKAPI_ATTR VkResult VKAPI_CALL
vkEnumerateInstanceLayerProperties(uint32_t* pPropertyCount,
                                   VkLayerProperties* pProperties) {
    if (pPropertyCount != nullptr) {
        *pPropertyCount = 1;
    }

    if (pProperties != nullptr) {
        std::strcpy(pProperties->layerName, LAYER_NAME);
        pProperties->specVersion = VK_API_VERSION_1_4;
        pProperties->implementationVersion = 1;
        std::strcpy(pProperties->description, LAYER_DESCRIPTION);
    }

    return VK_SUCCESS;
}

VK_LAYER_EXPORT VKAPI_ATTR VkResult VKAPI_CALL
vkEnumerateInstanceExtensionProperties(
    const char* pLayerName,
    uint32_t* pPropertyCount,
    VkExtensionProperties* /* pProperties */) {
    if (pLayerName && std::strcmp(pLayerName, LAYER_NAME) == 0) {
        *pPropertyCount = 0;
        return VK_SUCCESS;
    }
    return VK_ERROR_LAYER_NOT_PRESENT;
}

VK_LAYER_EXPORT VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL
vkGetInstanceProcAddr(VkInstance instance, const char* pName) {
    GETPROCADDR(CreateDevice);
    GETPROCADDR(CreateInstance);
    GETPROCADDR(GetInstanceProcAddr);
    GETPROCADDR(GetDeviceProcAddr);
    GETPROCADDR(EnumerateDeviceLayerProperties);
    GETPROCADDR(EnumerateDeviceExtensionProperties);
    GETPROCADDR(EnumerateInstanceLayerProperties);
    GETPROCADDR(EnumerateInstanceExtensionProperties);
    GETLAYERPROCADDR(DestroyInstance);
    GETLAYERPROCADDR(DestroyDevice);
    GETLAYERPROCADDR(EnumeratePhysicalDevices);

    if (instance == VK_NULL_HANDLE)
        return nullptr;

    PFN_vkGetInstanceProcAddr pfn = nullptr;
    {
        std::scoped_lock lock(g_lock);
        if (auto it = g_instance_data.find(GetKey(instance));
            it != g_instance_data.end()) {
            pfn = it->second.getInstanceProcAddr;
        }
    }
    if (pfn)
        return pfn(instance, pName);

    return nullptr;
}

VK_LAYER_EXPORT VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL
vkGetDeviceProcAddr(VkDevice device, const char* pName) {
    GETPROCADDR(GetDeviceProcAddr);
    GETLAYERPROCADDR(DestroyDevice);

    PFN_vkGetDeviceProcAddr pfn = nullptr;
    {
        std::scoped_lock lock(g_lock);
        if (auto it = g_device_data.find(GetKey(device));
            it != g_device_data.end()) {
            pfn = it->second.getDeviceProcAddr;
        }
    }
    if (pfn)
        return pfn(device, pName);

    return nullptr;
}

// This is not used by the Android Vulkan Loader, but is required for other
// platforms (e.g., Linux).
VK_LAYER_EXPORT VKAPI_ATTR VkResult VKAPI_CALL
vkNegotiateLoaderLayerInterfaceVersion(
    VkNegotiateLayerInterface* pVersionStruct) {
    if (pVersionStruct->loaderLayerInterfaceVersion < 2) {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    pVersionStruct->loaderLayerInterfaceVersion = 2;
    pVersionStruct->pfnGetInstanceProcAddr = vkGetInstanceProcAddr;
    pVersionStruct->pfnGetDeviceProcAddr = vkGetDeviceProcAddr;
    pVersionStruct->pfnGetPhysicalDeviceProcAddr = nullptr;

    return VK_SUCCESS;
}
}  // extern "C"
