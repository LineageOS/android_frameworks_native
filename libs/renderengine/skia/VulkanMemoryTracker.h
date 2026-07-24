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

#include <android-base/thread_annotations.h>
#include <include/gpu/vk/VulkanMemoryAllocator.h>
#include <math/HashCombine.h>
#include <vulkan/vulkan_core.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>

namespace android::renderengine::skia {

class VulkanMemoryTracker {
public:
    VulkanMemoryTracker(const bool isEnabled, const bool isProtectedContext,
                        const VkPhysicalDeviceMemoryProperties* physicalDeviceMemoryProperties);

    // VKAPI macros required for 32 vs. 64 bit portability.
    static VKAPI_ATTR void VKAPI_CALL
    DeviceMemoryReportCallback(const VkDeviceMemoryReportCallbackDataEXT* data, void* userData);

    // Should be called with a long-lived label right AFTER object creation. The provided label
    // string will NOT be copied, and must remain valid until unsetVkObjectLabel(...) is called for
    // the given vkObjectHandle.
    // TODO(b/495884438): force VkHandleType to actually be a Vulkan handle type?
    template <typename VkHandleType>
    void setVkObjectLabel(VkHandleType vkObjectHandle, const char* label) {
        setVkObjectLabelImpl(reinterpret_cast<uint64_t>(vkObjectHandle), label);
    }
    // Should be called right BEFORE object deletion.
    template <typename VkHandleType>
    void unsetVkObjectLabel(VkHandleType vkObjectHandle) {
        unsetVkObjectLabelImpl(reinterpret_cast<uint64_t>(vkObjectHandle));
    }

    void traceTotalBytesPerHeap(const skgpu::VulkanMemoryAllocator* skiaVma) const;
    bool appendMemoryReportToDump(std::string& result,
                                  const skgpu::VulkanMemoryAllocator* skiaVma) const;

private:
    void deviceMemoryReportCallbackImpl(const VkDeviceMemoryReportCallbackDataEXT* data);
    void setVkObjectLabelImpl(uint64_t objectHandle, const char* label);
    void unsetVkObjectLabelImpl(uint64_t objectHandle);

    class GpuMemoryMap {
    public:
        GpuMemoryMap(std::string traceName = "") : mTraceName(std::move(traceName)) {}
        GpuMemoryMap(GpuMemoryMap&& other) noexcept
              : mTraceName(std::move(other.mTraceName)),
                mTotalCurrentBytes(other.mTotalCurrentBytes.load(std::memory_order_relaxed)),
                mTotalHwmBytes(other.mTotalHwmBytes),
                mTotalEverSummedBytes(other.mTotalEverSummedBytes),
                mTotalEverSummedCount(other.mTotalEverSummedCount)
#define X(NAME) , m##NAME(std::move(other.m##NAME))
#include "VkObjectTypeXMacro.inl"
#undef X
        {
        }

        GpuMemoryMap& operator=(GpuMemoryMap&& other) noexcept {
            if (this != &other) {
                mTraceName = std::move(other.mTraceName);
                mTotalCurrentBytes.store(other.mTotalCurrentBytes.load(std::memory_order_relaxed),
                                         std::memory_order_relaxed);
                mTotalHwmBytes = other.mTotalHwmBytes;
                mTotalEverSummedBytes = other.mTotalEverSummedBytes;
                mTotalEverSummedCount = other.mTotalEverSummedCount;
#define X(NAME) m##NAME = std::move(other.m##NAME);
#include "VkObjectTypeXMacro.inl"
#undef X
            }
            return *this;
        }

        GpuMemoryMap(const GpuMemoryMap&) = delete;
        GpuMemoryMap& operator=(const GpuMemoryMap&) = delete;

        VkDeviceSize getTotal() const;
        bool addMemory(VkObjectType type, uint64_t memoryObjectId, uint64_t objectHandle,
                       VkDeviceSize size);
        bool subtractMemory(VkObjectType type, uint64_t memoryObjectId, uint64_t objectHandle);
        void appendMemoryMapToDump(
                const std::unordered_map<uint64_t, const char*>& gpuObjectHandleLabels,
                std::string& result) const;
        const std::string& getTraceName() const {
            return mTraceName;
        }

        // The same underlying memoryObjectId may be imported multiple times without intermediate
        // unimports, as the same AHB could be mapped to different textures. Therefore, objectHandle
        // must be incorporated into the key.
        using ObjectIdAndHandle = std::pair<uint64_t, uint64_t>;
        struct ObjectIdAndHandleHash {
            std::size_t operator()(const ObjectIdAndHandle& p) const {
                return hashCombine(p.first, p.second);
            }
        };

    protected:
        std::string mTraceName;

        struct ObjectTypeMemoryMap {
            void appendTotalAndObjectsToReport(
                    const std::unordered_map<uint64_t, const char*>& gpuObjectHandleLabels,
                    std::string& result, const char* name) const;

            VkDeviceSize mTypeTotalBytes = 0;
            std::unordered_map<ObjectIdAndHandle, VkDeviceSize, ObjectIdAndHandleHash> mObjectMap;
        };

        std::atomic<VkDeviceSize> mTotalCurrentBytes{0}; // Atomic to allow for lock-free tracing
        VkDeviceSize mTotalHwmBytes = 0;
        VkDeviceSize mTotalEverSummedBytes = 0;
        uint64_t mTotalEverSummedCount = 0;

        // ObjectTypeMemoryMap for each VkObjectType
#define X(NAME) ObjectTypeMemoryMap m##NAME;
#include "VkObjectTypeXMacro.inl"
#undef X
    };

    class HeapMemoryMap : public GpuMemoryMap {
    public:
        HeapMemoryMap(std::vector<VkMemoryPropertyFlags> vkMemTypes, bool supportsAProtMemType,
                      std::string traceName)
              : GpuMemoryMap(std::move(traceName)),
                mVkMemTypes(std::move(vkMemTypes)),
                mSupportsAProtMemType(supportsAProtMemType) {}
        HeapMemoryMap(HeapMemoryMap&&) noexcept = default;
        HeapMemoryMap& operator=(HeapMemoryMap&&) noexcept = default;

        const std::vector<VkMemoryPropertyFlags>& getVkMemTypes() const { return mVkMemTypes; }
        bool supportsAProtMemType() const { return mSupportsAProtMemType; }
        uint64_t getNumFailedAlloc() const { return mNumFailedAlloc; }
        void recordFailedAlloc() { mNumFailedAlloc++; }

    private:
        std::vector<VkMemoryPropertyFlags> mVkMemTypes;
        bool mSupportsAProtMemType;
        uint64_t mNumFailedAlloc = 0;
    };

    std::atomic<bool> mIsEnabled;
    const bool mIsProtectedContext;
    const VkPhysicalDeviceMemoryProperties* mPhysicalDeviceMemoryProperties;

    mutable std::mutex mAllocationCallbackMutex;
    std::unordered_map<GpuMemoryMap::ObjectIdAndHandle, uint32_t,
                       GpuMemoryMap::ObjectIdAndHandleHash>
            mAllocatedGpuObjectToHeapMapping GUARDED_BY(mAllocationCallbackMutex);
    std::vector<HeapMemoryMap> mAllocatedGpuMemoryPerHeap GUARDED_BY(mAllocationCallbackMutex);
    GpuMemoryMap mImportedGpuMemory GUARDED_BY(mAllocationCallbackMutex);

    mutable std::mutex mAllocationLabelMutex;
    // These strings are NOT owned by VulkanMemoryTracker, and must remain valid until they're no
    // longer tracked.
    // NOTE: the label of a given objectHandle is NOT available during
    // deviceMemoryReportCallbackImpl!
    std::unordered_map<uint64_t, const char*> mGpuObjectHandleStaticLabelPtrs
            GUARDED_BY(mAllocationLabelMutex);
};

} // namespace android::renderengine::skia
