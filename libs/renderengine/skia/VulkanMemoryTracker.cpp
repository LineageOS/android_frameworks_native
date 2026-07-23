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

#include "VulkanMemoryTracker.h"

#include <log/log.h>

#include <algorithm>
#include <array>
#include <cinttypes>
#include <cstdint>
#include <format>
#include <mutex>
#include <string>
#include "vulkan/vulkan_core.h"

#include <android-base/stringprintf.h>
#include <common/ThreadStateCrashLogger.h>
#include <common/trace.h>

// #define VERBOSE_MEMORY_DEBUGGING

namespace android::renderengine::skia {

using base::StringAppendF;

namespace {

float bytesToMib(uint64_t bytes) {
    return bytes / (1024.0 * 1024.0);
}

void logCallbackData(const VkDeviceMemoryReportCallbackDataEXT* data,
                     const bool isProtectedContext) {
    static const char* eventTypeNames[] = {
            "ALLOCATE", "FREE", "IMPORT", "UNIMPORT", "ALLOCATION_FAILED",
    };
    std::string sizeStr = data->type == VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_ALLOCATE_EXT ||
                    data->type == VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_IMPORT_EXT ||
                    data->type == VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_ALLOCATION_FAILED_EXT
            ? std::to_string(data->size)
            : "undefined";
    std::string objectHandleStr =
            data->type != VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_ALLOCATION_FAILED_EXT
            ? std::format("{:p}",
                          reinterpret_cast<void*>(static_cast<uintptr_t>(data->objectHandle)))
            : "undefined";
    std::string heapIndexStr = data->type == VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_ALLOCATE_EXT ||
                    data->type == VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_ALLOCATION_FAILED_EXT
            ? std::to_string(data->heapIndex)
            : "undefined";
    ALOGD("%sVkDeviceMemoryReportCallbackDataEXT: flags=%d, type=%s, memoryObjectId=%" PRIu64
          ", size=%s, objectType=%d, objectHandle=%s, heapIndex=%s",
          isProtectedContext ? "(Protected context) " : "", data->flags, eventTypeNames[data->type],
          data->memoryObjectId, sizeStr.c_str(), data->objectType, objectHandleStr.c_str(),
          heapIndexStr.c_str());
}

} // namespace

VulkanMemoryTracker::VulkanMemoryTracker(
        const bool isEnabled, const bool isProtectedContext,
        const VkPhysicalDeviceMemoryProperties* physicalDeviceMemoryProperties)
      : mIsEnabled(isEnabled),
        mIsProtectedContext(isProtectedContext),
        mPhysicalDeviceMemoryProperties(physicalDeviceMemoryProperties),
        mImportedGpuMemory(std::string("RE ") + (isProtectedContext ? "ProtCtx VkMem-" : "VkMem-") +
                           "Imported") {
    std::vector<std::vector<VkMemoryPropertyFlags>> applicableMemPropFlags(
            mPhysicalDeviceMemoryProperties->memoryHeapCount);
    for (int typeIndex = 0; typeIndex < mPhysicalDeviceMemoryProperties->memoryTypeCount;
         typeIndex++) {
        const VkMemoryType memoryType = mPhysicalDeviceMemoryProperties->memoryTypes[typeIndex];
        applicableMemPropFlags[memoryType.heapIndex].emplace_back(memoryType.propertyFlags);
    }

    mAllocatedGpuMemoryPerHeap.reserve(mPhysicalDeviceMemoryProperties->memoryHeapCount);
    for (int heapIndex = 0; heapIndex < mPhysicalDeviceMemoryProperties->memoryHeapCount;
         heapIndex++) {
        bool supportsAProtMemType = false;
        for (VkMemoryPropertyFlags memoryPropertyFlags : applicableMemPropFlags[heapIndex]) {
            if ((memoryPropertyFlags & VK_MEMORY_PROPERTY_PROTECTED_BIT) ==
                VK_MEMORY_PROPERTY_PROTECTED_BIT) {
                supportsAProtMemType = true;
                break;
            }
        }
        std::string traceName = "RE " +
                std::string(isProtectedContext ? "ProtCtx VkMem-" : "VkMem-") + "Heap" +
                std::to_string(heapIndex) + (supportsAProtMemType ? " (Prot)" : "");
        mAllocatedGpuMemoryPerHeap.emplace_back(std::move(applicableMemPropFlags[heapIndex]),
                                                supportsAProtMemType, std::move(traceName));
    }
}

VKAPI_ATTR void VKAPI_CALL VulkanMemoryTracker::DeviceMemoryReportCallback(
        const VkDeviceMemoryReportCallbackDataEXT* data, void* userData) {
    VulkanMemoryTracker* tracker = static_cast<VulkanMemoryTracker*>(userData);
    tracker->deviceMemoryReportCallbackImpl(data);
}

void VulkanMemoryTracker::deviceMemoryReportCallbackImpl(
        const VkDeviceMemoryReportCallbackDataEXT* data) {
    if (!mIsEnabled.load(std::memory_order_relaxed)) {
        return;
    }

    const bool isProtectedContext = mIsProtectedContext;
    // Triggers if addMemory/subtractMemory has a fatal error.
    ThreadStateCrashLogger callbackDataCrashLogger(
            [data, isProtectedContext]() { logCallbackData(data, isProtectedContext); });
#ifdef VERBOSE_MEMORY_DEBUGGING
    logCallbackData(data, isProtectedContext);
#endif // VERBOSE_MEMORY_DEBUGGING

    if (VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_ALLOCATION_FAILED_EXT == data->type) [[unlikely]] {
        {
            std::lock_guard callbackLock(mAllocationCallbackMutex);
            LOG_THREAD_STATE_AND_CRASH_IF(mAllocatedGpuMemoryPerHeap.size() <= data->heapIndex,
                                          "Driver gave bad heap index");
            mAllocatedGpuMemoryPerHeap[data->heapIndex].recordFailedAlloc();
        }

        // Must not hold mAllocationCallbackMutex, as a ThreadStateCrashLogger added higher up the
        // stack may call VulkanMemoryTracker's dumping code.
        LOG_THREAD_STATE_AND_CRASH("RE Vulkan memory allocation failed! objectType=%d, "
                                   "size=%" PRIu64 ", heapIndex=%d",
                                   data->objectType, data->size, data->heapIndex);
    }

    std::lock_guard callbackLock(mAllocationCallbackMutex);
    VulkanMemoryTracker::GpuMemoryMap* memoryMap;
    const VulkanMemoryTracker::GpuMemoryMap::ObjectIdAndHandle
            objectIdAndHandle(data->memoryObjectId, data->objectHandle);
    switch (data->type) {
        case VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_ALLOCATE_EXT:
            if (data->heapIndex >= mAllocatedGpuMemoryPerHeap.size()) {
                ALOGE("Heap index of Vulkan allocation is out of bounds! Disabling memory "
                      "tracking");
                logCallbackData(data, isProtectedContext);
                mIsEnabled.store(false, std::memory_order_relaxed);
                return;
            }
            memoryMap = &mAllocatedGpuMemoryPerHeap[data->heapIndex];
            mAllocatedGpuObjectToHeapMapping[objectIdAndHandle] = data->heapIndex;
            break;
        case VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_FREE_EXT: {
            // data->heapIndex is undefined on free.
            auto heapMapping = mAllocatedGpuObjectToHeapMapping.find(objectIdAndHandle);
            if (heapMapping != mAllocatedGpuObjectToHeapMapping.end()) {
                const uint32_t foundHeapIndex = heapMapping->second;
                mAllocatedGpuObjectToHeapMapping.erase(heapMapping);
                memoryMap = &mAllocatedGpuMemoryPerHeap[foundHeapIndex];
            } else {
                ALOGE("Received FREE event for untracked object");
                logCallbackData(data, isProtectedContext);
                return;
            }
            break;
        }
        case VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_IMPORT_EXT:
        case VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_UNIMPORT_EXT:
            // data->heapIndex is undefined for imported memory.
            memoryMap = &mImportedGpuMemory;
            break;
        [[unlikely]] default:
            LOG_THREAD_STATE_AND_CRASH("Unhandled VkDeviceMemoryReportEventTypeEXT");
            break;
    }

    bool memoryChangeSucceeded = false;
    switch (data->type) {
        case VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_ALLOCATE_EXT:
        case VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_IMPORT_EXT:
            memoryChangeSucceeded = memoryMap->addMemory(data->objectType, data->memoryObjectId,
                                                         data->objectHandle, data->size);
            break;
        case VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_FREE_EXT:
        case VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_UNIMPORT_EXT:
            memoryChangeSucceeded =
                    memoryMap->subtractMemory(data->objectType, data->memoryObjectId,
                                              data->objectHandle);
            break;
        [[unlikely]] default:
            LOG_THREAD_STATE_AND_CRASH("Unhandled VkDeviceMemoryReportEventTypeEXT");
            break;
    }

    if (memoryChangeSucceeded) {
        SFTRACE_INT64(memoryMap->getTraceName().c_str(),
                      static_cast<int64_t>(memoryMap->getTotal()));
    }
};

void VulkanMemoryTracker::setVkObjectLabelImpl(uint64_t objectHandle, const char* label) {
    if (!mIsEnabled.load(std::memory_order_relaxed)) {
        return;
    }

    if (!label || !*label) [[unlikely]] {
        ALOGE("VulkanMemoryTracker::setVkObjectLabel called with a null or empty label "
              "(objectHandle:%" PRIu64 ")",
              objectHandle);
        return;
    }

    std::lock_guard labelLock(mAllocationLabelMutex);
    const auto [labelMapping, emplaced] =
            mGpuObjectHandleStaticLabelPtrs.try_emplace(objectHandle, label);
    if (!emplaced) [[unlikely]] {
        ALOGE("VulkanMemoryTracker::mGpuObjectHandleLabels already contains objectHandle=%p "
              "(old=%s, new=%s), overwriting (%s)",
              reinterpret_cast<void*>(static_cast<uintptr_t>(objectHandle)), labelMapping->second,
              label, mIsProtectedContext ? "protected" : "unprotected");
        labelMapping->second = label;
    }
}

void VulkanMemoryTracker::unsetVkObjectLabelImpl(uint64_t objectHandle) {
    if (!mIsEnabled.load(std::memory_order_relaxed)) {
        return;
    }

    std::lock_guard labelLock(mAllocationLabelMutex);
    if (!mGpuObjectHandleStaticLabelPtrs.erase(objectHandle)) [[unlikely]] {
        ALOGE("VulkanMemoryTracker::mGpuObjectHandleLabels does NOT contain objectHandle=%" PRIu64
              ", cannot remove",
              objectHandle);
    }
}

// NO_THREAD_SAFETY_ANALYSIS is safe here because:
// 1. The container mAllocatedGpuMemoryPerHeap is immutable after construction.
// 2. Memory totals of individual heaps are atomic and safe to read lock-free.
void VulkanMemoryTracker::traceTotalBytesPerHeap(const skgpu::VulkanMemoryAllocator* skiaVma) const
        NO_THREAD_SAFETY_ANALYSIS {
    if (!mIsEnabled.load(std::memory_order_relaxed)) {
        return;
    }

    for (int heapIndex = 0; heapIndex < mPhysicalDeviceMemoryProperties->memoryHeapCount;
         heapIndex++) {
        const VulkanMemoryTracker::HeapMemoryMap& memoryMap = mAllocatedGpuMemoryPerHeap[heapIndex];
        const VkDeviceSize heapBytes = memoryMap.getTotal();
        // Skip refreshing trace value if zero (while still allowing for delta updates to trace a
        // return to zero elsewhere).
        if (heapBytes) {
            SFTRACE_INT64(memoryMap.getTraceName().c_str(), static_cast<int64_t>(heapBytes));
        }
    }
    const VkDeviceSize importedBytes = mImportedGpuMemory.getTotal();
    if (importedBytes) {
        SFTRACE_INT64(mImportedGpuMemory.getTraceName().c_str(),
                      static_cast<int64_t>(importedBytes));
    }

    // TODO(b/535175078): enable something like this all the time after exposing the cheaper
    // vmaGetHeapBudgets through Skia.
#ifdef VERBOSE_MEMORY_DEBUGGING
    if (skiaVma) {
        const auto vmaTotals = skiaVma->totalAllocatedAndUsedMemory();
        if (vmaTotals.first) {
            if (mIsProtectedContext) {
                SFTRACE_INT64("RE ProtCtx VMA-Allocated", static_cast<int64_t>(vmaTotals.first));
                SFTRACE_INT64("RE ProtCtx VMA-Used", static_cast<int64_t>(vmaTotals.second));
            } else {
                SFTRACE_INT64("RE VMA-Allocated", static_cast<int64_t>(vmaTotals.first));
                SFTRACE_INT64("RE VMA-Used", static_cast<int64_t>(vmaTotals.second));
            }
        }
    }
#endif
}

// Context-specific memory report
bool VulkanMemoryTracker::appendMemoryReportToDump(
        std::string& result, const skgpu::VulkanMemoryAllocator* skiaVma) const {
    if (!mIsEnabled.load(std::memory_order_relaxed)) {
        StringAppendF(&result,
                      "Vulkan memory tracking (%s) disabled. This could be due to device "
                      "configuration, lacking support, or a driver error.\n",
                      mIsProtectedContext ? "protected context" : "unprotected context");
        return false;
    }

    std::lock_guard callbackLock(mAllocationCallbackMutex);
    std::lock_guard labelLock(mAllocationLabelMutex);

    StringAppendF(&result, "Begin Vk memory report (%s): [\n",
                  mIsProtectedContext ? "protected context" : "unprotected context");

    // Total allocated memory for this context, across all heaps
    VkDeviceSize totalAllocatedBytes = 0;
    for (int allocHeapIndex = 0; allocHeapIndex < mAllocatedGpuMemoryPerHeap.size();
         allocHeapIndex++) {
        totalAllocatedBytes += mAllocatedGpuMemoryPerHeap[allocHeapIndex].getTotal();
    }
    StringAppendF(&result, "    Overall GPU memory allocated: %" PRIu64 " B (~%.2f MiB)\n",
                  totalAllocatedBytes, bytesToMib(totalAllocatedBytes));
    if (totalAllocatedBytes > mImportedGpuMemory.getTotal()) {
        StringAppendF(&result,
                      "     - NOTE: might be inflated by imported memory: %" PRIu64
                      " B (~%.2f MiB)\n",
                      mImportedGpuMemory.getTotal(), bytesToMib(mImportedGpuMemory.getTotal()));
    }

    // TODO(b/495884438): consider exposing more granular data from VMA.
    if (skiaVma) {
        const auto vmaTotals = skiaVma->totalAllocatedAndUsedMemory();
        StringAppendF(&result,
                      "    VMA totals: allocated=%" PRIu64 " (~%.2f MiB), used=%" PRIu64
                      " (~%.2f MiB)\n",
                      vmaTotals.first, bytesToMib(vmaTotals.first), vmaTotals.second,
                      bytesToMib(vmaTotals.second));
        StringAppendF(&result,
                      "     - NOTE: might be inflated by non-physical/lazy allocations.\n");
    } else {
        StringAppendF(&result, "    VMA totals: unavailable\n");
    }

    // High-level metadata per-heap
    // TODO(b/495884438): query current heap usage / budgets with VK_EXT_memory_budget, but
    // gracefully handle scenario of logging cached heap budget during callback after GPU allocation
    // failure (when Vulkan calls are not allowed).
    StringAppendF(&result, "    Available heaps:\n");
    for (int heapIndex = 0; heapIndex < mPhysicalDeviceMemoryProperties->memoryHeapCount;
         heapIndex++) {
        const VkMemoryHeap heap = mPhysicalDeviceMemoryProperties->memoryHeaps[heapIndex];
        StringAppendF(&result,
                      "     - Heap %d: max size=%" PRIu64 " (~%.2f MiB), VkMemoryHeapFlagBits=%b, "
                      "VkMemoryPropertyFlagBits=[",
                      heapIndex, heap.size, bytesToMib(heap.size), heap.flags);
        const auto& memPropFlagList = mAllocatedGpuMemoryPerHeap[heapIndex].getVkMemTypes();
        for (int memPropFlagsIndex = 0; memPropFlagsIndex < memPropFlagList.size();
             memPropFlagsIndex++) {
            StringAppendF(&result, "%b%s", memPropFlagList[memPropFlagsIndex],
                          (memPropFlagsIndex + 1 == memPropFlagList.size()) ? "" : ", ");
        }
        StringAppendF(&result, "]\n");
    }

    // Per-heap failures are reported before each heap, to make it faster to see where a failure
    // occurred. Note: failures are currently treated as fatal, so there can only ever be <= 1 entry
    // here. :)
    const bool anyAllocFailed =
            std::any_of(mAllocatedGpuMemoryPerHeap.begin(), mAllocatedGpuMemoryPerHeap.end(),
                        [](const HeapMemoryMap& map) { return map.getNumFailedAlloc() > 0; });
    StringAppendF(&result, "    Num failed allocations per heap: [%s", anyAllocFailed ? "\n" : "");
    if (anyAllocFailed) {
        for (int heapIndex = 0; heapIndex < mAllocatedGpuMemoryPerHeap.size(); heapIndex++) {
            const uint64_t numFailed = mAllocatedGpuMemoryPerHeap[heapIndex].getNumFailedAlloc();
            if (numFailed > 0) {
                StringAppendF(&result, "      Heap %d: %" PRIu64 " failed\n", heapIndex, numFailed);
            }
        }
    }
    StringAppendF(&result, "%s]\n", anyAllocFailed ? "    " : "");

    // Dump each map of heap *allocations*, but not imported memory.
    StringAppendF(&result,
                  "    Allocated GPU memory per heap (NOTE: might be inflated on some drivers from "
                  "double-tracking imported memory): [\n");
    for (int heapIndex = 0; heapIndex < mAllocatedGpuMemoryPerHeap.size(); heapIndex++) {
        const HeapMemoryMap& map = mAllocatedGpuMemoryPerHeap[heapIndex];
        StringAppendF(&result, "      Heap %d%s:\n", heapIndex,
                      map.supportsAProtMemType() ? " (supports protected)" : "");
        map.appendMemoryMapToDump(mGpuObjectHandleStaticLabelPtrs, result);
    }
    StringAppendF(&result, "    ]\n");

    // Imported memory may or may not also be attributed to allocations above (i.e. double-counted),
    // depending on the driver.
    StringAppendF(&result, "    Imported GPU memory: [\n");
    mImportedGpuMemory.appendMemoryMapToDump(mGpuObjectHandleStaticLabelPtrs, result);
    StringAppendF(&result, "    ]\n");
    StringAppendF(&result, "] End Vk memory report\n");
    return true;
}

uint64_t VulkanMemoryTracker::GpuMemoryMap::getTotal() const {
    return mTotalCurrentBytes.load(std::memory_order_relaxed);
}

bool VulkanMemoryTracker::GpuMemoryMap::addMemory(VkObjectType type, uint64_t memoryObjectId,
                                                  uint64_t objectHandle, VkDeviceSize size) {
    ObjectTypeMemoryMap* thisTypesData;
    switch (type) {
        // Case for each VkObjectType
#define X(NAME)                   \
    case NAME:                    \
        thisTypesData = &m##NAME; \
        break;
#include "VkObjectTypeXMacro.inl"

        [[unlikely]] case VK_OBJECT_TYPE_MAX_ENUM:
            LOG_THREAD_STATE_AND_CRASH("Unexpected VK_OBJECT_TYPE_MAX_ENUM");
            break;
        [[unlikely]] default:
            ALOGE("Unhandled VkObjectType:%d, treating as UNKNOWN", type);
            type = VK_OBJECT_TYPE_UNKNOWN;
            thisTypesData = &mVK_OBJECT_TYPE_UNKNOWN;
            break;
    }
    ObjectIdAndHandle objectIdAndHandle(memoryObjectId, objectHandle);
    if (const auto objectToSizeEntry = thisTypesData->mObjectMap.find(objectIdAndHandle);
        objectToSizeEntry != thisTypesData->mObjectMap.end()) [[unlikely]] {
        // TODO(b/495884438): figure out why this sometimes occurs (sometimes buffers are imported
        // to the exact same memory (id and handle) twice during e.g. videos, but then they're
        // unimported twice as well).
        ALOGE("GpuMemoryMap::addMemory: Object ID %" PRIu64 " (handle:%p, bytes:%" PRIu64
              ") is already tracked! "
              "Skipping tracking (type: %i, new bytes: "
              "%" PRIu64 ")",
              memoryObjectId, reinterpret_cast<void*>(static_cast<uintptr_t>(objectHandle)),
              objectToSizeEntry->second, type, size);
        return false;
    }
    thisTypesData->mObjectMap.emplace(objectIdAndHandle, size);
    thisTypesData->mTypeTotalBytes += size;
    VkDeviceSize currentBytes =
            mTotalCurrentBytes.fetch_add(size, std::memory_order_relaxed) + size;
    mTotalHwmBytes = std::max(mTotalHwmBytes, currentBytes);
    mTotalEverSummedBytes += size;
    mTotalEverSummedCount++;
    return true;
}

bool VulkanMemoryTracker::GpuMemoryMap::subtractMemory(VkObjectType type, uint64_t memoryObjectId,
                                                       uint64_t objectHandle) {
    ObjectTypeMemoryMap* thisTypesData;
    switch (type) {
// Case for each VkObjectType
#define X(NAME)                   \
    case NAME:                    \
        thisTypesData = &m##NAME; \
        break;
#include "VkObjectTypeXMacro.inl"

        [[unlikely]] case VK_OBJECT_TYPE_MAX_ENUM:
            LOG_THREAD_STATE_AND_CRASH("Unexpected VK_OBJECT_TYPE_MAX_ENUM");
            break;
        [[unlikely]] default:
            ALOGE("Unhandled VkObjectType:%d, treating as UNKNOWN", type);
            type = VK_OBJECT_TYPE_UNKNOWN;
            thisTypesData = &mVK_OBJECT_TYPE_UNKNOWN;
            break;
    }
    const auto iter =
            thisTypesData->mObjectMap.find(ObjectIdAndHandle(memoryObjectId, objectHandle));
    if (iter == thisTypesData->mObjectMap.end()) [[unlikely]] {
        ALOGE("GpuMemoryMap::subtractMemory: Object ID %" PRIu64
              " (handle:%p) is not tracked! Cannot "
              "subtract memory (type: %i)",
              memoryObjectId, reinterpret_cast<void*>(static_cast<uintptr_t>(objectHandle)), type);
        return false;
    }
    const VkDeviceSize size = iter->second;
    thisTypesData->mObjectMap.erase(iter);
    thisTypesData->mTypeTotalBytes -= size;
    mTotalCurrentBytes.fetch_sub(size, std::memory_order_relaxed);
    return true;
}

void VulkanMemoryTracker::GpuMemoryMap::ObjectTypeMemoryMap::appendTotalAndObjectsToReport(
        const std::unordered_map<uint64_t, const char*>& gpuObjectHandleLabels, std::string& result,
        const char* name) const {
    using SizeAndLabel = std::pair<VkDeviceSize, const char*>;
    struct SizeAndLabelHash {
        std::size_t operator()(const SizeAndLabel& p) const {
            return hashCombine(p.first, p.second);
        }
    };

    if (mTypeTotalBytes > 0) {
        StringAppendF(&result, "        %s: %" PRIu64 " B (~%.2f MiB)\n", name, mTypeTotalBytes,
                      bytesToMib(mTypeTotalBytes));

        // Multiple entries that share the same size AND label are reported in aggregate.
        std::unordered_map<SizeAndLabel, size_t, SizeAndLabelHash> countPerSizeAndLabel;
        // There likely aren't that many unique label/size tuples.
        countPerSizeAndLabel.reserve(100);
        for (const auto& [objectIdAndHandle, size] : mObjectMap) {
            const auto labelIter = gpuObjectHandleLabels.find(objectIdAndHandle.second);
            const char* label =
                    labelIter == gpuObjectHandleLabels.end() ? "unnamed" : labelIter->second;
            countPerSizeAndLabel[SizeAndLabel(size, label)]++;
        }

        // Descending order of total size for this given size and label combo (i.e. size*count).
        std::vector<std::pair<SizeAndLabel, size_t>>
                orderedSizeAndLabelCounts(countPerSizeAndLabel.begin(), countPerSizeAndLabel.end());
        sort(orderedSizeAndLabelCounts.begin(), orderedSizeAndLabelCounts.end(),
             [](auto& lhs, auto& rhs) {
                 const SizeAndLabel& lhsSizeAndLabel = lhs.first;
                 const SizeAndLabel& rhsSizeAndLabel = rhs.first;
                 const size_t& lhsCount = lhs.second;
                 const size_t& rhsCount = rhs.second;
                 const auto lhsSum = lhsSizeAndLabel.first * lhsCount;
                 const auto rhsSum = rhsSizeAndLabel.first * rhsCount;
                 return lhsSum == rhsSum
                         ? std::strcmp(lhsSizeAndLabel.second, rhsSizeAndLabel.second)
                         : lhsSum > rhsSum;
             });

        for (const auto& [sizeAndLabel, count] : orderedSizeAndLabelCounts) {
            VkDeviceSize total = count * sizeAndLabel.first;
            StringAppendF(&result,
                          "            %zu * %" PRIu64 " B = %" PRIu64 " B total (~%.2f MiB): %s\n",
                          count, sizeAndLabel.first, total, bytesToMib(total), sizeAndLabel.second);
        }
    }
}

void VulkanMemoryTracker::GpuMemoryMap::appendMemoryMapToDump(
        const std::unordered_map<uint64_t, const char*>& gpuObjectHandleLabels,
        std::string& result) const {
    VkDeviceSize currentBytes = mTotalCurrentBytes.load(std::memory_order_relaxed);
    StringAppendF(&result,
                  "        Totals: currentBytes=%" PRIu64 " (~%.2f MiB), hwmBytes=%" PRIu64
                  " (~%.2f MiB), everBytes=%" PRIu64 " (~%.2f MiB), everCount=%" PRIu64 "\n",
                  currentBytes, bytesToMib(currentBytes), mTotalHwmBytes,
                  bytesToMib(mTotalHwmBytes), mTotalEverSummedBytes,
                  bytesToMib(mTotalEverSummedBytes), mTotalEverSummedCount);

    // Dump per VkObjectType
#define X(NAME) m##NAME.appendTotalAndObjectsToReport(gpuObjectHandleLabels, result, #NAME);
#include "VkObjectTypeXMacro.inl"
}
} // namespace android::renderengine::skia
