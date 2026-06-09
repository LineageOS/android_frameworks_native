/*
 * Copyright (C) 2025 The Android Open Source Project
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
#include <android/os/binder/DroppedBinderStats.h>
#include <utils/String16.h>
#include <atomic>
#include <limits>
#include "../BuildFlags.h"

namespace android {

struct BinderDroppedStats {
    std::atomic<uint64_t> queueFullCount{0};
    std::atomic<uint64_t> totalSeenCount{0};
    uint64_t bufferFullCount = 0;
    uint64_t delayedStatCount = 0;
    uint64_t integerOverflowCount = 0;
    uint64_t serviceNotFoundCount = 0;
    uint64_t jvmErrorCount = 0;
    uint64_t reportingFailedCount = 0;

    BinderDroppedStats() = default;
    BinderDroppedStats(const BinderDroppedStats& other) {
        queueFullCount.store(other.queueFullCount.load(std::memory_order_relaxed),
                             std::memory_order_relaxed);
        totalSeenCount.store(other.totalSeenCount.load(std::memory_order_relaxed),
                             std::memory_order_relaxed);
        bufferFullCount = other.bufferFullCount;
        delayedStatCount = other.delayedStatCount;
        integerOverflowCount = other.integerOverflowCount;
        serviceNotFoundCount = other.serviceNotFoundCount;
        jvmErrorCount = other.jvmErrorCount;
        reportingFailedCount = other.reportingFailedCount;
    }
    BinderDroppedStats& operator=(const BinderDroppedStats& other) {
        queueFullCount.store(other.queueFullCount.load(std::memory_order_relaxed),
                             std::memory_order_relaxed);
        totalSeenCount.store(other.totalSeenCount.load(std::memory_order_relaxed),
                             std::memory_order_relaxed);
        bufferFullCount = other.bufferFullCount;
        delayedStatCount = other.delayedStatCount;
        integerOverflowCount = other.integerOverflowCount;
        serviceNotFoundCount = other.serviceNotFoundCount;
        jvmErrorCount = other.jvmErrorCount;
        reportingFailedCount = other.reportingFailedCount;
        return *this;
    }

    __attribute__((no_sanitize("unsigned-integer-overflow"))) os::binder::DroppedBinderStats computeDelta(
            const BinderDroppedStats& lastReported) const {
        os::binder::DroppedBinderStats droppedStats;
        droppedStats.totalSeenCount =
                static_cast<int32_t>(totalSeenCount.load(std::memory_order_relaxed) -
                                     lastReported.totalSeenCount.load(std::memory_order_relaxed));
        droppedStats.queueFullCount =
                static_cast<int32_t>(queueFullCount.load(std::memory_order_relaxed) -
                                     lastReported.queueFullCount.load(std::memory_order_relaxed));
        droppedStats.bufferFullCount =
                static_cast<int32_t>(bufferFullCount - lastReported.bufferFullCount);
        droppedStats.delayedStatCount =
                static_cast<int32_t>(delayedStatCount - lastReported.delayedStatCount);
        droppedStats.integerOverflowCount =
                static_cast<int32_t>(integerOverflowCount - lastReported.integerOverflowCount);
        droppedStats.serviceNotFoundCount =
                static_cast<int32_t>(serviceNotFoundCount - lastReported.serviceNotFoundCount);
        droppedStats.jvmErrorCount =
                static_cast<int32_t>(jvmErrorCount - lastReported.jvmErrorCount);
        droppedStats.reportingFailedCount =
                static_cast<int32_t>(reportingFailedCount - lastReported.reportingFailedCount);
        return droppedStats;
    }
};

__attribute__((no_sanitize("unsigned-integer-overflow"))) inline void increment_or_wrap_around(
        uint64_t& counter, uint64_t value) {
    counter += value;
}

inline void addBounded(int32_t& counter, int64_t value, uint64_t& overflowCounter) {
    if (__builtin_add_overflow(counter, value, &counter)) {
        counter = std::numeric_limits<int32_t>::max();
        increment_or_wrap_around(overflowCounter, 1);
    }
}

inline void addBounded(int64_t& counter, int64_t value, uint64_t& overflowCounter) {
    if (__builtin_add_overflow(counter, value, &counter)) {
        counter = std::numeric_limits<int64_t>::max();
        increment_or_wrap_around(overflowCounter, 1);
    }
}

// Data for a monitored binder transaction.
struct BinderCallData {
    // TODO(b/299356196): Use the receiver binder object instead and resolve interface lazily
    int64_t startTimeNanos;
    int64_t endTimeNanos;
    int64_t cpuTimeNanos;
    String16 interfaceDescriptor;
    String16 aidlMethodName;
    size_t parcelSize;
    uint32_t transactionCode;
    uint32_t senderUid;
    uint8_t processState;
    bool isBlockingMainThread;

    bool hasLatencyData() const {
        if (kBinderObserverV2Enabled) {
            return startTimeNanos > 0;
        } else {
            return endTimeNanos > 0 && startTimeNanos > 0;
        }
    }
};

} // namespace android
