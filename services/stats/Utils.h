/*
 * Copyright (C) 2026 The Android Open Source Project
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

#include <aidl/android/frameworks/stats/BnStats.h>
#include <stats_event.h>

namespace aidl {
namespace android {
namespace frameworks {
namespace stats {

struct AtomIdRange {
    int32_t start;
    int32_t end;
};

constexpr AtomIdRange kVendorPushedAtomsRange = {100000, 149999};
constexpr AtomIdRange kVendorPulledAtomsRange = {150000, 199999};
constexpr AtomIdRange kGenericVendorPushedAtomsRange = {300000, 349999};
constexpr AtomIdRange kGenericVendorPulledAtomsRange = {350000, 399999};

static bool isAtomIdInRange(int atomId, const AtomIdRange& range) {
    return atomId >= range.start && atomId <= range.end;
}

inline bool isPulledVendorAtom(int atomId) {
    return isAtomIdInRange(atomId, kVendorPulledAtomsRange) ||
           isAtomIdInRange(atomId, kGenericVendorPulledAtomsRange);
}

inline bool isPushedVendorAtom(int atomId) {
    return isAtomIdInRange(atomId, kVendorPushedAtomsRange) ||
           isAtomIdInRange(atomId, kGenericVendorPushedAtomsRange);
}

// These must be in sync with StatsD and stats_pull_atom_callback.cpp
constexpr int64_t kDefaultTimeoutMillis = 1500LL;  // 1.5 seconds.
constexpr int64_t kMaxTimeoutMillis = 10'000LL;    // 10 seconds.

static const char* kAtomErrorMetricName = "statsd_errors.value_report_vendor_atom_errors_count";

ndk::ScopedAStatus toAStatsEvent(const VendorAtom& vendorAtom, AStatsEvent* event);

}  // namespace stats
}  // namespace frameworks
}  // namespace android
}  // namespace aidl
