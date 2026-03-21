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

constexpr AtomIdRange VENDOR_PUSHED_ATOMS_RANGE = {100000, 149999};
constexpr AtomIdRange VENDOR_PULLED_ATOMS_RANGE = {150000, 199999};
constexpr AtomIdRange GENERIC_VENDOR_PUSHED_ATOMS_RANGE = {300000, 349999};
constexpr AtomIdRange GENERIC_VENDOR_PULLED_ATOMS_RANGE = {350000, 399999};

static bool isAtomIdInRange(int atomId, const AtomIdRange& range) {
    return atomId >= range.start && atomId <= range.end;
}

inline bool isPulledVendorAtom(int atomId) {
    return isAtomIdInRange(atomId, VENDOR_PULLED_ATOMS_RANGE) ||
           isAtomIdInRange(atomId, GENERIC_VENDOR_PULLED_ATOMS_RANGE);
}

inline bool isPushedVendorAtom(int atomId) {
    return isAtomIdInRange(atomId, VENDOR_PUSHED_ATOMS_RANGE) ||
           isAtomIdInRange(atomId, GENERIC_VENDOR_PUSHED_ATOMS_RANGE);
}

// These must be in sync with StatsD and stats_pull_atom_callback.cpp
constexpr int64_t DEFAULT_TIMEOUT_MILLIS = 1500LL;  // 1.5 seconds.
constexpr int64_t MAX_TIMEOUT_MILLIS = 10'000LL;    // 10 seconds.

static const char* kAtomErrorMetricName = "statsd_errors.value_report_vendor_atom_errors_count";

}  // namespace stats
}  // namespace frameworks
}  // namespace android
}  // namespace aidl
