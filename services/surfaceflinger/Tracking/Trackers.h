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

#include <cstddef>

#include "Tracking/DirtyTracker.h"

namespace android {

template <typename T, TrackedField Bit>
class TrackedPrimitive {
public:
    TrackedPrimitive() = default;
    explicit TrackedPrimitive(T v) : mValue(v) {}
    TrackedPrimitive& operator=(const TrackedPrimitive& o) { return *this = o.mValue; }
    TrackedPrimitive& operator=(T v) { return update(v); }
    TrackedPrimitive& operator|=(T v) { return update(mValue | v); }
    TrackedPrimitive& operator&=(T v) { return update(mValue & v); }

    operator T() const { return mValue; }

private:
    TrackedPrimitive& update(T v) {
        if (mValue != v) {
            mValue = v;
            mark(Bit);
        }
        return *this;
    }

    T mValue{};
};

} // namespace android
