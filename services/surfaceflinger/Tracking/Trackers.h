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

#include <concepts>
#include <cstddef>
#include <type_traits>
#include <utility>

#include "Tracking/DirtyScope.h"

namespace android {

/**
 * TrackedPrimitive is a wrapper around a value of type T that automatically
 * tracks changes to it. When the value is modified (via assignment or bitwise
 * operations), if the new value is different from the old one, the associated
 * TrackedField Bit is marked as dirty in the current thread's active DirtyScope.
 */
template <typename T, TrackedField Bit>
    requires std::equality_comparable<T> && std::is_copy_assignable_v<T>
class TrackedPrimitive {
public:
    TrackedPrimitive() = default;
    explicit TrackedPrimitive(T v) : mValue(std::move(v)) {}
    TrackedPrimitive(const TrackedPrimitive&) = default;
    TrackedPrimitive(TrackedPrimitive&&) = default;
    ~TrackedPrimitive() = default;

    TrackedPrimitive& operator=(const TrackedPrimitive& o) {
        if (this != &o) {
            update(o.mValue);
        }
        return *this;
    }

    TrackedPrimitive& operator=(TrackedPrimitive&& o) {
        if (this != &o) {
            update(std::move(o.mValue));
        }
        return *this;
    }

    TrackedPrimitive& operator=(T v) { return update(std::move(v)); }
    TrackedPrimitive& operator|=(T v) { return update(mValue | v); }
    TrackedPrimitive& operator&=(T v) { return update(mValue & v); }
    T get() const { return mValue; }
    operator T() const { return mValue; }
    bool operator==(const T& other) const { return mValue == other; }

private:
    TrackedPrimitive& update(T v) {
        if (mValue != v) {
            mValue = std::move(v);
            mark(Bit);
        }
        return *this;
    }

    T mValue{};
};

} // namespace android
