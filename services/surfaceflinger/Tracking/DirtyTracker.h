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

#include <bitset>
#include <cstddef>

namespace android {

constexpr size_t kDirtyMaskBits = 64;
using DirtyMask = std::bitset<kDirtyMaskBits>;

enum class TrackedField : size_t {
    Sequence = 0,
};

void mark(TrackedField bit);

class DirtyTracker {
public:
    class Scope {
    public:
        explicit Scope(DirtyTracker& tracker, DirtyMask& mask) noexcept;
        ~Scope() noexcept;
        Scope(const Scope&) = delete;
        Scope& operator=(const Scope&) = delete;
        Scope(Scope&&) = delete;
        Scope& operator=(Scope&&) = delete;

    private:
        DirtyTracker& mTracker;
        DirtyMask& mMask;
        DirtyMask* mPrev;
    };

    Scope startScope(DirtyMask& mask) noexcept { return Scope(*this, mask); }
    bool hasDirty() const { return mHasDirty; }
    void markDirty() { mHasDirty = true; }
    void clear() { mHasDirty = false; }

private:
    bool mHasDirty = false;
};

} // namespace android
