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

#include "Tracking/DirtyScope.h"

namespace android {

namespace {
thread_local std::bitset<64>* gCurrentDirtyMask = nullptr;
} // namespace

bool mark(TrackedField bit) {
    if (gCurrentDirtyMask == nullptr) {
        return false;
    }
    gCurrentDirtyMask->set(static_cast<size_t>(bit));
    return true;
}

DirtyScope::DirtyScope(std::bitset<64>& mask, bool& globalDirtyFlag) noexcept
      : mMask(mask), mPreviousActiveMask(gCurrentDirtyMask), mGlobalDirtyFlag(globalDirtyFlag) {
    gCurrentDirtyMask = &mask;
}

DirtyScope::~DirtyScope() noexcept {
    gCurrentDirtyMask = mPreviousActiveMask;
    if (mMask.any()) {
        mGlobalDirtyFlag = true;
    }
}

} // namespace android
