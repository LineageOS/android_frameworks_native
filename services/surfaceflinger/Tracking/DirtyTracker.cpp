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

#include "Tracking/DirtyTracker.h"

namespace android {

namespace {
thread_local DirtyMask* g_current = nullptr;
}

void mark(TrackedField bit) {
    if (g_current) g_current->set(static_cast<size_t>(bit));
}

DirtyTracker::Scope::Scope(DirtyTracker& tracker, DirtyMask& mask) noexcept
      : mTracker(tracker), mMask(mask), mPrev(g_current) {
    g_current = &mask;
}

DirtyTracker::Scope::~Scope() noexcept {
    g_current = mPrev;
    if (mMask.any()) {
        mTracker.markDirty();
    }
}

} // namespace android
