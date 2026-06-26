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

#include <com_android_graphics_surfaceflinger_flags.h>
#include <common/test/FlagUtils.h>
#include <gtest/gtest.h>
#include "Tracking/DirtyTracker.h"
#include "Tracking/Trackers.h"

namespace android {
namespace flags = com::android::graphics::surfaceflinger::flags;

TEST(TrackingTest, DirtyTrackerScopeMarksDirty) {
    SET_FLAG_FOR_TEST(flags::enable_always_on_layer_tracing, true);
    DirtyTracker tracker;
    DirtyMask mask;
    EXPECT_FALSE(tracker.hasDirty());
    {
        DirtyTracker::Scope scope(tracker, mask);
        mark(TrackedField::Sequence);
    }
    EXPECT_TRUE(tracker.hasDirty());
    EXPECT_TRUE(mask.test(static_cast<size_t>(TrackedField::Sequence)));
}

TEST(TrackingTest, DirtyTrackerScopeRestoresPrev) {
    SET_FLAG_FOR_TEST(flags::enable_always_on_layer_tracing, true);
    DirtyTracker tracker;
    DirtyMask mask1;
    DirtyMask mask2;

    {
        DirtyTracker::Scope scope1(tracker, mask1);
        mark(TrackedField::Sequence); // Marks mask1

        {
            DirtyTracker::Scope scope2(tracker, mask2);
            // Use a bit not in enum for testing nested scopes
            mark(static_cast<TrackedField>(1)); // Marks mask2

            EXPECT_FALSE(mask1.test(1));
            EXPECT_TRUE(mask2.test(1));
        }

        EXPECT_TRUE(mask1.test(0));
        EXPECT_FALSE(mask1.test(1)); // mask1 should not have bit 1
    }
}

TEST(TrackingTest, TrackedPrimitiveMarksDirtyOnChange) {
    SET_FLAG_FOR_TEST(flags::enable_always_on_layer_tracing, true);
    DirtyTracker tracker;
    DirtyMask mask;
    TrackedPrimitive<int32_t, TrackedField::Sequence> seq(1);

    {
        DirtyTracker::Scope scope(tracker, mask);
        seq = 2; // should mark dirty
    }
    EXPECT_TRUE(mask.test(static_cast<size_t>(TrackedField::Sequence)));

    mask.reset();
    tracker.clear();

    {
        DirtyTracker::Scope scope(tracker, mask);
        seq = 2; // same value, should NOT mark dirty
    }
    EXPECT_FALSE(mask.test(static_cast<size_t>(TrackedField::Sequence)));
}

} // namespace android
