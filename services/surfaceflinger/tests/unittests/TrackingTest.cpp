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
#include "Tracking/DirtyScope.h"
#include "Tracking/Trackers.h"

namespace android {
namespace flags = com::android::graphics::surfaceflinger::flags;

TEST(TrackingTest, DirtyTrackerScopeMarksDirty) {
    SET_FLAG_FOR_TEST(flags::enable_always_on_layer_tracing, true);
    bool hasDirty = false;
    std::bitset<64> mask;
    EXPECT_FALSE(hasDirty);
    {
        DirtyScope scope(mask, hasDirty);
        mark(TrackedField::kSequence);
    }
    EXPECT_TRUE(hasDirty);
    EXPECT_TRUE(mask.test(static_cast<size_t>(TrackedField::kSequence)));
}

TEST(TrackingTest, DirtyTrackerScopeRestoresPrev) {
    SET_FLAG_FOR_TEST(flags::enable_always_on_layer_tracing, true);
    bool hasDirty = false;
    std::bitset<64> mask1;
    std::bitset<64> mask2;

    {
        DirtyScope scope1(mask1, hasDirty);
        mark(TrackedField::kSequence); // Marks mask1

        {
            DirtyScope scope2(mask2, hasDirty);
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
    bool hasDirty = false;
    std::bitset<64> mask;
    TrackedPrimitive<int32_t, TrackedField::kSequence> seq(1);

    {
        DirtyScope scope(mask, hasDirty);
        seq = 2; // should mark dirty
    }
    EXPECT_TRUE(mask.test(static_cast<size_t>(TrackedField::kSequence)));

    mask.reset();
    hasDirty = false;

    {
        DirtyScope scope(mask, hasDirty);
        seq = 2; // same value, should NOT mark dirty
    }
    EXPECT_FALSE(mask.test(static_cast<size_t>(TrackedField::kSequence)));
}

TEST(TrackingTest, TrackedWindowInfoVerifiedTransparentRegion) {
    SET_FLAG_FOR_TEST(flags::enable_always_on_layer_tracing, true);
    bool hasDirty = false;
    std::bitset<64> mask;
    TrackedWindowInfo<TrackedField::kSequence> windowInfo;

    {
        DirtyScope scope(mask, hasDirty);
        windowInfo.setVerifiedTransparentRegion(Region(Rect(0, 0, 100, 100)));
    }
    EXPECT_TRUE(mask.test(static_cast<size_t>(TrackedField::kSequence)));
    EXPECT_TRUE(
            windowInfo.get().verifiedTransparentRegion.hasSameRects(Region(Rect(0, 0, 100, 100))));
}

} // namespace android
