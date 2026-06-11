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

#undef LOG_TAG
#define LOG_TAG "LayerFilterTest"

#include <com_android_graphics_surfaceflinger_flags.h>
#include <common/LayerFilter.h>
#include <common/test/FlagUtils.h>
#include <gtest/gtest.h>

namespace android {

using namespace com::android::graphics::surfaceflinger;

TEST(LayerFilterTest, includes_virtualDisplayContentFiltering_true) {
    SET_FLAG_FOR_TEST(flags::virtual_display_content_filtering, true);

    LayerFilter filter;
    filter.layerStack = ui::LayerStack::fromValue(1);
    filter.filterUid = gui::Uid{1000};

    LayerFilter other;
    other.layerStack = ui::LayerStack::fromValue(1);
    other.filterUid = gui::Uid{1001};

    // Different UIDs, should be excluded
    EXPECT_FALSE(filter.includes(other));

    // Same UIDs, should be included (assuming other fields match)
    other.filterUid = gui::Uid{1000};
    EXPECT_TRUE(filter.includes(other));

    // Invalid filterUid on output, should be included
    filter.filterUid = gui::Uid::INVALID;
    other.filterUid = gui::Uid{1001};
    EXPECT_TRUE(filter.includes(other));

    // Invalid filterUid on layer, should be included
    filter.filterUid = gui::Uid{1000};
    other.filterUid = gui::Uid::INVALID;
    EXPECT_TRUE(filter.includes(other));
}

TEST(LayerFilterTest, includes_virtualDisplayContentFiltering_false) {
    SET_FLAG_FOR_TEST(flags::virtual_display_content_filtering, false);

    LayerFilter filter;
    filter.layerStack = ui::LayerStack::fromValue(1);
    filter.filterUid = gui::Uid{1000};

    LayerFilter other;
    other.layerStack = ui::LayerStack::fromValue(1);
    other.filterUid = gui::Uid{1001};

    // Different UIDs, but flag is off, so should be included
    EXPECT_TRUE(filter.includes(other));
}

TEST(LayerFilterTest, equals_virtualDisplayContentFiltering_true) {
    SET_FLAG_FOR_TEST(flags::virtual_display_content_filtering, true);

    LayerFilter lhs;
    lhs.layerStack = ui::LayerStack::fromValue(1);
    lhs.filterUid = gui::Uid{1000};

    LayerFilter rhs;
    rhs.layerStack = ui::LayerStack::fromValue(1);
    rhs.filterUid = gui::Uid{1000};

    EXPECT_TRUE(lhs == rhs);

    rhs.filterUid = gui::Uid{1001};
    EXPECT_FALSE(lhs == rhs);
}

TEST(LayerFilterTest, equals_virtualDisplayContentFiltering_false) {
    SET_FLAG_FOR_TEST(flags::virtual_display_content_filtering, false);

    LayerFilter lhs;
    lhs.layerStack = ui::LayerStack::fromValue(1);
    lhs.filterUid = gui::Uid{1000};

    LayerFilter rhs;
    rhs.layerStack = ui::LayerStack::fromValue(1);
    rhs.filterUid = gui::Uid{1001};

    // Different UIDs, but flag is off, so should be equal
    EXPECT_TRUE(lhs == rhs);
}

} // namespace android
