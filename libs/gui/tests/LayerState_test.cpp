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

#include <gtest/gtest.h>
#include <gui/LayerState.h>
#include <gui/SurfaceComposerClient.h>
#include <gui/SurfaceControl.h>

#include <com_android_graphics_libgui_flags.h>

namespace android {

TEST(LayerStateTest, transparencyVerificationComparator) {
    sp<SurfaceControl> surface1 =
            sp<SurfaceControl>::make(nullptr, sp<BBinder>::make(), 1, "test1");
    sp<SurfaceControl> surface2 =
            sp<SurfaceControl>::make(nullptr, sp<BBinder>::make(), 2, "test2");

    layer_state_t state1;
    layer_state_t state2;

    state1.surfaceControlsToVerifyTransparency = {{surface1, true}};
    state2.surfaceControlsToVerifyTransparency = {{surface1, true}};

    // Verify identical states are equal
    EXPECT_TRUE(state1 == state2);

    // Verify difference in dispatchInput triggers inequality
    state2.surfaceControlsToVerifyTransparency = {{surface1, false}};
    EXPECT_FALSE(state1 == state2);

    // Verify difference in surfaceControl triggers inequality
    state2.surfaceControlsToVerifyTransparency = {{surface2, true}};
    EXPECT_FALSE(state1 == state2);

    // Verify empty vs non-empty triggers inequality
    state2.surfaceControlsToVerifyTransparency.clear();
    EXPECT_FALSE(state1 == state2);
}

TEST(LayerStateTest, transparencyVerificationDiff) {
    sp<SurfaceControl> surface = sp<SurfaceControl>::make(nullptr, sp<BBinder>::make(), 1, "test1");
    layer_state_t state1;
    layer_state_t state2;

    state2.updateSurfaceControlsToVerifyTransparency({{surface, true}});

    auto diff = state1.diff(state2);
    EXPECT_TRUE((diff & layer_state_t::eSurfaceControlsToVerifyTransparencyChanged).any());
}

TEST(LayerStateTest, inputChangesMaskIncludesTransparency) {
    EXPECT_TRUE((layer_state_t::INPUT_CHANGES &
                 layer_state_t::eSurfaceControlsToVerifyTransparencyChanged)
                        .any());
}

TEST(LayerStateTest, SanitizeCompositionFilterFlag) {
    layer_state_t state;

    // Test unprivileged caller
    state.what = layer_state_t::eCompositionFilterFlagChanged;
    state.compositionFilterFlag = 0x1;
    state.sanitize(0 /* permissions */);
    EXPECT_FALSE(state.what & layer_state_t::eCompositionFilterFlagChanged);

    // Test privileged caller
    state.what = layer_state_t::eCompositionFilterFlagChanged;
    state.compositionFilterFlag = 0x1;
    state.sanitize(layer_state_t::Permission::ACCESS_SURFACE_FLINGER);
    EXPECT_TRUE(state.what & layer_state_t::eCompositionFilterFlagChanged);
    EXPECT_EQ(0x1u, state.compositionFilterFlag);
}

TEST(LayerStateTest, SanitizeOoprFieldsWithoutPermission) {
    if (!com_android_graphics_libgui_flags_out_of_process_rendering()) {
        GTEST_SKIP() << "out_of_process_rendering flag is disabled";
    }

    layer_state_t state;
    state.what = layer_state_t::eRenderCommandBufferChanged |
            layer_state_t::eRenderCommandBufferFrameIdChanged |
            layer_state_t::eRenderResourceTokenChanged;
    state.renderCommandBufferFrameId = 42u;
    state.renderCommandBufferFrameIdQueueTime = 12345;
    state.renderResourceToken = sp<BBinder>::make();

    // Denied with 0 permissions
    state.sanitize(0 /* permissions */);
    EXPECT_FALSE(state.what & layer_state_t::eRenderCommandBufferChanged);
    EXPECT_FALSE(state.what & layer_state_t::eRenderCommandBufferFrameIdChanged);
    EXPECT_FALSE(state.what & layer_state_t::eRenderResourceTokenChanged);
    EXPECT_EQ(nullptr, state.renderCommandBufferProducer);
    EXPECT_EQ(nullptr, state.renderCommandBufferConsumer);
    EXPECT_EQ(0u, state.renderCommandBufferFrameId);
    EXPECT_EQ(0, state.renderCommandBufferFrameIdQueueTime);
    EXPECT_EQ(nullptr, state.renderResourceToken);
}

TEST(LayerStateTest, SanitizeOoprFieldsWithUnrelatedPermission) {
    if (!com_android_graphics_libgui_flags_out_of_process_rendering()) {
        GTEST_SKIP() << "out_of_process_rendering flag is disabled";
    }

    layer_state_t state;
    state.what = layer_state_t::eRenderCommandBufferChanged |
            layer_state_t::eRenderCommandBufferFrameIdChanged |
            layer_state_t::eRenderResourceTokenChanged;
    state.renderCommandBufferFrameId = 42u;
    state.renderCommandBufferFrameIdQueueTime = 12345;
    state.renderResourceToken = sp<BBinder>::make();

    // Denied even with other SurfaceFlinger permissions
    state.sanitize(layer_state_t::Permission::ACCESS_SURFACE_FLINGER |
                   layer_state_t::Permission::ROTATE_SURFACE_FLINGER |
                   layer_state_t::Permission::READ_FRAME_BUFFER);
    EXPECT_FALSE(state.what & layer_state_t::eRenderCommandBufferChanged);
    EXPECT_FALSE(state.what & layer_state_t::eRenderCommandBufferFrameIdChanged);
    EXPECT_FALSE(state.what & layer_state_t::eRenderResourceTokenChanged);
    EXPECT_EQ(nullptr, state.renderCommandBufferProducer);
    EXPECT_EQ(nullptr, state.renderCommandBufferConsumer);
    EXPECT_EQ(0u, state.renderCommandBufferFrameId);
    EXPECT_EQ(0, state.renderCommandBufferFrameIdQueueTime);
    EXPECT_EQ(nullptr, state.renderResourceToken);
}

TEST(LayerStateTest, SanitizeOoprFieldsWithPermission) {
    if (!com_android_graphics_libgui_flags_out_of_process_rendering()) {
        GTEST_SKIP() << "out_of_process_rendering flag is disabled";
    }

    layer_state_t state;
    sp<IBinder> token = sp<BBinder>::make();
    state.what = layer_state_t::eRenderCommandBufferChanged |
            layer_state_t::eRenderCommandBufferFrameIdChanged |
            layer_state_t::eRenderResourceTokenChanged;
    state.renderCommandBufferFrameId = 42u;
    state.renderCommandBufferFrameIdQueueTime = 12345;
    state.renderResourceToken = token;

    state.sanitize(layer_state_t::Permission::ACCESS_OUT_OF_PROCESS_RENDERING);
    EXPECT_TRUE(state.what & layer_state_t::eRenderCommandBufferChanged);
    EXPECT_TRUE(state.what & layer_state_t::eRenderCommandBufferFrameIdChanged);
    EXPECT_TRUE(state.what & layer_state_t::eRenderResourceTokenChanged);
    EXPECT_EQ(42u, state.renderCommandBufferFrameId);
    EXPECT_EQ(12345, state.renderCommandBufferFrameIdQueueTime);
    EXPECT_EQ(token, state.renderResourceToken);
}

} // namespace android
