/*
 * Copyright 2024 The Android Open Source Project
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

#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <gui/SurfaceComposerClient.h>
#include <renderengine/mock/FakeExternalTexture.h>

#include "FrontEnd/LayerHierarchy.h"
#include "FrontEnd/LayerLifecycleManager.h"
#include "FrontEnd/LayerSnapshotBuilder.h"
#include "LayerHierarchyTest.h"

namespace android::surfaceflinger::frontend {

class ContentOpaqueTest : public LayerSnapshotTestBase {
protected:
    ContentOpaqueTest() : LayerSnapshotTestBase(gui::ISurfaceComposerClient::eNoColorFill) {
        update();
    }

    void update() {
        if (mLifecycleManager.getGlobalChanges().test(RequestedLayerState::Changes::Hierarchy)) {
            mHierarchyBuilder.update(mLifecycleManager);
        }
        LayerSnapshotBuilder::Args args{.root = mHierarchyBuilder.getHierarchy(),
                                        .layerLifecycleManager = mLifecycleManager,
                                        .includeMetadata = false,
                                        .displays = mFrontEndDisplayInfos,
                                        .globalShadowSettings = globalShadowSettings,
                                        .supportsBlur = true,
                                        .supportedLayerGenericMetadata = {},
                                        .genericLayerMetadataKeyMap = {}};
        mSnapshotBuilder.update(args);
        mLifecycleManager.commitChanges();
    }

    LayerSnapshot* getSnapshot(uint32_t layerId) { return mSnapshotBuilder.getSnapshot(layerId); }

    LayerSnapshotBuilder mSnapshotBuilder;
};

TEST_F(ContentOpaqueTest, contentOpaquePropagatedToInputInfo) {
    // Initially layer 1 is not opaque (no buffer, no color)
    EXPECT_FALSE(getSnapshot(1)->contentOpaque.get());
    EXPECT_FALSE(getSnapshot(1)->inputInfo.get().opaque);

    // Set opaque flag
    setFlags(1, layer_state_t::eLayerOpaque, layer_state_t::eLayerOpaque);
    update();
    // Still not opaque because it has nothing to draw
    EXPECT_FALSE(getSnapshot(1)->contentOpaque.get());
    EXPECT_FALSE(getSnapshot(1)->inputInfo.get().opaque);

    // Set a buffer
    setBuffer(1,
              std::make_shared<renderengine::mock::FakeExternalTexture>(1U /*width*/, 1U /*height*/,
                                                                        1ULL /* bufferId */,
                                                                        HAL_PIXEL_FORMAT_RGBA_8888,
                                                                        0 /*usage*/));
    update();
    // Now it's opaque because of the flag and having something to draw
    EXPECT_TRUE(getSnapshot(1)->contentOpaque.get());
    EXPECT_TRUE(getSnapshot(1)->inputInfo.get().opaque);

    // Remove opaque flag
    setFlags(1, layer_state_t::eLayerOpaque, 0);
    update();
    // Now it's NOT opaque because RGBA_8888 has alpha
    EXPECT_FALSE(getSnapshot(1)->contentOpaque.get());
    EXPECT_FALSE(getSnapshot(1)->inputInfo.get().opaque);

    // Set an opaque buffer
    setBuffer(1,
              std::make_shared<renderengine::mock::FakeExternalTexture>(1U /*width*/, 1U /*height*/,
                                                                        2ULL /* bufferId */,
                                                                        HAL_PIXEL_FORMAT_RGB_565,
                                                                        0 /*usage*/));
    update();
    // Opaque because of the format
    EXPECT_TRUE(getSnapshot(1)->contentOpaque.get());
    EXPECT_TRUE(getSnapshot(1)->inputInfo.get().opaque);
}

TEST_F(ContentOpaqueTest, contentOpaquePropagatedToInputInfoWithRoundedCorners) {
    // Set a buffer with alpha
    setBuffer(1,
              std::make_shared<renderengine::mock::FakeExternalTexture>(1U /*width*/, 1U /*height*/,
                                                                        1ULL /* bufferId */,
                                                                        HAL_PIXEL_FORMAT_RGBA_8888,
                                                                        0 /*usage*/));
    update();
    EXPECT_FALSE(getSnapshot(1)->contentOpaque.get());
    EXPECT_FALSE(getSnapshot(1)->inputInfo.get().opaque);

    // Set client drawn rounded corners
    setClientDrawnCornerRadius(1, 10.0f, {0, 0, 100, 100});
    // Set the flag eWouldBeOpaqueIfNotForClientRoundedCorners
    setFlags(1, layer_state_t::eWouldBeOpaqueIfNotForClientRoundedCorners,
             layer_state_t::eWouldBeOpaqueIfNotForClientRoundedCorners);
    update();

    // snapshot.contentOpaque should still be false because it doesn't consider rounded corners
    EXPECT_FALSE(getSnapshot(1)->contentOpaque.get());
    // But inputInfo.opaque should be true now
    EXPECT_TRUE(getSnapshot(1)->inputInfo.get().opaque);
}

TEST_F(ContentOpaqueTest, opaqueOnlyWhenAlphaIsOne) {
    // Set an opaque buffer
    setBuffer(1,
              std::make_shared<renderengine::mock::FakeExternalTexture>(1U /*width*/, 1U /*height*/,
                                                                        2ULL /* bufferId */,
                                                                        HAL_PIXEL_FORMAT_RGB_565,
                                                                        0 /*usage*/));
    update();
    // Initially alpha is 1.0, so both are true
    EXPECT_TRUE(getSnapshot(1)->contentOpaque.get());
    EXPECT_TRUE(getSnapshot(1)->inputInfo.get().opaque);

    // Set alpha to 0.5
    setAlpha(1, 0.5f);
    update();
    // contentOpaque is still true (buffer is still opaque)
    EXPECT_TRUE(getSnapshot(1)->contentOpaque.get());
    // But inputInfo.opaque should be false because alpha is not 1.0
    EXPECT_FALSE(getSnapshot(1)->inputInfo.get().opaque);
}

} // namespace android::surfaceflinger::frontend
