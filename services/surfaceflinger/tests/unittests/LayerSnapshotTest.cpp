/*
 * Copyright 2022 The Android Open Source Project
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

#include <cmath>

#include <com_android_graphics_libgui_flags.h>
#include <common/test/FlagUtils.h>
#include <flag_macros.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <layerproto/LayerProtoHeader.h>
#include <perfetto/protozero/scattered_heap_buffer.h>
#include <renderengine/mock/FakeExternalTexture.h>

#include "FrontEnd/LayerHierarchy.h"
#include "FrontEnd/LayerLifecycleManager.h"
#include "FrontEnd/LayerSnapshotBuilder.h"
#include "Layer.h"
#include "LayerHierarchyTest.h"
#include "ui/GraphicTypes.h"

#define UPDATE_AND_VERIFY(BUILDER, ...)                                    \
    ({                                                                     \
        SCOPED_TRACE("");                                                  \
        updateAndVerify((BUILDER), /*displayChanges=*/false, __VA_ARGS__); \
    })

#define UPDATE_AND_VERIFY_WITH_DISPLAY_CHANGES(BUILDER, ...)              \
    ({                                                                    \
        SCOPED_TRACE("");                                                 \
        updateAndVerify((BUILDER), /*displayChanges=*/true, __VA_ARGS__); \
    })

namespace android::surfaceflinger::frontend {

using ftl::Flags;
using namespace ftl::flag_operators;
using namespace com::android::graphics::surfaceflinger;

// To run test:
/**
 mp :libsurfaceflinger_unittest && adb sync; adb shell \
    /data/nativetest/libsurfaceflinger_unittest/libsurfaceflinger_unittest \
    --gtest_filter="LayerSnapshotTest.*" --gtest_brief=1
*/

class LayerSnapshotTest : public LayerSnapshotTestBase {
protected:
    const Layer::FrameRate FRAME_RATE_VOTE1 =
            Layer::FrameRate(67_Hz, scheduler::FrameRateCompatibility::Default);
    const Layer::FrameRate FRAME_RATE_VOTE2 =
            Layer::FrameRate(14_Hz, scheduler::FrameRateCompatibility::Default);
    const Layer::FrameRate FRAME_RATE_VOTE3 =
            Layer::FrameRate(99_Hz, scheduler::FrameRateCompatibility::Default);
    const Layer::FrameRate FRAME_RATE_TREE =
            Layer::FrameRate(Fps(), scheduler::FrameRateCompatibility::NoVote);
    const Layer::FrameRate FRAME_RATE_NO_VOTE =
            Layer::FrameRate(Fps(), scheduler::FrameRateCompatibility::Default);

    LayerSnapshotTest() : LayerSnapshotTestBase() {
        UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    }

    void update(LayerSnapshotBuilder& actualBuilder, LayerSnapshotBuilder::Args& args) {
        if (mLifecycleManager.getGlobalChanges().test(RequestedLayerState::Changes::Hierarchy)) {
            mHierarchyBuilder.update(mLifecycleManager);
        }
        args.root = mHierarchyBuilder.getHierarchy();
        args.isProtoVmTracingActive = mIsProtoVmTracingActive;
        if (mIsProtoVmTracingActive) {
            args.offscreenRoot = mHierarchyBuilder.getOffscreenHierarchy();
        }
        actualBuilder.update(args);
    }

    void update(LayerSnapshotBuilder& actualBuilder) {
        LayerSnapshotBuilder::Args args{.root = mHierarchyBuilder.getHierarchy(),
                                        .layerLifecycleManager = mLifecycleManager,
                                        .includeMetadata = false,
                                        .displays = mFrontEndDisplayInfos,
                                        .globalShadowSettings = globalShadowSettings,
                                        .supportedLayerGenericMetadata = {},
                                        .genericLayerMetadataKeyMap = {}};
        update(actualBuilder, args);
    }

    void updateAndVerify(LayerSnapshotBuilder& actualBuilder, bool hasDisplayChanges,
                         const std::vector<uint32_t> expectedVisibleLayerIdsInZOrder) {
        LayerSnapshotBuilder::Args args{.root = mHierarchyBuilder.getHierarchy(),
                                        .layerLifecycleManager = mLifecycleManager,
                                        .includeMetadata = false,
                                        .displays = mFrontEndDisplayInfos,
                                        .displayChanges = hasDisplayChanges,
                                        .globalShadowSettings = globalShadowSettings,
                                        .supportedLayerGenericMetadata = {},
                                        .genericLayerMetadataKeyMap = {}};
        update(actualBuilder, args);

        // rebuild layer snapshots from scratch and verify that it matches the updated state.
        LayerSnapshotBuilder expectedBuilder(args);
        mLifecycleManager.commitChanges();
        ASSERT_TRUE(expectedBuilder.getSnapshots().size() > 0);
        ASSERT_TRUE(actualBuilder.getSnapshots().size() > 0);

        std::vector<uint32_t> actualVisibleLayerIdsInZOrder;
        actualBuilder.forEachVisibleSnapshot(
                [&actualVisibleLayerIdsInZOrder](const LayerSnapshot& snapshot) {
                    actualVisibleLayerIdsInZOrder.push_back(snapshot.path.id);
                });
        EXPECT_EQ(expectedVisibleLayerIdsInZOrder, actualVisibleLayerIdsInZOrder);
    }

    void setFocusGroup(uint32_t id, int32_t focusGroup) {
        std::vector<QueuedTransactionState> transactions;
        transactions.emplace_back();
        transactions.back().states.push_back({});
        transactions.back().states.front().state.what = layer_state_t::eFocusGroupChanged;
        transactions.back().states.front().layerId = id;
        transactions.back().states.front().state.focusGroup = focusGroup;
        mLifecycleManager.applyTransactions(transactions);
    }

    LayerSnapshot* getSnapshot(uint32_t layerId) { return mSnapshotBuilder.getSnapshot(layerId); }
    LayerSnapshot* getSnapshot(const LayerHierarchy::TraversalPath path) {
        return mSnapshotBuilder.getSnapshot(path);
    }
    LayerSnapshotBuilder mSnapshotBuilder;
    static const std::vector<uint32_t> STARTING_ZORDER;
};
const std::vector<uint32_t> LayerSnapshotTest::STARTING_ZORDER = {1,   11,   111, 12, 121,
                                                                  122, 1221, 13,  2};

TEST_F(LayerSnapshotTest, buildSnapshot) {
    LayerSnapshotBuilder::Args args{.root = mHierarchyBuilder.getHierarchy(),
                                    .layerLifecycleManager = mLifecycleManager,
                                    .includeMetadata = false,
                                    .displays = mFrontEndDisplayInfos,
                                    .globalShadowSettings = globalShadowSettings,
                                    .supportedLayerGenericMetadata = {},
                                    .genericLayerMetadataKeyMap = {}};
    LayerSnapshotBuilder builder(args);
}

TEST_F(LayerSnapshotTest, updateSnapshot) {
    LayerSnapshotBuilder::Args args{.root = mHierarchyBuilder.getHierarchy(),
                                    .layerLifecycleManager = mLifecycleManager,
                                    .includeMetadata = false,
                                    .displays = mFrontEndDisplayInfos,
                                    .globalShadowSettings = globalShadowSettings,
                                    .supportedLayerGenericMetadata = {},
                                    .genericLayerMetadataKeyMap = {}

    };

    LayerSnapshotBuilder builder;
    builder.update(args);
}

TEST_F(LayerSnapshotTest, opaqueRegionWithRoundedCorners) {
    SET_FLAG_FOR_TEST(com::android::graphics::surfaceflinger::flags::
                              rounded_corner_opaque_optimization,
                      true);
    // 1 is a root layer. Make it opaque with rounded corners.
    setOpaque(1, true);
    setAlpha(1, 1.0f);
    setRoundedCorners(1, 2.0f);
    setCrop(1, Rect(0, 0, 10, 10));
    setBuffer(1, 10, 10);

    LayerSnapshotBuilder builder;
    update(builder);

    const auto* snapshot = builder.getSnapshot(1);
    ASSERT_NE(nullptr, snapshot);

    // Opaque region should be the \"opaque cross\":
    // Horizontal bar: [0, 2, 10, 8]
    // Vertical bar: [2, 0, 8, 10]
    Region expectedOpaqueRegion;
    expectedOpaqueRegion.set(Rect(0, 2, 10, 8));
    expectedOpaqueRegion.orSelf(Rect(2, 0, 8, 10));

    EXPECT_TRUE(expectedOpaqueRegion.hasSameRects(snapshot->getOpaqueRegion()));
}

// update using parent snapshot data
TEST_F(LayerSnapshotTest, croppedByParent) {
    /// MAKE ALL LAYERS VISIBLE BY DEFAULT
    DisplayInfo info;
    info.info.logicalHeight = 100;
    info.info.logicalWidth = 200;
    mFrontEndDisplayInfos.emplace_or_replace(ui::LayerStack::fromValue(1), info);
    FloatRect layerCrop(0, 0, 10, 20);
    setCrop(11, layerCrop);
    EXPECT_TRUE(mLifecycleManager.getGlobalChanges().test(RequestedLayerState::Changes::Geometry));
    UPDATE_AND_VERIFY_WITH_DISPLAY_CHANGES(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot(11)->geomCrop, layerCrop);
    EXPECT_EQ(getSnapshot(111)->geomLayerBounds, layerCrop);
    float maxHeight = static_cast<float>(info.info.logicalHeight * 10);
    float maxWidth = static_cast<float>(info.info.logicalWidth * 10);

    FloatRect maxDisplaySize(-maxWidth, -maxHeight, maxWidth, maxHeight);
    EXPECT_EQ(getSnapshot(1)->geomLayerBounds, maxDisplaySize);
}

// visibility tests
TEST_F(LayerSnapshotTest, newLayerHiddenByPolicy) {
    createLayer(112, 11);
    hideLayer(112);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    showLayer(112);
    UPDATE_AND_VERIFY(mSnapshotBuilder, {1, 11, 111, 112, 12, 121, 122, 1221, 13, 2});
}

TEST_F(LayerSnapshotTest, hiddenByParent) {
    hideLayer(11);
    UPDATE_AND_VERIFY(mSnapshotBuilder, {1, 12, 121, 122, 1221, 13, 2});
}

TEST_F(LayerSnapshotTest, reparentShowsChild) {
    hideLayer(11);
    UPDATE_AND_VERIFY(mSnapshotBuilder, {1, 12, 121, 122, 1221, 13, 2});

    showLayer(11);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
}

TEST_F(LayerSnapshotTest, reparentHidesChild) {
    hideLayer(11);
    UPDATE_AND_VERIFY(mSnapshotBuilder, {1, 12, 121, 122, 1221, 13, 2});

    reparentLayer(121, 11);
    UPDATE_AND_VERIFY(mSnapshotBuilder, {1, 12, 122, 1221, 13, 2});
}

TEST_F(LayerSnapshotTest, unHidingUpdatesSnapshot) {
    hideLayer(11);
    Rect crop(1, 2, 3, 4);
    setCrop(111, crop);
    UPDATE_AND_VERIFY(mSnapshotBuilder, {1, 12, 121, 122, 1221, 13, 2});

    showLayer(11);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot(111)->geomLayerBounds, crop.toFloatRect());
}

TEST_F(LayerSnapshotTest, childBehindParentCanBeHiddenByParent) {
    setZ(111, -1);
    UPDATE_AND_VERIFY(mSnapshotBuilder, {1, 111, 11, 12, 121, 122, 1221, 13, 2});

    hideLayer(11);
    UPDATE_AND_VERIFY(mSnapshotBuilder, {1, 12, 121, 122, 1221, 13, 2});
}

TEST_F(LayerSnapshotTest, offscreenLayerSnapshotIsInvisible) {
    EXPECT_EQ(getSnapshot(111)->isVisible, true);

    reparentLayer(11, UNASSIGNED_LAYER_ID);
    destroyLayerHandle(11);
    UPDATE_AND_VERIFY(mSnapshotBuilder, {1, 12, 121, 122, 1221, 13, 2});

    EXPECT_EQ(getSnapshot(111)->isVisible, false);
    EXPECT_TRUE(getSnapshot(111)->changes.test(RequestedLayerState::Changes::Visibility));
}

// relative tests
TEST_F(LayerSnapshotTest, RelativeParentCanHideChild) {
    reparentRelativeLayer(13, 11);
    UPDATE_AND_VERIFY(mSnapshotBuilder, {1, 11, 13, 111, 12, 121, 122, 1221, 2});

    hideLayer(11);
    UPDATE_AND_VERIFY(mSnapshotBuilder, {1, 12, 121, 122, 1221, 2});
}

TEST_F(LayerSnapshotTest, ReparentingToHiddenRelativeParentHidesChild) {
    hideLayer(11);
    UPDATE_AND_VERIFY(mSnapshotBuilder, {1, 12, 121, 122, 1221, 13, 2});
    reparentRelativeLayer(13, 11);
    UPDATE_AND_VERIFY(mSnapshotBuilder, {1, 12, 121, 122, 1221, 2});
}

TEST_F(LayerSnapshotTest, AlphaInheritedByChildren) {
    setAlpha(1, 0.5);
    setAlpha(122, 0.5);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot(1)->alpha, 0.5f);
    EXPECT_EQ(getSnapshot(12)->alpha, 0.5f);
    EXPECT_EQ(getSnapshot(1221)->alpha, 0.25f);
}

TEST_F(LayerSnapshotTest, AlphaInheritedByChildWhenParentIsHiddenByInvalidTransform) {
    setMatrix(1, 0, 0, 0, 0);
    update(mSnapshotBuilder);
    mLifecycleManager.commitChanges();

    setAlpha(1, 0.5);
    update(mSnapshotBuilder);
    mLifecycleManager.commitChanges();

    setMatrix(1, 1, 0, 0, 1);
    update(mSnapshotBuilder);
    mLifecycleManager.commitChanges();

    EXPECT_EQ(getSnapshot(1)->alpha, 0.5f);
    EXPECT_EQ(getSnapshot(11)->alpha, 0.5f);
}

TEST_F(LayerSnapshotTest, AlphaInheritedByChildWhenParentIsHidden) {
    hideLayer(1);
    update(mSnapshotBuilder);
    mLifecycleManager.commitChanges();

    setAlpha(1, 0.5);
    update(mSnapshotBuilder);
    mLifecycleManager.commitChanges();

    showLayer(1);
    update(mSnapshotBuilder);
    mLifecycleManager.commitChanges();

    EXPECT_EQ(getSnapshot(1)->alpha, 0.5f);
    EXPECT_EQ(getSnapshot(11)->alpha, 0.5f);
}

// Change states
TEST_F(LayerSnapshotTest, UpdateClearsPreviousChangeStates) {
    setCrop(1, Rect(1, 2, 3, 4));
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_TRUE(getSnapshot(1)->changes.test(RequestedLayerState::Changes::Geometry));
    EXPECT_TRUE(getSnapshot(11)->changes.test(RequestedLayerState::Changes::Geometry));
    setCrop(2, Rect(1, 2, 3, 4));
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_TRUE(getSnapshot(2)->changes.test(RequestedLayerState::Changes::Geometry));
    EXPECT_FALSE(getSnapshot(1)->changes.test(RequestedLayerState::Changes::Geometry));
    EXPECT_FALSE(getSnapshot(11)->changes.test(RequestedLayerState::Changes::Geometry));
}

TEST_F(LayerSnapshotTest, FastPathClearsPreviousChangeStates) {
    setColor(11, {1._hf, 0._hf, 0._hf});
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot(11)->changes,
              RequestedLayerState::Changes::Content);
    EXPECT_EQ(getSnapshot(11)->clientChanges, layer_state_t::eColorChanged);
    EXPECT_EQ(getSnapshot(1)->changes.get(), 0u);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot(11)->changes.get(), 0u);
}

TEST_F(LayerSnapshotTest, FastPathSetsChangeFlagToContent) {
    setColor(1, {1._hf, 0._hf, 0._hf});
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot(1)->changes,
              RequestedLayerState::Changes::Content);
    EXPECT_EQ(getSnapshot(1)->clientChanges, layer_state_t::eColorChanged);
}

TEST_F(LayerSnapshotTest, ChildrenInheritGameMode) {
    setGameMode(1, gui::GameMode::Performance);
    EXPECT_EQ(mLifecycleManager.getGlobalChanges(),
              RequestedLayerState::Changes::GameMode | RequestedLayerState::Changes::Metadata);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot(1)->clientChanges, layer_state_t::eMetadataChanged);
    EXPECT_EQ(getSnapshot(1)->gameMode, gui::GameMode::Performance);
    EXPECT_EQ(getSnapshot(11)->gameMode, gui::GameMode::Performance);
}

TEST_F(LayerSnapshotTest, ChildrenCanOverrideGameMode) {
    setGameMode(1, gui::GameMode::Performance);
    setGameMode(11, gui::GameMode::Battery);
    EXPECT_EQ(mLifecycleManager.getGlobalChanges(),
              RequestedLayerState::Changes::GameMode | RequestedLayerState::Changes::Metadata);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot(1)->clientChanges, layer_state_t::eMetadataChanged);
    EXPECT_EQ(getSnapshot(1)->gameMode, gui::GameMode::Performance);
    EXPECT_EQ(getSnapshot(11)->gameMode, gui::GameMode::Battery);
}

TEST_F(LayerSnapshotTest, ReparentingUpdatesGameMode) {
    setGameMode(1, gui::GameMode::Performance);
    EXPECT_EQ(mLifecycleManager.getGlobalChanges(),
              RequestedLayerState::Changes::GameMode | RequestedLayerState::Changes::Metadata);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot(1)->clientChanges, layer_state_t::eMetadataChanged);
    EXPECT_EQ(getSnapshot(1)->gameMode, gui::GameMode::Performance);
    EXPECT_EQ(getSnapshot(2)->gameMode, gui::GameMode::Unsupported);

    reparentLayer(2, 1);
    setZ(2, 2);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot(2)->gameMode, gui::GameMode::Performance);
}

TEST_F(LayerSnapshotTest, UpdateMetadata) {
    std::vector<QueuedTransactionState> transactions;
    transactions.emplace_back();
    transactions.back().states.push_back({});
    transactions.back().states.front().state.what = layer_state_t::eMetadataChanged;
    // This test focuses on metadata used by ARC++ to ensure LayerMetadata is updated correctly,
    // and not using stale data.
    transactions.back().states.front().state.metadata = LayerMetadata();
    transactions.back().states.front().state.metadata.setInt32(METADATA_OWNER_UID, 123);
    transactions.back().states.front().state.metadata.setInt32(METADATA_WINDOW_TYPE, 234);
    transactions.back().states.front().state.metadata.setInt32(METADATA_TASK_ID, 345);
    transactions.back().states.front().state.metadata.setInt32(METADATA_MOUSE_CURSOR, 456);
    transactions.back().states.front().state.metadata.setInt32(METADATA_ACCESSIBILITY_ID, 567);
    transactions.back().states.front().state.metadata.setInt32(METADATA_OWNER_PID, 678);
    transactions.back().states.front().state.metadata.setInt32(METADATA_CALLING_UID, 789);

    transactions.back().states.front().layerId = 1;
    transactions.back().states.front().state.layerId = static_cast<int32_t>(1);

    mLifecycleManager.applyTransactions(transactions);
    EXPECT_EQ(mLifecycleManager.getGlobalChanges(), RequestedLayerState::Changes::Metadata);

    // Setting includeMetadata=true to ensure metadata update is applied to LayerSnapshot
    LayerSnapshotBuilder::Args args{.root = mHierarchyBuilder.getHierarchy(),
                                    .layerLifecycleManager = mLifecycleManager,
                                    .includeMetadata = true,
                                    .displays = mFrontEndDisplayInfos,
                                    .globalShadowSettings = globalShadowSettings,
                                    .supportedLayerGenericMetadata = {},
                                    .genericLayerMetadataKeyMap = {}};
    update(mSnapshotBuilder, args);

    EXPECT_EQ(getSnapshot(1)->clientChanges, layer_state_t::eMetadataChanged);
    EXPECT_EQ(getSnapshot(1)->layerMetadata.getInt32(METADATA_OWNER_UID, -1), 123);
    EXPECT_EQ(getSnapshot(1)->layerMetadata.getInt32(METADATA_WINDOW_TYPE, -1), 234);
    EXPECT_EQ(getSnapshot(1)->layerMetadata.getInt32(METADATA_TASK_ID, -1), 345);
    EXPECT_EQ(getSnapshot(1)->layerMetadata.getInt32(METADATA_MOUSE_CURSOR, -1), 456);
    EXPECT_EQ(getSnapshot(1)->layerMetadata.getInt32(METADATA_ACCESSIBILITY_ID, -1), 567);
    EXPECT_EQ(getSnapshot(1)->layerMetadata.getInt32(METADATA_OWNER_PID, -1), 678);
    EXPECT_EQ(getSnapshot(1)->layerMetadata.getInt32(METADATA_CALLING_UID, -1), 789);
}

TEST_F(LayerSnapshotTest, UpdateMetadataOfHiddenLayers) {
    hideLayer(1);

    std::vector<QueuedTransactionState> transactions;
    transactions.emplace_back();
    transactions.back().states.push_back({});
    transactions.back().states.front().state.what = layer_state_t::eMetadataChanged;
    // This test focuses on metadata used by ARC++ to ensure LayerMetadata is updated correctly,
    // and not using stale data.
    transactions.back().states.front().state.metadata = LayerMetadata();
    transactions.back().states.front().state.metadata.setInt32(METADATA_OWNER_UID, 123);
    transactions.back().states.front().state.metadata.setInt32(METADATA_WINDOW_TYPE, 234);
    transactions.back().states.front().state.metadata.setInt32(METADATA_TASK_ID, 345);
    transactions.back().states.front().state.metadata.setInt32(METADATA_MOUSE_CURSOR, 456);
    transactions.back().states.front().state.metadata.setInt32(METADATA_ACCESSIBILITY_ID, 567);
    transactions.back().states.front().state.metadata.setInt32(METADATA_OWNER_PID, 678);
    transactions.back().states.front().state.metadata.setInt32(METADATA_CALLING_UID, 789);

    transactions.back().states.front().layerId = 1;
    transactions.back().states.front().state.layerId = static_cast<int32_t>(1);

    mLifecycleManager.applyTransactions(transactions);
    EXPECT_EQ(mLifecycleManager.getGlobalChanges(),
              RequestedLayerState::Changes::Metadata | RequestedLayerState::Changes::Visibility |
                      RequestedLayerState::Changes::VisibleRegion |
                      RequestedLayerState::Changes::AffectsChildren);

    // Setting includeMetadata=true to ensure metadata update is applied to LayerSnapshot
    LayerSnapshotBuilder::Args args{.root = mHierarchyBuilder.getHierarchy(),
                                    .layerLifecycleManager = mLifecycleManager,
                                    .includeMetadata = true,
                                    .displays = mFrontEndDisplayInfos,
                                    .globalShadowSettings = globalShadowSettings,
                                    .supportedLayerGenericMetadata = {},
                                    .genericLayerMetadataKeyMap = {}};
    update(mSnapshotBuilder, args);

    EXPECT_EQ(getSnapshot(1)->clientChanges,
              layer_state_t::eMetadataChanged | layer_state_t::eFlagsChanged);
    EXPECT_EQ(getSnapshot(1)->layerMetadata.getInt32(METADATA_OWNER_UID, -1), 123);
    EXPECT_EQ(getSnapshot(1)->layerMetadata.getInt32(METADATA_WINDOW_TYPE, -1), 234);
    EXPECT_EQ(getSnapshot(1)->layerMetadata.getInt32(METADATA_TASK_ID, -1), 345);
    EXPECT_EQ(getSnapshot(1)->layerMetadata.getInt32(METADATA_MOUSE_CURSOR, -1), 456);
    EXPECT_EQ(getSnapshot(1)->layerMetadata.getInt32(METADATA_ACCESSIBILITY_ID, -1), 567);
    EXPECT_EQ(getSnapshot(1)->layerMetadata.getInt32(METADATA_OWNER_PID, -1), 678);
    EXPECT_EQ(getSnapshot(1)->layerMetadata.getInt32(METADATA_CALLING_UID, -1), 789);
}

TEST_F(LayerSnapshotTest, NoLayerVoteForParentWithChildVotes) {
    // ROOT
    // ├── 1
    // │   ├── 11 (frame rate set)
    // │   │   └── 111
    // │   ├── 12
    // │   │   ├── 121
    // │   │   └── 122
    // │   │       └── 1221
    // │   └── 13
    // └── 2

    setFrameRate(11, 90.0, ANATIVEWINDOW_FRAME_RATE_EXACT, ANATIVEWINDOW_CHANGE_FRAME_RATE_ALWAYS);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    EXPECT_EQ(getSnapshot(11)->frameRate.vote.rate.getIntValue(), 90);
    EXPECT_EQ(getSnapshot(11)->frameRate.vote.type, scheduler::FrameRateCompatibility::Exact);
    EXPECT_EQ(getSnapshot(111)->frameRate.vote.rate.getIntValue(), 90);
    EXPECT_EQ(getSnapshot(111)->frameRate.vote.type, scheduler::FrameRateCompatibility::Exact);
    EXPECT_EQ(getSnapshot(1)->frameRate.vote.rate.getIntValue(), 0);
    EXPECT_EQ(getSnapshot(1)->frameRate.vote.type, scheduler::FrameRateCompatibility::NoVote);
}

TEST_F(LayerSnapshotTest, NoLayerVoteForParentWithChildVotesDoesNotAffectSiblings) {
    // ROOT
    // ├── 1 (verify layer has no vote)
    // │   ├── 11 (frame rate set)
    // │   │   └── 111
    // │   ├── 12 (frame rate set)
    // │   │   ├── 121
    // │   │   └── 122
    // │   │       └── 1221
    // │   └── 13 (verify layer has default vote)
    // └── 2

    setFrameRate(11, 90.0, ANATIVEWINDOW_FRAME_RATE_EXACT, ANATIVEWINDOW_CHANGE_FRAME_RATE_ALWAYS);
    setFrameRate(12, 45.0, ANATIVEWINDOW_FRAME_RATE_EXACT, ANATIVEWINDOW_CHANGE_FRAME_RATE_ALWAYS);

    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    EXPECT_EQ(getSnapshot(11)->frameRate.vote.rate.getIntValue(), 90);
    EXPECT_EQ(getSnapshot(11)->frameRate.vote.type, scheduler::FrameRateCompatibility::Exact);
    EXPECT_EQ(getSnapshot(111)->frameRate.vote.rate.getIntValue(), 90);
    EXPECT_EQ(getSnapshot(111)->frameRate.vote.type, scheduler::FrameRateCompatibility::Exact);
    EXPECT_EQ(getSnapshot(12)->frameRate.vote.rate.getIntValue(), 45);
    EXPECT_EQ(getSnapshot(12)->frameRate.vote.type, scheduler::FrameRateCompatibility::Exact);
    EXPECT_EQ(getSnapshot(121)->frameRate.vote.rate.getIntValue(), 45);
    EXPECT_EQ(getSnapshot(121)->frameRate.vote.type, scheduler::FrameRateCompatibility::Exact);
    EXPECT_EQ(getSnapshot(1221)->frameRate.vote.rate.getIntValue(), 45);
    EXPECT_EQ(getSnapshot(1221)->frameRate.vote.type, scheduler::FrameRateCompatibility::Exact);

    EXPECT_EQ(getSnapshot(1)->frameRate.vote.rate.getIntValue(), 0);
    EXPECT_EQ(getSnapshot(1)->frameRate.vote.type, scheduler::FrameRateCompatibility::NoVote);
    EXPECT_EQ(getSnapshot(13)->frameRate.vote.rate.getIntValue(), 0);
    EXPECT_EQ(getSnapshot(13)->frameRate.vote.type, scheduler::FrameRateCompatibility::Default);
    EXPECT_EQ(getSnapshot(2)->frameRate.vote.rate.getIntValue(), 0);
    EXPECT_EQ(getSnapshot(2)->frameRate.vote.type, scheduler::FrameRateCompatibility::Default);
}

TEST_F(LayerSnapshotTest, CanCropTouchableRegion) {
    // ROOT
    // ├── 1
    // │   ├── 11
    // │   │   └── 111 (touchregion set to touch but cropped by layer 13)
    // │   ├── 12
    // │   │   ├── 121
    // │   │   └── 122
    // │   │       └── 1221
    // │   └── 13 (crop set to touchCrop)
    // └── 2

    Rect touchCrop{300, 300, 400, 500};
    setCrop(13, touchCrop);
    Region touch{Rect{0, 0, 1000, 1000}};
    setTouchableRegionCrop(111, touch, /*touchCropId=*/13, /*replaceTouchableRegionWithCrop=*/true);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 111})->inputInfo.get().touchableRegion.bounds(), touchCrop);

    Rect modifiedTouchCrop{100, 300, 400, 700};
    setCrop(13, modifiedTouchCrop);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 111})->inputInfo.get().touchableRegion.bounds(),
              modifiedTouchCrop);
}

TEST_F(LayerSnapshotTest, CanCropTouchableRegionWithDisplayTransform) {
    DisplayInfo displayInfo;
    displayInfo.transform = ui::Transform(ui::Transform::RotationFlags::ROT_90, 1000, 1000);
    mFrontEndDisplayInfos.emplace_or_replace(ui::LayerStack::fromValue(1), displayInfo);

    Rect touchCrop{300, 300, 400, 500};
    createRootLayer(3);
    setCrop(3, touchCrop);
    setLayerStack(3, 1);
    Region touch{Rect{0, 0, 1000, 1000}};
    setTouchableRegionCrop(3, touch, /*touchCropId=*/3, /*replaceTouchableRegionWithCrop=*/false);

    UPDATE_AND_VERIFY(mSnapshotBuilder, {1, 11, 111, 12, 121, 122, 1221, 13, 2, 3});
    Rect rotatedCrop = {500, 300, 700, 400};
    EXPECT_EQ(getSnapshot({.id = 3})->inputInfo.get().touchableRegion.bounds(), rotatedCrop);
}

TEST_F(LayerSnapshotTest, blurUpdatesWhenAlphaChanges) {
    int blurRadius = 42;
    setBackgroundBlurRadius(1221, static_cast<uint32_t>(blurRadius));

    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1221})->backgroundBlurRadius.get(), blurRadius);

    blurRadius = 21;
    setBackgroundBlurRadius(1221, static_cast<uint32_t>(blurRadius));
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1221})->backgroundBlurRadius.get(), blurRadius);

    static constexpr float alpha = 0.5;
    setAlpha(12, alpha);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1221})->backgroundBlurRadius.get(),
              static_cast<int>(static_cast<float>(blurRadius) * alpha));
}

TEST_F(LayerSnapshotTest, blurThrottlingTargetFpsUpdatesToSnapshot) {
    setBlurThrottlingTargetFps(1221, 30);

    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1221})->blurThrottlingTargetFps, 30);

    setBlurThrottlingTargetFps(1221, 0);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1221})->blurThrottlingTargetFps, 0);
}

// Display Mirroring Tests
// tree with 3 levels of children
// ROOT (DISPLAY 0)
// ├── 1
// │   ├── 11
// │   │   └── 111
// │   ├── 12 (has skip screenshot flag)
// │   │   ├── 121
// │   │   └── 122
// │   │       └── 1221
// │   └── 13
// └── 2
// ROOT (DISPLAY 1)
// └── 3 (mirrors display 0)
TEST_F(LayerSnapshotTest, displayMirrorRespectsLayerSkipScreenshotFlag) {
    setFlags(12, layer_state_t::eLayerSkipScreenshot, layer_state_t::eLayerSkipScreenshot);
    createDisplayMirrorLayer(3, ui::LayerStack::fromValue(0));
    setLayerStack(3, 1);

    std::vector<uint32_t> expected = {1, 11, 111, 12, 121, 122, 1221, 13, 2, 3, 1, 11, 111, 13, 2};
    UPDATE_AND_VERIFY(mSnapshotBuilder, expected);
}

TEST_F(LayerSnapshotTest, layerMirrorRespectsLayerSkipScreenshotFlag) {
    setFlags(12, layer_state_t::eLayerSkipScreenshot, layer_state_t::eLayerSkipScreenshot);
    createLayerMirrorLayer(3, 1);
    setLayerStack(3, 1);

    std::vector<uint32_t> expected = {1, 11, 111, 12, 121, 122, 1221, 13, 2, 3, 1, 11, 111, 13};
    UPDATE_AND_VERIFY(mSnapshotBuilder, expected);
}

// ROOT (DISPLAY 0)
// ├── 1
// │   ├── 11
// │   │   └── 111
// │   └── 13
// └── 2
// ROOT (DISPLAY 3)
// └── 3 (mirrors display 0)
TEST_F(LayerSnapshotTest, mirrorLayerGetsCorrectLayerStack) {
    reparentLayer(12, UNASSIGNED_LAYER_ID);
    createDisplayMirrorLayer(3, ui::LayerStack::fromValue(0));
    setLayerStack(3, 3);
    createDisplayMirrorLayer(4, ui::LayerStack::fromValue(0));
    setLayerStack(4, 4);

    std::vector<uint32_t> expected = {1,  11, 111, 13, 2,  3,   1,  11, 111,
                                      13, 2,  4,   1,  11, 111, 13, 2};
    UPDATE_AND_VERIFY(mSnapshotBuilder, expected);
    EXPECT_EQ(getSnapshot({.id = 111, .mirrorRootIds = 3u})->outputFilter.get().layerStack.id, 3u);
    EXPECT_EQ(getSnapshot({.id = 111, .mirrorRootIds = 4u})->outputFilter.get().layerStack.id, 4u);
}

// ROOT (DISPLAY 0)
// ├── 1 (crop 50x50)
// │   ├── 11
// │   │   └── 111
// │   └── 13
// └── 2
// ROOT (DISPLAY 3)
// └── 3 (mirrors display 0) (crop 100x100)
TEST_F(LayerSnapshotTest, mirrorLayerTouchIsCroppedByMirrorRoot) {
    reparentLayer(12, UNASSIGNED_LAYER_ID);
    createDisplayMirrorLayer(3, ui::LayerStack::fromValue(0));
    setLayerStack(3, 3);
    setCrop(1, Rect{50, 50});
    setCrop(3, Rect{100, 100});
    setCrop(111, Rect{200, 200});
    Region touch{Rect{0, 0, 1000, 1000}};
    setTouchableRegion(111, touch);
    std::vector<uint32_t> expected = {1, 11, 111, 13, 2, 3, 1, 11, 111, 13, 2};
    UPDATE_AND_VERIFY(mSnapshotBuilder, expected);
    EXPECT_TRUE(getSnapshot({.id = 111})->inputInfo.get().touchableRegion.hasSameRects(touch));
    Region touchCroppedByMirrorRoot{Rect{0, 0, 50, 50}};
    EXPECT_TRUE(getSnapshot({.id = 111, .mirrorRootIds = 3u})
                        ->inputInfo.get()
                        .touchableRegion.hasSameRects(touchCroppedByMirrorRoot));
}

TEST_F(LayerSnapshotTest, canRemoveDisplayMirror) {
    setFlags(12, layer_state_t::eLayerSkipScreenshot, layer_state_t::eLayerSkipScreenshot);
    createDisplayMirrorLayer(3, ui::LayerStack::fromValue(0));
    setLayerStack(3, 1);
    std::vector<uint32_t> expected = {1, 11, 111, 12, 121, 122, 1221, 13, 2, 3, 1, 11, 111, 13, 2};
    UPDATE_AND_VERIFY(mSnapshotBuilder, expected);
    destroyLayerHandle(3);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
}

TEST_F(LayerSnapshotTest, cleanUpUnreachableSnapshotsAfterMirroring) {
    size_t startingNumSnapshots = mSnapshotBuilder.getSnapshots().size();
    createDisplayMirrorLayer(3, ui::LayerStack::fromValue(0));
    setLayerStack(3, 1);
    std::vector<uint32_t> expected = {1, 11, 111, 12, 121, 122, 1221, 13, 2, 3,
                                      1, 11, 111, 12, 121, 122, 1221, 13, 2};
    UPDATE_AND_VERIFY(mSnapshotBuilder, expected);
    destroyLayerHandle(3);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    EXPECT_EQ(startingNumSnapshots, mSnapshotBuilder.getSnapshots().size());
}

TEST_F(LayerSnapshotTest, canMirrorDisplayWithMirrors) {
    reparentLayer(12, UNASSIGNED_LAYER_ID);
    mirrorLayer(/*layer*/ 14, /*parent*/ 1, /*layerToMirror*/ 11);
    std::vector<uint32_t> expected = {1, 11, 111, 13, 14, 11, 111, 2};
    UPDATE_AND_VERIFY(mSnapshotBuilder, expected);

    createDisplayMirrorLayer(3, ui::LayerStack::fromValue(0));
    setLayerStack(3, 3);
    expected = {1, 11, 111, 13, 14, 11, 111, 2, 3, 1, 11, 111, 13, 14, 11, 111, 2};
    UPDATE_AND_VERIFY(mSnapshotBuilder, expected);
    EXPECT_EQ(getSnapshot({.id = 11, .mirrorRootIds = 14u})->outputFilter.get().layerStack.id, 0u);
    EXPECT_EQ(getSnapshot({.id = 11, .mirrorRootIds = 3u})->outputFilter.get().layerStack.id, 3u);
    EXPECT_EQ(getSnapshot({.id = 11, .mirrorRootIds = 3u, 14u})->outputFilter.get().layerStack.id,
              3u);
}

// Rel z doesn't create duplicate snapshots but this is for completeness
TEST_F(LayerSnapshotTest, cleanUpUnreachableSnapshotsAfterRelZ) {
    size_t startingNumSnapshots = mSnapshotBuilder.getSnapshots().size();
    reparentRelativeLayer(13, 11);
    UPDATE_AND_VERIFY(mSnapshotBuilder, {1, 11, 13, 111, 12, 121, 122, 1221, 2});
    setZ(13, 0);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    EXPECT_EQ(startingNumSnapshots, mSnapshotBuilder.getSnapshots().size());
}

TEST_F(LayerSnapshotTest, cleanUpUnreachableSnapshotsAfterLayerDestruction) {
    size_t startingNumSnapshots = mSnapshotBuilder.getSnapshots().size();
    destroyLayerHandle(2);
    destroyLayerHandle(122);

    std::vector<uint32_t> expected = {1, 11, 111, 12, 121, 122, 1221, 13};
    UPDATE_AND_VERIFY(mSnapshotBuilder, expected);

    EXPECT_LE(startingNumSnapshots - 2, mSnapshotBuilder.getSnapshots().size());
}

TEST_F(LayerSnapshotTest, snashotContainsMetadataFromLayerCreationArgs) {
    LayerCreationArgs args(std::make_optional<uint32_t>(200));
    args.name = "testlayer";
    args.addToRoot = true;
    args.metadata.setInt32(42, 24);

    std::vector<std::unique_ptr<RequestedLayerState>> layers;
    layers.emplace_back(std::make_unique<RequestedLayerState>(args));
    EXPECT_TRUE(layers.back()->metadata.has(42));
    EXPECT_EQ(layers.back()->metadata.getInt32(42, 0), 24);
    mLifecycleManager.addLayers(std::move(layers));

    std::vector<uint32_t> expected = STARTING_ZORDER;
    expected.push_back(200);
    UPDATE_AND_VERIFY(mSnapshotBuilder, expected);

    EXPECT_TRUE(mSnapshotBuilder.getSnapshot(200)->layerMetadata.has(42));
    EXPECT_EQ(mSnapshotBuilder.getSnapshot(200)->layerMetadata.getInt32(42, 0), 24);
}

TEST_F(LayerSnapshotTest, frameRateSelectionPriorityPassedToChildLayers) {
    setFrameRateSelectionPriority(11, 1);

    setFrameRateSelectionPriority(12, 2);

    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1})->frameRateSelectionPriority, Layer::PRIORITY_UNSET);
    EXPECT_EQ(getSnapshot({.id = 11})->frameRateSelectionPriority, 1);
    EXPECT_EQ(getSnapshot({.id = 12})->frameRateSelectionPriority, 2);
    EXPECT_EQ(getSnapshot({.id = 122})->frameRateSelectionPriority, 2);
    EXPECT_EQ(getSnapshot({.id = 1221})->frameRateSelectionPriority, 2);

    // reparent and verify the child gets the new parent's framerate selection priority
    reparentLayer(122, 11);

    std::vector<uint32_t> expected = {1, 11, 111, 122, 1221, 12, 121, 13, 2};
    UPDATE_AND_VERIFY(mSnapshotBuilder, expected);
    EXPECT_EQ(getSnapshot({.id = 1})->frameRateSelectionPriority, Layer::PRIORITY_UNSET);
    EXPECT_EQ(getSnapshot({.id = 11})->frameRateSelectionPriority, 1);
    EXPECT_EQ(getSnapshot({.id = 12})->frameRateSelectionPriority, 2);
    EXPECT_EQ(getSnapshot({.id = 122})->frameRateSelectionPriority, 1);
    EXPECT_EQ(getSnapshot({.id = 1221})->frameRateSelectionPriority, 1);
}

TEST_F(LayerSnapshotTest, framerate) {
    setFrameRate(11, 244.f, 0, 0);

    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    // verify parent is gets no vote
    EXPECT_FALSE(getSnapshot({.id = 1})->frameRate.vote.rate.isValid());
    EXPECT_EQ(getSnapshot({.id = 1})->frameRate.vote.type,
              scheduler::FrameRateCompatibility::NoVote);
    EXPECT_TRUE(getSnapshot({.id = 1})->changes.test(RequestedLayerState::Changes::FrameRate));

    // verify layer and children get the requested votes
    EXPECT_TRUE(getSnapshot({.id = 11})->frameRate.vote.rate.isValid());
    EXPECT_EQ(getSnapshot({.id = 11})->frameRate.vote.rate.getValue(), 244.f);
    EXPECT_EQ(getSnapshot({.id = 11})->frameRate.vote.type,
              scheduler::FrameRateCompatibility::Default);
    EXPECT_TRUE(getSnapshot({.id = 11})->changes.test(RequestedLayerState::Changes::FrameRate));

    EXPECT_TRUE(getSnapshot({.id = 111})->frameRate.vote.rate.isValid());
    EXPECT_EQ(getSnapshot({.id = 111})->frameRate.vote.rate.getValue(), 244.f);
    EXPECT_EQ(getSnapshot({.id = 111})->frameRate.vote.type,
              scheduler::FrameRateCompatibility::Default);
    EXPECT_TRUE(getSnapshot({.id = 111})->changes.test(RequestedLayerState::Changes::FrameRate));

    // reparent and verify the child gets the new parent's framerate
    reparentLayer(122, 11);

    std::vector<uint32_t> expected = {1, 11, 111, 122, 1221, 12, 121, 13, 2};
    UPDATE_AND_VERIFY(mSnapshotBuilder, expected);
    // verify parent is gets no vote
    EXPECT_FALSE(getSnapshot({.id = 1})->frameRate.vote.rate.isValid());
    EXPECT_EQ(getSnapshot({.id = 1})->frameRate.vote.type,
              scheduler::FrameRateCompatibility::NoVote);

    // verify layer and children get the requested votes
    EXPECT_TRUE(getSnapshot({.id = 11})->frameRate.vote.rate.isValid());
    EXPECT_EQ(getSnapshot({.id = 11})->frameRate.vote.rate.getValue(), 244.f);
    EXPECT_EQ(getSnapshot({.id = 11})->frameRate.vote.type,
              scheduler::FrameRateCompatibility::Default);

    EXPECT_TRUE(getSnapshot({.id = 111})->frameRate.vote.rate.isValid());
    EXPECT_EQ(getSnapshot({.id = 111})->frameRate.vote.rate.getValue(), 244.f);
    EXPECT_EQ(getSnapshot({.id = 111})->frameRate.vote.type,
              scheduler::FrameRateCompatibility::Default);

    EXPECT_TRUE(getSnapshot({.id = 122})->frameRate.vote.rate.isValid());
    EXPECT_EQ(getSnapshot({.id = 122})->frameRate.vote.rate.getValue(), 244.f);
    EXPECT_EQ(getSnapshot({.id = 122})->frameRate.vote.type,
              scheduler::FrameRateCompatibility::Default);
    EXPECT_TRUE(getSnapshot({.id = 122})->changes.test(RequestedLayerState::Changes::FrameRate));

    // reparent and verify the new parent gets no vote
    reparentLayer(11, 2);
    expected = {1, 12, 121, 13, 2, 11, 111, 122, 1221};
    UPDATE_AND_VERIFY(mSnapshotBuilder, expected);

    // verify old parent has invalid framerate (default)
    EXPECT_FALSE(getSnapshot({.id = 1})->frameRate.vote.rate.isValid());
    EXPECT_EQ(getSnapshot({.id = 1})->frameRate.vote.type,
              scheduler::FrameRateCompatibility::Default);
    EXPECT_TRUE(getSnapshot({.id = 1})->changes.test(RequestedLayerState::Changes::FrameRate));

    // verify new parent get no vote
    EXPECT_FALSE(getSnapshot({.id = 2})->frameRate.vote.rate.isValid());
    EXPECT_EQ(getSnapshot({.id = 2})->frameRate.vote.type,
              scheduler::FrameRateCompatibility::NoVote);
    EXPECT_TRUE(getSnapshot({.id = 2})->changes.test(RequestedLayerState::Changes::FrameRate));

    // verify layer and children get the requested votes (unchanged)
    EXPECT_TRUE(getSnapshot({.id = 11})->frameRate.vote.rate.isValid());
    EXPECT_EQ(getSnapshot({.id = 11})->frameRate.vote.rate.getValue(), 244.f);
    EXPECT_EQ(getSnapshot({.id = 11})->frameRate.vote.type,
              scheduler::FrameRateCompatibility::Default);

    EXPECT_TRUE(getSnapshot({.id = 111})->frameRate.vote.rate.isValid());
    EXPECT_EQ(getSnapshot({.id = 111})->frameRate.vote.rate.getValue(), 244.f);
    EXPECT_EQ(getSnapshot({.id = 111})->frameRate.vote.type,
              scheduler::FrameRateCompatibility::Default);

    EXPECT_TRUE(getSnapshot({.id = 122})->frameRate.vote.rate.isValid());
    EXPECT_EQ(getSnapshot({.id = 122})->frameRate.vote.rate.getValue(), 244.f);
    EXPECT_EQ(getSnapshot({.id = 122})->frameRate.vote.type,
              scheduler::FrameRateCompatibility::Default);
}

TEST_F(LayerSnapshotTest, frameRateSetAndGet) {
    setFrameRate(1, FRAME_RATE_VOTE1.vote.rate.getValue(), 0, 0);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    // verify parent is gets no vote
    EXPECT_EQ(getSnapshot({.id = 1})->frameRate, FRAME_RATE_VOTE1);
}

TEST_F(LayerSnapshotTest, frameRateSetAndGetParent) {
    setFrameRate(111, FRAME_RATE_VOTE1.vote.rate.getValue(), 0, 0);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1})->frameRate, FRAME_RATE_TREE);
    EXPECT_EQ(getSnapshot({.id = 11})->frameRate, FRAME_RATE_TREE);
    EXPECT_EQ(getSnapshot({.id = 111})->frameRate, FRAME_RATE_VOTE1);

    setFrameRate(111, FRAME_RATE_NO_VOTE.vote.rate.getValue(), 0, 0);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1})->frameRate, FRAME_RATE_NO_VOTE);
    EXPECT_EQ(getSnapshot({.id = 11})->frameRate, FRAME_RATE_NO_VOTE);
    EXPECT_EQ(getSnapshot({.id = 111})->frameRate, FRAME_RATE_NO_VOTE);
}

TEST_F(LayerSnapshotTest, frameRateSetAndGetParentAllVote) {
    setFrameRate(1, FRAME_RATE_VOTE3.vote.rate.getValue(), 0, 0);
    setFrameRate(11, FRAME_RATE_VOTE2.vote.rate.getValue(), 0, 0);
    setFrameRate(111, FRAME_RATE_VOTE1.vote.rate.getValue(), 0, 0);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    EXPECT_EQ(getSnapshot({.id = 1})->frameRate, FRAME_RATE_VOTE3);
    EXPECT_EQ(getSnapshot({.id = 11})->frameRate, FRAME_RATE_VOTE2);
    EXPECT_EQ(getSnapshot({.id = 111})->frameRate, FRAME_RATE_VOTE1);

    setFrameRate(111, FRAME_RATE_NO_VOTE.vote.rate.getValue(), 0, 0);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1})->frameRate, FRAME_RATE_VOTE3);
    EXPECT_EQ(getSnapshot({.id = 11})->frameRate, FRAME_RATE_VOTE2);
    EXPECT_EQ(getSnapshot({.id = 111})->frameRate, FRAME_RATE_VOTE2);

    setFrameRate(11, FRAME_RATE_NO_VOTE.vote.rate.getValue(), 0, 0);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1})->frameRate, FRAME_RATE_VOTE3);
    EXPECT_EQ(getSnapshot({.id = 11})->frameRate, FRAME_RATE_VOTE3);
    EXPECT_EQ(getSnapshot({.id = 111})->frameRate, FRAME_RATE_VOTE3);

    setFrameRate(1, FRAME_RATE_NO_VOTE.vote.rate.getValue(), 0, 0);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1})->frameRate, FRAME_RATE_NO_VOTE);
    EXPECT_EQ(getSnapshot({.id = 11})->frameRate, FRAME_RATE_NO_VOTE);
    EXPECT_EQ(getSnapshot({.id = 111})->frameRate, FRAME_RATE_NO_VOTE);
}

TEST_F(LayerSnapshotTest, frameRateSetAndGetChild) {
    setFrameRate(1, FRAME_RATE_VOTE1.vote.rate.getValue(), 0, 0);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1})->frameRate, FRAME_RATE_VOTE1);
    EXPECT_EQ(getSnapshot({.id = 11})->frameRate, FRAME_RATE_VOTE1);
    EXPECT_EQ(getSnapshot({.id = 111})->frameRate, FRAME_RATE_VOTE1);

    setFrameRate(1, FRAME_RATE_NO_VOTE.vote.rate.getValue(), 0, 0);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1})->frameRate, FRAME_RATE_NO_VOTE);
    EXPECT_EQ(getSnapshot({.id = 11})->frameRate, FRAME_RATE_NO_VOTE);
    EXPECT_EQ(getSnapshot({.id = 111})->frameRate, FRAME_RATE_NO_VOTE);
}

TEST_F(LayerSnapshotTest, frameRateSetAndGetChildAllVote) {
    setFrameRate(1, FRAME_RATE_VOTE3.vote.rate.getValue(), 0, 0);
    setFrameRate(11, FRAME_RATE_VOTE2.vote.rate.getValue(), 0, 0);
    setFrameRate(111, FRAME_RATE_VOTE1.vote.rate.getValue(), 0, 0);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1})->frameRate, FRAME_RATE_VOTE3);
    EXPECT_EQ(getSnapshot({.id = 11})->frameRate, FRAME_RATE_VOTE2);
    EXPECT_EQ(getSnapshot({.id = 111})->frameRate, FRAME_RATE_VOTE1);

    setFrameRate(1, FRAME_RATE_NO_VOTE.vote.rate.getValue(), 0, 0);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1})->frameRate, FRAME_RATE_TREE);
    EXPECT_EQ(getSnapshot({.id = 11})->frameRate, FRAME_RATE_VOTE2);
    EXPECT_EQ(getSnapshot({.id = 111})->frameRate, FRAME_RATE_VOTE1);

    setFrameRate(11, FRAME_RATE_NO_VOTE.vote.rate.getValue(), 0, 0);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1})->frameRate, FRAME_RATE_TREE);
    EXPECT_EQ(getSnapshot({.id = 11})->frameRate, FRAME_RATE_TREE);
    EXPECT_EQ(getSnapshot({.id = 111})->frameRate, FRAME_RATE_VOTE1);

    setFrameRate(111, FRAME_RATE_NO_VOTE.vote.rate.getValue(), 0, 0);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1})->frameRate, FRAME_RATE_NO_VOTE);
    EXPECT_EQ(getSnapshot({.id = 11})->frameRate, FRAME_RATE_NO_VOTE);
    EXPECT_EQ(getSnapshot({.id = 111})->frameRate, FRAME_RATE_NO_VOTE);
}

TEST_F(LayerSnapshotTest, frameRateSetAndGetChildAddAfterVote) {
    setFrameRate(1, FRAME_RATE_VOTE1.vote.rate.getValue(), 0, 0);
    reparentLayer(111, 2);
    std::vector<uint32_t> traversalOrder = {1, 11, 12, 121, 122, 1221, 13, 2, 111};
    UPDATE_AND_VERIFY(mSnapshotBuilder, traversalOrder);
    EXPECT_EQ(getSnapshot({.id = 1})->frameRate, FRAME_RATE_VOTE1);
    EXPECT_EQ(getSnapshot({.id = 11})->frameRate, FRAME_RATE_VOTE1);
    EXPECT_EQ(getSnapshot({.id = 111})->frameRate, FRAME_RATE_NO_VOTE);

    reparentLayer(111, 11);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1})->frameRate, FRAME_RATE_VOTE1);
    EXPECT_EQ(getSnapshot({.id = 11})->frameRate, FRAME_RATE_VOTE1);
    EXPECT_EQ(getSnapshot({.id = 111})->frameRate, FRAME_RATE_VOTE1);

    setFrameRate(1, FRAME_RATE_NO_VOTE.vote.rate.getValue(), 0, 0);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1})->frameRate, FRAME_RATE_NO_VOTE);
    EXPECT_EQ(getSnapshot({.id = 11})->frameRate, FRAME_RATE_NO_VOTE);
    EXPECT_EQ(getSnapshot({.id = 111})->frameRate, FRAME_RATE_NO_VOTE);
}

TEST_F(LayerSnapshotTest, frameRateSetAndGetChildRemoveAfterVote) {
    setFrameRate(1, FRAME_RATE_VOTE1.vote.rate.getValue(), 0, 0);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1})->frameRate, FRAME_RATE_VOTE1);
    EXPECT_EQ(getSnapshot({.id = 11})->frameRate, FRAME_RATE_VOTE1);
    EXPECT_EQ(getSnapshot({.id = 111})->frameRate, FRAME_RATE_VOTE1);

    reparentLayer(111, 2);
    std::vector<uint32_t> traversalOrder = {1, 11, 12, 121, 122, 1221, 13, 2, 111};
    UPDATE_AND_VERIFY(mSnapshotBuilder, traversalOrder);
    EXPECT_EQ(getSnapshot({.id = 1})->frameRate, FRAME_RATE_VOTE1);
    EXPECT_EQ(getSnapshot({.id = 11})->frameRate, FRAME_RATE_VOTE1);
    EXPECT_EQ(getSnapshot({.id = 111})->frameRate, FRAME_RATE_NO_VOTE);

    setFrameRate(1, FRAME_RATE_NO_VOTE.vote.rate.getValue(), 0, 0);
    UPDATE_AND_VERIFY(mSnapshotBuilder, traversalOrder);
    EXPECT_EQ(getSnapshot({.id = 1})->frameRate, FRAME_RATE_NO_VOTE);
    EXPECT_EQ(getSnapshot({.id = 11})->frameRate, FRAME_RATE_NO_VOTE);
    EXPECT_EQ(getSnapshot({.id = 111})->frameRate, FRAME_RATE_NO_VOTE);
}

TEST_F(LayerSnapshotTest, frameRateAddChildForParentWithTreeVote) {
    setFrameRate(11, FRAME_RATE_VOTE1.vote.rate.getValue(), 0, 0);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1})->frameRate, FRAME_RATE_TREE);
    EXPECT_EQ(getSnapshot({.id = 11})->frameRate, FRAME_RATE_VOTE1);
    EXPECT_EQ(getSnapshot({.id = 12})->frameRate, FRAME_RATE_NO_VOTE);

    setFrameRate(11, FRAME_RATE_NO_VOTE.vote.rate.getValue(), 0, 0);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1})->frameRate, FRAME_RATE_NO_VOTE);
    EXPECT_EQ(getSnapshot({.id = 11})->frameRate, FRAME_RATE_NO_VOTE);
    EXPECT_EQ(getSnapshot({.id = 12})->frameRate, FRAME_RATE_NO_VOTE);
}

TEST_F(LayerSnapshotTest, translateDataspace) {
    setDataspace(1, ui::Dataspace::UNKNOWN);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1})->dataspace.get(), ui::Dataspace::V0_SRGB);
}

// This test is similar to "frameRate" test case but checks that the setFrameRateCategory API
// interaction also works correctly with the setFrameRate API within SF frontend.
TEST_F(LayerSnapshotTest, frameRateWithCategory) {
    SET_FLAG_FOR_TEST(flags::frame_rate_category_mrr, true);

    // ROOT
    // ├── 1
    // │   ├── 11 (frame rate set to 244.f)
    // │   │   └── 111
    // │   ├── 12
    // │   │   ├── 121
    // │   │   └── 122 (frame rate category set to Normal)
    // │   │       └── 1221
    // │   └── 13
    // └── 2
    setFrameRate(11, 244.f, 0, 0);
    setFrameRateCategory(122, ANATIVEWINDOW_FRAME_RATE_CATEGORY_NORMAL);

    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    // verify parent 1 gets no vote
    EXPECT_FALSE(getSnapshot({.id = 1})->frameRate.vote.rate.isValid());
    EXPECT_EQ(getSnapshot({.id = 1})->frameRate.vote.type,
              scheduler::FrameRateCompatibility::NoVote);
    EXPECT_TRUE(getSnapshot({.id = 1})->changes.test(RequestedLayerState::Changes::FrameRate));

    // verify layer 11 and children 111 get the requested votes
    EXPECT_TRUE(getSnapshot({.id = 11})->frameRate.vote.rate.isValid());
    EXPECT_EQ(getSnapshot({.id = 11})->frameRate.vote.rate.getValue(), 244.f);
    EXPECT_EQ(getSnapshot({.id = 11})->frameRate.vote.type,
              scheduler::FrameRateCompatibility::Default);
    EXPECT_TRUE(getSnapshot({.id = 11})->changes.test(RequestedLayerState::Changes::FrameRate));

    EXPECT_TRUE(getSnapshot({.id = 111})->frameRate.vote.rate.isValid());
    EXPECT_EQ(getSnapshot({.id = 111})->frameRate.vote.rate.getValue(), 244.f);
    EXPECT_EQ(getSnapshot({.id = 111})->frameRate.vote.type,
              scheduler::FrameRateCompatibility::Default);
    EXPECT_TRUE(getSnapshot({.id = 111})->changes.test(RequestedLayerState::Changes::FrameRate));

    // verify parent 12 gets no vote
    EXPECT_FALSE(getSnapshot({.id = 12})->frameRate.vote.rate.isValid());
    EXPECT_EQ(getSnapshot({.id = 12})->frameRate.vote.type,
              scheduler::FrameRateCompatibility::NoVote);
    EXPECT_TRUE(getSnapshot({.id = 12})->changes.test(RequestedLayerState::Changes::FrameRate));

    // verify layer 122 and children 1221 get the requested votes
    EXPECT_FALSE(getSnapshot({.id = 122})->frameRate.vote.rate.isValid());
    EXPECT_TRUE(getSnapshot({.id = 122})->frameRate.isValid());
    EXPECT_EQ(getSnapshot({.id = 122})->frameRate.vote.type,
              scheduler::FrameRateCompatibility::Default);
    EXPECT_EQ(getSnapshot({.id = 122})->frameRate.category, FrameRateCategory::Normal);
    EXPECT_TRUE(getSnapshot({.id = 122})->changes.test(RequestedLayerState::Changes::FrameRate));
    EXPECT_TRUE(
            getSnapshot({.id = 122})->changes.test(RequestedLayerState::Changes::AffectsChildren));

    EXPECT_FALSE(getSnapshot({.id = 1221})->frameRate.vote.rate.isValid());
    EXPECT_TRUE(getSnapshot({.id = 1221})->frameRate.isValid());
    EXPECT_EQ(getSnapshot({.id = 1221})->frameRate.vote.type,
              scheduler::FrameRateCompatibility::Default);
    EXPECT_EQ(getSnapshot({.id = 1221})->frameRate.category, FrameRateCategory::Normal);
    EXPECT_TRUE(getSnapshot({.id = 1221})->changes.test(RequestedLayerState::Changes::FrameRate));
    EXPECT_TRUE(
            getSnapshot({.id = 1221})->changes.test(RequestedLayerState::Changes::AffectsChildren));

    // reparent and verify the child does NOT get the new parent's framerate because it already has
    // the frame rate category specified.
    // ROOT
    //  ├─1
    //  │  ├─11 (frame rate set to 244.f)
    //  │  │  ├─111
    //  │  │  └─122 (frame rate category set to Normal)
    //  │  │     └─1221
    //  │  ├─12
    //  │  │  └─121
    //  │  └─13
    //  └─2
    reparentLayer(122, 11);

    std::vector<uint32_t> expected = {1, 11, 111, 122, 1221, 12, 121, 13, 2};
    UPDATE_AND_VERIFY(mSnapshotBuilder, expected);
    // verify parent is gets no vote
    EXPECT_FALSE(getSnapshot({.id = 1})->frameRate.vote.rate.isValid());
    EXPECT_EQ(getSnapshot({.id = 1})->frameRate.vote.type,
              scheduler::FrameRateCompatibility::NoVote);

    // verify layer 11 and children 111 get the requested votes
    EXPECT_TRUE(getSnapshot({.id = 11})->frameRate.vote.rate.isValid());
    EXPECT_EQ(getSnapshot({.id = 11})->frameRate.vote.rate.getValue(), 244.f);
    EXPECT_EQ(getSnapshot({.id = 11})->frameRate.vote.type,
              scheduler::FrameRateCompatibility::Default);

    EXPECT_TRUE(getSnapshot({.id = 111})->frameRate.vote.rate.isValid());
    EXPECT_EQ(getSnapshot({.id = 111})->frameRate.vote.rate.getValue(), 244.f);
    EXPECT_EQ(getSnapshot({.id = 111})->frameRate.vote.type,
              scheduler::FrameRateCompatibility::Default);

    // verify layer 122 and children 1221 get the requested category vote (unchanged from
    // reparenting)
    EXPECT_FALSE(getSnapshot({.id = 122})->frameRate.vote.rate.isValid());
    EXPECT_TRUE(getSnapshot({.id = 122})->frameRate.isValid());
    EXPECT_EQ(getSnapshot({.id = 122})->frameRate.vote.type,
              scheduler::FrameRateCompatibility::Default);
    EXPECT_EQ(getSnapshot({.id = 122})->frameRate.category, FrameRateCategory::Normal);
    EXPECT_TRUE(getSnapshot({.id = 122})->changes.test(RequestedLayerState::Changes::FrameRate));

    EXPECT_FALSE(getSnapshot({.id = 1221})->frameRate.vote.rate.isValid());
    EXPECT_TRUE(getSnapshot({.id = 1221})->frameRate.isValid());
    EXPECT_EQ(getSnapshot({.id = 1221})->frameRate.vote.type,
              scheduler::FrameRateCompatibility::Default);
    EXPECT_EQ(getSnapshot({.id = 1221})->frameRate.category, FrameRateCategory::Normal);
    EXPECT_TRUE(getSnapshot({.id = 1221})->changes.test(RequestedLayerState::Changes::FrameRate));
}

TEST_F(LayerSnapshotTest, frameRateSelectionStrategy) {
    // ROOT
    // ├── 1
    // │   ├── 11
    // │   │   └── 111
    // │   ├── 12 (frame rate set to 244.f with strategy OverrideChildren)
    // │   │   ├── 121
    // │   │   └── 122 (frame rate set to 123.f but should be overridden by layer 12)
    // │   │       └── 1221
    // │   └── 13
    // └── 2
    setFrameRate(12, 244.f, 0, 0);
    setFrameRate(122, 123.f, 0, 0);
    setFrameRateSelectionStrategy(12, 1 /* OverrideChildren */);

    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    // verify parent 1 gets no vote
    EXPECT_FALSE(getSnapshot({.id = 1})->frameRate.vote.rate.isValid());
    EXPECT_EQ(getSnapshot({.id = 1})->frameRate.vote.type,
              scheduler::FrameRateCompatibility::NoVote);
    EXPECT_TRUE(getSnapshot({.id = 1})->changes.test(RequestedLayerState::Changes::FrameRate));

    // verify layer 12 and all descendants (121, 122, 1221) get the requested vote
    EXPECT_EQ(getSnapshot({.id = 12})->frameRate.vote.rate.getValue(), 244.f);
    EXPECT_EQ(getSnapshot({.id = 12})->frameRateSelectionStrategy,
              scheduler::LayerInfo::FrameRateSelectionStrategy::OverrideChildren);
    EXPECT_TRUE(getSnapshot({.id = 12})->changes.test(RequestedLayerState::Changes::FrameRate));

    EXPECT_EQ(getSnapshot({.id = 121})->frameRate.vote.rate.getValue(), 244.f);
    EXPECT_EQ(getSnapshot({.id = 121})->frameRateSelectionStrategy,
              scheduler::LayerInfo::FrameRateSelectionStrategy::OverrideChildren);
    EXPECT_TRUE(getSnapshot({.id = 121})->changes.test(RequestedLayerState::Changes::FrameRate));

    EXPECT_EQ(getSnapshot({.id = 122})->frameRate.vote.rate.getValue(), 244.f);
    EXPECT_EQ(getSnapshot({.id = 122})->frameRateSelectionStrategy,
              scheduler::LayerInfo::FrameRateSelectionStrategy::OverrideChildren);
    EXPECT_TRUE(getSnapshot({.id = 122})->changes.test(RequestedLayerState::Changes::FrameRate));

    EXPECT_EQ(getSnapshot({.id = 1221})->frameRate.vote.rate.getValue(), 244.f);
    EXPECT_EQ(getSnapshot({.id = 1221})->frameRateSelectionStrategy,
              scheduler::LayerInfo::FrameRateSelectionStrategy::OverrideChildren);
    EXPECT_TRUE(getSnapshot({.id = 1221})->changes.test(RequestedLayerState::Changes::FrameRate));

    // ROOT
    // ├── 1
    // │   ├── 11
    // │   │   └── 111
    // │   ├── 12 (frame rate set to default with strategy default)
    // │   │   ├── 121
    // │   │   └── 122 (frame rate set to 123.f)
    // │   │       └── 1221
    // │   └── 13
    // └── 2
    setFrameRate(12, -1.f, 0, 0);
    setFrameRateSelectionStrategy(12, 0 /* Default */);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    // verify parent 1 gets no vote
    EXPECT_FALSE(getSnapshot({.id = 1})->frameRate.vote.rate.isValid());
    EXPECT_EQ(getSnapshot({.id = 1})->frameRate.vote.type,
              scheduler::FrameRateCompatibility::NoVote);
    EXPECT_TRUE(getSnapshot({.id = 1})->changes.test(RequestedLayerState::Changes::FrameRate));

    // verify layer 12 and all descendants (121, 122, 1221) get the requested vote
    EXPECT_FALSE(getSnapshot({.id = 12})->frameRate.vote.rate.isValid());
    EXPECT_EQ(getSnapshot({.id = 12})->frameRate.vote.type,
              scheduler::FrameRateCompatibility::NoVote);
    EXPECT_EQ(getSnapshot({.id = 12})->frameRateSelectionStrategy,
              scheduler::LayerInfo::FrameRateSelectionStrategy::Propagate);
    EXPECT_TRUE(getSnapshot({.id = 12})->changes.test(RequestedLayerState::Changes::FrameRate));

    EXPECT_FALSE(getSnapshot({.id = 121})->frameRate.vote.rate.isValid());
    EXPECT_EQ(getSnapshot({.id = 121})->frameRateSelectionStrategy,
              scheduler::LayerInfo::FrameRateSelectionStrategy::Propagate);
    EXPECT_EQ(getSnapshot({.id = 121})->frameRate.vote.type,
              scheduler::FrameRateCompatibility::Default);
    EXPECT_TRUE(getSnapshot({.id = 121})->changes.test(RequestedLayerState::Changes::FrameRate));

    EXPECT_EQ(getSnapshot({.id = 122})->frameRate.vote.rate.getValue(), 123.f);
    EXPECT_EQ(getSnapshot({.id = 122})->frameRateSelectionStrategy,
              scheduler::LayerInfo::FrameRateSelectionStrategy::Propagate);
    EXPECT_TRUE(getSnapshot({.id = 122})->changes.test(RequestedLayerState::Changes::FrameRate));

    EXPECT_EQ(getSnapshot({.id = 1221})->frameRate.vote.rate.getValue(), 123.f);
    EXPECT_EQ(getSnapshot({.id = 1221})->frameRateSelectionStrategy,
              scheduler::LayerInfo::FrameRateSelectionStrategy::Propagate);
    EXPECT_TRUE(getSnapshot({.id = 1221})->changes.test(RequestedLayerState::Changes::FrameRate));
}

TEST_F(LayerSnapshotTest, frameRateSelectionStrategyWithCategory) {
    SET_FLAG_FOR_TEST(flags::frame_rate_category_mrr, true);

    // ROOT
    // ├── 1
    // │   ├── 11
    // │   │   └── 111
    // │   ├── 12 (frame rate category set to high with strategy OverrideChildren)
    // │   │   ├── 121
    // │   │   └── 122 (frame rate set to 123.f but should be overridden by layer 12)
    // │   │       └── 1221
    // │   └── 13
    // └── 2
    setFrameRateCategory(12, ANATIVEWINDOW_FRAME_RATE_CATEGORY_HIGH);
    setFrameRate(122, 123.f, 0, 0);
    setFrameRateSelectionStrategy(12, 1 /* OverrideChildren */);

    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    // verify parent 1 gets no vote
    EXPECT_FALSE(getSnapshot({.id = 1})->frameRate.vote.rate.isValid());
    EXPECT_EQ(getSnapshot({.id = 1})->frameRate.vote.type,
              scheduler::FrameRateCompatibility::NoVote);
    EXPECT_TRUE(getSnapshot({.id = 1})->changes.test(RequestedLayerState::Changes::FrameRate));

    // verify layer 12 and all descendants (121, 122, 1221) get the requested vote
    EXPECT_EQ(getSnapshot({.id = 12})->frameRate.category, FrameRateCategory::High);
    EXPECT_EQ(getSnapshot({.id = 12})->frameRateSelectionStrategy,
              scheduler::LayerInfo::FrameRateSelectionStrategy::OverrideChildren);
    EXPECT_TRUE(getSnapshot({.id = 12})->changes.test(RequestedLayerState::Changes::FrameRate));

    EXPECT_EQ(getSnapshot({.id = 121})->frameRate.category, FrameRateCategory::High);
    EXPECT_EQ(getSnapshot({.id = 121})->frameRateSelectionStrategy,
              scheduler::LayerInfo::FrameRateSelectionStrategy::OverrideChildren);
    EXPECT_TRUE(getSnapshot({.id = 121})->changes.test(RequestedLayerState::Changes::FrameRate));

    EXPECT_EQ(getSnapshot({.id = 122})->frameRate.category, FrameRateCategory::High);
    EXPECT_EQ(getSnapshot({.id = 122})->frameRateSelectionStrategy,
              scheduler::LayerInfo::FrameRateSelectionStrategy::OverrideChildren);
    EXPECT_TRUE(getSnapshot({.id = 122})->changes.test(RequestedLayerState::Changes::FrameRate));

    EXPECT_EQ(getSnapshot({.id = 1221})->frameRate.category, FrameRateCategory::High);
    EXPECT_EQ(getSnapshot({.id = 1221})->frameRateSelectionStrategy,
              scheduler::LayerInfo::FrameRateSelectionStrategy::OverrideChildren);
    EXPECT_TRUE(getSnapshot({.id = 1221})->changes.test(RequestedLayerState::Changes::FrameRate));

    // ROOT
    // ├── 1
    // │   ├── 11
    // │   │   └── 111
    // │   ├── 12 (frame rate category to default with strategy default)
    // │   │   ├── 121
    // │   │   └── 122 (frame rate set to 123.f)
    // │   │       └── 1221
    // │   └── 13
    // └── 2
    setFrameRateCategory(12, ANATIVEWINDOW_FRAME_RATE_CATEGORY_DEFAULT);
    setFrameRateSelectionStrategy(12, 0 /* Default */);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    // verify parent 1 gets no vote
    EXPECT_FALSE(getSnapshot({.id = 1})->frameRate.vote.rate.isValid());
    EXPECT_EQ(getSnapshot({.id = 1})->frameRate.vote.type,
              scheduler::FrameRateCompatibility::NoVote);
    EXPECT_EQ(getSnapshot({.id = 1})->frameRate.category, FrameRateCategory::Default);
    EXPECT_TRUE(getSnapshot({.id = 1})->changes.test(RequestedLayerState::Changes::FrameRate));

    // verify layer 12 and all descendants (121, 122, 1221) get the requested vote
    EXPECT_FALSE(getSnapshot({.id = 12})->frameRate.vote.rate.isValid());
    EXPECT_EQ(getSnapshot({.id = 12})->frameRate.vote.type,
              scheduler::FrameRateCompatibility::NoVote);
    EXPECT_EQ(getSnapshot({.id = 12})->frameRate.category, FrameRateCategory::Default);
    EXPECT_EQ(getSnapshot({.id = 12})->frameRateSelectionStrategy,
              scheduler::LayerInfo::FrameRateSelectionStrategy::Propagate);
    EXPECT_TRUE(getSnapshot({.id = 12})->changes.test(RequestedLayerState::Changes::FrameRate));

    EXPECT_FALSE(getSnapshot({.id = 12})->frameRate.vote.rate.isValid());
    EXPECT_EQ(getSnapshot({.id = 121})->frameRateSelectionStrategy,
              scheduler::LayerInfo::FrameRateSelectionStrategy::Propagate);
    EXPECT_EQ(getSnapshot({.id = 121})->frameRate.category, FrameRateCategory::Default);
    EXPECT_EQ(getSnapshot({.id = 121})->frameRate.vote.type,
              scheduler::FrameRateCompatibility::Default);
    EXPECT_TRUE(getSnapshot({.id = 121})->changes.test(RequestedLayerState::Changes::FrameRate));

    EXPECT_EQ(getSnapshot({.id = 122})->frameRate.vote.rate.getValue(), 123.f);
    EXPECT_EQ(getSnapshot({.id = 122})->frameRateSelectionStrategy,
              scheduler::LayerInfo::FrameRateSelectionStrategy::Propagate);
    EXPECT_EQ(getSnapshot({.id = 122})->frameRate.category, FrameRateCategory::Default);
    EXPECT_TRUE(getSnapshot({.id = 122})->changes.test(RequestedLayerState::Changes::FrameRate));

    EXPECT_EQ(getSnapshot({.id = 1221})->frameRate.vote.rate.getValue(), 123.f);
    EXPECT_EQ(getSnapshot({.id = 1221})->frameRateSelectionStrategy,
              scheduler::LayerInfo::FrameRateSelectionStrategy::Propagate);
    EXPECT_EQ(getSnapshot({.id = 1221})->frameRate.category, FrameRateCategory::Default);
    EXPECT_TRUE(getSnapshot({.id = 1221})->changes.test(RequestedLayerState::Changes::FrameRate));
}

TEST_F(LayerSnapshotTest, frameRateSelectionStrategyWithOverrideChildrenAndSelf) {
    // ROOT
    // ├── 1
    // │   ├── 11 (frame rate set to 11.f with strategy Self)
    // │   │   └── 111 (frame rate is not inherited)
    // │   ├── 12 (frame rate set to 244.f)
    // │   │   ├── 121
    // │   │   └── 122 (strategy OverrideChildren and inherits frame rate 244.f)
    // │   │       └── 1221 (frame rate set to 123.f but should be overridden by layer 122)
    // │   └── 13
    // └── 2
    setFrameRate(11, 11.f, 0, 0);
    setFrameRateSelectionStrategy(11, 2 /* Self */);
    setFrameRate(12, 244.f, 0, 0);
    setFrameRateSelectionStrategy(122, 1 /* OverrideChildren */);
    setFrameRate(1221, 123.f, 0, 0);

    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    // verify parent 1 gets no vote
    EXPECT_FALSE(getSnapshot({.id = 1})->frameRate.vote.rate.isValid());
    EXPECT_EQ(getSnapshot({.id = 1})->frameRate.vote.type,
              scheduler::FrameRateCompatibility::NoVote);
    EXPECT_EQ(getSnapshot({.id = 1})->frameRateSelectionStrategy,
              scheduler::LayerInfo::FrameRateSelectionStrategy::Propagate);
    EXPECT_TRUE(getSnapshot({.id = 1})->changes.test(RequestedLayerState::Changes::FrameRate));

    EXPECT_EQ(getSnapshot({.id = 11})->frameRate.vote.rate.getValue(), 11.f);
    EXPECT_EQ(getSnapshot({.id = 11})->frameRateSelectionStrategy,
              scheduler::LayerInfo::FrameRateSelectionStrategy::Self);
    EXPECT_TRUE(getSnapshot({.id = 11})->changes.test(RequestedLayerState::Changes::FrameRate));

    // verify layer 11 does does not propagate its framerate to 111.
    EXPECT_FALSE(getSnapshot({.id = 111})->frameRate.vote.rate.isValid());
    EXPECT_EQ(getSnapshot({.id = 111})->frameRateSelectionStrategy,
              scheduler::LayerInfo::FrameRateSelectionStrategy::Propagate);
    EXPECT_TRUE(getSnapshot({.id = 111})->changes.test(RequestedLayerState::Changes::FrameRate));

    // verify layer 12 and all descendants (121, 122, 1221) get the requested vote
    EXPECT_EQ(getSnapshot({.id = 12})->frameRate.vote.rate.getValue(), 244.f);
    EXPECT_EQ(getSnapshot({.id = 12})->frameRateSelectionStrategy,
              scheduler::LayerInfo::FrameRateSelectionStrategy::Propagate);
    EXPECT_TRUE(getSnapshot({.id = 12})->changes.test(RequestedLayerState::Changes::FrameRate));

    EXPECT_EQ(getSnapshot({.id = 121})->frameRate.vote.rate.getValue(), 244.f);
    EXPECT_EQ(getSnapshot({.id = 121})->frameRateSelectionStrategy,
              scheduler::LayerInfo::FrameRateSelectionStrategy::Propagate);
    EXPECT_TRUE(getSnapshot({.id = 121})->changes.test(RequestedLayerState::Changes::FrameRate));

    EXPECT_EQ(getSnapshot({.id = 122})->frameRate.vote.rate.getValue(), 244.f);
    EXPECT_EQ(getSnapshot({.id = 122})->frameRateSelectionStrategy,
              scheduler::LayerInfo::FrameRateSelectionStrategy::OverrideChildren);
    EXPECT_TRUE(getSnapshot({.id = 122})->changes.test(RequestedLayerState::Changes::FrameRate));

    EXPECT_EQ(getSnapshot({.id = 1221})->frameRate.vote.rate.getValue(), 244.f);
    EXPECT_EQ(getSnapshot({.id = 1221})->frameRateSelectionStrategy,
              scheduler::LayerInfo::FrameRateSelectionStrategy::OverrideChildren);
    EXPECT_TRUE(getSnapshot({.id = 1221})->changes.test(RequestedLayerState::Changes::FrameRate));

    // ROOT
    // ├── 1 (frame rate set to 1.f with strategy OverrideChildren)
    // │   ├── 11 (frame rate set to 11.f with strategy Self, but overridden by 1)
    // │   │   └── 111 (frame rate inherited from 11 due to override from 1)
    // ⋮   ⋮
    setFrameRate(1, 1.f, 0, 0);
    setFrameRateSelectionStrategy(1, 1 /* OverrideChildren */);
    setFrameRate(11, 11.f, 0, 0);
    setFrameRateSelectionStrategy(11, 2 /* Self */);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    EXPECT_EQ(getSnapshot({.id = 1})->frameRate.vote.rate.getValue(), 1.f);
    EXPECT_EQ(getSnapshot({.id = 1})->frameRate.vote.type,
              scheduler::FrameRateCompatibility::Default);
    EXPECT_EQ(getSnapshot({.id = 1})->frameRateSelectionStrategy,
              scheduler::LayerInfo::FrameRateSelectionStrategy::OverrideChildren);
    EXPECT_TRUE(getSnapshot({.id = 1})->changes.test(RequestedLayerState::Changes::FrameRate));

    EXPECT_EQ(getSnapshot({.id = 11})->frameRate.vote.rate.getValue(), 1.f);
    EXPECT_EQ(getSnapshot({.id = 11})->frameRateSelectionStrategy,
              scheduler::LayerInfo::FrameRateSelectionStrategy::OverrideChildren);
    EXPECT_TRUE(getSnapshot({.id = 11})->changes.test(RequestedLayerState::Changes::FrameRate));

    // verify layer 11 does does not propagate its framerate to 111.
    EXPECT_EQ(getSnapshot({.id = 111})->frameRate.vote.rate.getValue(), 1.f);
    EXPECT_EQ(getSnapshot({.id = 111})->frameRateSelectionStrategy,
              scheduler::LayerInfo::FrameRateSelectionStrategy::OverrideChildren);
    EXPECT_TRUE(getSnapshot({.id = 111})->changes.test(RequestedLayerState::Changes::FrameRate));
}

TEST_F(LayerSnapshotTest, skipRoundCornersWhenProtected) {
    setRoundedCorners(1, 42.f);
    setRoundedCorners(2, 42.f);
    static gui::CornerRadii RADII = gui::CornerRadii(42.f);
    setCrop(1, Rect{1000, 1000});
    setCrop(2, Rect{1000, 1000});

    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_TRUE(getSnapshot({.id = 1})->roundedCorner.hasEffectiveRadii());
    EXPECT_EQ(getSnapshot({.id = 1})->roundedCorner.sfDrawnRadii.get(), RADII);
    EXPECT_TRUE(getSnapshot({.id = 2})->roundedCorner.hasEffectiveRadii());

    // add a buffer with the protected bit, check rounded corners are not set when
    // skipRoundCornersWhenProtected == true
    setBuffer(1,
              std::make_shared<
                      renderengine::mock::FakeExternalTexture>(1U /*width*/, 1U /*height*/,
                                                               1ULL /* bufferId */,
                                                               HAL_PIXEL_FORMAT_RGBA_8888,
                                                               GRALLOC_USAGE_PROTECTED /*usage*/));

    LayerSnapshotBuilder::Args args{.root = mHierarchyBuilder.getHierarchy(),
                                    .layerLifecycleManager = mLifecycleManager,
                                    .includeMetadata = false,
                                    .displays = mFrontEndDisplayInfos,
                                    .displayChanges = false,
                                    .globalShadowSettings = globalShadowSettings,
                                    .supportedLayerGenericMetadata = {},
                                    .genericLayerMetadataKeyMap = {},
                                    .skipRoundCornersWhenProtected = true};
    update(mSnapshotBuilder, args);
    EXPECT_FALSE(getSnapshot({.id = 1})->roundedCorner.hasEffectiveRadii());
    // layer 2 doesn't have a buffer and should be unaffected
    EXPECT_TRUE(getSnapshot({.id = 2})->roundedCorner.hasEffectiveRadii());

    // remove protected bit, check rounded corners are set
    setBuffer(1,
              std::make_shared<renderengine::mock::FakeExternalTexture>(1U /*width*/, 1U /*height*/,
                                                                        2ULL /* bufferId */,
                                                                        HAL_PIXEL_FORMAT_RGBA_8888,
                                                                        0 /*usage*/));
    update(mSnapshotBuilder, args);
    EXPECT_TRUE(getSnapshot({.id = 1})->roundedCorner.hasEffectiveRadii());
    EXPECT_EQ(getSnapshot({.id = 1})->roundedCorner.sfDrawnRadii.get(), RADII);
}

TEST_F(LayerSnapshotTest, setRefreshRateIndicatorCompositionType) {
    setFlags(1, layer_state_t::eLayerIsRefreshRateIndicator,
             layer_state_t::eLayerIsRefreshRateIndicator);
    setBuffer(1,
              std::make_shared<renderengine::mock::FakeExternalTexture>(1U /*width*/, 1U /*height*/,
                                                                        42ULL /* bufferId */,
                                                                        HAL_PIXEL_FORMAT_RGBA_8888,
                                                                        0 /*usage*/));
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1})->compositionType,
              aidl::android::hardware::graphics::composer3::Composition::REFRESH_RATE_INDICATOR);
}

TEST_F(LayerSnapshotTest, setBufferCrop) {
    // validate no buffer but has crop
    Rect crop = Rect(0, 0, 50, 50);
    setBufferCrop(1, crop);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot(1)->geomContentCrop, crop);

    setBuffer(1,
              std::make_shared<renderengine::mock::FakeExternalTexture>(100U /*width*/,
                                                                        100U /*height*/,
                                                                        42ULL /* bufferId */,
                                                                        HAL_PIXEL_FORMAT_RGBA_8888,
                                                                        0 /*usage*/));
    // validate a buffer crop within the buffer bounds
    setBufferCrop(1, crop);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot(1)->geomContentCrop, crop);

    // validate a buffer crop outside the buffer bounds
    crop = Rect(0, 0, 150, 150);
    setBufferCrop(1, crop);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot(1)->geomContentCrop, Rect(0, 0, 100, 100));

    // validate no buffer crop
    setBufferCrop(1, Rect());
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot(1)->geomContentCrop, Rect(0, 0, 100, 100));
}

TEST_F(LayerSnapshotTest, setCornerRadius) {
    static constexpr float RADIUS = 123.f;
    setRoundedCorners(1, RADIUS);
    setCrop(1, Rect{1000, 1000});
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1})->roundedCorner.sfDrawnRadii.get().topLeft.x, RADIUS);
    EXPECT_EQ(getSnapshot({.id = 1})->roundedCorner.sfDrawnRadii.get().topLeft.y, RADIUS);
    EXPECT_EQ(getSnapshot({.id = 1})->roundedCorner.sfDrawnRadii.get().topRight.x, RADIUS);
    EXPECT_EQ(getSnapshot({.id = 1})->roundedCorner.sfDrawnRadii.get().topRight.y, RADIUS);
    EXPECT_EQ(getSnapshot({.id = 1})->roundedCorner.sfDrawnRadii.get().bottomLeft.x, RADIUS);
    EXPECT_EQ(getSnapshot({.id = 1})->roundedCorner.sfDrawnRadii.get().bottomLeft.y, RADIUS);
    EXPECT_EQ(getSnapshot({.id = 1})->roundedCorner.sfDrawnRadii.get().bottomRight.x, RADIUS);
    EXPECT_EQ(getSnapshot({.id = 1})->roundedCorner.sfDrawnRadii.get().bottomRight.y, RADIUS);
}

TEST_F(LayerSnapshotTest, setCornerRadiusFourDistinctRadii) {
    static gui::CornerRadii RADIUS = gui::CornerRadii(111.f, 222.f, 333.f, 444.f);
    setRoundedCorners(1, 111.f, 222.f, 333.f, 444.f);
    setCrop(1, Rect{1000, 1000});
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1})->roundedCorner.sfDrawnRadii.get(), RADIUS);
}

TEST_F(LayerSnapshotTest, setClientDrawnCornerRadius) {
    static constexpr float RADIUS = 123.f;
    static const gui::CornerRadii EXPECTED_CLIENT_DRAWN_RADIUS = gui::CornerRadii(RADIUS);
    static const gui::CornerRadii ZERO_RADIUS = gui::CornerRadii(0.f);
    setClientDrawnCornerRadius(1, RADIUS, FloatRect{0, 0, 1000, 1000});
    setRoundedCorners(1, RADIUS);
    setCrop(1, Rect{1000, 1000});
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_TRUE(getSnapshot({.id = 1})->roundedCorner.hasClientDrawnRadius());
    EXPECT_EQ(getSnapshot({.id = 1})->roundedCorner.sfDrawnRadii.get(), ZERO_RADIUS);
    EXPECT_EQ(getSnapshot({.id = 1})->roundedCorner.clientDrawnRadii.get(),
              EXPECTED_CLIENT_DRAWN_RADIUS);
}

TEST_F(LayerSnapshotTest, setClientDrawnCornerRadiusFourCorners) {
    static gui::CornerRadii RADIUS = gui::CornerRadii(111.f, 222.f, 333.f, 444.f);
    static gui::CornerRadii ZERO_RADIUS = gui::CornerRadii(0.f);
    setClientDrawnCornerRadius(1, 111.f, 222.f, 333.f, 444.f, FloatRect{0, 0, 1000, 1000});
    setRoundedCorners(1, 111.f, 222.f, 333.f, 444.f);
    setCrop(1, Rect{1000, 1000});
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_TRUE(getSnapshot({.id = 1})->roundedCorner.hasClientDrawnRadius());
    EXPECT_EQ(getSnapshot({.id = 1})->roundedCorner.sfDrawnRadii.get(), ZERO_RADIUS);
    EXPECT_EQ(getSnapshot({.id = 1})->roundedCorner.clientDrawnRadii.get(), RADIUS);
}

TEST_F(LayerSnapshotTest, childInheritsParentScaledSettings) {
    // ROOT
    // ├── 1 (crop rect set to contain child layer)
    // │   ├── 11
    static constexpr float RADIUS = 123.f;
    static gui::CornerRadii ZERO_RADIUS = gui::CornerRadii(0.f);

    setBuffer(1,
              std::make_shared<renderengine::mock::FakeExternalTexture>(1000 /*width*/,
                                                                        1000 /*height*/,
                                                                        1ULL /* bufferId */,
                                                                        HAL_PIXEL_FORMAT_RGBA_8888,
                                                                        0 /*usage*/));
    setBuffer(11,
              std::make_shared<renderengine::mock::FakeExternalTexture>(1000 /*width*/,
                                                                        1000 /*height*/,
                                                                        2ULL /* bufferId */,
                                                                        HAL_PIXEL_FORMAT_RGBA_8888,
                                                                        0 /*usage*/));

    setRoundedCorners(1, RADIUS);

    FloatRect parentCropRect(10, 10, 990, 990);
    setCrop(1, parentCropRect);

    // Rotate surface by 90
    setMatrix(11, 0.f, -1.f, 1.f, 0.f);
    // ensure there is overlap
    setPosition(11, 500, 500);

    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    ui::Transform t = getSnapshot({.id = 11})->localTransform.inverse();

    EXPECT_EQ(getSnapshot({.id = 11})->roundedCorner.cropRect.get(), t.transform(parentCropRect));
    EXPECT_EQ(getSnapshot({.id = 11})->roundedCorner.sfDrawnRadii.get().topLeft.x,
              RADIUS * t.getScaleX());
    EXPECT_EQ(getSnapshot({.id = 11})->roundedCorner.sfDrawnRadii.get().topLeft.y,
              RADIUS * t.getScaleY());
    EXPECT_EQ(getSnapshot({.id = 11})->roundedCorner.sfDrawnRadii.get().topRight.x,
              RADIUS * t.getScaleX());
    EXPECT_EQ(getSnapshot({.id = 11})->roundedCorner.sfDrawnRadii.get().topRight.y,
              RADIUS * t.getScaleY());
    EXPECT_EQ(getSnapshot({.id = 11})->roundedCorner.sfDrawnRadii.get().bottomLeft.x,
              RADIUS * t.getScaleX());
    EXPECT_EQ(getSnapshot({.id = 11})->roundedCorner.sfDrawnRadii.get().bottomLeft.y,
              RADIUS * t.getScaleY());
    EXPECT_EQ(getSnapshot({.id = 11})->roundedCorner.sfDrawnRadii.get().bottomRight.x,
              RADIUS * t.getScaleX());
    EXPECT_EQ(getSnapshot({.id = 11})->roundedCorner.sfDrawnRadii.get().bottomRight.y,
              RADIUS * t.getScaleY());
    EXPECT_EQ(getSnapshot({.id = 11})->roundedCorner.requestedRadii, ZERO_RADIUS);
}

TEST_F(LayerSnapshotTest, childDoesNotInheritParentSettingsWhenNoCornerOverlap) {
    // ROOT
    // ├── 1 (crop rect set to contain child layer)
    // │   ├── 11
    static constexpr float RADIUS = 123.f;
    static const gui::CornerRadii ZERO_RADIUS = gui::CornerRadii(0.f);

    setBuffer(1,
              std::make_shared<renderengine::mock::FakeExternalTexture>(1000 /*width*/,
                                                                        1000 /*height*/,
                                                                        1ULL /* bufferId */,
                                                                        HAL_PIXEL_FORMAT_RGBA_8888,
                                                                        0 /*usage*/));
    setBuffer(11,
              std::make_shared<renderengine::mock::FakeExternalTexture>(200 /*width*/,
                                                                        200 /*height*/,
                                                                        2ULL /* bufferId */,
                                                                        HAL_PIXEL_FORMAT_RGBA_8888,
                                                                        0 /*usage*/));

    setRoundedCorners(1, RADIUS);

    FloatRect parentCropRect(0, 0, 1000, 1000);
    setCrop(1, parentCropRect);

    setPosition(11, 300, 300);

    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    EXPECT_EQ(getSnapshot({.id = 11})->roundedCorner.sfDrawnRadii.get(), ZERO_RADIUS);
}

TEST_F(LayerSnapshotTest, childInheritsParentSettingsWhenCropIsEmpty) {
    // ROOT
    // ├── 1 (crop rect set to contain child layer)
    // │   ├── 11
    static constexpr float RADIUS = 123.f;
    static const gui::CornerRadii ZERO_RADIUS = gui::CornerRadii(0.f);

    setBuffer(1,
              std::make_shared<renderengine::mock::FakeExternalTexture>(1000 /*width*/,
                                                                        1000 /*height*/,
                                                                        1ULL /* bufferId */,
                                                                        HAL_PIXEL_FORMAT_RGBA_8888,
                                                                        0 /*usage*/));
    // No buffer is set on child layer

    setRoundedCorners(1, RADIUS);

    FloatRect parentCropRect(0, 0, 1000, 1000);
    setCrop(1, parentCropRect);

    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    EXPECT_EQ(getSnapshot({.id = 11})->roundedCorner.sfDrawnRadii.get(), gui::CornerRadii(RADIUS));
    EXPECT_EQ(getSnapshot({.id = 11})->roundedCorner.cropRect.get(), parentCropRect);
}

TEST_F(LayerSnapshotTest, childScaledInheritsParentSettings) {
    // ROOT
    // ├── 1 (crop rect set to contain child layer)
    // │   ├── 11
    static constexpr float RADIUS = 250.f;

    setBuffer(1,
              std::make_shared<renderengine::mock::FakeExternalTexture>(1000 /*width*/,
                                                                        1000 /*height*/,
                                                                        1ULL /* bufferId */,
                                                                        HAL_PIXEL_FORMAT_RGBA_8888,
                                                                        0 /*usage*/));
    setBuffer(11,
              std::make_shared<renderengine::mock::FakeExternalTexture>(1000 /*width*/,
                                                                        1000 /*height*/,
                                                                        2ULL /* bufferId */,
                                                                        HAL_PIXEL_FORMAT_RGBA_8888,
                                                                        0 /*usage*/));

    setRoundedCorners(1, RADIUS);

    FloatRect parentCropRect(0, 0, 1000, 1000);
    setCrop(1, parentCropRect);

    // Scale child layer up
    setMatrix(11, 2.f, 0.f, 0.f, 2.f);

    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    ui::Transform t = getSnapshot({.id = 11})->localTransform.inverse();

    EXPECT_TRUE(getSnapshot({.id = 11})->roundedCorner.hasEffectiveRadii());
}

TEST_F(LayerSnapshotTest, SetClientDrawnClippedRadii) {
    static const gui::CornerRadii RADIUS = gui::CornerRadii(111.f, 222.f, 333.f, 444.f);
    static const gui::CornerRadii ZERO_RADIUS = gui::CornerRadii(0.f);
    static const gui::CornerRadii CLIPPED_RADIUS = gui::CornerRadii(111.f, 222.f, 0.f, 0.f);

    // set parent(1) crop to clip the bottom half of child(11)
    setCrop(1, Rect{1000, 500});

    setRoundedCorners(11, 111.f, 222.f, 333.f, 444.f);
    setCrop(11, Rect{1000, 1000});
    setClientDrawnCornerRadius(11, 111.f, 222.f, 0.f, 0.f, FloatRect{0, 0, 1000, 500});

    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    EXPECT_TRUE(getSnapshot({.id = 11})->roundedCorner.hasClientDrawnRadius());
    EXPECT_EQ(getSnapshot({.id = 11})->roundedCorner.sfDrawnRadii.get(), ZERO_RADIUS);
    EXPECT_EQ(getSnapshot({.id = 11})->roundedCorner.clientDrawnRadii.get(), CLIPPED_RADIUS);
}

TEST_F(LayerSnapshotTest, shouldDisableCornerRounding_EmptyClientDrawnRadii) {
    static constexpr float RADIUS = 123.f;
    static const gui::CornerRadii ZERO_RADIUS = gui::CornerRadii(0.f);
    static const gui::CornerRadii ACTUAL_RADIUS = gui::CornerRadii(RADIUS);

    setRoundedCorners(1, RADIUS);
    setCrop(1, Rect{1000, 1000});
    setClientDrawnCornerRadius(1, RADIUS, FloatRect{0, 0, 1000, 1000});

    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1})->roundedCorner.sfDrawnRadii.get(), ZERO_RADIUS);
    EXPECT_EQ(getSnapshot({.id = 1})->roundedCorner.clientDrawnRadii.get(), ACTUAL_RADIUS);

    // ClientDrawnRadii is empty -> SF draws corners
    setClientDrawnCornerRadius(1, 0.f, FloatRect{0, 0, 1000, 1000});
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1})->roundedCorner.sfDrawnRadii.get(), ACTUAL_RADIUS);
    EXPECT_EQ(getSnapshot({.id = 1})->roundedCorner.clientDrawnRadii.get(), ZERO_RADIUS);
}

TEST_F(LayerSnapshotTest, shouldDisableCornerRounding_BoundsMismatch) {
    static constexpr float RADIUS = 123.f;
    static const gui::CornerRadii ZERO_RADIUS = gui::CornerRadii(0.f);
    static const gui::CornerRadii ACTUAL_RADIUS = gui::CornerRadii(RADIUS);

    setRoundedCorners(1, RADIUS);
    setCrop(1, Rect{1000, 1000});
    setClientDrawnCornerRadius(1, RADIUS, FloatRect{0, 0, 1000, 1000});

    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1})->roundedCorner.sfDrawnRadii.get(), ZERO_RADIUS);
    EXPECT_EQ(getSnapshot({.id = 1})->roundedCorner.clientDrawnRadii.get(), ACTUAL_RADIUS);

    // Bounds don't match -> SF draws corners
    setClientDrawnCornerRadius(1, RADIUS, FloatRect{0, 0, 999, 999});
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1})->roundedCorner.sfDrawnRadii.get(), ACTUAL_RADIUS);
    EXPECT_EQ(getSnapshot({.id = 1})->roundedCorner.clientDrawnRadii.get(), ACTUAL_RADIUS);
}

TEST_F(LayerSnapshotTest, clientDrawnCornerRadiiOnlyUpdatesOnFlag) {
    static constexpr float RADIUS_A = 123.f;
    static constexpr float RADIUS_B = 456.f;
    static const gui::CornerRadii CORNER_A = gui::CornerRadii(RADIUS_A);
    static const gui::CornerRadii CORNER_B = gui::CornerRadii(RADIUS_B);

    // Set the client drawn corner radius to A
    setRoundedCorners(1, RADIUS_A);
    setCrop(1, Rect{1000, 1000});
    setClientDrawnCornerRadius(1, RADIUS_A, FloatRect{0, 0, 1000, 1000});

    // Should be A
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1})->roundedCorner.clientDrawnRadii.get(), CORNER_A);

    // Trigger an update that does NOT include eClientDrawnCornerRadiusChanged
    setAlpha(1, 0.5f);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    // Should still be A
    EXPECT_EQ(getSnapshot({.id = 1})->roundedCorner.clientDrawnRadii.get(), CORNER_A);

    // Now trigger an update includes eClientDrawnCornerRadiusChanged
    setClientDrawnCornerRadius(1, RADIUS_B, FloatRect{0, 0, 1000, 1000});
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    // Should now be B
    EXPECT_EQ(getSnapshot({.id = 1})->roundedCorner.clientDrawnRadii.get(), CORNER_B);
}

TEST_F(LayerSnapshotTest, reportedRadiiWithCornerRegionOverlap) {
    static const gui::CornerRadii RADIUS = gui::CornerRadii(111.f, 222.f, 333.f, 444.f);

    // set parent(1) crop to clip the bottom half of child(11) with some corner region overlap
    setCrop(1, Rect{1000, 900});

    setRoundedCorners(11, 111.f, 222.f, 333.f, 444.f);
    setCrop(11, Rect{1000, 1000});

    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    EXPECT_EQ(getSnapshot({.id = 11})->roundedCorner.reportedRadii, RADIUS);
}

TEST_F(LayerSnapshotTest, reportedRadiiWithoutCornerRegionOverlap) {
    static const gui::CornerRadii RADIUS = gui::CornerRadii(111.f, 222.f, 333.f, 444.f);
    static const gui::CornerRadii CLIPPED_RADIUS = gui::CornerRadii(111.f, 222.f, 0.f, 0.f);

    // set parent(1) crop to clip the bottom half of child(11) with no corner region overlap for
    // bottom right and bottom left corners
    setCrop(1, Rect{1000, 500});

    setRoundedCorners(11, 111.f, 222.f, 333.f, 444.f);
    setCrop(11, Rect{1000, 1000});

    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    EXPECT_EQ(getSnapshot({.id = 11})->roundedCorner.reportedRadii, CLIPPED_RADIUS);
}

TEST_F(LayerSnapshotTest, childInheritsParentClientDrawnCornerRadius) {
    // ROOT
    // ├── 1 (crop rect set to contain child layers )
    // │   ├── 11
    // │   │   └── 111

    static constexpr float RADIUS = 123.f;
    static const gui::CornerRadii RADII = gui::CornerRadii(RADIUS);

    setBuffer(1,
              std::make_shared<renderengine::mock::FakeExternalTexture>(1000 /*width*/,
                                                                        1000 /*height*/,
                                                                        1ULL /* bufferId */,
                                                                        HAL_PIXEL_FORMAT_RGBA_8888,
                                                                        0 /*usage*/));
    setBuffer(11,
              std::make_shared<renderengine::mock::FakeExternalTexture>(1000 /*width*/,
                                                                        1000 /*height*/,
                                                                        2ULL /* bufferId */,
                                                                        HAL_PIXEL_FORMAT_RGBA_8888,
                                                                        0 /*usage*/));

    setRoundedCorners(1, RADIUS);
    setClientDrawnCornerRadius(1, RADIUS, FloatRect{0, 0, 1000, 1000});

    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_TRUE(getSnapshot({.id = 1})->roundedCorner.hasClientDrawnRadius());
    EXPECT_TRUE(getSnapshot({.id = 11})->roundedCorner.hasEffectiveRadii());
    EXPECT_EQ(getSnapshot({.id = 11})->roundedCorner.sfDrawnRadii.get(), RADII);
}

TEST_F(LayerSnapshotTest, childIgnoreCornerRadiusOverridesParent) {
    // ROOT
    // ├── 1 (crop rect set to contain child layers )
    // │   ├── 11
    // │   │   └── 111

    static constexpr float RADIUS = 123.f;
    static const gui::CornerRadii RADII = gui::CornerRadii(RADIUS);

    setBuffer(1,
              std::make_shared<renderengine::mock::FakeExternalTexture>(1000 /*width*/,
                                                                        1000 /*height*/,
                                                                        1ULL /* bufferId */,
                                                                        HAL_PIXEL_FORMAT_RGBA_8888,
                                                                        0 /*usage*/));
    setBuffer(11,
              std::make_shared<renderengine::mock::FakeExternalTexture>(1000 /*width*/,
                                                                        1000 /*height*/,
                                                                        2ULL /* bufferId */,
                                                                        HAL_PIXEL_FORMAT_RGBA_8888,
                                                                        0 /*usage*/));
    setBuffer(111,
              std::make_shared<renderengine::mock::FakeExternalTexture>(1000 /*width*/,
                                                                        1000 /*height*/,
                                                                        3ULL /* bufferId */,
                                                                        HAL_PIXEL_FORMAT_RGBA_8888,
                                                                        0 /*usage*/));

    setRoundedCorners(1, RADIUS);

    setRoundedCorners(11, RADIUS);
    setClientDrawnCornerRadius(11, RADIUS, FloatRect{0, 0, 1000, 1000});

    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1})->roundedCorner.sfDrawnRadii.get(), RADII);
    EXPECT_EQ(getSnapshot({.id = 11})->roundedCorner.sfDrawnRadii.get(), gui::CornerRadii(0.f));
    EXPECT_EQ(getSnapshot({.id = 11})->roundedCorner.clientDrawnRadii.get(), RADII);
    EXPECT_EQ(getSnapshot({.id = 111})->roundedCorner.sfDrawnRadii.get(), RADII);
}

TEST_F(LayerSnapshotTest, childInheritsParentDisableClientDrawnRadiusOpt) {
    // ROOT
    // ├── 1 (crop rect set to contain child layers)
    // │   ├── 11
    static constexpr float RADIUS = 123.f;
    static const gui::CornerRadii ZERO_RADIUS = gui::CornerRadii(0.f);

    setRoundedCorners(1, RADIUS);
    setCrop(1, Rect{1000, 1000});

    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 11})->roundedCorner.reportedRadii, gui::CornerRadii(RADIUS));

    // Disable the optimization on the parent (Task)
    setFlags(1, layer_state_t::eRoundedCornerOptDisabled, layer_state_t::eRoundedCornerOptDisabled);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    EXPECT_TRUE(getSnapshot({.id = 11})->roundedCorner.disableClientDrawnRadii);
    EXPECT_EQ(getSnapshot({.id = 11})->roundedCorner.reportedRadii, ZERO_RADIUS);
    EXPECT_EQ(getSnapshot({.id = 11})->roundedCorner.sfDrawnRadii.get(), gui::CornerRadii(RADIUS));
}

TEST_F(LayerSnapshotTest, childInheritsParentDisableClientDrawnRadiusOptEvenIfParentNotRounded) {
    // ROOT
    // ├── 1 (Task - No rounded corners)
    // │   ├── 11 (Activity - Has rounded corners)
    static constexpr float RADIUS = 123.f;
    static const gui::CornerRadii ACTUAL_RADIUS = gui::CornerRadii(RADIUS);
    static const gui::CornerRadii ZERO_RADIUS = gui::CornerRadii(0.f);

    setRoundedCorners(11, RADIUS);
    setCrop(11, Rect{1000, 1000});

    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    // Initially optimization is enabled for child
    EXPECT_FALSE(getSnapshot({.id = 11})->roundedCorner.disableClientDrawnRadii);
    EXPECT_EQ(getSnapshot({.id = 11})->roundedCorner.reportedRadii, ACTUAL_RADIUS);

    // Disable the optimization on the parent (Task) which has NO rounded corners
    setFlags(1, layer_state_t::eRoundedCornerOptDisabled, layer_state_t::eRoundedCornerOptDisabled);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    // Child should inherit the disabled flag even though parent is not rounded
    EXPECT_TRUE(getSnapshot({.id = 11})->roundedCorner.disableClientDrawnRadii);
    EXPECT_EQ(getSnapshot({.id = 11})->roundedCorner.reportedRadii, ZERO_RADIUS);
    EXPECT_EQ(getSnapshot({.id = 11})->roundedCorner.sfDrawnRadii.get(), ACTUAL_RADIUS);
}

TEST_F(LayerSnapshotTest, disableClientDrawnRadiusOpt) {
    static constexpr float RADIUS = 123.f;
    static const gui::CornerRadii ZERO_RADIUS = gui::CornerRadii(0.f);
    static const gui::CornerRadii ACTUAL_RADIUS = gui::CornerRadii(RADIUS);

    setRoundedCorners(1, RADIUS);
    setCrop(1, Rect{1000, 1000});

    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_FALSE(getSnapshot({.id = 1})->roundedCorner.disableClientDrawnRadii);
    EXPECT_EQ(getSnapshot({.id = 1})->roundedCorner.reportedRadii, ACTUAL_RADIUS);

    // Disable optimization (Transition Start)
    setFlags(1, layer_state_t::eRoundedCornerOptDisabled, layer_state_t::eRoundedCornerOptDisabled);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    EXPECT_TRUE(getSnapshot({.id = 1})->roundedCorner.disableClientDrawnRadii);
    EXPECT_EQ(getSnapshot({.id = 1})->roundedCorner.reportedRadii, ZERO_RADIUS);
    EXPECT_EQ(getSnapshot({.id = 1})->roundedCorner.sfDrawnRadii.get(), ACTUAL_RADIUS);

    // Re-enable optimization (Transition Finish/Cleanup)
    setFlags(1, layer_state_t::eRoundedCornerOptDisabled, 0);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    EXPECT_FALSE(getSnapshot({.id = 1})->roundedCorner.disableClientDrawnRadii);
    EXPECT_EQ(getSnapshot({.id = 1})->roundedCorner.reportedRadii, ACTUAL_RADIUS);
}

TEST_F(LayerSnapshotTest, setShadowRadius) {
    static constexpr float SHADOW_RADIUS = 123.f;
    setShadowRadius(1, SHADOW_RADIUS);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot(1)->shadowSettings.length, SHADOW_RADIUS);
}

TEST_F(LayerSnapshotTest, setBorderSettings) {
    gui::BorderSettings settings;
    settings.strokeWidth = 5;
    setBorderSettings(1, settings);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot(1)->borderSettings.strokeWidth, settings.strokeWidth);
}

TEST_F(LayerSnapshotTest, setTrustedOverlayForNonVisibleInput) {
    hideLayer(1);
    setTrustedOverlay(1, gui::TrustedOverlay::ENABLED);
    Region touch{Rect{0, 0, 1000, 1000}};
    setTouchableRegion(1, touch);

    UPDATE_AND_VERIFY(mSnapshotBuilder, {2});
    EXPECT_TRUE(getSnapshot(1)->inputInfo.get().inputConfig.test(
            gui::WindowInfo::InputConfig::TRUSTED_OVERLAY));
}

TEST_F(LayerSnapshotTest, alphaChangesPropagateToInput) {
    Region touch{Rect{0, 0, 1000, 1000}};
    setTouchableRegion(1, touch);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    setAlpha(1, 0.5f);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot(1)->inputInfo.get().alpha, 0.5f);
}

TEST_F(LayerSnapshotTest, isFrontBuffered) {
    setBuffer(1,
              std::make_shared<renderengine::mock::FakeExternalTexture>(
                      1U /*width*/, 1U /*height*/, 1ULL /* bufferId */, HAL_PIXEL_FORMAT_RGBA_8888,
                      GRALLOC_USAGE_HW_TEXTURE | AHARDWAREBUFFER_USAGE_FRONT_BUFFER /*usage*/));

    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_TRUE(getSnapshot(1)->isFrontBuffered());

    setBuffer(1,
              std::make_shared<
                      renderengine::mock::FakeExternalTexture>(1U /*width*/, 1U /*height*/,
                                                               1ULL /* bufferId */,
                                                               HAL_PIXEL_FORMAT_RGBA_8888,
                                                               GRALLOC_USAGE_HW_TEXTURE /*usage*/));

    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_FALSE(getSnapshot(1)->isFrontBuffered());
}

TEST_F(LayerSnapshotTest, setSecureRootSnapshot) {
    setFlags(1, layer_state_t::eLayerSecure, layer_state_t::eLayerSecure);
    LayerSnapshotBuilder::Args args{.root = mHierarchyBuilder.getHierarchy(),
                                    .layerLifecycleManager = mLifecycleManager,
                                    .includeMetadata = false,
                                    .displays = mFrontEndDisplayInfos,
                                    .displayChanges = false,
                                    .globalShadowSettings = globalShadowSettings,
                                    .supportedLayerGenericMetadata = {},
                                    .genericLayerMetadataKeyMap = {}};
    args.rootSnapshot.isSecure = true;
    update(mSnapshotBuilder, args);

    EXPECT_TRUE(getSnapshot(1)->isSecure);
    // Ensure child is also marked as secure
    EXPECT_TRUE(getSnapshot(11)->isSecure);
}

TEST_F(LayerSnapshotTest, setSensitiveForTracingConfigForSecureLayers) {
    setFlags(11, layer_state_t::eLayerSecure, layer_state_t::eLayerSecure);

    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    EXPECT_TRUE(getSnapshot(11)->inputInfo.get().inputConfig.test(
            gui::WindowInfo::InputConfig::SENSITIVE_FOR_PRIVACY));
    EXPECT_TRUE(getSnapshot(111)->inputInfo.get().inputConfig.test(
            gui::WindowInfo::InputConfig::SENSITIVE_FOR_PRIVACY));
    EXPECT_FALSE(getSnapshot(1)->inputInfo.get().inputConfig.test(
            gui::WindowInfo::InputConfig::SENSITIVE_FOR_PRIVACY));
    EXPECT_FALSE(getSnapshot(12)->inputInfo.get().inputConfig.test(
            gui::WindowInfo::InputConfig::SENSITIVE_FOR_PRIVACY));
    EXPECT_FALSE(getSnapshot(2)->inputInfo.get().inputConfig.test(
            gui::WindowInfo::InputConfig::SENSITIVE_FOR_PRIVACY));
}

TEST_F(LayerSnapshotTest, setSensitiveForTracingFromInputWindowHandle) {
    setInputInfo(11, [](auto& inputInfo) {
        inputInfo.inputConfig |= gui::WindowInfo::InputConfig::SENSITIVE_FOR_PRIVACY;
    });

    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    EXPECT_TRUE(getSnapshot(11)->inputInfo.get().inputConfig.test(
            gui::WindowInfo::InputConfig::SENSITIVE_FOR_PRIVACY));
    EXPECT_TRUE(getSnapshot(111)->inputInfo.get().inputConfig.test(
            gui::WindowInfo::InputConfig::SENSITIVE_FOR_PRIVACY));
    EXPECT_FALSE(getSnapshot(1)->inputInfo.get().inputConfig.test(
            gui::WindowInfo::InputConfig::SENSITIVE_FOR_PRIVACY));
    EXPECT_FALSE(getSnapshot(12)->inputInfo.get().inputConfig.test(
            gui::WindowInfo::InputConfig::SENSITIVE_FOR_PRIVACY));
    EXPECT_FALSE(getSnapshot(2)->inputInfo.get().inputConfig.test(
            gui::WindowInfo::InputConfig::SENSITIVE_FOR_PRIVACY));
}

// b/314350323
TEST_F(LayerSnapshotTest, propagateDropInputMode) {
    setDropInputMode(1, gui::DropInputMode::ALL);
    LayerSnapshotBuilder::Args args{.root = mHierarchyBuilder.getHierarchy(),
                                    .layerLifecycleManager = mLifecycleManager,
                                    .includeMetadata = false,
                                    .displays = mFrontEndDisplayInfos,
                                    .displayChanges = false,
                                    .globalShadowSettings = globalShadowSettings,
                                    .supportedLayerGenericMetadata = {},
                                    .genericLayerMetadataKeyMap = {}};
    args.rootSnapshot.isSecure = true;
    update(mSnapshotBuilder, args);

    EXPECT_EQ(getSnapshot(1)->dropInputMode, gui::DropInputMode::ALL);
    // Ensure child also has the correct drop input mode regardless of whether either layer has
    // an input channel
    EXPECT_EQ(getSnapshot(11)->dropInputMode, gui::DropInputMode::ALL);
}

TEST_F(LayerSnapshotTest, NonVisibleLayerWithInput) {
    SET_FLAG_FOR_TEST(com::android::graphics::surfaceflinger::flags::
                              skip_invisible_windows_in_input,
                      false);
    LayerHierarchyTestBase::createRootLayer(3);
    setColor(3, {-1._hf, -1._hf, -1._hf});
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    std::vector<QueuedTransactionState> transactions;
    transactions.emplace_back();
    transactions.back().states.push_back({});
    transactions.back().states.front().state.what = layer_state_t::eInputInfoChanged;
    transactions.back().states.front().layerId = 3;
    auto inputInfo = transactions.back().states.front().state.editWindowInfo();
    *inputInfo = {};
    inputInfo->token = sp<BBinder>::make();
    mLifecycleManager.applyTransactions(transactions);

    update(mSnapshotBuilder);

    bool foundInputLayer = false;
    mSnapshotBuilder.forEachInputSnapshot([&](const frontend::LayerSnapshot& snapshot) {
        if (snapshot.uniqueSequence == 3) {
            foundInputLayer = true;
        }
    });
    EXPECT_TRUE(foundInputLayer);
}

TEST_F(LayerSnapshotTest, NonVisibleLayerWithInputShouldNotBeIncluded) {
    SET_FLAG_FOR_TEST(com::android::graphics::surfaceflinger::flags::
                              skip_invisible_windows_in_input,
                      true);
    LayerHierarchyTestBase::createRootLayer(3);
    setColor(3, {-1._hf, -1._hf, -1._hf});
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    std::vector<QueuedTransactionState> transactions;
    transactions.emplace_back();
    transactions.back().states.push_back({});
    transactions.back().states.front().state.what = layer_state_t::eInputInfoChanged;
    transactions.back().states.front().layerId = 3;
    auto inputInfo = transactions.back().states.front().state.editWindowInfo();
    *inputInfo = {};
    inputInfo->token = sp<BBinder>::make();
    hideLayer(3);
    mLifecycleManager.applyTransactions(transactions);

    update(mSnapshotBuilder);

    bool foundInputLayer = false;
    mSnapshotBuilder.forEachInputSnapshot([&](const frontend::LayerSnapshot& snapshot) {
        if (snapshot.uniqueSequence == 3) {
            EXPECT_TRUE(snapshot.inputInfo.get().inputConfig.test(
                    gui::WindowInfo::InputConfig::NOT_VISIBLE));
            EXPECT_FALSE(snapshot.isVisible);
            foundInputLayer = true;
        }
    });
    EXPECT_FALSE(foundInputLayer);
}

TEST_F(LayerSnapshotTest, ForEachNullableSnapshotsWithPredicate) {
    std::vector<uint32_t> visitedUniqueSequences;
    mSnapshotBuilder.forEachNonNullSnapshot(
            [&](const std::unique_ptr<frontend::LayerSnapshot>& snapshot) {
                visitedUniqueSequences.push_back(snapshot->uniqueSequence);
            },
            [](const frontend::LayerSnapshot& snapshot) { return snapshot.uniqueSequence == 111; });
    EXPECT_EQ(visitedUniqueSequences.size(), 1u);
    EXPECT_EQ(visitedUniqueSequences[0], 111u);
}

TEST_F(LayerSnapshotTest, canOccludePresentation) {
    setFlags(12, layer_state_t::eCanOccludePresentation, layer_state_t::eCanOccludePresentation);
    LayerSnapshotBuilder::Args args{.root = mHierarchyBuilder.getHierarchy(),
                                    .layerLifecycleManager = mLifecycleManager,
                                    .includeMetadata = false,
                                    .displays = mFrontEndDisplayInfos,
                                    .displayChanges = false,
                                    .globalShadowSettings = globalShadowSettings,
                                    .supportedLayerGenericMetadata = {},
                                    .genericLayerMetadataKeyMap = {}};
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    EXPECT_EQ(getSnapshot(1)->inputInfo.get().canOccludePresentation, false);

    // ensure we can set the property on the window info for layer and all its children
    EXPECT_EQ(getSnapshot(12)->inputInfo.get().canOccludePresentation, true);
    EXPECT_EQ(getSnapshot(121)->inputInfo.get().canOccludePresentation, true);
    EXPECT_EQ(getSnapshot(1221)->inputInfo.get().canOccludePresentation, true);
}

TEST_F(LayerSnapshotTest, mirroredHierarchyIgnoresLocalTransform) {
    reparentLayer(12, UNASSIGNED_LAYER_ID);
    setPosition(11, 2, 20);
    setPosition(111, 20, 200);
    mirrorLayer(/*layer*/ 14, /*parent*/ 1, /*layerToMirror*/ 11);
    std::vector<uint32_t> expected = {1, 11, 111, 13, 14, 11, 111, 2};
    UPDATE_AND_VERIFY(mSnapshotBuilder, expected);

    // mirror root has no position set
    EXPECT_EQ(getSnapshot({.id = 11, .mirrorRootIds = 14u})->localTransform.tx(), 0);
    EXPECT_EQ(getSnapshot({.id = 11, .mirrorRootIds = 14u})->localTransform.ty(), 0);
    // original root still has a position
    EXPECT_EQ(getSnapshot({.id = 11})->localTransform.tx(), 2);
    EXPECT_EQ(getSnapshot({.id = 11})->localTransform.ty(), 20);

    // mirror child still has the correct position
    EXPECT_EQ(getSnapshot({.id = 111, .mirrorRootIds = 14u})->localTransform.tx(), 20);
    EXPECT_EQ(getSnapshot({.id = 111, .mirrorRootIds = 14u})->localTransform.ty(), 200);
    EXPECT_EQ(getSnapshot({.id = 111, .mirrorRootIds = 14u})->geomLayerTransform.get().tx(), 20);
    EXPECT_EQ(getSnapshot({.id = 111, .mirrorRootIds = 14u})->geomLayerTransform.get().ty(), 200);

    // original child still has the correct position including its parent's position
    EXPECT_EQ(getSnapshot({.id = 111})->localTransform.tx(), 20);
    EXPECT_EQ(getSnapshot({.id = 111})->localTransform.ty(), 200);
    EXPECT_EQ(getSnapshot({.id = 111})->geomLayerTransform.get().tx(), 22);
    EXPECT_EQ(getSnapshot({.id = 111})->geomLayerTransform.get().ty(), 220);
}

TEST_F(LayerSnapshotTest, overrideParentTrustedOverlayState) {
    hideLayer(1);
    setTrustedOverlay(1, gui::TrustedOverlay::ENABLED);

    Region touch{Rect{0, 0, 1000, 1000}};
    setTouchableRegion(1, touch);
    setTouchableRegion(11, touch);
    setTouchableRegion(111, touch);

    UPDATE_AND_VERIFY(mSnapshotBuilder, {2});
    EXPECT_TRUE(getSnapshot(1)->inputInfo.get().inputConfig.test(
            gui::WindowInfo::InputConfig::TRUSTED_OVERLAY));
    EXPECT_TRUE(getSnapshot(11)->inputInfo.get().inputConfig.test(
            gui::WindowInfo::InputConfig::TRUSTED_OVERLAY));
    EXPECT_TRUE(getSnapshot(111)->inputInfo.get().inputConfig.test(
            gui::WindowInfo::InputConfig::TRUSTED_OVERLAY));

    // disable trusted overlay and override parent state
    setTrustedOverlay(11, gui::TrustedOverlay::DISABLED);
    UPDATE_AND_VERIFY(mSnapshotBuilder, {2});
    EXPECT_TRUE(getSnapshot(1)->inputInfo.get().inputConfig.test(
            gui::WindowInfo::InputConfig::TRUSTED_OVERLAY));
    EXPECT_FALSE(getSnapshot(11)->inputInfo.get().inputConfig.test(
            gui::WindowInfo::InputConfig::TRUSTED_OVERLAY));
    EXPECT_FALSE(getSnapshot(111)->inputInfo.get().inputConfig.test(
            gui::WindowInfo::InputConfig::TRUSTED_OVERLAY));

    // unset state and go back to default behavior of inheriting
    // state
    setTrustedOverlay(11, gui::TrustedOverlay::UNSET);
    UPDATE_AND_VERIFY(mSnapshotBuilder, {2});
    EXPECT_TRUE(getSnapshot(1)->inputInfo.get().inputConfig.test(
            gui::WindowInfo::InputConfig::TRUSTED_OVERLAY));
    EXPECT_TRUE(getSnapshot(11)->inputInfo.get().inputConfig.test(
            gui::WindowInfo::InputConfig::TRUSTED_OVERLAY));
    EXPECT_TRUE(getSnapshot(111)->inputInfo.get().inputConfig.test(
            gui::WindowInfo::InputConfig::TRUSTED_OVERLAY));
}

static constexpr const FloatRect LARGE_FLOAT_RECT{std::numeric_limits<float>::min(),
                                                  std::numeric_limits<float>::min(),
                                                  std::numeric_limits<float>::max(),
                                                  std::numeric_limits<float>::max()};
TEST_F(LayerSnapshotTest, layerVisibleByDefault) {
    DisplayInfo info;
    info.info.logicalHeight = 1000000;
    info.info.logicalWidth = 1000000;
    mFrontEndDisplayInfos.emplace_or_replace(ui::LayerStack::fromValue(1), info);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_FALSE(getSnapshot(1)->isHiddenByPolicy());
}

TEST_F(LayerSnapshotTest, hideLayerWithZeroMatrix) {
    DisplayInfo info;
    info.info.logicalHeight = 1000000;
    info.info.logicalWidth = 1000000;
    mFrontEndDisplayInfos.emplace_or_replace(ui::LayerStack::fromValue(1), info);
    setMatrix(1, 0.f, 0.f, 0.f, 0.f);
    UPDATE_AND_VERIFY(mSnapshotBuilder, {2});
    EXPECT_TRUE(getSnapshot(1)->isHiddenByPolicy());
}

TEST_F(LayerSnapshotTest, hideLayerWithInfMatrix) {
    DisplayInfo info;
    info.info.logicalHeight = 1000000;
    info.info.logicalWidth = 1000000;
    mFrontEndDisplayInfos.emplace_or_replace(ui::LayerStack::fromValue(1), info);
    setMatrix(1, std::numeric_limits<float>::infinity(), 0.f, 0.f,
              std::numeric_limits<float>::infinity());
    UPDATE_AND_VERIFY(mSnapshotBuilder, {2});
    EXPECT_TRUE(getSnapshot(1)->isHiddenByPolicy());
}

TEST_F(LayerSnapshotTest, hideLayerWithNanMatrix) {
    DisplayInfo info;
    info.info.logicalHeight = 1000000;
    info.info.logicalWidth = 1000000;
    mFrontEndDisplayInfos.emplace_or_replace(ui::LayerStack::fromValue(1), info);
    setMatrix(1, std::numeric_limits<float>::quiet_NaN(), 0.f, 0.f,
              std::numeric_limits<float>::quiet_NaN());
    UPDATE_AND_VERIFY(mSnapshotBuilder, {2});
    EXPECT_TRUE(getSnapshot(1)->isHiddenByPolicy());
}

TEST_F(LayerSnapshotTest, edgeExtensionPropagatesInHierarchy) {
    setCrop(1, Rect(0, 0, 20, 20));
    setBuffer(1221,
              std::make_shared<renderengine::mock::FakeExternalTexture>(20 /* width */,
                                                                        20 /* height */,
                                                                        42ULL /* bufferId */,
                                                                        HAL_PIXEL_FORMAT_RGBA_8888,
                                                                        0 /*usage*/));
    setEdgeExtensionEffect(12, LEFT);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    EXPECT_TRUE(getSnapshot({.id = 12})->edgeExtensionEffect.extendsEdge(LEFT));
    EXPECT_TRUE(getSnapshot({.id = 121})->edgeExtensionEffect.extendsEdge(LEFT));
    EXPECT_TRUE(getSnapshot({.id = 1221})->edgeExtensionEffect.extendsEdge(LEFT));

    setEdgeExtensionEffect(12, RIGHT);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    EXPECT_TRUE(getSnapshot({.id = 12})->edgeExtensionEffect.extendsEdge(RIGHT));
    EXPECT_TRUE(getSnapshot({.id = 121})->edgeExtensionEffect.extendsEdge(RIGHT));
    EXPECT_TRUE(getSnapshot({.id = 1221})->edgeExtensionEffect.extendsEdge(RIGHT));

    setEdgeExtensionEffect(12, TOP);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    EXPECT_TRUE(getSnapshot({.id = 12})->edgeExtensionEffect.extendsEdge(TOP));
    EXPECT_TRUE(getSnapshot({.id = 121})->edgeExtensionEffect.extendsEdge(TOP));
    EXPECT_TRUE(getSnapshot({.id = 1221})->edgeExtensionEffect.extendsEdge(TOP));

    setEdgeExtensionEffect(12, BOTTOM);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    EXPECT_TRUE(getSnapshot({.id = 12})->edgeExtensionEffect.extendsEdge(BOTTOM));
    EXPECT_TRUE(getSnapshot({.id = 121})->edgeExtensionEffect.extendsEdge(BOTTOM));
    EXPECT_TRUE(getSnapshot({.id = 1221})->edgeExtensionEffect.extendsEdge(BOTTOM));
}

TEST_F(LayerSnapshotTest, leftEdgeExtensionIncreaseBoundSizeWithinCrop) {
    // The left bound is extended when shifting to the right
    setCrop(1, Rect(0, 0, 20, 20));
    const int texSize = 10;
    setBuffer(1221,
              std::make_shared<renderengine::mock::FakeExternalTexture>(texSize /* width */,
                                                                        texSize /* height*/,
                                                                        42ULL /* bufferId */,
                                                                        HAL_PIXEL_FORMAT_RGBA_8888,
                                                                        0 /*usage*/));
    const float translation = 5.0;
    setPosition(12, translation, 0);
    setEdgeExtensionEffect(12, LEFT);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1221})->transformedBounds.get().right, texSize + translation);
    EXPECT_LT(getSnapshot({.id = 1221})->transformedBounds.get().left, translation);
    EXPECT_GE(getSnapshot({.id = 1221})->transformedBounds.get().left, 0.0);
}

TEST_F(LayerSnapshotTest, rightEdgeExtensionIncreaseBoundSizeWithinCrop) {
    // The right bound is extended when shifting to the left
    const int crop = 20;
    setCrop(1, Rect(0, 0, crop, crop));
    const int texSize = 10;
    setBuffer(1221,
              std::make_shared<renderengine::mock::FakeExternalTexture>(texSize /* width */,
                                                                        texSize /* height*/,
                                                                        42ULL /* bufferId */,
                                                                        HAL_PIXEL_FORMAT_RGBA_8888,
                                                                        0 /*usage*/));
    const float translation = -5.0;
    setPosition(12, translation, 0);
    setEdgeExtensionEffect(12, RIGHT);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1221})->transformedBounds.get().left, 0);
    EXPECT_GT(getSnapshot({.id = 1221})->transformedBounds.get().right, texSize + translation);
    EXPECT_LE(getSnapshot({.id = 1221})->transformedBounds.get().right, (float)crop);
}

TEST_F(LayerSnapshotTest, topEdgeExtensionIncreaseBoundSizeWithinCrop) {
    // The top bound is extended when shifting to the bottom
    setCrop(1, Rect(0, 0, 20, 20));
    const int texSize = 10;
    setBuffer(1221,
              std::make_shared<renderengine::mock::FakeExternalTexture>(texSize /* width */,
                                                                        texSize /* height*/,
                                                                        42ULL /* bufferId */,
                                                                        HAL_PIXEL_FORMAT_RGBA_8888,
                                                                        0 /*usage*/));
    const float translation = 5.0;
    setPosition(12, 0, translation);
    setEdgeExtensionEffect(12, TOP);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1221})->transformedBounds.get().bottom, texSize + translation);
    EXPECT_LT(getSnapshot({.id = 1221})->transformedBounds.get().top, translation);
    EXPECT_GE(getSnapshot({.id = 1221})->transformedBounds.get().top, 0.0);
}

TEST_F(LayerSnapshotTest, bottomEdgeExtensionIncreaseBoundSizeWithinCrop) {
    // The bottom bound is extended when shifting to the top
    const int crop = 20;
    setCrop(1, Rect(0, 0, crop, crop));
    const int texSize = 10;
    setBuffer(1221,
              std::make_shared<renderengine::mock::FakeExternalTexture>(texSize /* width */,
                                                                        texSize /* height*/,
                                                                        42ULL /* bufferId */,
                                                                        HAL_PIXEL_FORMAT_RGBA_8888,
                                                                        0 /*usage*/));
    const float translation = -5.0;
    setPosition(12, 0, translation);
    setEdgeExtensionEffect(12, BOTTOM);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1221})->transformedBounds.get().top, 0);
    EXPECT_GT(getSnapshot({.id = 1221})->transformedBounds.get().bottom, texSize - translation);
    EXPECT_LE(getSnapshot({.id = 1221})->transformedBounds.get().bottom, (float)crop);
}

TEST_F(LayerSnapshotTest, multipleEdgeExtensionIncreaseBoundSizeWithinCrop) {
    // The left bound is extended when shifting to the right
    const int crop = 20;
    setCrop(1, Rect(0, 0, crop, crop));
    const int texSize = 10;
    setBuffer(1221,
              std::make_shared<renderengine::mock::FakeExternalTexture>(texSize /* width */,
                                                                        texSize /* height*/,
                                                                        42ULL /* bufferId */,
                                                                        HAL_PIXEL_FORMAT_RGBA_8888,
                                                                        0 /*usage*/));
    const float translation = 5.0;
    setPosition(12, translation, translation);
    setEdgeExtensionEffect(12, LEFT | RIGHT | TOP | BOTTOM);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_GT(getSnapshot({.id = 1221})->transformedBounds.get().right, texSize + translation);
    EXPECT_LE(getSnapshot({.id = 1221})->transformedBounds.get().right, (float)crop);
    EXPECT_LT(getSnapshot({.id = 1221})->transformedBounds.get().left, translation);
    EXPECT_GE(getSnapshot({.id = 1221})->transformedBounds.get().left, 0.0);
    EXPECT_GT(getSnapshot({.id = 1221})->transformedBounds.get().bottom, texSize + translation);
    EXPECT_LE(getSnapshot({.id = 1221})->transformedBounds.get().bottom, (float)crop);
    EXPECT_LT(getSnapshot({.id = 1221})->transformedBounds.get().top, translation);
    EXPECT_GE(getSnapshot({.id = 1221})->transformedBounds.get().top, 0);
}

TEST_F(LayerSnapshotTest, shouldUpdateInputWhenNoInputInfo) {
    // If a layer has no buffer or no color, it doesn't have an input info
    setColor(111, {-1._hf, -1._hf, -1._hf});
    UPDATE_AND_VERIFY(mSnapshotBuilder, {1, 11, 12, 121, 122, 1221, 13, 2});
    EXPECT_FALSE(getSnapshot(111)->hasInputInfo());

    setBuffer(111);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    EXPECT_TRUE(getSnapshot(111)->hasInputInfo());
    EXPECT_TRUE(getSnapshot(111)->inputInfo.get().inputConfig.test(
            gui::WindowInfo::InputConfig::NO_INPUT_CHANNEL));
}

// content dirty test
TEST_F(LayerSnapshotTest, contentDirtyWhenParentAlphaChanges) {
    setAlpha(1, 0.5);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_TRUE(getSnapshot(1)->contentDirty.get());
    EXPECT_TRUE(getSnapshot(11)->contentDirty.get());
    EXPECT_TRUE(getSnapshot(111)->contentDirty.get());

    // subsequent updates clear the dirty bit
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_FALSE(getSnapshot(1)->contentDirty.get());
    EXPECT_FALSE(getSnapshot(11)->contentDirty.get());
    EXPECT_FALSE(getSnapshot(111)->contentDirty.get());
}

TEST_F(LayerSnapshotTest, contentDirtyWhenAutoRefresh) {
    setAutoRefresh(1, true);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_TRUE(getSnapshot(1)->contentDirty.get());

    // subsequent updates don't clear the dirty bit
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_TRUE(getSnapshot(1)->contentDirty.get());

    // second update after removing auto refresh will clear content dirty
    setAutoRefresh(1, false);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_FALSE(getSnapshot(1)->contentDirty.get());
}

TEST_F(LayerSnapshotTest, contentDirtyWhenColorChanges) {
    setColor(1, {1, 2, 3});
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_TRUE(getSnapshot(1)->contentDirty.get());

    // subsequent updates clear the dirty bit
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_FALSE(getSnapshot(1)->contentDirty.get());
}

TEST_F(LayerSnapshotTest, contentDirtyWhenParentGeometryChanges) {
    setPosition(1, 2, 3);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_TRUE(getSnapshot(1)->contentDirty.get());

    // subsequent updates clear the dirty bit
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_FALSE(getSnapshot(1)->contentDirty.get());
}
TEST_F(LayerSnapshotTest, shouldUpdatePictureProfileHandle) {
    std::vector<QueuedTransactionState> transactions;
    transactions.emplace_back();
    transactions.back().states.push_back({});
    transactions.back().states.back().layerId = 1;
    transactions.back().states.back().state.layerId = 1;
    transactions.back().states.back().state.what = layer_state_t::ePictureProfileHandleChanged;
    transactions.back().states.back().state.pictureProfileHandle = PictureProfileHandle(3);

    mLifecycleManager.applyTransactions(transactions);
    EXPECT_EQ(mLifecycleManager.getGlobalChanges(), RequestedLayerState::Changes::Content);

    update(mSnapshotBuilder);

    EXPECT_EQ(getSnapshot(1)->clientChanges, layer_state_t::ePictureProfileHandleChanged);
    EXPECT_EQ(getSnapshot(1)->pictureProfileHandle, PictureProfileHandle(3));
}

TEST_F(LayerSnapshotTest, shouldUpdatePictureProfilePriorityFromAppContentPriority) {
    {
        std::vector<QueuedTransactionState> transactions;
        transactions.emplace_back();
        transactions.back().states.push_back({});
        transactions.back().states.back().layerId = 1;
        transactions.back().states.back().state.layerId = 1;
        transactions.back().states.back().state.what = layer_state_t::eAppContentPriorityChanged;
        transactions.back().states.back().state.appContentPriority = 1;
        transactions.back().states.push_back({});
        transactions.back().states.back().layerId = 2;
        transactions.back().states.back().state.layerId = 2;
        transactions.back().states.back().state.what = layer_state_t::eAppContentPriorityChanged;
        transactions.back().states.back().state.appContentPriority = -1;

        mLifecycleManager.applyTransactions(transactions);
        EXPECT_EQ(mLifecycleManager.getGlobalChanges(), RequestedLayerState::Changes::Content);

        update(mSnapshotBuilder);

        EXPECT_GT(getSnapshot(1)->pictureProfilePriority, getSnapshot(2)->pictureProfilePriority);
        EXPECT_EQ(getSnapshot(1)->pictureProfilePriority - getSnapshot(2)->pictureProfilePriority,
                  2);
    }
    {
        std::vector<QueuedTransactionState> transactions;
        transactions.emplace_back();
        transactions.back().states.push_back({});
        transactions.back().states.back().layerId = 1;
        transactions.back().states.back().state.layerId = 1;
        transactions.back().states.back().state.what = layer_state_t::eAppContentPriorityChanged;
        transactions.back().states.back().state.appContentPriority = INT_MIN;
        transactions.back().states.push_back({});
        transactions.back().states.back().layerId = 2;
        transactions.back().states.back().state.layerId = 2;
        transactions.back().states.back().state.what = layer_state_t::eAppContentPriorityChanged;
        transactions.back().states.back().state.appContentPriority = INT_MAX;

        mLifecycleManager.applyTransactions(transactions);
        EXPECT_EQ(mLifecycleManager.getGlobalChanges(), RequestedLayerState::Changes::Content);

        update(mSnapshotBuilder);

        EXPECT_GT(getSnapshot(2)->pictureProfilePriority, getSnapshot(1)->pictureProfilePriority);
    }
}

// Test that child layers of the stop layer are hidden.
TEST_F(LayerSnapshotTest, stopLayer_hidesChildren) {
    setStopLayer(1, 122);

    std::vector<uint32_t> expected = {1, 11, 111, 12, 121, 2};
    UPDATE_AND_VERIFY(mSnapshotBuilder, expected);
}

// Test that if a layer specifies itself as a stop layer, then it is hidden.
TEST_F(LayerSnapshotTest, stopLayer_hidesSelf) {
    setStopLayer(122, 122);

    std::vector<uint32_t> expected = {1, 11, 111, 12, 121, 13, 2};
    UPDATE_AND_VERIFY(mSnapshotBuilder, expected);
}

// Test that siblings z-ordered above a stop layer are hidden.
TEST_F(LayerSnapshotTest, stopLayer_hidesSiblings) {
    setStopLayer(1, 121);

    std::vector<uint32_t> expected = {1, 11, 111, 12, 2};
    UPDATE_AND_VERIFY(mSnapshotBuilder, expected);
}

// Test that children z-ordered below the stop layer aren't hidden.
TEST_F(LayerSnapshotTest, stopLayer_doesntHideZOrderedBelowChildren) {
    setZ(121, -1);
    setStopLayer(1, 12);

    std::vector<uint32_t> expected = {1, 11, 111, 121, 2};
    UPDATE_AND_VERIFY(mSnapshotBuilder, expected);
}

// Test that relative children are hidden by the stop layer.
TEST_F(LayerSnapshotTest, stopLayer_hidesRelativeChild) {
    reparentRelativeLayer(111, 12);
    setStopLayer(1, 12);

    std::vector<uint32_t> expected = {1, 11, 2};
    UPDATE_AND_VERIFY(mSnapshotBuilder, expected);
}

// Test that detached children aren't hidden by the stop layer.
TEST_F(LayerSnapshotTest, stopLayer_doesntHideDetachedChildren) {
    reparentRelativeLayer(121, 11);
    setStopLayer(1, 12);

    std::vector<uint32_t> expected = {1, 11, 111, 121, 2};
    UPDATE_AND_VERIFY(mSnapshotBuilder, expected);
}

// Test that stop layers work on hierarchies with a single root layer.
TEST_F(LayerSnapshotTest, stopLayer_singleRoot) {
    setStopLayer(1, 11);

    LayerHierarchy root = mHierarchyBuilder.getPartialHierarchy(1, /*childrenOnly=*/false);
    LayerSnapshotBuilder::Args args{.root = root,
                                    .layerLifecycleManager = mLifecycleManager,
                                    .includeMetadata = false,
                                    .displays = mFrontEndDisplayInfos,
                                    .displayChanges = false,
                                    .globalShadowSettings = globalShadowSettings,
                                    .supportedLayerGenericMetadata = {},
                                    .genericLayerMetadataKeyMap = {}};
    mSnapshotBuilder.update(args);

    std::vector<uint32_t> expectedVisibleLayers = {1};
    std::vector<uint32_t> actualVisibleLayers;
    mSnapshotBuilder.forEachVisibleSnapshot([&actualVisibleLayers](const LayerSnapshot& snapshot) {
        actualVisibleLayers.push_back(snapshot.path.id);
    });
    EXPECT_EQ(expectedVisibleLayers, actualVisibleLayers);
}

// Test two stop layers where there's no interaction between the two stop layers.
TEST_F(LayerSnapshotTest, stopLayer_multipleStopLayers_parentAfterChild) {
    setStopLayer(1, 13);
    setStopLayer(11, 111);

    std::vector<uint32_t> expected = {1, 11, 12, 121, 122, 1221, 2};
    UPDATE_AND_VERIFY(mSnapshotBuilder, expected);
}

// Test two stop layers where the hierarchy containing the second stop layer is hidden.
TEST_F(LayerSnapshotTest, stopLayer_multipleStopLayers_childHidden) {
    setStopLayer(1, 12);
    setStopLayer(12, 122);

    std::vector<uint32_t> expected = {1, 11, 111, 2};
    UPDATE_AND_VERIFY(mSnapshotBuilder, expected);
}

// Test two stop layers where the stop layer specified lower in the hierarchy overrides
// the stop layer specified higher in the hierarchy.
TEST_F(LayerSnapshotTest, stopLayer_multipleStopLayers_childStopLayerOverridden) {
    setStopLayer(1, 121);
    setStopLayer(12, 122);

    std::vector<uint32_t> expected = {1, 11, 111, 12, 2};
    UPDATE_AND_VERIFY(mSnapshotBuilder, expected);
}

// Test two stop layers where the stop layer specified higher in the hierarchy applies because
// it appears before the stop layer applied lower in the hierarchy.
TEST_F(LayerSnapshotTest, stopLayer_multipleStopLayers_childApplied) {
    setStopLayer(1, 13);
    setStopLayer(11, 111);

    std::vector<uint32_t> expected = {1, 11, 12, 121, 122, 1221, 2};
    UPDATE_AND_VERIFY(mSnapshotBuilder, expected);
}

TEST_F(LayerSnapshotTest, stopLayer_inputVisibilityCorrectAfterGeometryChange) {
    setTouchableRegion(122, Region(Rect(0, 0, 100, 100)));
    setTouchableRegion(13, Region(Rect(0, 0, 100, 100)));
    setStopLayer(1, 122);

    UPDATE_AND_VERIFY(mSnapshotBuilder, {1, 11, 111, 12, 121, 2});
    EXPECT_TRUE(getSnapshot(122)->inputInfo.get().inputConfig.test(
            gui::WindowInfo::InputConfig::NOT_VISIBLE));
    EXPECT_TRUE(getSnapshot(13)->inputInfo.get().inputConfig.test(
            gui::WindowInfo::InputConfig::NOT_VISIBLE));

    setPosition(1, 10, 20);
    UPDATE_AND_VERIFY(mSnapshotBuilder, {1, 11, 111, 12, 121, 2});
    EXPECT_TRUE(getSnapshot(122)->inputInfo.get().inputConfig.test(
            gui::WindowInfo::InputConfig::NOT_VISIBLE));
    EXPECT_TRUE(getSnapshot(13)->inputInfo.get().inputConfig.test(
            gui::WindowInfo::InputConfig::NOT_VISIBLE));
}

// Test that the stop layer works on mirrored hierarchies.
TEST_F(LayerSnapshotTest, stopLayer_mirrorHierarchy) {
    createDisplayMirrorLayer(3, ui::LayerStack::fromValue(0), 121);
    setLayerStack(3, 1);

    std::vector<uint32_t> expected = {1, 11, 111, 12, 121, 122, 1221, 13, 2, 3, 1, 11, 111, 12};
    UPDATE_AND_VERIFY(mSnapshotBuilder, expected);
}

TEST_F(LayerSnapshotTest, systemContentPriorityPassedToChildLayers) {
    setSystemContentPriority(11, 1);
    setSystemContentPriority(12, 2);

    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_EQ(getSnapshot({.id = 1})->systemContentPriority,
              gui::ISystemContentPriorityConstants::Unset);
    EXPECT_EQ(getSnapshot({.id = 11})->systemContentPriority, 1);
    EXPECT_EQ(getSnapshot({.id = 12})->systemContentPriority, 2);
    EXPECT_EQ(getSnapshot({.id = 122})->systemContentPriority, 2);
    EXPECT_EQ(getSnapshot({.id = 1221})->systemContentPriority, 2);
}

TEST_F(LayerSnapshotTest, ExclusionMaskFiltersLayers) {
    // Set composition filter flag for layer 11
    std::vector<QueuedTransactionState> transactions;
    transactions.emplace_back();
    transactions.back().states.push_back({});
    transactions.back().states.front().state.what = layer_state_t::eCompositionFilterFlagChanged;
    transactions.back().states.front().state.compositionFilterFlag = 1u << 2;
    transactions.back().states.front().layerId = 11;
    transactions.back().states.front().state.layerId = 11;
    mLifecycleManager.applyTransactions(transactions);

    // Update with exclusion mask that matches the flag
    LayerSnapshotBuilder::Args args{.root = mHierarchyBuilder.getHierarchy(),
                                    .layerLifecycleManager = mLifecycleManager,
                                    .includeMetadata = false,
                                    .displays = mFrontEndDisplayInfos,
                                    .globalShadowSettings = globalShadowSettings,
                                    .supportedLayerGenericMetadata = {},
                                    .genericLayerMetadataKeyMap = {},
                                    .exclusionMask = 1u << 2};
    update(mSnapshotBuilder, args);

    // Layer 11 should be hidden by policy
    EXPECT_TRUE(getSnapshot(11)->isHiddenByPolicyFromParent);
    // Children should also be hidden
    EXPECT_TRUE(getSnapshot(111)->isHiddenByPolicyFromParent);

    // Update with exclusion mask that DOES NOT match
    args.exclusionMask = 1u << 3;
    update(mSnapshotBuilder, args);

    // Layer 11 should NOT be hidden by policy
    EXPECT_FALSE(getSnapshot(11)->isHiddenByPolicyFromParent);
}

TEST_F(LayerSnapshotTest, ExclusionMaskInheritance) {
    // Set composition filter flag for layer 11
    ResolvedComposerState state;
    state.state.what = layer_state_t::eCompositionFilterFlagChanged;
    state.state.compositionFilterFlag = 1u << 2;
    state.layerId = 11;
    state.state.layerId = 11;

    QueuedTransactionState transaction;
    transaction.states.push_back(std::move(state));

    std::vector<QueuedTransactionState> transactions;
    transactions.push_back(std::move(transaction));
    mLifecycleManager.applyTransactions(transactions);

    LayerSnapshotBuilder::Args args{.root = mHierarchyBuilder.getHierarchy(),
                                    .layerLifecycleManager = mLifecycleManager,
                                    .includeMetadata = false,
                                    .displays = mFrontEndDisplayInfos,
                                    .globalShadowSettings = globalShadowSettings,
                                    .supportedLayerGenericMetadata = {},
                                    .genericLayerMetadataKeyMap = {}};
    update(mSnapshotBuilder, args);

    // parent layer 11 has the compositionFilterFlag set
    EXPECT_EQ(getSnapshot(11)->outputFilter.get().filterMask, 1u << 2);
    // its child should inherit the flag
    EXPECT_EQ(getSnapshot(111)->outputFilter.get().filterMask, 1u << 2);
}

TEST_F(LayerSnapshotTest, snapshotContainsFilterUid) {
    LayerCreationArgs args(std::make_optional<uint32_t>(200));
    args.name = "testlayer";
    args.addToRoot = true;
    args.ownerUid = 1234;

    std::vector<std::unique_ptr<RequestedLayerState>> layers;
    layers.emplace_back(std::make_unique<RequestedLayerState>(args));
    mLifecycleManager.addLayers(std::move(layers));

    std::vector<uint32_t> expected = STARTING_ZORDER;
    expected.push_back(200);
    UPDATE_AND_VERIFY(mSnapshotBuilder, expected);

    EXPECT_EQ(getSnapshot(200)->outputFilter.get().filterUid, gui::Uid{1234});
}

TEST_F(LayerSnapshotTest, signaledAcquireFenceIsNoFence) {
    SET_FLAG_FOR_TEST(flags::optimize_signaled_fence, true);

    std::vector<QueuedTransactionState> transactions;
    transactions.emplace_back();
    transactions.back().states.push_back({});

    auto& state = transactions.back().states.front();
    state.state.what = layer_state_t::eBufferChanged;
    state.layerId = 1;

    sp<Fence> fence = sp<Fence>::make();

    state.externalTexture =
            std::make_shared<renderengine::mock::FakeExternalTexture>(1U /*width*/, 1U /*height*/,
                                                                      1ULL /* bufferId */,
                                                                      HAL_PIXEL_FORMAT_RGBA_8888,
                                                                      0 /*usage*/);

    auto bufferData =
            std::make_shared<fake::BufferData>(1ULL /* bufferId */, 1U /*width*/, 1U /*height*/,
                                               HAL_PIXEL_FORMAT_RGBA_8888, 0 /*usage*/);
    bufferData->flags |= BufferData::BufferDataChange::fenceChanged;
    bufferData->acquireFence = fence;
    state.state.bufferData = bufferData;

    transactions.back().latchedFenceState = LatchedFenceState::LatchedSignaled;

    mLifecycleManager.applyTransactions(transactions);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    EXPECT_EQ(getSnapshot({.id = 1})->acquireFence, Fence::NO_FENCE);
}

TEST_F(LayerSnapshotTest, signaledAcquireFenceIsPreservedIfFlagDisabled) {
    SET_FLAG_FOR_TEST(flags::optimize_signaled_fence, false);

    std::vector<QueuedTransactionState> transactions;
    transactions.emplace_back();
    transactions.back().states.push_back({});

    auto& state = transactions.back().states.front();
    state.state.what = layer_state_t::eBufferChanged;
    state.layerId = 1;

    sp<Fence> fence = sp<Fence>::make();

    state.externalTexture =
            std::make_shared<renderengine::mock::FakeExternalTexture>(1U /*width*/, 1U /*height*/,
                                                                      1ULL /* bufferId */,
                                                                      HAL_PIXEL_FORMAT_RGBA_8888,
                                                                      0 /*usage*/);

    auto bufferData =
            std::make_shared<fake::BufferData>(1ULL /* bufferId */, 1U /*width*/, 1U /*height*/,
                                               HAL_PIXEL_FORMAT_RGBA_8888, 0 /*usage*/);
    bufferData->flags |= BufferData::BufferDataChange::fenceChanged;
    bufferData->acquireFence = fence;
    state.state.bufferData = bufferData;

    transactions.back().latchedFenceState = LatchedFenceState::LatchedSignaled;

    mLifecycleManager.applyTransactions(transactions);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    EXPECT_EQ(getSnapshot({.id = 1})->acquireFence, fence);
}

TEST_F(LayerSnapshotTest, unsignaledAcquireFenceIsPreserved) {
    SET_FLAG_FOR_TEST(flags::optimize_signaled_fence, true);

    std::vector<QueuedTransactionState> transactions;
    transactions.emplace_back();
    transactions.back().states.push_back({});

    auto& state = transactions.back().states.front();
    state.state.what = layer_state_t::eBufferChanged;
    state.layerId = 1;

    sp<Fence> fence = sp<Fence>::make();

    state.externalTexture =
            std::make_shared<renderengine::mock::FakeExternalTexture>(1U /*width*/, 1U /*height*/,
                                                                      1ULL /* bufferId */,
                                                                      HAL_PIXEL_FORMAT_RGBA_8888,
                                                                      0 /*usage*/);

    auto bufferData =
            std::make_shared<fake::BufferData>(1ULL /* bufferId */, 1U /*width*/, 1U /*height*/,
                                               HAL_PIXEL_FORMAT_RGBA_8888, 0 /*usage*/);
    bufferData->flags |= BufferData::BufferDataChange::fenceChanged;
    bufferData->acquireFence = fence;
    state.state.bufferData = bufferData;

    transactions.back().latchedFenceState = LatchedFenceState::LatchedUnsignaled;

    mLifecycleManager.applyTransactions(transactions);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    EXPECT_EQ(getSnapshot({.id = 1})->acquireFence, fence);
}

TEST_F(LayerSnapshotTest, dropInputModeObscuredAllowParentCrop) {
    // Parent is 1, Child is 11
    // We set parent crop to 1000x1000
    setCrop(1, Rect(0, 0, 1000, 1000));

    // We set child buffer to 1000x1000
    setBuffer(11,
              std::make_shared<renderengine::mock::FakeExternalTexture>(1000U /*width*/,
                                                                        1000U /*height*/,
                                                                        1ULL /* bufferId */,
                                                                        HAL_PIXEL_FORMAT_RGBA_8888,
                                                                        0 /*usage*/));
    // Calling setInputInfo will set a valid token so NO_INPUT_CHANNEL is false
    setInputInfo(11, [](auto&) {});
    setDropInputMode(11, gui::DropInputMode::OBSCURED_ALLOW_PARENT_CROP);

    // Case 1: Child is shifted to the right by 201px, so the remaining visible bounds is
    // 799x1000.
    // In OBSCURED, this would set DROP_INPUT.
    // In OBSCURED_ALLOW_PARENT_CROP, we expect DROP_INPUT to NOT be set,
    // but DROP_INPUT_IF_OBSCURED to be set.
    setPosition(11, 201.f, 0.f);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_FALSE(getSnapshot(11)->inputInfo.get().inputConfig.test(
            gui::WindowInfo::InputConfig::DROP_INPUT));
    EXPECT_TRUE(getSnapshot(11)->inputInfo.get().inputConfig.test(
            gui::WindowInfo::InputConfig::DROP_INPUT_IF_OBSCURED));

    // Case 2: Parent alpha is set to not 1.0 (translucent).
    // We expect DROP_INPUT to be set unconditionally regardless of crop.
    setAlpha(1, 0.5f);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    EXPECT_TRUE(getSnapshot(11)->inputInfo.get().inputConfig.test(
            gui::WindowInfo::InputConfig::DROP_INPUT));
}

TEST_F(LayerSnapshotTest, ProtoVM_InitialCreationMarksAllDirty) {
    createRootLayer(999);
    ResolvedComposerState state;
    state.state.what = layer_state_t::ePositionChanged;
    state.state.x = 10.f;
    state.state.y = 20.f;
    state.layerId = 999;
    state.state.layerId = 999;

    QueuedTransactionState transaction;
    transaction.states.push_back(std::move(state));

    std::vector<QueuedTransactionState> transactions;
    transactions.push_back(std::move(transaction));
    mLifecycleManager.applyTransactions(transactions);

    update(mSnapshotBuilder);
    mLifecycleManager.commitChanges();

    EXPECT_TRUE(mSnapshotBuilder.hasDirtySnapshots());
    EXPECT_TRUE(getSnapshot(999)->dirtyMask.test(static_cast<size_t>(TrackedField::kSequence)));
    EXPECT_TRUE(getSnapshot(999)->dirtyMask.test(static_cast<size_t>(TrackedField::kName)));
    EXPECT_TRUE(getSnapshot(999)->dirtyMask.test(static_cast<size_t>(TrackedField::kOwnerUid)));

    mSnapshotBuilder.clearTracingState();
    update(mSnapshotBuilder);
    mLifecycleManager.commitChanges();
    EXPECT_FALSE(mSnapshotBuilder.hasDirtySnapshots());
}

TEST_F(LayerSnapshotTest, updateLayerSurfaceControlsToVerifyTransparency) {
    std::vector<QueuedTransactionState> transactions;
    transactions.emplace_back();
    transactions.back().states.push_back({});
    transactions.back().states.front().state.what =
            layer_state_t::eSurfaceControlsToVerifyTransparencyChanged;
    transactions.back().states.front().layerId = 1;

    std::vector<ResolvedTransparencyVerificationRequest> requests = {{2, true}};
    transactions.back().states.front().layerIdsToVerifyTransparency = requests;

    mLifecycleManager.applyTransactions(transactions);

    update(mSnapshotBuilder);

    EXPECT_EQ(getSnapshot(1)->layerIdsToVerifyTransparency.size(), 1u);
    EXPECT_EQ(getSnapshot(1)->layerIdsToVerifyTransparency[0].layerId, 2u);
    EXPECT_EQ(getSnapshot(1)->layerIdsToVerifyTransparency[0].dispatchInput, true);
}

TEST_F(LayerSnapshotTest, ProtoVM_SelectiveFieldChangesMarkDirty) {
    SET_FLAG_FOR_TEST(flags::enable_always_on_layer_tracing, true);
    setColor(/*id=*/1, /*rgb=*/{1._hf, 0._hf, 0._hf});
    setAlpha(/*id=*/1, /*alpha=*/0.5f);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    mSnapshotBuilder.clearTracingState();

    setFlags(/*id=*/1, layer_state_t::eLayerOpaque, layer_state_t::eLayerOpaque);
    setDataspace(/*id=*/1, ui::Dataspace::DISPLAY_P3);

    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    const LayerSnapshot* snapshot = getSnapshot(/*id=*/1);
    ASSERT_NE(nullptr, snapshot);
    EXPECT_TRUE(snapshot->dirtyMask.test(static_cast<size_t>(TrackedField::kIsOpaque)));
    EXPECT_TRUE(snapshot->dirtyMask.test(static_cast<size_t>(TrackedField::kDataspace)));
}

TEST_F(LayerSnapshotTest, defaultFocusGroupIsZero) {
    update(mSnapshotBuilder);
    EXPECT_EQ(getSnapshot(1)->inputInfo.get().focusGroup, 0);
    EXPECT_EQ(getSnapshot(11)->inputInfo.get().focusGroup, 0);
    EXPECT_EQ(getSnapshot(111)->inputInfo.get().focusGroup, 0);
}

TEST_F(LayerSnapshotTest, propagateFocusGroup) {
    setFocusGroup(1, 42);
    update(mSnapshotBuilder);
    EXPECT_EQ(getSnapshot(1)->inputInfo.get().focusGroup, 42);
}

TEST_F(LayerSnapshotTest, inheritFocusGroup) {
    setFocusGroup(1, 42);
    update(mSnapshotBuilder);
    EXPECT_EQ(getSnapshot(11)->inputInfo.get().focusGroup, 42);
    EXPECT_EQ(getSnapshot(12)->inputInfo.get().focusGroup, 42);
    EXPECT_EQ(getSnapshot(111)->inputInfo.get().focusGroup, 42);
}

TEST_F(LayerSnapshotTest, overrideFocusGroup) {
    setFocusGroup(1, 42);
    setFocusGroup(11, 43);
    update(mSnapshotBuilder);

    EXPECT_EQ(getSnapshot(1)->inputInfo.get().focusGroup, 42);
    EXPECT_EQ(getSnapshot(11)->inputInfo.get().focusGroup, 43);
    EXPECT_EQ(getSnapshot(111)->inputInfo.get().focusGroup, 43);
    EXPECT_EQ(getSnapshot(12)->inputInfo.get().focusGroup, 42);
}

TEST_F(LayerSnapshotTest, ProtoVM_RequestedFieldsMarkDirty) {
    SET_FLAG_FOR_TEST(flags::enable_always_on_layer_tracing, true);

    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);
    mSnapshotBuilder.clearTracingState();

    // Trigger changes in requested fields
    setZ(/*id=*/1, 10);
    setCrop(/*id=*/1, Rect(0, 0, 100, 200));
    setFlags(/*id=*/1, layer_state_t::eLayerSecure, layer_state_t::eLayerSecure);
    setColor(/*id=*/1, half3(0.5_hf, 0.5_hf, 0.5_hf));
    setPosition(/*id=*/1, 10, 20);
    setBuffer(/*id=*/1,
              std::make_shared<renderengine::mock::FakeExternalTexture>(/*width=*/1U, /*height=*/1U,
                                                                        /*bufferId=*/1ULL,
                                                                        HAL_PIXEL_FORMAT_RGBA_8888,
                                                                        /*usage=*/0ULL));
    setTransparentRegion(/*id=*/1, Region(Rect(0, 0, 10, 10)));
    setMatrix(/*id=*/1, 1.0f, 0.0f, 0.0f, 1.0f);
    setDestinationFrame(/*id=*/1, Rect(0, 0, 50, 50));
    setCornerRadii(/*id=*/1, gui::CornerRadii{1.0f, 1.0f, 1.0f, 1.0f});
    setGameMode(/*id=*/1, gui::GameMode::Unsupported);
    reparentRelativeLayer(/*id=*/1, /*relativeParentId=*/2);
    setSystemContentPriority(/*id=*/1, 5);

    // Reparenting layer 1 to be relative to 2 moves layer 1 and its subtree
    // (1, 11, 111, 12, 121, 122, 1221, 13) to be after layer 2 in Z-order.
    // Original Z-order: {1, 11, 111, 12, 121, 122, 1221, 13, 2}
    UPDATE_AND_VERIFY(mSnapshotBuilder, {2, 1, 11, 111, 12, 121, 122, 1221, 13});

    const auto* snapshot = getSnapshot(/*id=*/1);
    ASSERT_NE(nullptr, snapshot);
    EXPECT_TRUE(snapshot->dirtyMask.test(static_cast<size_t>(TrackedField::kZ)));
    EXPECT_TRUE(snapshot->dirtyMask.test(static_cast<size_t>(TrackedField::kCrop)));
    EXPECT_TRUE(snapshot->dirtyMask.test(static_cast<size_t>(TrackedField::kFlags)));
    EXPECT_TRUE(snapshot->dirtyMask.test(static_cast<size_t>(TrackedField::kRequestedColor)));
    EXPECT_TRUE(snapshot->dirtyMask.test(static_cast<size_t>(TrackedField::kRequestedPosition)));
    EXPECT_TRUE(snapshot->dirtyMask.test(static_cast<size_t>(TrackedField::kBuffer)));
    EXPECT_TRUE(snapshot->dirtyMask.test(static_cast<size_t>(TrackedField::kTransparentRegion)));
    EXPECT_TRUE(snapshot->dirtyMask.test(static_cast<size_t>(TrackedField::kRequestedTransform)));
    EXPECT_TRUE(snapshot->dirtyMask.test(static_cast<size_t>(TrackedField::kDestinationFrame)));
    EXPECT_TRUE(snapshot->dirtyMask.test(static_cast<size_t>(TrackedField::kRequestedCornerRadii)));
    EXPECT_TRUE(snapshot->dirtyMask.test(static_cast<size_t>(TrackedField::kMetadata)));
    EXPECT_TRUE(snapshot->dirtyMask.test(static_cast<size_t>(TrackedField::kIsRelativeOf)));
    EXPECT_TRUE(
            snapshot->dirtyMask.test(static_cast<size_t>(TrackedField::kSystemContentPriority)));
}

TEST_F(LayerSnapshotTest, ProtoVM_ComplexFieldsMarkDirty) {
    SET_FLAG_FOR_TEST(flags::enable_always_on_layer_tracing, true);

    update(mSnapshotBuilder);
    mLifecycleManager.commitChanges();
    mSnapshotBuilder.clearTracingState();

    setCrop(11, Rect(0, 0, 100, 100));
    setCornerRadii(11, gui::CornerRadii{5.f, 5.f, 5.f, 5.f});
    update(mSnapshotBuilder);
    EXPECT_TRUE(getSnapshot(11)->dirtyMask.test(static_cast<size_t>(TrackedField::kCornerRadii)));

    mLifecycleManager.commitChanges();
    mSnapshotBuilder.clearTracingState();

    setPosition(11, 50, 50);
    update(mSnapshotBuilder);
    EXPECT_TRUE(getSnapshot(11)->dirtyMask.test(static_cast<size_t>(TrackedField::kScreenBounds)));

    mLifecycleManager.commitChanges();
    mSnapshotBuilder.clearTracingState();

    setInputInfo(/*id=*/11, [](gui::WindowInfo& info) {
        info.layoutParamsFlags = gui::WindowInfo::Flag::NOT_FOCUSABLE;
    });
    update(mSnapshotBuilder);
    EXPECT_TRUE(getSnapshot(/*layerId=*/11)
                        ->dirtyMask.test(static_cast<size_t>(TrackedField::kInputWindowInfo)));
}

TEST_F(LayerSnapshotTest, ProtoVM_SerializationIncrementalVerification) {
    SET_FLAG_FOR_TEST(flags::enable_always_on_layer_tracing, true);
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    protozero::HeapBuffered<com::android::internal::pbzero::LayersPatchProto> patchMsg;
    mSnapshotBuilder.writeSnapshotsToPatch(patchMsg.get(), mLifecycleManager);
    std::vector<uint8_t> serializedData = patchMsg.SerializeAsArray();

    com::android::internal::LayersPatchProto parsedPatch;
    ASSERT_TRUE(parsedPatch.ParseFromArray(serializedData.data(),
                                           static_cast<int>(serializedData.size())));

    ASSERT_GT(parsedPatch.layers_size(), 0);

    const com::android::internal::LayerProto* initialLayer = nullptr;
    for (int i = 0; i < parsedPatch.layers_size(); i++) {
        if (parsedPatch.layers(i).id() == 1) {
            initialLayer = &parsedPatch.layers(i);
            break;
        }
    }
    ASSERT_NE(initialLayer, nullptr);
    EXPECT_TRUE(initialLayer->has_name());
    EXPECT_TRUE(initialLayer->has_owner_uid());
    EXPECT_TRUE(initialLayer->has_type());

    mLifecycleManager.commitChanges();

    setColor(1, half3(0.5_hf, 0.5_hf, 0.5_hf));
    UPDATE_AND_VERIFY(mSnapshotBuilder, STARTING_ZORDER);

    protozero::HeapBuffered<com::android::internal::pbzero::LayersPatchProto> incrementalPatchMsg;
    mSnapshotBuilder.writeSnapshotsToPatch(incrementalPatchMsg.get(), mLifecycleManager);
    std::vector<uint8_t> incrementalData = incrementalPatchMsg.SerializeAsArray();

    com::android::internal::LayersPatchProto parsedIncrementalPatch;
    ASSERT_TRUE(parsedIncrementalPatch.ParseFromArray(incrementalData.data(),
                                                      static_cast<int>(incrementalData.size())));

    ASSERT_GT(parsedIncrementalPatch.layers_size(), 0);
    const com::android::internal::LayerProto* incLayer = nullptr;
    for (int i = 0; i < parsedIncrementalPatch.layers_size(); i++) {
        if (parsedIncrementalPatch.layers(i).id() == 1) {
            incLayer = &parsedIncrementalPatch.layers(i);
            break;
        }
    }
    ASSERT_NE(incLayer, nullptr);
    EXPECT_TRUE(incLayer->has_color());
    EXPECT_FALSE(incLayer->has_name());
    EXPECT_FALSE(incLayer->has_owner_uid());
    EXPECT_FALSE(incLayer->has_type());
}

TEST_F(LayerSnapshotTest, ProtoVM_RelativeParentResetsCorrectly) {
    SET_FLAG_FOR_TEST(flags::enable_always_on_layer_tracing, true);
    mIsProtoVmTracingActive = true;

    reparentRelativeLayer(1, 2);
    update(mSnapshotBuilder);

    mSnapshotBuilder.clearTracingState();

    removeRelativeZ(1);
    update(mSnapshotBuilder);

    const auto* snapshot = getSnapshot(1);
    ASSERT_NE(snapshot, nullptr);
    EXPECT_TRUE(snapshot->dirtyMask.test(static_cast<size_t>(TrackedField::kZ)));
    EXPECT_TRUE(snapshot->dirtyMask.test(static_cast<size_t>(TrackedField::kIsRelativeOf)));
    EXPECT_TRUE(snapshot->dirtyMask.test(static_cast<size_t>(TrackedField::kZOrderRelativeOf)));
}

TEST_F(LayerSnapshotTest, ProtoVM_OffscreenLayersAreUpdatedAndParented) {
    SET_FLAG_FOR_TEST(flags::enable_always_on_layer_tracing, true);
    mIsProtoVmTracingActive = true;
    createLayer(14, UNASSIGNED_LAYER_ID);
    update(mSnapshotBuilder);
    mLifecycleManager.commitChanges();

    const auto* snapshot = getSnapshot(14);
    ASSERT_NE(snapshot, nullptr);
    protozero::HeapBuffered<com::android::internal::pbzero::LayersPatchProto> patchMsg;
    mSnapshotBuilder.writeSnapshotsToPatch(patchMsg.get(), mLifecycleManager);
    std::vector<uint8_t> serializedData = patchMsg.SerializeAsArray();

    com::android::internal::LayersPatchProto parsedPatch;
    ASSERT_TRUE(parsedPatch.ParseFromArray(serializedData.data(),
                                           static_cast<int>(serializedData.size())));

    const com::android::internal::LayerProto* parsedLayer = nullptr;
    for (int i = 0; i < parsedPatch.layers_size(); i++) {
        SCOPED_TRACE(i);
        if (parsedPatch.layers(i).id() == 14) {
            parsedLayer = &parsedPatch.layers(i);
            break;
        }
    }
    ASSERT_NE(parsedLayer, nullptr);
    EXPECT_EQ(parsedLayer->parent(), static_cast<int32_t>(OFFSCREEN_ROOT_LAYER_ID));
    mSnapshotBuilder.clearTracingState();
    setColor(14, half3(0.5_hf, 0.5_hf, 0.5_hf));
    update(mSnapshotBuilder);
    mLifecycleManager.commitChanges();
    EXPECT_TRUE(getSnapshot(14)->dirtyMask.test(static_cast<size_t>(TrackedField::kColor)));
}

TEST_F(LayerSnapshotTest, ProtoVM_UnreachableLayersUpdateParent) {
    SET_FLAG_FOR_TEST(flags::enable_always_on_layer_tracing, true);
    mIsProtoVmTracingActive = true;
    update(mSnapshotBuilder);
    mLifecycleManager.commitChanges();

    {
        protozero::HeapBuffered<com::android::internal::pbzero::LayersPatchProto> patchMsg;
        mSnapshotBuilder.writeSnapshotsToPatch(patchMsg.get(), mLifecycleManager);
        std::vector<uint8_t> serializedData = patchMsg.SerializeAsArray();
        com::android::internal::LayersPatchProto parsedPatch;
        ASSERT_TRUE(parsedPatch.ParseFromArray(serializedData.data(),
                                               static_cast<int>(serializedData.size())));

        const com::android::internal::LayerProto* parsedLayer = nullptr;
        for (int i = 0; i < parsedPatch.layers_size(); ++i) {
            SCOPED_TRACE(i);
            if (parsedPatch.layers(i).id() == 111) {
                parsedLayer = &parsedPatch.layers(i);
                break;
            }
        }
        ASSERT_NE(parsedLayer, nullptr);
        EXPECT_EQ(parsedLayer->parent(), 11);
    }

    reparentLayer(11, UNASSIGNED_LAYER_ID);
    destroyLayerHandle(11);
    update(mSnapshotBuilder);
    mLifecycleManager.commitChanges();

    {
        protozero::HeapBuffered<com::android::internal::pbzero::LayersPatchProto> patchMsg;
        mSnapshotBuilder.writeSnapshotsToPatch(patchMsg.get(), mLifecycleManager);
        std::vector<uint8_t> serializedData = patchMsg.SerializeAsArray();
        com::android::internal::LayersPatchProto parsedPatch;
        ASSERT_TRUE(parsedPatch.ParseFromArray(serializedData.data(),
                                               static_cast<int>(serializedData.size())));

        const com::android::internal::LayerProto* parsedLayer = nullptr;
        for (int i = 0; i < parsedPatch.layers_size(); ++i) {
            SCOPED_TRACE(i);
            if (parsedPatch.layers(i).id() == 111) {
                parsedLayer = &parsedPatch.layers(i);
                break;
            }
        }
        ASSERT_NE(parsedLayer, nullptr);
        EXPECT_EQ(parsedLayer->parent(), static_cast<int32_t>(OFFSCREEN_ROOT_LAYER_ID));
    }
}

} // namespace android::surfaceflinger::frontend
