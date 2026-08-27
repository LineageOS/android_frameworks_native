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
#include "LayerHierarchyTest.h"
#include "ui/GraphicTypes.h"

#define UPDATE_AND_VERIFY(BUILDER, ...)                                    \
    ({                                                                     \
        SCOPED_TRACE("");                                                  \
        updateAndVerify((BUILDER), /*displayChanges=*/false, __VA_ARGS__); \
    })

namespace android::surfaceflinger::frontend {

using namespace com::android::graphics::surfaceflinger;

class LayerSnapshotProtoVmTest : public LayerSnapshotTestBase {
protected:
    static inline const std::vector<uint32_t> kStartingZOrder = {1,   11,   111, 12, 121,
                                                                 122, 1221, 13,  2};

    using LayerSnapshotTestBase::update;

    LayerSnapshotProtoVmTest() : LayerSnapshotTestBase() {
        UPDATE_AND_VERIFY(mSnapshotBuilder, kStartingZOrder);
    }

    void update(LayerSnapshotBuilder& actualBuilder) {
        LayerSnapshotTestBase::update(actualBuilder, /*commit=*/false);
    }

    LayerSnapshot* getSnapshot(uint32_t layerId) { return mSnapshotBuilder.getSnapshot(layerId); }

    LayerSnapshotBuilder mSnapshotBuilder;
};

TEST_F(LayerSnapshotProtoVmTest, InitialCreationMarksAllDirty) {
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

TEST_F(LayerSnapshotProtoVmTest, SelectiveFieldChangesMarkDirty) {
    SET_FLAG_FOR_TEST(flags::enable_always_on_layer_tracing, true);
    setColor(/*id=*/1, /*rgb=*/{1._hf, 0._hf, 0._hf});
    setAlpha(/*id=*/1, /*alpha=*/0.5f);
    UPDATE_AND_VERIFY(mSnapshotBuilder, kStartingZOrder);

    mSnapshotBuilder.clearTracingState();

    setFlags(/*id=*/1, layer_state_t::eLayerOpaque, layer_state_t::eLayerOpaque);
    setDataspace(/*id=*/1, ui::Dataspace::DISPLAY_P3);

    UPDATE_AND_VERIFY(mSnapshotBuilder, kStartingZOrder);

    const auto* snapshot = getSnapshot(/*id=*/1);
    ASSERT_NE(nullptr, snapshot);
    EXPECT_TRUE(snapshot->dirtyMask.test(static_cast<size_t>(TrackedField::kIsOpaque)));
    EXPECT_TRUE(snapshot->dirtyMask.test(static_cast<size_t>(TrackedField::kDataspace)));
}

TEST_F(LayerSnapshotProtoVmTest, RequestedFieldsMarkDirty) {
    SET_FLAG_FOR_TEST(flags::enable_always_on_layer_tracing, true);

    UPDATE_AND_VERIFY(mSnapshotBuilder, kStartingZOrder);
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

TEST_F(LayerSnapshotProtoVmTest, ComplexFieldsMarkDirty) {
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

TEST_F(LayerSnapshotProtoVmTest, SerializationIncrementalVerification) {
    SET_FLAG_FOR_TEST(flags::enable_always_on_layer_tracing, true);
    UPDATE_AND_VERIFY(mSnapshotBuilder, kStartingZOrder);

    protozero::HeapBuffered<com::android::internal::pbzero::LayersPatchProto> patchMsg;
    mSnapshotBuilder.writeSnapshotsToPatch(patchMsg.get(), mLifecycleManager);
    const std::vector<uint8_t> serializedData = patchMsg.SerializeAsArray();

    com::android::internal::LayersPatchProto parsedPatch;
    ASSERT_TRUE(parsedPatch.ParseFromArray(serializedData.data(),
                                           static_cast<int>(serializedData.size())));

    ASSERT_GT(parsedPatch.layers_size(), 0);

    const com::android::internal::LayerProto* initialLayer = nullptr;
    for (int32_t i = 0; i < parsedPatch.layers_size(); ++i) {
        SCOPED_TRACE(i);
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
    UPDATE_AND_VERIFY(mSnapshotBuilder, kStartingZOrder);

    protozero::HeapBuffered<com::android::internal::pbzero::LayersPatchProto> incrementalPatchMsg;
    mSnapshotBuilder.writeSnapshotsToPatch(incrementalPatchMsg.get(), mLifecycleManager);
    const std::vector<uint8_t> incrementalData = incrementalPatchMsg.SerializeAsArray();

    com::android::internal::LayersPatchProto parsedIncrementalPatch;
    ASSERT_TRUE(parsedIncrementalPatch.ParseFromArray(incrementalData.data(),
                                                      static_cast<int>(incrementalData.size())));

    ASSERT_GT(parsedIncrementalPatch.layers_size(), 0);
    const com::android::internal::LayerProto* incLayer = nullptr;
    for (int32_t i = 0; i < parsedIncrementalPatch.layers_size(); ++i) {
        SCOPED_TRACE(i);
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

TEST_F(LayerSnapshotProtoVmTest, RelativeParentResetsCorrectly) {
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

TEST_F(LayerSnapshotProtoVmTest, OffscreenLayersAreUpdatedAndParented) {
    SET_FLAG_FOR_TEST(flags::enable_always_on_layer_tracing, true);
    mIsProtoVmTracingActive = true;
    createLayer(14, UNASSIGNED_LAYER_ID);
    update(mSnapshotBuilder);
    mLifecycleManager.commitChanges();

    const auto* snapshot = getSnapshot(14);
    ASSERT_NE(snapshot, nullptr);
    protozero::HeapBuffered<com::android::internal::pbzero::LayersPatchProto> patchMsg;
    mSnapshotBuilder.writeSnapshotsToPatch(patchMsg.get(), mLifecycleManager);
    const std::vector<uint8_t> serializedData = patchMsg.SerializeAsArray();

    com::android::internal::LayersPatchProto parsedPatch;
    ASSERT_TRUE(parsedPatch.ParseFromArray(serializedData.data(),
                                           static_cast<int>(serializedData.size())));

    const com::android::internal::LayerProto* parsedLayer = nullptr;
    for (int32_t i = 0; i < parsedPatch.layers_size(); ++i) {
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

TEST_F(LayerSnapshotProtoVmTest, ProtoVM_UnreachableLayersUpdateParent) {
    SET_FLAG_FOR_TEST(flags::enable_always_on_layer_tracing, true);
    mIsProtoVmTracingActive = true;
    update(mSnapshotBuilder);
    mLifecycleManager.commitChanges();

    {
        protozero::HeapBuffered<com::android::internal::pbzero::LayersPatchProto> patchMsg;
        mSnapshotBuilder.writeSnapshotsToPatch(patchMsg.get(), mLifecycleManager);
        const std::vector<uint8_t> serializedData = patchMsg.SerializeAsArray();
        com::android::internal::LayersPatchProto parsedPatch;
        ASSERT_TRUE(parsedPatch.ParseFromArray(serializedData.data(),
                                               static_cast<int>(serializedData.size())));

        const com::android::internal::LayerProto* parsedLayer = nullptr;
        for (int32_t i = 0; i < parsedPatch.layers_size(); ++i) {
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
        const std::vector<uint8_t> serializedData = patchMsg.SerializeAsArray();
        com::android::internal::LayersPatchProto parsedPatch;
        ASSERT_TRUE(parsedPatch.ParseFromArray(serializedData.data(),
                                               static_cast<int>(serializedData.size())));

        const com::android::internal::LayerProto* parsedLayer = nullptr;
        for (int32_t i = 0; i < parsedPatch.layers_size(); ++i) {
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
