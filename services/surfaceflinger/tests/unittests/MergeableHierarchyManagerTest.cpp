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

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <compositionengine/mock/CompositionEngine.h>
#include <renderengine/mock/RenderEngine.h>

#include "FrontEnd/Caching/MergeableHierarchyManager.h"
#include "FrontEnd/Caching/TexturePool.h"
#include "FrontEnd/LayerHierarchy.h"
#include "FrontEnd/LayerLifecycleManager.h"
#include "LayerLifecycleManagerHelper.h"

namespace android::surfaceflinger::frontend::caching {

using testing::NiceMock;

class TexturePoolTest : public testing::Test {
protected:
    renderengine::mock::RenderEngine mRenderEngine;
};

TEST_F(TexturePoolTest, EnableAndDisable) {
    TexturePool pool(mRenderEngine);
    EXPECT_FALSE(pool.isEnabled());

    pool.setEnabled(true);
    EXPECT_TRUE(pool.isEnabled());

    pool.setEnabled(false);
    EXPECT_FALSE(pool.isEnabled());
}

TEST_F(TexturePoolTest, SetDisplaySize) {
    TexturePool pool(mRenderEngine);
    pool.setEnabled(true);
    pool.setDisplaySize({100, 200});
    EXPECT_TRUE(pool.isEnabled());

    std::string dumpStr;
    pool.dump(dumpStr);
    EXPECT_FALSE(dumpStr.empty());
}

TEST_F(TexturePoolTest, BorrowTexture) {
    TexturePool pool(mRenderEngine);
    pool.setDisplaySize({100, 200});

    auto autoTexture = pool.borrowTexture();
    EXPECT_NE(nullptr, autoTexture);

    std::string dumpStr;
    pool.dump(dumpStr);
    EXPECT_FALSE(dumpStr.empty());
}

class MergeableHierarchyTest : public testing::Test {};

TEST_F(MergeableHierarchyTest, BasicProperties) {
    MergeableHierarchy::HierarchyState state{
            .layerId = 42,
            .hierarchy = nullptr,
            .lastUpdateTime = 1000,
    };
    MergeableHierarchy hierarchy(state);

    EXPECT_EQ(42u, hierarchy.getId());
    EXPECT_EQ(nullptr, hierarchy.getSnapshotCopy());

    std::ostringstream os;
    hierarchy.dump(os);
    EXPECT_FALSE(os.str().empty());
}

TEST_F(MergeableHierarchyTest, Equality) {
    MergeableHierarchy::HierarchyState state1{.layerId = 1,
                                              .hierarchy = nullptr,
                                              .lastUpdateTime = 100};
    MergeableHierarchy::HierarchyState state2{.layerId = 1,
                                              .hierarchy = nullptr,
                                              .lastUpdateTime = 100};
    MergeableHierarchy::HierarchyState state3{.layerId = 2,
                                              .hierarchy = nullptr,
                                              .lastUpdateTime = 100};

    MergeableHierarchy h1(state1);
    MergeableHierarchy h2(state2);
    MergeableHierarchy h3(state3);

    EXPECT_TRUE(h1 == h2);
    EXPECT_FALSE(h1 == h3);
}

class MergeableHierarchyManagerTest : public testing::Test {
protected:
    compositionengine::mock::CompositionEngine mCompositionEngine;
};

TEST_F(MergeableHierarchyManagerTest, InitialState) {
    MergeableHierarchyManager manager(mCompositionEngine);
    EXPECT_FALSE(manager.isMemberOfAnyHierarchy(1));
    EXPECT_EQ(nullptr, manager.findLayerSnapshotCopy(1));

    std::string dumpStr = manager.dump();
    EXPECT_TRUE(dumpStr.find("Mergeable Hierarchies") != std::string::npos);
}

TEST_F(MergeableHierarchyManagerTest, CanAddNode) {
    MergeableHierarchyManager manager(mCompositionEngine);
    LayerLifecycleManager lifecycleManager;

    LayerCreationArgs args(std::make_optional<uint32_t>(1));
    args.name = "test_layer";
    args.addToRoot = true;

    std::vector<std::unique_ptr<RequestedLayerState>> layers;
    layers.push_back(std::make_unique<RequestedLayerState>(args));
    lifecycleManager.addLayers(std::move(layers));
    lifecycleManager.commitChanges();

    LayerHierarchyBuilder hierarchyBuilder;
    hierarchyBuilder.update(lifecycleManager);
    const LayerHierarchy& root = hierarchyBuilder.getHierarchy();
    ASSERT_FALSE(root.mChildren.empty());

    const LayerHierarchy* child = root.mChildren.front().first;

    // null layer should fail
    LayerHierarchy nullHierarchy(nullptr);
    EXPECT_FALSE(manager.canAddNode(&nullHierarchy, 0));

    // Very old update time should allow adding node
    nsecs_t oldTime = systemTime(SYSTEM_TIME_MONOTONIC) - s2ns(10);
    EXPECT_TRUE(manager.canAddNode(child, oldTime));

    // Very recent update time should disallow adding node
    nsecs_t recentTime = systemTime(SYSTEM_TIME_MONOTONIC);
    EXPECT_FALSE(manager.canAddNode(child, recentTime));
}

TEST_F(MergeableHierarchyManagerTest, UpdateHierarchyInactiveLayer) {
    MergeableHierarchyManager manager(mCompositionEngine);
    LayerLifecycleManager lifecycleManager;

    LayerCreationArgs args(std::make_optional<uint32_t>(1));
    args.name = "test_layer";
    args.addToRoot = true;

    std::vector<std::unique_ptr<RequestedLayerState>> layers;
    auto layerState = std::make_unique<RequestedLayerState>(args);
    // Simulate an inactive layer by setting lastUpdateTime far in the past
    nsecs_t oldTime = systemTime(SYSTEM_TIME_MONOTONIC) - s2ns(10);
    layerState->lastUpdateTime = oldTime;
    // Set a valid buffer data so hasSomethingToDraw() returns true
    layerState->changes |= RequestedLayerState::Changes::Buffer;
    auto bufferData =
            std::make_shared<fake::BufferData>(1ULL, 100U, 100U, PIXEL_FORMAT_RGBA_8888, 0ULL);
    bufferData->flags |= BufferData::BufferDataChange::cachedBufferChanged;
    bufferData->cachedBuffer.id = 1;
    layerState->bufferData = bufferData;

    layers.push_back(std::move(layerState));
    lifecycleManager.addLayers(std::move(layers));
    lifecycleManager.commitChanges();

    LayerHierarchyBuilder hierarchyBuilder;
    hierarchyBuilder.update(lifecycleManager);
    const LayerHierarchy& root = hierarchyBuilder.getHierarchy();

    manager.update(root);

    EXPECT_TRUE(manager.isMemberOfAnyHierarchy(1));

    std::string dumpStr = manager.dump();
    EXPECT_TRUE(dumpStr.find("id = 1") != std::string::npos);
}

} // namespace android::surfaceflinger::frontend::caching
