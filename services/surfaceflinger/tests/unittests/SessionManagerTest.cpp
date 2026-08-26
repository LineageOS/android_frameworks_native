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
#define LOG_TAG "SessionManagerTest"

#include <android/binder_libbinder.h>
#include <android/binder_status.h>
#include <binder/IPCThreadState.h>
#include <ftl/fake_guard.h>
#include <gtest/gtest.h>

#include "FrontEnd/LayerHandle.h"
#include "Layer.h"
#include "PowerAdvisor/SessionManager.h"
#include "SessionManagerTestUtils.h"
#include "SurfaceFlinger.h"
#include "ThreadContext.h"

using namespace testing;
using namespace android::surfaceflinger;

namespace android::adpf {

class TestingFrameTarget : public scheduler::FrameTarget {
    constexpr static std::string kLabel = "test label";

public:
    TestingFrameTarget(TimePoint expectedPresent) : FrameTarget(kLabel) {
        mExpectedPresentTime = expectedPresent;
    }
};

class SessionManagerTest : public testing::Test {
public:
    void SetUp() override;
    void checkRelevance();
    void bindSessionAssociationMap(std::map<size_t, std::vector<int>> associations);
    std::optional<std::vector<hal::CompositionData>> doMockFrame(
            const std::vector<std::pair<uint32_t, std::string>> handles = {});

protected:
    // This represents the session <-> layer association mapping being tested. For example,
    // {0, {0, 1, 2, 3}} means that the session with ID 0 is mapped to layers 0, 1, 2, and 3.
    // Each entry in the map enumerates the layers associated with a given session ID.
    std::map<size_t, std::vector<int>> mSessionAssociations{{0, {0, 1, 2, 3}}, {1, {1, 2}},
                                                            {2, {2, 3}},       {3, {3}},
                                                            {4, {4, 5}},       {5, {4}},
                                                            {6, {5}},          {7, {6}}};
    std::shared_ptr<SessionManager> mSessionManager;
    uid_t kCallingUid = 1000;
    std::map<int, ndk::SpAIBinder> mLayerHandles;
    SessionManager::Settings mSettings{
            .maxBatchSize = 1,
            .preferBatchingToMaxSize = false,
            .fpsUpdatesOnly = false,
    };
    nsecs_t mStartingTime;
    nsecs_t mFrameTargetTime;

    nsecs_t kFrameDuration = std::chrono::nanoseconds(16ms).count();
    nsecs_t kPresentationDelay = std::chrono::nanoseconds(8ms).count();
    nsecs_t kAppDuration = std::chrono::nanoseconds(8ms).count();

    struct LayerTiming {
        int layerId;
        nsecs_t startTime;
        std::optional<nsecs_t> endTime;
        std::optional<nsecs_t> fenceTime;
        std::optional<int> fps;
    };

    PhysicalDisplayId mDisplayId = PhysicalDisplayId::fromPort(0);

    std::vector<std::shared_ptr<TestingFrameTarget>> mTargets;
    scheduler::FrameTargets mFrameTargets;

    std::map<int, hal::FrameProducer> mFrameProducerUpdatesExpected;
};

void SessionManagerTest::bindSessionAssociationMap(
        std::map<size_t, std::vector<int>> associations) {
    for (auto&& association : associations) {
        std::vector<ndk::SpAIBinder> tokens;
        for (auto&& layerId : association.second) {
            std::cerr << "Test binding " << association.first << " to layer " << layerId
                      << std::endl;
            tokens.push_back(mLayerHandles[layerId]);
        }
        // std::cerr << "Binding session " << association.first << " to layers" << std::endl;
        mSessionManager->associateSessionToLayers((int)association.first, 12345, tokens);
    }
}

// Mock all the steps involved in producing a frame for FrameTimeline, except for clearing the
// batch.
std::optional<std::vector<hal::CompositionData>> SessionManagerTest::doMockFrame(
        const std::vector<std::pair<uint32_t, std::string>> handles) {
    ftl::FakeGuard guard(kMainThreadContext);
    std::optional<std::vector<hal::CompositionData>> out = std::nullopt;
    mStartingTime = TimePoint::now().ns();
    mTargets.push_back(std::make_shared<TestingFrameTarget>(
            TimePoint::fromNs(mStartingTime + kPresentationDelay)));
    mFrameTargets.clear();
    mFrameTargets.try_emplace(mDisplayId, mTargets.back().get());

    // First, we initialize the frame
    mSessionManager->updateActive();
    mSessionManager->initForFrame();

    // Pass in dying layer info and latch time
    mSessionManager->updateTrackingState(handles, mStartingTime);

    // Mock passing frame timing info
    mSessionManager->getPowerTimeline()->passFrameTargets(mFrameTargets);

    // Mock HAL submission
    bool sending = mSessionManager->finalizeCompositionData();
    if (sending) {
        out = std::make_optional<std::vector<hal::CompositionData>>({});
        out->swap(mSessionManager->getCompositionDataBatch());
        mSessionManager->getCompositionDataBatch().clear();
    }

    return out;
}

void SessionManagerTest::SetUp() {
    ftl::FakeGuard guard(kMainThreadContext);
    mStartingTime = TimePoint::now().ns();
    mSessionManager = ndk::SharedRefBase::make<SessionManager>(kCallingUid, mSettings);
    std::set<int> layers = getUniqueLayers(mSessionAssociations);
    for (auto&& layer : layers) {
        mLayerHandles[layer] = ndk::SpAIBinder(
                AIBinder_fromPlatformBinder(sp<LayerHandle>::make((uint32_t)layer)));
    }
    bindSessionAssociationMap(mSessionAssociations);

    doMockFrame();

    EXPECT_EQ(mSessionManager->isActive(), true);
}

TEST_F(SessionManagerTest, testLayerAssociations) {
    ftl::FakeGuard guard(kMainThreadContext);
    std::set<int> startingUniqueLayers = getUniqueLayers(mSessionAssociations);

    for (auto&& layer : startingUniqueLayers) {
        EXPECT_TRUE(mSessionManager->isLayerRelevant(layer));
    }

    // Layers 0, 5 and 6 should die
    std::vector<int> sessionsToDrop{5, 6, 7};
    std::vector<int> layersToDrop{0};
    std::vector<std::pair<uint32_t, std::string>> handlesToDrop{{0, std::string()}};

    mSessionManager->trackedSessionsDied(sessionsToDrop);

    doMockFrame(handlesToDrop);

    dropTestSessions(mSessionAssociations, sessionsToDrop);
    dropTestLayers(mSessionAssociations, layersToDrop);

    std::set<int> endingUniqueLayers = getUniqueLayers(mSessionAssociations);
    for (auto&& layer : startingUniqueLayers) {
        EXPECT_EQ(mSessionManager->isLayerRelevant(layer), endingUniqueLayers.contains(layer));
    }
}

TEST_F(SessionManagerTest, testLayerRemapping) {
    ftl::FakeGuard guard(kMainThreadContext);
    std::map<size_t, std::vector<int>> sessionRemapping{{0, {1, 2, 3}}, {7, {8}}};

    mLayerHandles[8] =
            ndk::SpAIBinder(AIBinder_fromPlatformBinder(sp<LayerHandle>::make((uint32_t(8)))));

    bindSessionAssociationMap(sessionRemapping);
    auto expected = mSessionAssociations;

    for (auto&& remap : sessionRemapping) {
        expected[remap.first] = remap.second;
    }

    std::set<int> expectedLayers = getUniqueLayers(expected);

    std::set<int> allLayers;
    allLayers.insert(expectedLayers.begin(), expectedLayers.end());
    allLayers.merge(getUniqueLayers(mSessionAssociations));

    doMockFrame();

    for (auto&& layer : allLayers) {
        if (mSessionManager->isLayerRelevant(layer) != expectedLayers.contains(layer)) {
            std::cerr << layer << std::endl;
        }
        EXPECT_EQ(mSessionManager->isLayerRelevant(layer), expectedLayers.contains(layer));
    }
}

TEST_F(SessionManagerTest, testInactivity) {
    ftl::FakeGuard guard(kMainThreadContext);
    // So, it starts active
    EXPECT_EQ(mSessionManager->isActive(), true);

    // But then we unbind everything
    auto allSessions = getUniqueSessions(mSessionAssociations);
    auto allLayers = getUniqueLayers(mSessionAssociations);

    std::vector<std::pair<uint32_t, std::string>> handlesToDrop{};
    for (auto&& layer : allLayers) {
        handlesToDrop.push_back(std::make_pair(layer, std::string()));
    }

    const std::vector<int> sessionsToDrop(allSessions.begin(), allSessions.end());
    mSessionManager->trackedSessionsDied(sessionsToDrop);
    // First frame is active because it needs to process the state updates
    doMockFrame(handlesToDrop);
    // Second frame should realize it no longer needs to be active and disable
    doMockFrame();

    // At this point we should have cleaned out all currently active layers and sessions, and
    // any pending updates, so we should become inactive
    EXPECT_EQ(mSessionManager->isActive(), false);
}

} // namespace android::adpf
