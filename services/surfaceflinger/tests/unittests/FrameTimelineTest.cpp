/*
 * Copyright 2020 The Android Open Source Project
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

#include <common/test/FlagUtils.h>
#include "BackgroundExecutor.h"
#include "Jank/JankTracker.h"
#include "com_android_graphics_surfaceflinger_flags.h"
#include "com_android_window_flags.h"
#include "gmock/gmock-spec-builders.h"
#include "mock/MockTimeStats.h"
#undef LOG_TAG
#define LOG_TAG "LibSurfaceFlingerUnittests"

#include <Scheduler/FrameTimeline.h>
#include <android/tracing/frameworks_native_trace_packet.pbzero.h>
#include <common/include/common/test/FlagUtils.h>
#include <frameworks/native/tracing/frameworks_native_trace_packet.pb.h>
#include <gtest/gtest.h>
#include <log/log.h>
#include <perfetto/trace/trace.pbzero.h>
#include <perfetto/trace/trace_packet.pbzero.h>
#include <unistd.h>
#include <cinttypes>

using namespace std::chrono_literals;

// Helper to convert std::chrono durations to nsecs_t (int64_t nanoseconds).
template <typename Rep, typename Period>
constexpr nsecs_t toNs(std::chrono::duration<Rep, Period> d) {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(d).count();
}
using testing::_;
using testing::AtLeast;
using testing::Contains;
using FrameTimelineEvent = com::android::internal::FrameTimelineEvent;
using ProtoExpectedDisplayFrameStart =
        com::android::internal::FrameTimelineEvent_ExpectedDisplayFrameStart;
using ProtoExpectedSurfaceFrameStart =
        com::android::internal::FrameTimelineEvent_ExpectedSurfaceFrameStart;
using ProtoActualDisplayFrameStart =
        com::android::internal::FrameTimelineEvent_ActualDisplayFrameStart;
using ProtoActualSurfaceFrameStart =
        com::android::internal::FrameTimelineEvent_ActualSurfaceFrameStart;
using ProtoFrameEnd = com::android::internal::FrameTimelineEvent_FrameEnd;
using ProtoPresentType = com::android::internal::FrameTimelineEvent_PresentType;
using ProtoJankType = com::android::internal::FrameTimelineEvent_JankType;
using ProtoJankSeverityType = com::android::internal::FrameTimelineEvent_JankSeverityType;
using ProtoPredictionType = com::android::internal::FrameTimelineEvent_PredictionType;

namespace android::scheduler {

namespace flags = com::android::graphics::surfaceflinger::flags;
namespace window_flags = com::android::window::flags;

static const std::string sLayerNameOne = "layer1";
static const std::string sLayerNameTwo = "layer2";

constexpr const uid_t sUidOne = 0;
constexpr pid_t sPidOne = 10;
constexpr pid_t sPidTwo = 20;
constexpr int32_t sInputEventId = 5;
constexpr int32_t sLayerIdOne = 1;
constexpr int32_t sLayerIdTwo = 2;
constexpr GameMode sGameMode = GameMode::Unsupported;
constexpr int32_t sContentPriority = gui::ISystemContentPriorityConstants::Unset;
constexpr Fps RR_11 = Fps::fromPeriodNsecs(toNs(11ms));
constexpr Fps RR_30 = Fps::fromPeriodNsecs(toNs(30ms));

struct PacketWithEvent {
    uint64_t timestamp = 0;
    bool hasTimestamp = false;
    com::android::internal::FrameTimelineEvent event;
};

class FrameTimelineTest : public testing::Test {
public:
    FrameTimelineTest() {
        const ::testing::TestInfo* const test_info =
                ::testing::UnitTest::GetInstance()->current_test_info();
        ALOGD("**** Setting up for %s.%s\n", test_info->test_case_name(), test_info->name());
    }

    ~FrameTimelineTest() {
        const ::testing::TestInfo* const test_info =
                ::testing::UnitTest::GetInstance()->current_test_info();
        ALOGD("**** Tearing down after %s.%s\n", test_info->test_case_name(), test_info->name());
    }

    static void SetUpTestSuite() {
        // Need to initialize tracing in process for testing, and only once per test suite.
        perfetto::TracingInitArgs args;
        args.backends = perfetto::kInProcessBackend;
        perfetto::Tracing::Initialize(args);
    }

    void SetUp() override {
        constexpr bool kUseBootTimeClock = true;
        constexpr bool kFilterFramesBeforeTraceStarts = false;
        mTimeStats = std::make_shared<mock::TimeStats>();
        mFrameTimeline =
                std::make_unique<impl::FrameTimeline>(mTimeStats, gui::Pid(kSurfaceFlingerPid),
                                                      kTestThresholds, !kUseBootTimeClock,
                                                      kFilterFramesBeforeTraceStarts,
                                                      /*noMoreResync*/ true);
        mFrameTimeline->registerDataSource();
        mTokenManager = &mFrameTimeline->mTokenManager;
        mTraceCookieCounter = &mFrameTimeline->mTraceCookieCounter;
        maxDisplayFrames = &mFrameTimeline->mMaxDisplayFrames;
        maxTokens = mTokenManager->kMaxTokens;

        JankTracker::clearAndStartCollectingAllJankDataForTesting();
    }

    void TearDown() override {
        const ::testing::TestInfo* const test_info =
                ::testing::UnitTest::GetInstance()->current_test_info();

        // Dump FrameTimeline frames for easy debugging
        if (test_info->result()->Failed()) {
            const auto state = mFrameTimeline->dumpStateForTesting();
            std::cout << std::endl
                      << "**** FrameTimeline state: ****" << std::endl
                      << state << std::endl;
        }

        JankTracker::clearAndStopCollectingAllJankDataForTesting();
    }

    // Each tracing session can be used for a single block of Start -> Stop.
    static std::unique_ptr<perfetto::TracingSession> getTracingSessionForTest() {
        perfetto::TraceConfig cfg;
        cfg.set_duration_ms(500);
        cfg.add_buffers()->set_size_kb(1024);
        auto* ds_cfg = cfg.add_data_sources()->mutable_config();
        ds_cfg->set_name(impl::FrameTimeline::kFrameTimelineDataSource);

        auto tracingSession = perfetto::Tracing::NewTrace(perfetto::kInProcessBackend);
        tracingSession->Setup(cfg);
        return tracingSession;
    }

    std::vector<PacketWithEvent> readFrameTimelinePacketsBlocking(
            perfetto::TracingSession* tracingSession) {
        std::vector<char> raw_trace = tracingSession->ReadTraceBlocking();
        const perfetto::protos::pbzero::Trace::Decoder
                traceDecoder(reinterpret_cast<const uint8_t*>(raw_trace.data()), raw_trace.size());

        std::vector<PacketWithEvent> packets;
        for (auto it = traceDecoder.packet(); it; ++it) {
            perfetto::protos::pbzero::TracePacket::Decoder packetDecoder(*it);
            protozero::Field field = packetDecoder.FindField(
                    com::android::internal::pbzero::FrameworksNativeTracePacket::
                            kFrameTimelineEventFieldNumber);
            if (field.valid()) {
                PacketWithEvent pwe;
                pwe.timestamp = packetDecoder.timestamp();
                pwe.hasTimestamp = packetDecoder.has_timestamp();
                EXPECT_TRUE(pwe.event.ParseFromArray(field.data(), static_cast<int>(field.size())));
                packets.push_back(std::move(pwe));
            }
        }
        return packets;
    }

    void addEmptySurfaceFrame() {
        auto surfaceFrame = mFrameTimeline->createSurfaceFrameForToken({}, gui::Pid(sPidOne),
                                                                       sUidOne, sLayerIdOne,
                                                                       sLayerNameOne, sLayerNameOne,
                                                                       /*isBuffer*/ false,
                                                                       sGameMode, sContentPriority,
                                                                       LatchedFenceState::Unset,
                                                                       gui::Pid::INVALID);
        mFrameTimeline->addSurfaceFrame(std::move(surfaceFrame));
    }

    void addEmptyDisplayFrame(nsecs_t endTime = toNs(2500ms)) {
        auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
        // Trigger a flushPresentFence by calling setSfPresent for the next frame
        mFrameTimeline->setSfPresent(endTime, presentFence1);
    }

    void flushTokens() {
        for (size_t i = 0; i < maxTokens; i++) {
            mTokenManager->generateTokenForPredictions({});
        }
        EXPECT_EQ(getPredictions().size(), maxTokens);
    }

    SurfaceFrame& getSurfaceFrame(size_t displayFrameIdx, size_t surfaceFrameIdx) {
        std::lock_guard<std::mutex> lock(mFrameTimeline->mMutex);
        return *(mFrameTimeline->mDisplayFrames[displayFrameIdx]
                         ->getSurfaceFrames()[surfaceFrameIdx]);
    }

    std::shared_ptr<impl::FrameTimeline::DisplayFrame> getDisplayFrame(size_t idx) {
        std::lock_guard<std::mutex> lock(mFrameTimeline->mMutex);
        return mFrameTimeline->mDisplayFrames[idx];
    }

    static std::shared_ptr<SurfaceFrame> previousSurfaceFrame(
            const std::shared_ptr<SurfaceFrame>& surfaceFrame) {
        std::lock_guard<std::mutex> lock(surfaceFrame->mMutex);
        return surfaceFrame->mPreviousSurfaceFrame.lock();
    }

    static bool compareTimelineItems(const TimelineItem& a, const TimelineItem& b) {
        return a.startTime == b.startTime && a.endTime == b.endTime &&
                a.presentTime == b.presentTime;
    }

    NO_THREAD_SAFETY_ANALYSIS
    const ftl::StaticVector<std::pair<int64_t, TimelineItem>, impl::TokenManager::kMaxTokens>&
    getPredictions() const {
        return mTokenManager->mPredictions;
    }

    uint32_t getNumberOfDisplayFrames() const {
        std::lock_guard<std::mutex> lock(mFrameTimeline->mMutex);
        return static_cast<uint32_t>(mFrameTimeline->mDisplayFrames.size());
    }

    int64_t snoopCurrentTraceCookie() const { return mTraceCookieCounter->mTraceCookie; }

    void flushTrace() {
        using FrameTimelineDataSource = impl::FrameTimeline::FrameTimelineDataSource;
        FrameTimelineDataSource::Trace(
                [&](FrameTimelineDataSource::TraceContext ctx) { ctx.Flush(); });
    }

    std::vector<gui::JankData> getLayerOneJankData() {
        BackgroundExecutor::getLowPriorityInstance().flushQueue();
        return JankTracker::getCollectedJankDataForTesting(sLayerIdOne);
    }

    std::vector<gui::JankData> getLayerTwoJankData() {
        BackgroundExecutor::getLowPriorityInstance().flushQueue();
        return JankTracker::getCollectedJankDataForTesting(sLayerIdTwo);
    }

    void addFirstFrame(Fps refreshRate, nsecs_t expectedStartTime, nsecs_t expectedEndTime,
                       nsecs_t sfExpectedStartTime, nsecs_t sfExpectedEndTime,
                       nsecs_t sfExpectedPresentTime) {
        EXPECT_CALL(*mTimeStats,
                    incrementJankyFrames(
                            TimeStats::JankyFramesInfo{refreshRate, std::nullopt, sUidOne,
                                                       sLayerNameOne, sGameMode, JankType::None,
                                                       sfExpectedPresentTime - sfExpectedEndTime, 0,
                                                       0}));
        auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
        int64_t surfaceFrameToken1 = mTokenManager->generateTokenForPredictions(
                {expectedStartTime - refreshRate.getPeriodNsecs(),
                 expectedEndTime - refreshRate.getPeriodNsecs(),
                 sfExpectedPresentTime - refreshRate.getPeriodNsecs()});
        int64_t sfToken1 = mTokenManager->generateTokenForPredictions(
                {sfExpectedStartTime - refreshRate.getPeriodNsecs(),
                 sfExpectedEndTime - refreshRate.getPeriodNsecs(),
                 sfExpectedPresentTime - refreshRate.getPeriodNsecs()});
        FrameTimelineInfo ftInfo1;
        ftInfo1.vsyncId = surfaceFrameToken1;
        ftInfo1.inputEventId = sInputEventId;

        auto surfaceFrame1 =
                mFrameTimeline->createSurfaceFrameForToken(ftInfo1, gui::Pid(sPidOne), sUidOne,
                                                           sLayerIdOne, sLayerNameOne,
                                                           sLayerNameOne,
                                                           /*isBuffer*/ true, sGameMode,
                                                           sContentPriority,
                                                           LatchedFenceState::Unset,
                                                           gui::Pid::INVALID);

        mFrameTimeline->setSfWakeUp(sfToken1, sfExpectedStartTime - refreshRate.getPeriodNsecs(),
                                    refreshRate, refreshRate);
        surfaceFrame1->setAcquireFenceTime(expectedEndTime - refreshRate.getPeriodNsecs());
        surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
        mFrameTimeline->addSurfaceFrame(surfaceFrame1);
        presentFence1->signalForTest(sfExpectedPresentTime - refreshRate.getPeriodNsecs());
        mFrameTimeline->setSfPresent(sfExpectedPresentTime - refreshRate.getPeriodNsecs(),
                                     presentFence1);
    }

    std::shared_ptr<mock::TimeStats> mTimeStats;
    std::unique_ptr<impl::FrameTimeline> mFrameTimeline;
    impl::TokenManager* mTokenManager;
    TraceCookieCounter* mTraceCookieCounter;
    FenceToFenceTimeMap fenceFactory;
    uint32_t* maxDisplayFrames;
    size_t maxTokens;
    static constexpr pid_t kSurfaceFlingerPid = 666;
    static constexpr nsecs_t kPresentThreshold = std::chrono::nanoseconds(2ms).count();
    static constexpr nsecs_t kDeadlineThreshold = std::chrono::nanoseconds(0ms).count();
    static constexpr nsecs_t kStartThreshold = std::chrono::nanoseconds(2ms).count();
    static constexpr JankClassificationThresholds kTestThresholds{kPresentThreshold,
                                                                  kDeadlineThreshold,
                                                                  kStartThreshold};
};

TEST_F(FrameTimelineTest, tokenManagerRemovesStalePredictions) {
    int64_t token1 = mTokenManager->generateTokenForPredictions({0, 0, 0});
    EXPECT_EQ(getPredictions().size(), 1u);
    flushTokens();
    int64_t token2 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(30ms)});
    std::optional<TimelineItem> predictions = mTokenManager->getPredictionsForToken(token1);

    // token1 should have expired
    EXPECT_EQ(predictions.has_value(), false);

    predictions = mTokenManager->getPredictionsForToken(token2);
    EXPECT_EQ(compareTimelineItems(*predictions, TimelineItem(toNs(10ms), toNs(20ms), toNs(30ms))),
              true);
}

TEST_F(FrameTimelineTest, createSurfaceFrameForToken_getOwnerPidReturnsCorrectPid) {
    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken({}, gui::Pid(sPidOne), sUidOne, sLayerIdOne,
                                                       sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    auto surfaceFrame2 =
            mFrameTimeline->createSurfaceFrameForToken({}, gui::Pid(sPidTwo), sUidOne, sLayerIdOne,
                                                       sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    EXPECT_EQ(surfaceFrame1->getOwnerPid(), gui::Pid(sPidOne));
    EXPECT_EQ(surfaceFrame2->getOwnerPid(), gui::Pid(sPidTwo));
}

TEST_F(FrameTimelineTest, createSurfaceFrameForToken_noToken) {
    auto surfaceFrame =
            mFrameTimeline->createSurfaceFrameForToken({}, gui::Pid(sPidOne), sUidOne, sLayerIdOne,
                                                       sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    EXPECT_EQ(surfaceFrame->getPredictionState(), PredictionState::None);
}

TEST_F(FrameTimelineTest, createSurfaceFrameForToken_expiredToken) {
    int64_t token1 = mTokenManager->generateTokenForPredictions({0, 0, 0});
    flushTokens();
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = token1;
    ftInfo.inputEventId = sInputEventId;
    auto surfaceFrame =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);

    EXPECT_EQ(surfaceFrame->getPredictionState(), PredictionState::Expired);
}

TEST_F(FrameTimelineTest, createSurfaceFrameForToken_validToken) {
    int64_t token1 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(30ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = token1;
    ftInfo.inputEventId = sInputEventId;
    auto surfaceFrame =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);

    EXPECT_EQ(surfaceFrame->getPredictionState(), PredictionState::Valid);
    EXPECT_EQ(compareTimelineItems(surfaceFrame->getPredictions(),
                                   TimelineItem(toNs(10ms), toNs(20ms), toNs(30ms))),
              true);
}

TEST_F(FrameTimelineTest, createSurfaceFrameForToken_validInputEventId) {
    int64_t token1 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(30ms)});
    constexpr int32_t inputEventId = 1;
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = token1;
    ftInfo.inputEventId = inputEventId;
    auto surfaceFrame =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);

    EXPECT_EQ(inputEventId, surfaceFrame->getInputEventId());
}

TEST_F(FrameTimelineTest, presentFenceSignaled_droppedFramesNotUpdated) {
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t token1 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(30ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = token1;
    ftInfo.inputEventId = sInputEventId;
    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);

    // Set up the display frame
    mFrameTimeline->setSfWakeUp(token1, toNs(20ms), RR_11, RR_11);
    surfaceFrame1->setDropTime(toNs(12ms));
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Dropped);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    mFrameTimeline->setSfPresent(toNs(25ms), presentFence1);
    presentFence1->signalForTest(toNs(30ms));

    addEmptyDisplayFrame();

    auto& droppedSurfaceFrame = getSurfaceFrame(0, 0);
    EXPECT_EQ(droppedSurfaceFrame.getPresentState(), SurfaceFrame::PresentState::Dropped);
    EXPECT_EQ(0u, droppedSurfaceFrame.getActuals().endTime);
    EXPECT_EQ(toNs(12ms), droppedSurfaceFrame.getDropTime());
    EXPECT_EQ(droppedSurfaceFrame.getActuals().presentTime, 0);
}

TEST_F(FrameTimelineTest, presentFenceSignaled_presentedFramesUpdated) {
    // Layer specific increment
    EXPECT_CALL(*mTimeStats, incrementJankyFrames(_)).Times(2);
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(30ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(22ms), toNs(26ms), toNs(30ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken1;
    ftInfo.inputEventId = sInputEventId;
    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    auto surfaceFrame2 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdTwo, sLayerNameTwo, sLayerNameTwo,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(22ms), RR_11, RR_11);
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    surfaceFrame2->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame2);
    mFrameTimeline->setSfPresent(toNs(26ms), presentFence1);
    auto displayFrame = getDisplayFrame(0);
    auto& presentedSurfaceFrame1 = getSurfaceFrame(0, 0);
    auto& presentedSurfaceFrame2 = getSurfaceFrame(0, 1);
    presentFence1->signalForTest(toNs(42ms));

    // Fences haven't been flushed yet, so it should be 0
    EXPECT_EQ(displayFrame->getActuals().presentTime, 0);
    EXPECT_EQ(presentedSurfaceFrame1.getActuals().presentTime, 0);
    EXPECT_EQ(presentedSurfaceFrame2.getActuals().presentTime, 0);

    addEmptyDisplayFrame();

    // Fences have flushed, so the present timestamps should be updated
    EXPECT_EQ(displayFrame->getActuals().presentTime, toNs(42ms));
    EXPECT_EQ(presentedSurfaceFrame1.getActuals().presentTime, toNs(42ms));
    EXPECT_EQ(presentedSurfaceFrame2.getActuals().presentTime, toNs(42ms));
    EXPECT_NE(surfaceFrame1->getJankType(), std::nullopt);
    EXPECT_NE(surfaceFrame1->getJankSeverityType(), std::nullopt);
    EXPECT_NE(surfaceFrame2->getJankType(), std::nullopt);
    EXPECT_NE(surfaceFrame2->getJankSeverityType(), std::nullopt);

    EXPECT_EQ(getLayerOneJankData().size(), 1u);
    EXPECT_EQ(getLayerTwoJankData().size(), 1u);
}

TEST_F(FrameTimelineTest, displayFrameSkippedComposition) {
    // Layer specific increment
    EXPECT_CALL(*mTimeStats, incrementJankyFrames(_)).Times(1);
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(30ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(22ms), toNs(26ms), toNs(30ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken1;
    ftInfo.inputEventId = sInputEventId;
    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    auto surfaceFrame2 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdTwo, sLayerNameTwo, sLayerNameTwo,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);

    mFrameTimeline->setSfWakeUp(sfToken1, toNs(22ms), RR_11, RR_11);
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    mFrameTimeline->onCommitNotComposited();

    EXPECT_EQ(surfaceFrame1->getActuals().presentTime, toNs(30ms));
    ASSERT_NE(surfaceFrame1->getJankType(), std::nullopt);
    EXPECT_EQ(*surfaceFrame1->getJankType(), JankType::None);
    ASSERT_NE(surfaceFrame1->getJankSeverityType(), std::nullopt);
    EXPECT_EQ(*surfaceFrame1->getJankSeverityType(), JankSeverityType::None);

    mFrameTimeline->setSfWakeUp(sfToken1, toNs(22ms), RR_11, RR_11);
    surfaceFrame2->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame2);
    mFrameTimeline->setSfPresent(toNs(26ms), presentFence1);

    auto displayFrame = getDisplayFrame(0);
    auto& presentedSurfaceFrame2 = getSurfaceFrame(0, 0);
    presentFence1->signalForTest(toNs(42ms));

    // Fences haven't been flushed yet, so it should be 0
    EXPECT_EQ(displayFrame->getActuals().presentTime, 0);
    EXPECT_EQ(presentedSurfaceFrame2.getActuals().presentTime, 0);

    addEmptyDisplayFrame();

    // Fences have flushed, so the present timestamps should be updated
    EXPECT_EQ(displayFrame->getActuals().presentTime, toNs(42ms));
    EXPECT_EQ(presentedSurfaceFrame2.getActuals().presentTime, toNs(42ms));
    EXPECT_NE(surfaceFrame2->getJankType(), std::nullopt);
    EXPECT_NE(surfaceFrame2->getJankSeverityType(), std::nullopt);
}

TEST_F(FrameTimelineTest, displayFramesSlidingWindowMovesAfterLimit) {
    // Insert kMaxDisplayFrames' count of DisplayFrames to fill the deque
    int frameTimeFactor = 0;
    // Layer specific increment
    EXPECT_CALL(*mTimeStats, incrementJankyFrames(_))
            .Times(static_cast<int32_t>(*maxDisplayFrames));
    for (size_t i = 0; i < *maxDisplayFrames; i++) {
        auto presentFence = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
        int64_t surfaceFrameToken =
                mTokenManager->generateTokenForPredictions({toNs(10ms) + frameTimeFactor,
                                                            toNs(20ms) + frameTimeFactor,
                                                            toNs(30ms) + frameTimeFactor});
        int64_t sfToken =
                mTokenManager->generateTokenForPredictions({toNs(22ms) + frameTimeFactor,
                                                            toNs(26ms) + frameTimeFactor,
                                                            toNs(30ms) + frameTimeFactor});
        FrameTimelineInfo ftInfo;
        ftInfo.vsyncId = surfaceFrameToken;
        ftInfo.inputEventId = sInputEventId;
        auto surfaceFrame = mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne),
                                                                       sUidOne, sLayerIdOne,
                                                                       sLayerNameOne, sLayerNameOne,
                                                                       /*isBuffer*/ true, sGameMode,
                                                                       sContentPriority,
                                                                       LatchedFenceState::Unset,
                                                                       gui::Pid::INVALID);
        mFrameTimeline->setSfWakeUp(sfToken, toNs(22ms) + frameTimeFactor, RR_11, RR_11);
        surfaceFrame->setPresentState(SurfaceFrame::PresentState::Presented);
        mFrameTimeline->addSurfaceFrame(surfaceFrame);
        mFrameTimeline->setSfPresent(toNs(27ms) + frameTimeFactor, presentFence);
        presentFence->signalForTest(toNs(32ms) + frameTimeFactor);
        frameTimeFactor += toNs(30ms);
    }
    auto displayFrame0 = getDisplayFrame(0);

    // The 0th Display Frame should have actuals 22, 27, 32
    EXPECT_EQ(compareTimelineItems(displayFrame0->getActuals(),
                                   TimelineItem(toNs(22ms), toNs(27ms), toNs(32ms))),
              true);

    // Add one more display frame
    auto presentFence = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceFrameToken =
            mTokenManager->generateTokenForPredictions({toNs(10ms) + frameTimeFactor,
                                                        toNs(20ms) + frameTimeFactor,
                                                        toNs(30ms) + frameTimeFactor});
    int64_t sfToken =
            mTokenManager->generateTokenForPredictions({toNs(22ms) + frameTimeFactor,
                                                        toNs(26ms) + frameTimeFactor,
                                                        toNs(30ms) + frameTimeFactor});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken;
    ftInfo.inputEventId = sInputEventId;
    auto surfaceFrame =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    mFrameTimeline->setSfWakeUp(sfToken, toNs(22ms) + frameTimeFactor, RR_11, RR_11);
    surfaceFrame->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame);
    mFrameTimeline->setSfPresent(toNs(27ms) + frameTimeFactor, presentFence);
    presentFence->signalForTest(toNs(32ms) + frameTimeFactor);
    displayFrame0 = getDisplayFrame(0);

    // The window should have slided by 1 now and the previous 0th display frame
    // should have been removed from the deque
    EXPECT_EQ(compareTimelineItems(displayFrame0->getActuals(),
                                   TimelineItem(toNs(52ms), toNs(57ms), toNs(62ms))),
              true);

    EXPECT_EQ(getLayerOneJankData().size(), *maxDisplayFrames);
}

TEST_F(FrameTimelineTest, surfaceFrameEndTimeAcquireFenceAfterQueue) {
    auto surfaceFrame =
            mFrameTimeline->createSurfaceFrameForToken({}, gui::Pid(sPidOne), 0, sLayerIdOne,
                                                       "acquireFenceAfterQueue",
                                                       "acquireFenceAfterQueue",
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame->setActualQueueTime(toNs(123ms));
    surfaceFrame->setAcquireFenceTime(toNs(456ms));
    EXPECT_EQ(surfaceFrame->getActuals().endTime, toNs(456ms));
}

TEST_F(FrameTimelineTest, surfaceFrameEndTimeAcquireFenceUnsignaled) {
    auto surfaceFrame =
            mFrameTimeline->createSurfaceFrameForToken({}, gui::Pid(sPidOne), 0, sLayerIdOne,
                                                       "acquireFenceAfterQueue",
                                                       "acquireFenceAfterQueue",
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame->setActualQueueTime(toNs(123ms));
    surfaceFrame->setAcquireFenceTime(Fence::SIGNAL_TIME_PENDING);
    EXPECT_EQ(surfaceFrame->getActuals().endTime, toNs(123ms));
}

TEST_F(FrameTimelineTest, surfaceFrameEndTimeAcquireFenceBeforeQueue) {
    auto surfaceFrame =
            mFrameTimeline->createSurfaceFrameForToken({}, gui::Pid(sPidOne), 0, sLayerIdOne,
                                                       "acquireFenceAfterQueue",
                                                       "acquireFenceAfterQueue",
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame->setActualQueueTime(toNs(456ms));
    surfaceFrame->setAcquireFenceTime(toNs(123ms));
    EXPECT_EQ(surfaceFrame->getActuals().endTime, toNs(456ms));
}

TEST_F(FrameTimelineTest, setMaxDisplayFramesSetsSizeProperly) {
    auto presentFence = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    presentFence->signalForTest(toNs(2ms));

    // Size shouldn't exceed maxDisplayFrames - 64
    for (size_t i = 0; i < *maxDisplayFrames + 10; i++) {
        auto surfaceFrame = mFrameTimeline->createSurfaceFrameForToken({}, gui::Pid(sPidOne),
                                                                       sUidOne, sLayerIdOne,
                                                                       sLayerNameOne, sLayerNameOne,
                                                                       /*isBuffer*/ true, sGameMode,
                                                                       sContentPriority,
                                                                       LatchedFenceState::Unset,
                                                                       gui::Pid::INVALID);
        int64_t sfToken =
                mTokenManager->generateTokenForPredictions({toNs(22ms), toNs(26ms), toNs(30ms)});
        mFrameTimeline->setSfWakeUp(sfToken, toNs(22ms), RR_11, RR_11);
        surfaceFrame->setPresentState(SurfaceFrame::PresentState::Presented);
        mFrameTimeline->addSurfaceFrame(surfaceFrame);
        mFrameTimeline->setSfPresent(toNs(27ms), presentFence);
    }
    EXPECT_EQ(getNumberOfDisplayFrames(), *maxDisplayFrames);

    // Increase the size to 256
    mFrameTimeline->setMaxDisplayFrames(256);
    EXPECT_EQ(*maxDisplayFrames, 256u);

    for (size_t i = 0; i < *maxDisplayFrames + 10; i++) {
        auto surfaceFrame = mFrameTimeline->createSurfaceFrameForToken({}, gui::Pid(sPidOne),
                                                                       sUidOne, sLayerIdOne,
                                                                       sLayerNameOne, sLayerNameOne,
                                                                       /*isBuffer*/ true, sGameMode,
                                                                       sContentPriority,
                                                                       LatchedFenceState::Unset,
                                                                       gui::Pid::INVALID);
        int64_t sfToken =
                mTokenManager->generateTokenForPredictions({toNs(22ms), toNs(26ms), toNs(30ms)});
        mFrameTimeline->setSfWakeUp(sfToken, toNs(22ms), RR_11, RR_11);
        surfaceFrame->setPresentState(SurfaceFrame::PresentState::Presented);
        mFrameTimeline->addSurfaceFrame(surfaceFrame);
        mFrameTimeline->setSfPresent(toNs(27ms), presentFence);
    }
    EXPECT_EQ(getNumberOfDisplayFrames(), *maxDisplayFrames);

    // Shrink the size to 128
    mFrameTimeline->setMaxDisplayFrames(128);
    EXPECT_EQ(*maxDisplayFrames, 128u);

    for (size_t i = 0; i < *maxDisplayFrames + 10; i++) {
        auto surfaceFrame = mFrameTimeline->createSurfaceFrameForToken({}, gui::Pid(sPidOne),
                                                                       sUidOne, sLayerIdOne,
                                                                       sLayerNameOne, sLayerNameOne,
                                                                       /*isBuffer*/ true, sGameMode,
                                                                       sContentPriority,
                                                                       LatchedFenceState::Unset,
                                                                       gui::Pid::INVALID);
        int64_t sfToken =
                mTokenManager->generateTokenForPredictions({toNs(22ms), toNs(26ms), toNs(30ms)});
        mFrameTimeline->setSfWakeUp(sfToken, toNs(22ms), RR_11, RR_11);
        surfaceFrame->setPresentState(SurfaceFrame::PresentState::Presented);
        mFrameTimeline->addSurfaceFrame(surfaceFrame);
        mFrameTimeline->setSfPresent(toNs(27ms), presentFence);
    }
    EXPECT_EQ(getNumberOfDisplayFrames(), *maxDisplayFrames);
}

TEST_F(FrameTimelineTest, presentFenceSignaled_invalidSignalTime) {
    Fps refreshRate = RR_11;

    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(60ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(52ms), toNs(60ms), toNs(60ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken1;
    ftInfo.inputEventId = sInputEventId;

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(52ms), refreshRate, refreshRate);
    surfaceFrame1->setAcquireFenceTime(toNs(20ms));
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);

    mFrameTimeline->setSfPresent(toNs(59ms), presentFence1);
    presentFence1->signalForTest(-1);
    addEmptyDisplayFrame();

    auto displayFrame0 = getDisplayFrame(0);
    EXPECT_EQ(displayFrame0->getActuals().presentTime, toNs(59ms));
    EXPECT_EQ(displayFrame0->getJankType(), JankType::Unknown | JankType::DisplayHAL);
    EXPECT_EQ(displayFrame0->getJankSeverityType(), JankSeverityType::Unknown);
    EXPECT_EQ(surfaceFrame1->getActuals().presentTime, -1);
    EXPECT_EQ(surfaceFrame1->getJankType(), JankType::Unknown);
    EXPECT_EQ(surfaceFrame1->getJankSeverityType(), JankSeverityType::Unknown);
}

// Tests related to TimeStats
TEST_F(FrameTimelineTest, presentFenceSignaled_doesNotReportForInvalidTokens) {
    Fps refreshRate = RR_11;
    EXPECT_CALL(*mTimeStats, incrementJankyFrames(_)).Times(0);
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceFrameToken1 = -1;
    int64_t sfToken1 = -1;
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken1;
    ftInfo.inputEventId = sInputEventId;

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(52ms), refreshRate, refreshRate);
    surfaceFrame1->setAcquireFenceTime(toNs(20ms));
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    presentFence1->signalForTest(toNs(70ms));

    mFrameTimeline->setSfPresent(toNs(59ms), presentFence1);

    EXPECT_EQ(getLayerOneJankData().size(), 0u);
}

TEST_F(FrameTimelineTest, presentFenceSignaled_reportsLongSfCpu) {
    Fps refreshRate = RR_11;

    addFirstFrame(refreshRate, /*expectedStartTime*/ toNs(10ms), /*expectedEndTime*/ toNs(20ms),
                  /*sfExpectedStartTime*/ toNs(52ms), /*sfExpectedEndTime*/ toNs(60ms),
                  /*sfExpectedPresentTime*/ toNs(60ms));

    EXPECT_CALL(*mTimeStats,
                incrementJankyFrames(
                        TimeStats::JankyFramesInfo{refreshRate, std::nullopt, sUidOne,
                                                   sLayerNameOne, sGameMode,
                                                   JankType::SurfaceFlingerCpuDeadlineMissed,
                                                   toNs(2ms), toNs(10ms), 0}));
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(60ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(52ms), toNs(60ms), toNs(60ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken1;
    ftInfo.inputEventId = sInputEventId;

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(52ms), refreshRate, refreshRate);
    surfaceFrame1->setAcquireFenceTime(toNs(20ms));
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    presentFence1->signalForTest(toNs(70ms));

    mFrameTimeline->setSfPresent(toNs(62ms), presentFence1);

    auto jankData = getLayerOneJankData();
    EXPECT_EQ(jankData.size(), 2u);
    EXPECT_EQ(jankData[0].jankType, JankType::None);
    EXPECT_EQ(jankData[0].jankTypeLegacy, JankType::None);
    EXPECT_EQ(jankData[0].presentDelayNs, 0);
    EXPECT_EQ(jankData[0].actualPresentDeltaNs, toNs(11ms));
    EXPECT_EQ(jankData[1].jankType, JankType::SurfaceFlingerCpuDeadlineMissed);
    EXPECT_EQ(jankData[1].jankTypeLegacy, JankType::SurfaceFlingerCpuDeadlineMissed);
    EXPECT_EQ(jankData[1].presentDelayNs, toNs(10ms));
    EXPECT_EQ(jankData[1].actualPresentDeltaNs, toNs(21ms));
}

TEST_F(FrameTimelineTest, presentFenceSignaled_reportsLongSfGpu) {
    Fps refreshRate = RR_11;
    addFirstFrame(refreshRate, /*expectedStartTime*/ toNs(10ms), /*expectedEndTime*/ toNs(20ms),
                  /*sfExpectedStartTime*/ toNs(52ms), /*sfExpectedEndTime*/ toNs(60ms),
                  /*sfExpectedPresentTime*/ toNs(60ms));

    EXPECT_CALL(*mTimeStats,
                incrementJankyFrames(
                        TimeStats::JankyFramesInfo{refreshRate, std::nullopt, sUidOne,
                                                   sLayerNameOne, sGameMode,
                                                   JankType::SurfaceFlingerGpuDeadlineMissed,
                                                   toNs(4ms), toNs(10ms), 0}));
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    auto gpuFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(60ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(52ms), toNs(60ms), toNs(60ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken1;
    ftInfo.inputEventId = sInputEventId;

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(52ms), refreshRate, refreshRate);
    surfaceFrame1->setAcquireFenceTime(toNs(20ms));
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    gpuFence1->signalForTest(toNs(64ms));
    presentFence1->signalForTest(toNs(70ms));

    mFrameTimeline->setSfPresent(toNs(59ms), presentFence1, gpuFence1);

    auto jankData = getLayerOneJankData();
    EXPECT_EQ(jankData.size(), 2u);
    EXPECT_EQ(jankData[0].jankType, JankType::None);
    EXPECT_EQ(jankData[0].jankTypeLegacy, JankType::None);
    EXPECT_EQ(jankData[0].presentDelayNs, 0);
    EXPECT_EQ(jankData[1].jankType, JankType::SurfaceFlingerGpuDeadlineMissed);
    EXPECT_EQ(jankData[1].jankTypeLegacy, JankType::SurfaceFlingerGpuDeadlineMissed);
    EXPECT_EQ(jankData[1].presentDelayNs, toNs(10ms));
}

TEST_F(FrameTimelineTest, presentFenceSignaled_reportsLongSfGpu_virtualDisplayNoGpuFence) {
    Fps refreshRate = RR_11;
    addFirstFrame(refreshRate, /*expectedStartTime*/ toNs(10ms), /*expectedEndTime*/ toNs(20ms),
                  /*sfExpectedStartTime*/ toNs(52ms), /*sfExpectedEndTime*/ toNs(60ms),
                  /*sfExpectedPresentTime*/ toNs(60ms));

    EXPECT_CALL(*mTimeStats,
                incrementJankyFrames(
                        TimeStats::JankyFramesInfo{refreshRate, std::nullopt, sUidOne,
                                                   sLayerNameOne, sGameMode,
                                                   JankType::SurfaceFlingerCpuDeadlineMissed,
                                                   toNs(2ms), toNs(10ms), 0}));
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    // Virtual displays do not have a GPU fence (gpuFence is NO_FENCE)
    auto gpuFence1 = FenceTime::NO_FENCE;
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(60ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(52ms), toNs(60ms), toNs(60ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken1;
    ftInfo.inputEventId = sInputEventId;

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(52ms), refreshRate, refreshRate);
    surfaceFrame1->setAcquireFenceTime(toNs(20ms));
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    presentFence1->signalForTest(toNs(70ms));

    // Without a GPU fence passed (e.g. for Virtual Displays), gpuFence is FenceTime::NO_FENCE
    mFrameTimeline->setSfPresent(toNs(62ms), presentFence1, gpuFence1);

    auto jankData = getLayerOneJankData();
    EXPECT_EQ(jankData.size(), 2u);
    EXPECT_EQ(jankData[0].jankType, JankType::None);
    EXPECT_EQ(jankData[0].jankTypeLegacy, JankType::None);
    EXPECT_EQ(jankData[0].presentDelayNs, 0);
    // Without a GPU fence, classification falls back to SurfaceFlingerCpuDeadlineMissed
    EXPECT_EQ(jankData[1].jankType, JankType::SurfaceFlingerCpuDeadlineMissed);
    EXPECT_EQ(jankData[1].jankTypeLegacy, JankType::SurfaceFlingerCpuDeadlineMissed);
    EXPECT_EQ(jankData[1].presentDelayNs, toNs(10ms));
}

TEST_F(FrameTimelineTest, presentFenceSignaled_reportsLongSfGpu_virtualDisplayWithGpuFence) {
    Fps refreshRate = RR_11;
    addFirstFrame(refreshRate, /*expectedStartTime*/ toNs(10ms), /*expectedEndTime*/ toNs(20ms),
                  /*sfExpectedStartTime*/ toNs(52ms), /*sfExpectedEndTime*/ toNs(60ms),
                  /*sfExpectedPresentTime*/ toNs(60ms));

    EXPECT_CALL(*mTimeStats,
                incrementJankyFrames(
                        TimeStats::JankyFramesInfo{refreshRate, std::nullopt, sUidOne,
                                                   sLayerNameOne, sGameMode,
                                                   JankType::SurfaceFlingerGpuDeadlineMissed,
                                                   toNs(5ms), toNs(10ms), 0}));
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    auto gpuFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);

    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(60ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(52ms), toNs(60ms), toNs(60ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken1;
    ftInfo.inputEventId = sInputEventId;

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(52ms), refreshRate, refreshRate);
    surfaceFrame1->setAcquireFenceTime(toNs(20ms));
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    presentFence1->signalForTest(toNs(70ms));
    gpuFence1->signalForTest(toNs(65ms));

    mFrameTimeline->setSfPresent(toNs(62ms), presentFence1, gpuFence1);

    auto jankData = getLayerOneJankData();
    EXPECT_EQ(jankData.size(), 2u);
    EXPECT_EQ(jankData[0].jankType, JankType::None);
    EXPECT_EQ(jankData[0].jankTypeLegacy, JankType::None);
    EXPECT_EQ(jankData[0].presentDelayNs, 0);
    EXPECT_EQ(jankData[1].jankType, JankType::SurfaceFlingerGpuDeadlineMissed);
    EXPECT_EQ(jankData[1].jankTypeLegacy, JankType::SurfaceFlingerGpuDeadlineMissed);
    EXPECT_EQ(jankData[1].presentDelayNs, toNs(10ms));
}

TEST_F(FrameTimelineTest, presentFenceSignaled_reportsDisplayMiss) {
    Fps refreshRate = RR_30;
    addFirstFrame(refreshRate, /*expectedStartTime*/ toNs(40ms), /*expectedEndTime*/ toNs(50ms),
                  /*sfExpectedStartTime*/ toNs(82ms), /*sfExpectedEndTime*/ toNs(90ms),
                  /*sfExpectedPresentTime*/ toNs(90ms));

    EXPECT_CALL(*mTimeStats,
                incrementJankyFrames(TimeStats::JankyFramesInfo{refreshRate, std::nullopt, sUidOne,
                                                                sLayerNameOne, sGameMode,
                                                                JankType::DisplayHAL, -toNs(4ms), 0,
                                                                0}));

    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(40ms), toNs(50ms), toNs(90ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(82ms), toNs(90ms), toNs(90ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken1;
    ftInfo.inputEventId = sInputEventId;

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(82ms), refreshRate, refreshRate);
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    surfaceFrame1->setAcquireFenceTime(toNs(50ms));
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    presentFence1->signalForTest(toNs(120ms));
    mFrameTimeline->setSfPresent(toNs(86ms), presentFence1);
    EXPECT_EQ(surfaceFrame1->getJankType(), JankType::DisplayHAL);
    EXPECT_EQ(surfaceFrame1->getJankTypeLegacy(), JankType::DisplayHAL);
    EXPECT_EQ(surfaceFrame1->getJankSeverityType(), JankSeverityType::Full);

    auto jankData = getLayerOneJankData();
    EXPECT_EQ(jankData.size(), 2u);
    EXPECT_EQ(jankData[0].jankType, JankType::None);
    EXPECT_EQ(jankData[0].jankTypeLegacy, JankType::None);
    EXPECT_EQ(jankData[0].presentDelayNs, 0);
    EXPECT_EQ(jankData[1].jankType, JankType::DisplayHAL);
    EXPECT_EQ(jankData[1].jankTypeLegacy, JankType::DisplayHAL);
    EXPECT_EQ(jankData[1].presentDelayNs, toNs(30ms));
}

TEST_F(FrameTimelineTest, presentFenceSignaled_reportsAppMiss) {
    Fps refreshRate = RR_11;
    addFirstFrame(refreshRate, /*expectedStartTime*/ toNs(10ms), /*expectedEndTime*/ toNs(20ms),
                  /*sfExpectedStartTime*/ toNs(52ms), /*sfExpectedEndTime*/ toNs(60ms),
                  /*sfExpectedPresentTime*/ toNs(60ms));

    EXPECT_CALL(*mTimeStats,
                incrementJankyFrames(TimeStats::JankyFramesInfo{refreshRate, std::nullopt, sUidOne,
                                                                sLayerNameOne, sGameMode,
                                                                JankType::AppDeadlineMissed,
                                                                -toNs(4ms), 0, toNs(25ms)}));
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(60ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(82ms), toNs(90ms), toNs(90ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken1;
    ftInfo.inputEventId = sInputEventId;

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame1->setAcquireFenceTime(toNs(45ms));
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(52ms), refreshRate, refreshRate);

    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    presentFence1->signalForTest(toNs(90ms));
    mFrameTimeline->setSfPresent(toNs(86ms), presentFence1);

    EXPECT_EQ(surfaceFrame1->getJankType(), JankType::AppDeadlineMissed);
    EXPECT_EQ(surfaceFrame1->getJankTypeLegacy(), JankType::AppDeadlineMissed);

    auto jankData = getLayerOneJankData();
    EXPECT_EQ(jankData.size(), 2u);
    EXPECT_EQ(jankData[0].jankType, JankType::None);
    EXPECT_EQ(jankData[0].jankTypeLegacy, JankType::None);
    EXPECT_EQ(jankData[0].presentDelayNs, 0);
    EXPECT_EQ(jankData[1].jankType, JankType::AppDeadlineMissed);
    EXPECT_EQ(jankData[1].jankTypeLegacy, JankType::AppDeadlineMissed);
    EXPECT_EQ(jankData[1].presentDelayNs, toNs(30ms));
}

TEST_F(FrameTimelineTest, presentFenceSignaled_reportsAppMiss_virtualDisplay) {
    Fps refreshRate = RR_11;
    addFirstFrame(refreshRate, /*expectedStartTime*/ toNs(10ms), /*expectedEndTime*/ toNs(20ms),
                  /*sfExpectedStartTime*/ toNs(52ms), /*sfExpectedEndTime*/ toNs(60ms),
                  /*sfExpectedPresentTime*/ toNs(60ms));

    EXPECT_CALL(*mTimeStats,
                incrementJankyFrames(TimeStats::JankyFramesInfo{refreshRate, std::nullopt, sUidOne,
                                                                sLayerNameOne, sGameMode,
                                                                JankType::AppDeadlineMissed, 0, 0,
                                                                toNs(25ms)}));
    const nsecs_t synthesizedPresentTime = toNs(90ms);
    auto synthesizedPresentFence = std::make_shared<FenceTime>(synthesizedPresentTime);

    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(60ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(82ms), toNs(90ms), toNs(90ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken1;
    ftInfo.inputEventId = sInputEventId;

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame1->setAcquireFenceTime(toNs(45ms));
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(52ms), refreshRate, refreshRate);

    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    mFrameTimeline->setSfPresent(synthesizedPresentTime, synthesizedPresentFence);

    EXPECT_EQ(surfaceFrame1->getJankType(), JankType::AppDeadlineMissed);
    EXPECT_EQ(surfaceFrame1->getJankTypeLegacy(), JankType::AppDeadlineMissed);

    auto jankData = getLayerOneJankData();
    EXPECT_EQ(jankData.size(), 2u);
    EXPECT_EQ(jankData[0].jankType, JankType::None);
    EXPECT_EQ(jankData[0].jankTypeLegacy, JankType::None);
    EXPECT_EQ(jankData[0].presentDelayNs, 0);
    EXPECT_EQ(jankData[1].jankType, JankType::AppDeadlineMissed);
    EXPECT_EQ(jankData[1].jankTypeLegacy, JankType::AppDeadlineMissed);
    EXPECT_EQ(jankData[1].presentDelayNs, toNs(30ms));
}

TEST_F(FrameTimelineTest, presentFenceSignaled_reportsSfScheduling) {
    Fps refreshRate = Fps::fromPeriodNsecs(toNs(32ms));
    addFirstFrame(refreshRate, /*expectedStartTime*/ toNs(40ms), /*expectedEndTime*/ toNs(60ms),
                  /*sfExpectedStartTime*/ toNs(52ms), /*sfExpectedEndTime*/ toNs(60ms),
                  /*sfExpectedPresentTime*/ toNs(60ms));

    EXPECT_CALL(*mTimeStats,
                incrementJankyFrames(TimeStats::JankyFramesInfo{refreshRate, std::nullopt, sUidOne,
                                                                sLayerNameOne, sGameMode,
                                                                JankType::SurfaceFlingerScheduling,
                                                                -toNs(4ms), 0, -toNs(10ms)}));
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(40ms), toNs(60ms), toNs(92ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(52ms), toNs(60ms), toNs(60ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken1;
    ftInfo.inputEventId = sInputEventId;

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame1->setAcquireFenceTime(toNs(50ms));
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(52ms), refreshRate, refreshRate);

    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    presentFence1->signalForTest(toNs(60ms));
    mFrameTimeline->setSfPresent(toNs(56ms), presentFence1);

    EXPECT_EQ(surfaceFrame1->getJankType(), JankType::SurfaceFlingerScheduling);
    EXPECT_EQ(surfaceFrame1->getJankTypeLegacy(), JankType::SurfaceFlingerScheduling);
    EXPECT_EQ(surfaceFrame1->getJankSeverityType(), JankSeverityType::Full);

    auto jankData = getLayerOneJankData();
    EXPECT_EQ(jankData.size(), 2u);
    EXPECT_EQ(jankData[0].jankType, JankType::None);
    EXPECT_EQ(jankData[0].jankTypeLegacy, JankType::None);
    EXPECT_EQ(jankData[0].presentDelayNs, 0);
    EXPECT_EQ(jankData[1].jankType, JankType::SurfaceFlingerScheduling);
    EXPECT_EQ(jankData[1].jankTypeLegacy, JankType::SurfaceFlingerScheduling);
    EXPECT_EQ(jankData[1].presentDelayNs, -toNs(32ms));
}

TEST_F(FrameTimelineTest, presentFenceSignaled_reportsSfPredictionError) {
    // Inconsistent prediction: expected present delta is 24ns (68 - 44), which is not a multiple
    // of vsync period (16ns). Actual present delta is 16ns (60 - 44), which is consistent.
    // Since HW did not drift (actual delta matches vsync), this is a PredictionError.
    Fps refreshRate = Fps::fromPeriodNsecs(toNs(16ms));
    addFirstFrame(refreshRate, /*expectedStartTime*/ toNs(30ms), /*expectedEndTime*/ toNs(40ms),
                  /*sfExpectedStartTime*/ toNs(52ms), /*sfExpectedEndTime*/ toNs(60ms),
                  /*sfExpectedPresentTime*/ toNs(60ms));
    EXPECT_CALL(*mTimeStats,
                incrementJankyFrames(TimeStats::JankyFramesInfo{refreshRate, std::nullopt, sUidOne,
                                                                sLayerNameOne, sGameMode,
                                                                JankType::PredictionError,
                                                                -toNs(4ms), toNs(8ms), 0}));
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(30ms), toNs(40ms), toNs(68ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(52ms), toNs(60ms), toNs(68ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken1;
    ftInfo.inputEventId = sInputEventId;

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame1->setAcquireFenceTime(toNs(40ms));
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(52ms), refreshRate, refreshRate);

    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    presentFence1->signalForTest(toNs(60ms));
    mFrameTimeline->setSfPresent(toNs(56ms), presentFence1);

    EXPECT_EQ(surfaceFrame1->getJankType(), JankType::PredictionError);
    EXPECT_EQ(surfaceFrame1->getJankTypeLegacy(), JankType::PredictionError);
    EXPECT_EQ(surfaceFrame1->getJankSeverityType(), JankSeverityType::Partial);

    auto jankData = getLayerOneJankData();
    EXPECT_EQ(jankData.size(), 2u);
    EXPECT_EQ(jankData[0].jankType, JankType::None);
    EXPECT_EQ(jankData[0].jankTypeLegacy, JankType::None);
    EXPECT_EQ(jankData[0].presentDelayNs, 0);
    EXPECT_EQ(jankData[1].jankType, JankType::PredictionError);
    EXPECT_EQ(jankData[1].jankTypeLegacy, JankType::PredictionError);
    EXPECT_EQ(jankData[1].presentDelayNs, -toNs(8ms));
}

TEST_F(FrameTimelineTest, presentFenceSignaled_reportsSfDisplayHalOnDrift) {
    // Consistent prediction: expected present delta is 16ns (60 - 44), which matches vsync period.
    // Actual present delta is 21ns (65 - 44), which is not a multiple of vsync period.
    // Since SF finished on time, this represents HW vsync drift and should be DisplayHAL.
    Fps refreshRate = Fps::fromPeriodNsecs(toNs(16ms));
    addFirstFrame(refreshRate, /*expectedStartTime*/ toNs(30ms), /*expectedEndTime*/ toNs(40ms),
                  /*sfExpectedStartTime*/ toNs(52ms), /*sfExpectedEndTime*/ toNs(60ms),
                  /*sfExpectedPresentTime*/ toNs(60ms));
    EXPECT_CALL(*mTimeStats,
                incrementJankyFrames(TimeStats::JankyFramesInfo{refreshRate, std::nullopt, sUidOne,
                                                                sLayerNameOne, sGameMode,
                                                                JankType::DisplayHAL, -toNs(4ms),
                                                                toNs(5ms), 0}));
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(30ms), toNs(40ms), toNs(60ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(52ms), toNs(60ms), toNs(60ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken1;
    ftInfo.inputEventId = sInputEventId;

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame1->setAcquireFenceTime(toNs(40ms));
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(52ms), refreshRate, refreshRate);

    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    presentFence1->signalForTest(toNs(65ms));
    mFrameTimeline->setSfPresent(toNs(56ms), presentFence1);

    EXPECT_EQ(surfaceFrame1->getJankType(), JankType::DisplayHAL);
    EXPECT_EQ(surfaceFrame1->getJankSeverityType(), JankSeverityType::Partial);

    auto jankData = getLayerOneJankData();
    EXPECT_EQ(jankData.size(), 2u);
    EXPECT_EQ(jankData[0].jankType, JankType::None);
    EXPECT_EQ(jankData[0].presentDelayNs, 0);
    EXPECT_EQ(jankData[1].jankType, JankType::DisplayHAL);
    EXPECT_EQ(jankData[1].presentDelayNs, toNs(5ms));
}

TEST_F(FrameTimelineTest, presentFenceSignaled_reportsSfDisplayHalOnDrift_modeChangeInProgress) {
    Fps refreshRate = Fps::fromPeriodNsecs(toNs(16ms));
    addFirstFrame(refreshRate, /*expectedStartTime*/ toNs(30ms), /*expectedEndTime*/ toNs(40ms),
                  /*sfExpectedStartTime*/ toNs(52ms), /*sfExpectedEndTime*/ toNs(60ms),
                  /*sfExpectedPresentTime*/ toNs(60ms));
    EXPECT_CALL(*mTimeStats,
                incrementJankyFrames(
                        TimeStats::JankyFramesInfo{refreshRate, std::nullopt, sUidOne,
                                                   sLayerNameOne, sGameMode,
                                                   JankType::DisplayHAL |
                                                           JankType::DisplayModeChangeInProgress,
                                                   -toNs(4ms), toNs(5ms), 0}));
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(30ms), toNs(40ms), toNs(60ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(52ms), toNs(60ms), toNs(60ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken1;
    ftInfo.inputEventId = sInputEventId;

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame1->setAcquireFenceTime(toNs(40ms));
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(52ms), refreshRate, refreshRate,
                                {.poweredOn = true, .modeChangeInProgress = true});

    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    presentFence1->signalForTest(toNs(65ms));
    mFrameTimeline->setSfPresent(toNs(56ms), presentFence1);

    EXPECT_EQ(surfaceFrame1->getJankType(),
              JankType::DisplayHAL | JankType::DisplayModeChangeInProgress);
    EXPECT_EQ(surfaceFrame1->getJankSeverityType(), JankSeverityType::Partial);

    auto jankData = getLayerOneJankData();
    EXPECT_EQ(jankData.size(), 2u);
    EXPECT_EQ(jankData[0].jankType, JankType::None);
    EXPECT_EQ(jankData[0].presentDelayNs, 0);
    EXPECT_EQ(jankData[1].jankType, JankType::DisplayHAL | JankType::DisplayModeChangeInProgress);
    EXPECT_EQ(jankData[1].presentDelayNs, toNs(5ms));
}

TEST_F(FrameTimelineTest, presentFenceSignaled_reportsSurfaceFrameDisplayHalOnDrift) {
    // Consistent prediction: expected present delta is 16ns (60 - 44), which matches vsync period.
    // Actual present delta is 21ns (65 - 44), which is not a multiple of vsync period.
    // DisplayFrame present time is as expected (65), so DisplayFrame is on time (JankType::None).
    // Since SF and App finished on time, this delay represents HW vsync drift and should be
    // DisplayHAL for SurfaceFrame.
    Fps refreshRate = Fps::fromPeriodNsecs(toNs(16ms));
    addFirstFrame(refreshRate, /*expectedStartTime*/ toNs(30ms), /*expectedEndTime*/ toNs(40ms),
                  /*sfExpectedStartTime*/ toNs(52ms), /*sfExpectedEndTime*/ toNs(60ms),
                  /*sfExpectedPresentTime*/ toNs(60ms));
    EXPECT_CALL(*mTimeStats,
                incrementJankyFrames(TimeStats::JankyFramesInfo{refreshRate, std::nullopt, sUidOne,
                                                                sLayerNameOne, sGameMode,
                                                                JankType::DisplayHAL, -toNs(4ms), 0,
                                                                0}));
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(30ms), toNs(40ms), toNs(60ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(52ms), toNs(60ms), toNs(65ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken1;
    ftInfo.inputEventId = sInputEventId;

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame1->setAcquireFenceTime(toNs(40ms));
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(52ms), refreshRate, refreshRate);

    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    presentFence1->signalForTest(toNs(65ms));
    mFrameTimeline->setSfPresent(toNs(56ms), presentFence1);

    EXPECT_EQ(surfaceFrame1->getJankType(), JankType::DisplayHAL);
    EXPECT_EQ(surfaceFrame1->getJankSeverityType(), JankSeverityType::Partial);

    auto jankData = getLayerOneJankData();
    EXPECT_EQ(jankData.size(), 2u);
    EXPECT_EQ(jankData[0].jankType, JankType::None);
    EXPECT_EQ(jankData[0].presentDelayNs, 0);
    EXPECT_EQ(jankData[1].jankType, JankType::DisplayHAL);
    EXPECT_EQ(jankData[1].presentDelayNs, toNs(5ms));
}

TEST_F(FrameTimelineTest, presentFenceSignaled_reportsAppBufferStuffing) {
    Fps refreshRate = Fps::fromPeriodNsecs(toNs(32ms));
    addFirstFrame(refreshRate, /*expectedStartTime*/ toNs(30ms), /*expectedEndTime*/ toNs(40ms),
                  /*sfExpectedStartTime*/ toNs(40ms), /*sfExpectedEndTime*/ toNs(50ms),
                  /*sfExpectedPresentTime*/ toNs(58ms));
    EXPECT_CALL(*mTimeStats,
                incrementJankyFrames(TimeStats::JankyFramesInfo{refreshRate, std::nullopt, sUidOne,
                                                                sLayerNameOne, sGameMode,
                                                                JankType::None, -toNs(4ms), 0, 0}));
    EXPECT_CALL(*mTimeStats,
                incrementJankyFrames(TimeStats::JankyFramesInfo{refreshRate, std::nullopt, sUidOne,
                                                                sLayerNameOne, sGameMode,
                                                                JankType::BufferStuffing,
                                                                -toNs(4ms), 0, 0}));
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    auto presentFence2 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceFrameToken0 =
            mTokenManager->generateTokenForPredictions({toNs(30ms), toNs(40ms), toNs(58ms)});
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(30ms), toNs(40ms), toNs(58ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(40ms), toNs(50ms), toNs(58ms)});
    int64_t sfToken2 =
            mTokenManager->generateTokenForPredictions({toNs(82ms), toNs(90ms), toNs(90ms)});
    FrameTimelineInfo ftInfo0;
    ftInfo0.vsyncId = surfaceFrameToken0;
    ftInfo0.inputEventId = sInputEventId;
    FrameTimelineInfo ftInfo1;
    ftInfo1.vsyncId = surfaceFrameToken1;
    ftInfo1.inputEventId = sInputEventId;

    auto surfaceFrame0 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo0, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame0->setAcquireFenceTime(toNs(40ms));

    mFrameTimeline->setSfWakeUp(sfToken1, toNs(40ms), refreshRate, refreshRate);
    surfaceFrame0->setPresentState(SurfaceFrame::PresentState::Presented,
                                   {.latchTime = toNs(42ms), .expectedPresentTime = toNs(58ms)});
    mFrameTimeline->addSurfaceFrame(surfaceFrame0);
    presentFence1->signalForTest(toNs(58ms));
    mFrameTimeline->setSfPresent(toNs(46ms), presentFence1);

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo1, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame1->setAcquireFenceTime(toNs(40ms));
    mFrameTimeline->setSfWakeUp(sfToken2, toNs(82ms), refreshRate, refreshRate);

    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented,
                                   {.latchTime = toNs(42ms), .expectedPresentTime = toNs(58ms)});
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    presentFence2->signalForTest(toNs(90ms));
    mFrameTimeline->setSfPresent(toNs(86ms), presentFence2);

    EXPECT_EQ(surfaceFrame0->getJankType(), JankType::None);
    EXPECT_EQ(surfaceFrame0->getJankTypeLegacy(), JankType::None);
    EXPECT_EQ(surfaceFrame1->getJankType(), JankType::BufferStuffing);
    EXPECT_EQ(surfaceFrame1->getJankTypeLegacy(), JankType::BufferStuffing);

    auto jankData = getLayerOneJankData();
    EXPECT_EQ(jankData.size(), 3u);
    EXPECT_EQ(jankData[0].jankType, JankType::None);
    EXPECT_EQ(jankData[0].jankTypeLegacy, JankType::None);
    EXPECT_EQ(jankData[1].jankType, JankType::None);
    EXPECT_EQ(jankData[1].jankTypeLegacy, JankType::None);
    EXPECT_EQ(jankData[2].jankType, JankType::BufferStuffing);
    EXPECT_EQ(jankData[2].jankTypeLegacy, JankType::BufferStuffing);
}

// See b/485348637. BufferStuffing should be detected even if the previous frame was dropped.
TEST_F(FrameTimelineTest, jankClassification_oneDroppedFrame_isBufferStuffing) {
    Fps refreshRate = Fps::fromPeriodNsecs(toNs(32ms));
    addFirstFrame(refreshRate, /*expectedStartTime*/ toNs(30ms), /*expectedEndTime*/ toNs(40ms),
                  /*sfExpectedStartTime*/ toNs(40ms), /*sfExpectedEndTime*/ toNs(50ms),
                  /*sfExpectedPresentTime*/ toNs(58ms));
    EXPECT_CALL(*mTimeStats, incrementJankyFrames(_)).Times(AtLeast(1));

    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    auto presentFence2 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceFrameToken0 =
            mTokenManager->generateTokenForPredictions({toNs(30ms), toNs(40ms), toNs(58ms)});
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(30ms), toNs(40ms), toNs(58ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(40ms), toNs(50ms), toNs(58ms)});
    int64_t sfToken2 =
            mTokenManager->generateTokenForPredictions({toNs(82ms), toNs(90ms), toNs(90ms)});
    FrameTimelineInfo ftInfo0;
    ftInfo0.vsyncId = surfaceFrameToken0;
    ftInfo0.inputEventId = sInputEventId;
    FrameTimelineInfo ftInfo1;
    ftInfo1.vsyncId = surfaceFrameToken1;
    ftInfo1.inputEventId = sInputEventId;

    // Frame 0: Presented
    auto surfaceFrame0 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo0, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame0->setAcquireFenceTime(toNs(40ms));

    mFrameTimeline->setSfWakeUp(sfToken1, toNs(40ms), refreshRate, refreshRate);
    surfaceFrame0->setPresentState(SurfaceFrame::PresentState::Presented,
                                   {.latchTime = toNs(42ms), .expectedPresentTime = toNs(58ms)});
    mFrameTimeline->addSurfaceFrame(surfaceFrame0);
    presentFence1->signalForTest(toNs(58ms));
    mFrameTimeline->setSfPresent(toNs(46ms), presentFence1);

    // Frame 1: Dropped
    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo1, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame1->setAcquireFenceTime(toNs(40ms));
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    mFrameTimeline->onCommitNotComposited();

    // Frame 2: Presented with delay, should be BufferStuffing because it looks at Frame 0
    int64_t surfaceFrameToken2 =
            mTokenManager->generateTokenForPredictions({toNs(30ms), toNs(40ms), toNs(58ms)});
    FrameTimelineInfo ftInfo2;
    ftInfo2.vsyncId = surfaceFrameToken2;
    ftInfo2.inputEventId = sInputEventId;

    auto surfaceFrame2 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo2, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame2->setAcquireFenceTime(toNs(40ms));
    mFrameTimeline->setSfWakeUp(sfToken2, toNs(82ms), refreshRate, refreshRate);

    surfaceFrame2->setPresentState(SurfaceFrame::PresentState::Presented,
                                   {.latchTime = toNs(42ms), .expectedPresentTime = toNs(58ms)});
    mFrameTimeline->addSurfaceFrame(surfaceFrame2);
    presentFence2->signalForTest(toNs(90ms));
    mFrameTimeline->setSfPresent(toNs(86ms), presentFence2);

    EXPECT_EQ(surfaceFrame0->getJankType(), JankType::None);
    EXPECT_EQ(surfaceFrame1->getJankType(), std::nullopt);
    EXPECT_EQ(surfaceFrame2->getJankType(), JankType::BufferStuffing);
}

// See b/485348637. BufferStuffing should be detected even if multiple previous frames were dropped.
TEST_F(FrameTimelineTest, jankClassification_twoDroppedFrames_isBufferStuffing) {
    Fps refreshRate = Fps::fromPeriodNsecs(toNs(32ms));
    addFirstFrame(refreshRate, /*expectedStartTime*/ toNs(30ms), /*expectedEndTime*/ toNs(40ms),
                  /*sfExpectedStartTime*/ toNs(40ms), /*sfExpectedEndTime*/ toNs(50ms),
                  /*sfExpectedPresentTime*/ toNs(58ms));
    EXPECT_CALL(*mTimeStats, incrementJankyFrames(_)).Times(AtLeast(1));

    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    auto presentFence2 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceFrameToken0 =
            mTokenManager->generateTokenForPredictions({toNs(30ms), toNs(40ms), toNs(58ms)});
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(30ms), toNs(40ms), toNs(58ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(40ms), toNs(50ms), toNs(58ms)});
    int64_t sfToken2 =
            mTokenManager->generateTokenForPredictions({toNs(82ms), toNs(90ms), toNs(90ms)});
    FrameTimelineInfo ftInfo0;
    ftInfo0.vsyncId = surfaceFrameToken0;
    ftInfo0.inputEventId = sInputEventId;
    FrameTimelineInfo ftInfo1;
    ftInfo1.vsyncId = surfaceFrameToken1;
    ftInfo1.inputEventId = sInputEventId;

    // Frame 0: Presented
    auto surfaceFrame0 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo0, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame0->setAcquireFenceTime(toNs(40ms));

    mFrameTimeline->setSfWakeUp(sfToken1, toNs(40ms), refreshRate, refreshRate);
    surfaceFrame0->setPresentState(SurfaceFrame::PresentState::Presented,
                                   {.latchTime = toNs(42ms), .expectedPresentTime = toNs(58ms)});
    mFrameTimeline->addSurfaceFrame(surfaceFrame0);
    presentFence1->signalForTest(toNs(58ms));
    mFrameTimeline->setSfPresent(toNs(46ms), presentFence1);

    // Frame 1: Dropped
    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo1, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame1->setAcquireFenceTime(toNs(40ms));
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    mFrameTimeline->onCommitNotComposited();

    // Frame 2: Dropped
    int64_t surfaceFrameToken2 =
            mTokenManager->generateTokenForPredictions({toNs(30ms), toNs(40ms), toNs(58ms)});
    FrameTimelineInfo ftInfo2;
    ftInfo2.vsyncId = surfaceFrameToken2;
    ftInfo2.inputEventId = sInputEventId;
    auto surfaceFrame2 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo2, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame2->setAcquireFenceTime(toNs(40ms));
    mFrameTimeline->addSurfaceFrame(surfaceFrame2);
    mFrameTimeline->onCommitNotComposited();

    // Frame 3: Presented with delay, should be BufferStuffing because it looks at Frame 0
    int64_t surfaceFrameToken3 =
            mTokenManager->generateTokenForPredictions({toNs(30ms), toNs(40ms), toNs(58ms)});
    FrameTimelineInfo ftInfo3;
    ftInfo3.vsyncId = surfaceFrameToken3;
    ftInfo3.inputEventId = sInputEventId;

    auto surfaceFrame3 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo3, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame3->setAcquireFenceTime(toNs(40ms));
    mFrameTimeline->setSfWakeUp(sfToken2, toNs(82ms), refreshRate, refreshRate);

    surfaceFrame3->setPresentState(SurfaceFrame::PresentState::Presented,
                                   {.latchTime = toNs(42ms), .expectedPresentTime = toNs(58ms)});
    mFrameTimeline->addSurfaceFrame(surfaceFrame3);
    presentFence2->signalForTest(toNs(90ms));
    mFrameTimeline->setSfPresent(toNs(86ms), presentFence2);

    EXPECT_EQ(surfaceFrame0->getJankType(), JankType::None);
    EXPECT_EQ(surfaceFrame1->getJankType(), std::nullopt);
    EXPECT_EQ(surfaceFrame2->getJankType(), std::nullopt);
    EXPECT_EQ(surfaceFrame3->getJankType(), JankType::BufferStuffing);
}

TEST_F(FrameTimelineTest, jankClassification_tooFarBack) {
    Fps refreshRate = Fps::fromPeriodNsecs(toNs(32ms));
    addFirstFrame(refreshRate, /*expectedStartTime*/ toNs(30ms), /*expectedEndTime*/ toNs(40ms),
                  /*sfExpectedStartTime*/ toNs(40ms), /*sfExpectedEndTime*/ toNs(50ms),
                  /*sfExpectedPresentTime*/ toNs(58ms));
    EXPECT_CALL(*mTimeStats, incrementJankyFrames(_)).Times(AtLeast(1));

    // Frame 0: Presented
    auto presentFence0 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceFrameToken0 =
            mTokenManager->generateTokenForPredictions({toNs(30ms), toNs(40ms), toNs(58ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(40ms), toNs(50ms), toNs(58ms)});
    FrameTimelineInfo ftInfo0;
    ftInfo0.vsyncId = surfaceFrameToken0;
    ftInfo0.inputEventId = sInputEventId;

    auto surfaceFrame0 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo0, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(40ms), refreshRate, refreshRate);
    surfaceFrame0->setPresentState(SurfaceFrame::PresentState::Presented,
                                   {.latchTime = toNs(42ms), .expectedPresentTime = toNs(58ms)});
    mFrameTimeline->addSurfaceFrame(surfaceFrame0);
    presentFence0->signalForTest(toNs(58ms));
    mFrameTimeline->setSfPresent(toNs(46ms), presentFence0);

    // Frames 1-10: Dropped
    for (int i = 0; i < 10; i++) {
        int64_t token =
                mTokenManager->generateTokenForPredictions({toNs(30ms), toNs(40ms), toNs(58ms)});
        FrameTimelineInfo ftInfo;
        ftInfo.vsyncId = token;
        ftInfo.inputEventId = sInputEventId;
        auto surfaceFrame = mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne),
                                                                       sUidOne, sLayerIdOne,
                                                                       sLayerNameOne, sLayerNameOne,
                                                                       /*isBuffer*/ true, sGameMode,
                                                                       sContentPriority,
                                                                       LatchedFenceState::Unset,
                                                                       gui::Pid::INVALID);
        surfaceFrame->onCommitNotComposited(refreshRate, refreshRate, {});
        mFrameTimeline->addSurfaceFrame(surfaceFrame);
    }

    // Frame 11: Presented, previous frame data should be TooFarBack -> UnknownPresent ->
    // NonAnimating
    int64_t surfaceFrameToken11 =
            mTokenManager->generateTokenForPredictions({toNs(30ms), toNs(40ms), toNs(58ms)});
    int64_t sfToken2 =
            mTokenManager->generateTokenForPredictions({toNs(82ms), toNs(90ms), toNs(90ms)});
    FrameTimelineInfo ftInfo11;
    ftInfo11.vsyncId = surfaceFrameToken11;
    ftInfo11.inputEventId = sInputEventId;

    auto surfaceFrame11 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo11, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    mFrameTimeline->setSfWakeUp(sfToken2, toNs(82ms), refreshRate, refreshRate);
    surfaceFrame11->setPresentState(SurfaceFrame::PresentState::Presented,
                                    {.latchTime = toNs(42ms), .expectedPresentTime = toNs(58ms)});
    mFrameTimeline->addSurfaceFrame(surfaceFrame11);
    auto presentFence11 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    presentFence11->signalForTest(toNs(90ms));
    mFrameTimeline->setSfPresent(toNs(86ms), presentFence11);

    EXPECT_EQ(surfaceFrame11->getJankType(), JankType::NonAnimating);
}

TEST_F(FrameTimelineTest, presentFenceSignaled_reportsSFJankIfStartedLate) {
    Fps refreshRate = Fps::fromPeriodNsecs(toNs(32ms));
    addFirstFrame(refreshRate, /*expectedStartTime*/ toNs(67ms), /*expectedEndTime*/ toNs(72ms),
                  /*sfExpectedStartTime*/ toNs(80ms), /*sfExpectedEndTime*/ toNs(90ms),
                  /*sfExpectedPresentTime*/ toNs(90ms));
    EXPECT_CALL(*mTimeStats,
                incrementJankyFrames(TimeStats::JankyFramesInfo{refreshRate, std::nullopt, sUidOne,
                                                                sLayerNameOne, sGameMode,
                                                                JankType::SurfaceFlingerScheduling,
                                                                -toNs(4ms), 0, 0}));
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(62ms), toNs(72ms), toNs(90ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(114ms), toNs(122ms), toNs(122ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken1;
    ftInfo.inputEventId = sInputEventId;

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame1->setAcquireFenceTime(toNs(72ms));
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(116ms), refreshRate, refreshRate);

    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented,
                                   {.latchTime = toNs(80ms), .expectedPresentTime = toNs(58ms)});
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    presentFence1->signalForTest(toNs(122ms));
    mFrameTimeline->setSfPresent(toNs(118ms), presentFence1);

    EXPECT_EQ(surfaceFrame1->getJankType(), JankType::SurfaceFlingerScheduling);
    EXPECT_EQ(surfaceFrame1->getJankTypeLegacy(), JankType::SurfaceFlingerScheduling);
    EXPECT_EQ(surfaceFrame1->getJankSeverityType(), JankSeverityType::Full);

    auto jankData = getLayerOneJankData();
    EXPECT_EQ(jankData.size(), 2u);
    EXPECT_EQ(jankData[0].jankType, JankType::None);
    EXPECT_EQ(jankData[0].jankTypeLegacy, JankType::None);
    EXPECT_EQ(jankData[0].presentDelayNs, 0);
    EXPECT_EQ(jankData[1].jankType, JankType::SurfaceFlingerScheduling);
    EXPECT_EQ(jankData[1].jankTypeLegacy, JankType::SurfaceFlingerScheduling);
    EXPECT_EQ(jankData[1].presentDelayNs, toNs(32ms));
}

TEST_F(FrameTimelineTest, presentFenceSignaled_reportsAppMissWithRenderRate) {
    Fps refreshRate = RR_11;
    addFirstFrame(refreshRate, /*expectedStartTime*/ toNs(10ms), /*expectedEndTime*/ toNs(20ms),
                  /*sfExpectedStartTime*/ toNs(20ms), /*sfExpectedEndTime*/ toNs(60ms),
                  /*sfExpectedPresentTime*/ toNs(60ms));
    Fps renderRate = RR_30;
    EXPECT_CALL(*mTimeStats,
                incrementJankyFrames(TimeStats::JankyFramesInfo{refreshRate, renderRate, sUidOne,
                                                                sLayerNameOne, sGameMode,
                                                                JankType::AppDeadlineMissed,
                                                                -toNs(4ms), 0, toNs(25ms)}));
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(60ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(82ms), toNs(90ms), toNs(90ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken1;
    ftInfo.inputEventId = sInputEventId;

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame1->setAcquireFenceTime(toNs(45ms));
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(52ms), refreshRate, refreshRate);

    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    surfaceFrame1->setRenderRate(renderRate);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    presentFence1->signalForTest(toNs(90ms));
    mFrameTimeline->setSfPresent(toNs(86ms), presentFence1);

    EXPECT_EQ(surfaceFrame1->getJankType(), JankType::AppDeadlineMissed);
    EXPECT_EQ(surfaceFrame1->getJankSeverityType(), JankSeverityType::Full);

    auto jankData = getLayerOneJankData();
    EXPECT_EQ(jankData.size(), 2u);
    EXPECT_EQ(jankData[0].jankType, JankType::None);
    EXPECT_EQ(jankData[0].presentDelayNs, 0);
    EXPECT_EQ(jankData[1].jankType, JankType::AppDeadlineMissed);
    EXPECT_EQ(jankData[1].presentDelayNs, toNs(30ms));
}

TEST_F(FrameTimelineTest, presentFenceSignaled_displayFramePredictionExpiredPresentsSurfaceFrame) {
    Fps refreshRate = RR_11;
    addFirstFrame(refreshRate, /*expectedStartTime*/ toNs(10ms), /*expectedEndTime*/ toNs(20ms),
                  /*sfExpectedStartTime*/ toNs(20ms), /*sfExpectedEndTime*/ toNs(60ms),
                  /*sfExpectedPresentTime*/ toNs(60ms));
    Fps renderRate = RR_30;

    EXPECT_CALL(*mTimeStats,
                incrementJankyFrames(
                        TimeStats::JankyFramesInfo{refreshRate, renderRate, sUidOne, sLayerNameOne,
                                                   sGameMode,
                                                   JankType::Unknown | JankType::AppDeadlineMissed,
                                                   0, 0, toNs(25ms)}));
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(60ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(82ms), toNs(90ms), toNs(90ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken1;
    ftInfo.inputEventId = sInputEventId;

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame1->setAcquireFenceTime(toNs(45ms));
    // Trigger a prediction expiry
    flushTokens();
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(52ms), refreshRate, refreshRate);

    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    surfaceFrame1->setRenderRate(renderRate);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    presentFence1->signalForTest(toNs(90ms));
    mFrameTimeline->setSfPresent(toNs(86ms), presentFence1);

    auto displayFrame = getDisplayFrame(1);
    EXPECT_EQ(displayFrame->getJankType(), JankType::Unknown);
    EXPECT_EQ(displayFrame->getJankSeverityType(), JankSeverityType::Unknown);
    EXPECT_EQ(displayFrame->getFrameStartMetadata(), FrameStartMetadata::UnknownStart);
    EXPECT_EQ(displayFrame->getFrameReadyMetadata(), FrameReadyMetadata::UnknownFinish);
    EXPECT_EQ(displayFrame->getFramePresentMetadata(), FramePresentMetadata::UnknownPresent);

    EXPECT_EQ(surfaceFrame1->getActuals().presentTime, toNs(90ms));
    EXPECT_EQ(surfaceFrame1->getJankType(), JankType::Unknown | JankType::AppDeadlineMissed);
    EXPECT_EQ(surfaceFrame1->getJankSeverityType(), JankSeverityType::Full);

    auto jankData = getLayerOneJankData();
    EXPECT_EQ(jankData.size(), 2u);
    EXPECT_EQ(jankData[0].jankType, JankType::None);
    EXPECT_EQ(jankData[0].presentDelayNs, 0);
    EXPECT_EQ(jankData[1].jankType, JankType::Unknown | JankType::AppDeadlineMissed);
    EXPECT_EQ(jankData[1].presentDelayNs, toNs(30ms));
}

TEST_F(FrameTimelineTest,
       presentFenceSignaled_displayFramePredictionExpiredDisplayPowerModeChange) {
    Fps refreshRate = RR_11;
    addFirstFrame(refreshRate, /*expectedStartTime*/ toNs(10ms), /*expectedEndTime*/ toNs(20ms),
                  /*sfExpectedStartTime*/ toNs(20ms), /*sfExpectedEndTime*/ toNs(60ms),
                  /*sfExpectedPresentTime*/ toNs(60ms));
    Fps renderRate = RR_30;

    EXPECT_CALL(*mTimeStats,
                incrementJankyFrames(
                        TimeStats::JankyFramesInfo{refreshRate, renderRate, sUidOne, sLayerNameOne,
                                                   sGameMode,
                                                   JankType::DisplayPowerModeChangeInProgress,
                                                   -toNs(4ms), toNs(4ms), -1}));
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(60ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken1;
    ftInfo.inputEventId = sInputEventId;

    // Trigger a prediction expiry BEFORE creating the SurfaceFrame
    flushTokens();

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame1->setAcquireFenceTime(toNs(45ms));
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(82ms), toNs(90ms), toNs(90ms)});
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(52ms), refreshRate, refreshRate,
                                {.powerModeChangeInProgress = true});

    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    surfaceFrame1->setRenderRate(renderRate);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    presentFence1->signalForTest(toNs(105ms));
    mFrameTimeline->setSfPresent(toNs(86ms), presentFence1);

    auto displayFrame = getDisplayFrame(1);
    EXPECT_EQ(displayFrame->getJankType(), JankType::DisplayPowerModeChangeInProgress);

    EXPECT_EQ(surfaceFrame1->getActuals().presentTime, toNs(105ms));
    EXPECT_EQ(surfaceFrame1->getJankType(), JankType::DisplayPowerModeChangeInProgress);

    auto jankData = getLayerOneJankData();
    EXPECT_EQ(jankData.size(), 2u);
    EXPECT_EQ(jankData[1].jankType, JankType::DisplayPowerModeChangeInProgress);
}

TEST_F(FrameTimelineTest, presentFenceSignaled_displayFramePredictionExpiredNonAnimating) {
    Fps refreshRate = RR_11;
    addFirstFrame(refreshRate, /*expectedStartTime*/ toNs(10ms), /*expectedEndTime*/ toNs(20ms),
                  /*sfExpectedStartTime*/ toNs(20ms), /*sfExpectedEndTime*/ toNs(60ms),
                  /*sfExpectedPresentTime*/ toNs(60ms));
    Fps renderRate = RR_30;

    EXPECT_CALL(*mTimeStats,
                incrementJankyFrames(TimeStats::JankyFramesInfo{refreshRate, renderRate, sUidOne,
                                                                sLayerNameOne, sGameMode,
                                                                JankType::NonAnimating, -toNs(4ms),
                                                                0, -1}));
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(60ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken1;
    ftInfo.inputEventId = sInputEventId;

    // Trigger a prediction expiry BEFORE creating the SurfaceFrame
    flushTokens();

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       /*systemContentPriority*/ -5,
                                                       LatchedFenceState::Unset, gui::Pid::INVALID);
    surfaceFrame1->setAcquireFenceTime(toNs(45ms));
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(82ms), toNs(90ms), toNs(90ms)});
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(52ms), refreshRate, refreshRate);

    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    surfaceFrame1->setRenderRate(renderRate);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    presentFence1->signalForTest(toNs(90ms));
    mFrameTimeline->setSfPresent(toNs(86ms), presentFence1);

    EXPECT_EQ(surfaceFrame1->getActuals().presentTime, toNs(90ms));
    EXPECT_EQ(surfaceFrame1->getJankType(), JankType::NonAnimating);

    auto jankData = getLayerOneJankData();
    EXPECT_EQ(jankData.size(), 2u);
    EXPECT_EQ(jankData[1].jankType, JankType::NonAnimating);
}

/*
 * Tracing Tests
 *
 * Trace packets are flushed all the way only when the next packet is traced.
 * For example: trace<Display/Surface>Frame() will create a TracePacket but not flush it. Only when
 * another TracePacket is created, the previous one is guaranteed to be flushed. The following tests
 * will have additional empty frames created for this reason.
 */
TEST_F(FrameTimelineTest, tracing_noPacketsSentWithoutTraceStart) {
    auto tracingSession = getTracingSessionForTest();
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t token1 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(30ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = token1;
    ftInfo.inputEventId = sInputEventId;
    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);

    // Set up the display frame
    mFrameTimeline->setSfWakeUp(token1, toNs(20ms), RR_11, RR_11);
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Dropped);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    mFrameTimeline->setSfPresent(toNs(25ms), presentFence1);
    presentFence1->signalForTest(toNs(30ms));

    addEmptyDisplayFrame();

    auto packets = readFrameTimelinePacketsBlocking(tracingSession.get());
    EXPECT_EQ(packets.size(), 0u);
}

TEST_F(FrameTimelineTest, tracing_sanityTest) {
    auto tracingSession = getTracingSessionForTest();
    // Layer specific increment
    EXPECT_CALL(*mTimeStats, incrementJankyFrames(_));
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);

    tracingSession->StartBlocking();
    int64_t token1 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(30ms)});
    int64_t token2 =
            mTokenManager->generateTokenForPredictions({toNs(40ms), toNs(50ms), toNs(60ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = token1;
    ftInfo.inputEventId = sInputEventId;
    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);

    // Set up the display frame
    mFrameTimeline->setSfWakeUp(token2, toNs(20ms), RR_11, RR_11);
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    mFrameTimeline->setSfPresent(toNs(25ms), presentFence1);
    presentFence1->signalForTest(toNs(30ms));

    addEmptyDisplayFrame();
    flushTrace();
    tracingSession->StopBlocking();

    auto packets = readFrameTimelinePacketsBlocking(tracingSession.get());
    // Display Frame 1 has 8 packets - 4 from DisplayFrame and 4 from SurfaceFrame.
    EXPECT_EQ(packets.size(), 8u);
}

TEST_F(FrameTimelineTest, traceDisplayFrame_invalidTokenDoesNotEmitTracePacket) {
    auto tracingSession = getTracingSessionForTest();
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);

    tracingSession->StartBlocking();

    // Set up the display frame
    mFrameTimeline->setSfWakeUp(-1, toNs(20ms), RR_11, RR_11);
    mFrameTimeline->setSfPresent(toNs(25ms), presentFence1);
    presentFence1->signalForTest(toNs(30ms));

    addEmptyDisplayFrame();
    flushTrace();
    tracingSession->StopBlocking();

    auto packets = readFrameTimelinePacketsBlocking(tracingSession.get());
    EXPECT_EQ(packets.size(), 0u);
}

TEST_F(FrameTimelineTest, traceSurfaceFrame_invalidTokenDoesNotEmitTracePacket) {
    auto tracingSession = getTracingSessionForTest();
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);

    tracingSession->StartBlocking();
    int64_t token1 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(30ms)});
    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken({}, gui::Pid(sPidOne), sUidOne, sLayerIdOne,
                                                       sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);

    // Set up the display frame
    mFrameTimeline->setSfWakeUp(token1, toNs(20ms), RR_11, RR_11);
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Dropped);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    mFrameTimeline->setSfPresent(toNs(25ms), presentFence1);
    presentFence1->signalForTest(toNs(30ms));

    addEmptyDisplayFrame();
    flushTrace();
    tracingSession->StopBlocking();

    auto packets = readFrameTimelinePacketsBlocking(tracingSession.get());
    // Display Frame 1 has 4 packets (SurfaceFrame shouldn't be traced since it has an invalid
    // token).
    EXPECT_EQ(packets.size(), 4u);
}

ProtoExpectedDisplayFrameStart createProtoExpectedDisplayFrameStart(int64_t cookie, int64_t token,
                                                                    pid_t pid) {
    ProtoExpectedDisplayFrameStart proto;
    proto.set_cookie(cookie);
    proto.set_token(token);
    proto.set_pid(pid);
    return proto;
}

ProtoActualDisplayFrameStart createProtoActualDisplayFrameStart(
        int64_t cookie, int64_t token, pid_t pid, ProtoPresentType presentType, bool onTimeFinish,
        bool gpuComposition, ProtoJankType jankType, ProtoJankSeverityType jankSeverityType,
        ProtoPredictionType predictionType, int64_t latchedUnsignaledCount = 0,
        int64_t addressableUnsignaledLatchCount = 0) {
    ProtoActualDisplayFrameStart proto;
    proto.set_cookie(cookie);
    proto.set_token(token);
    proto.set_pid(pid);
    proto.set_present_type(presentType);
    proto.set_on_time_finish(onTimeFinish);
    proto.set_gpu_composition(gpuComposition);
    proto.set_jank_type(jankType);
    proto.set_jank_severity_type(jankSeverityType);
    proto.set_prediction_type(predictionType);
    proto.set_latched_unsignaled_count(latchedUnsignaledCount);
    proto.set_addressable_unsignaled_latch_count(addressableUnsignaledLatchCount);
    return proto;
}

ProtoExpectedSurfaceFrameStart createProtoExpectedSurfaceFrameStart(int64_t cookie, int64_t token,
                                                                    int64_t displayFrameToken,
                                                                    pid_t pid,
                                                                    std::string layerName) {
    ProtoExpectedSurfaceFrameStart proto;
    proto.set_cookie(cookie);
    proto.set_token(token);
    proto.set_display_frame_token(displayFrameToken);
    proto.set_pid(pid);
    proto.set_layer_name(layerName);
    return proto;
}

ProtoActualSurfaceFrameStart createProtoActualSurfaceFrameStart(
        int64_t cookie, int64_t token, int64_t displayFrameToken, pid_t pid, std::string layerName,
        ProtoPresentType presentType, bool onTimeFinish, bool gpuComposition,
        ProtoJankType jankType, ProtoJankSeverityType jankSeverityType,
        ProtoPredictionType predictionType, bool isBuffer,
        ProtoActualSurfaceFrameStart::LatchedFenceState latchedFenceState =
                ProtoActualSurfaceFrameStart::LATCHED_UNKNOWN) {
    ProtoActualSurfaceFrameStart proto;
    proto.set_cookie(cookie);
    proto.set_token(token);
    proto.set_display_frame_token(displayFrameToken);
    proto.set_pid(pid);
    proto.set_layer_name(layerName);
    proto.set_present_type(presentType);
    proto.set_on_time_finish(onTimeFinish);
    proto.set_gpu_composition(gpuComposition);
    proto.set_jank_type(jankType);
    proto.set_jank_severity_type(jankSeverityType);
    proto.set_prediction_type(predictionType);
    proto.set_is_buffer(isBuffer);
    proto.set_latched_fence_state(latchedFenceState);
    return proto;
}

ProtoFrameEnd createProtoFrameEnd(int64_t cookie) {
    ProtoFrameEnd proto;
    proto.set_cookie(cookie);
    return proto;
}

void validateTraceEvent(const ProtoExpectedDisplayFrameStart& received,
                        const ProtoExpectedDisplayFrameStart& source) {
    ASSERT_TRUE(received.has_cookie());
    EXPECT_EQ(received.cookie(), source.cookie());

    ASSERT_TRUE(received.has_token());
    EXPECT_EQ(received.token(), source.token());

    ASSERT_TRUE(received.has_pid());
    EXPECT_EQ(received.pid(), source.pid());
}

void validateTraceEvent(const ProtoActualDisplayFrameStart& received,
                        const ProtoActualDisplayFrameStart& source) {
    ASSERT_TRUE(received.has_cookie());
    EXPECT_EQ(received.cookie(), source.cookie());

    ASSERT_TRUE(received.has_token());
    EXPECT_EQ(received.token(), source.token());

    ASSERT_TRUE(received.has_pid());
    EXPECT_EQ(received.pid(), source.pid());

    ASSERT_TRUE(received.has_present_type());
    EXPECT_EQ(received.present_type(), source.present_type());
    ASSERT_TRUE(received.has_on_time_finish());
    EXPECT_EQ(received.on_time_finish(), source.on_time_finish());
    ASSERT_TRUE(received.has_gpu_composition());
    EXPECT_EQ(received.gpu_composition(), source.gpu_composition());
    ASSERT_TRUE(received.has_jank_type());
    EXPECT_EQ(received.jank_type(), source.jank_type());
    ASSERT_TRUE(received.has_jank_severity_type());
    EXPECT_EQ(received.jank_severity_type(), source.jank_severity_type());
    ASSERT_TRUE(received.has_prediction_type());
    EXPECT_EQ(received.prediction_type(), source.prediction_type());
    ASSERT_TRUE(received.has_latched_unsignaled_count());
    EXPECT_EQ(received.latched_unsignaled_count(), source.latched_unsignaled_count());
    ASSERT_TRUE(received.has_addressable_unsignaled_latch_count());
    EXPECT_EQ(received.addressable_unsignaled_latch_count(),
              source.addressable_unsignaled_latch_count());
}

void validateTraceEvent(const ProtoExpectedSurfaceFrameStart& received,
                        const ProtoExpectedSurfaceFrameStart& source) {
    ASSERT_TRUE(received.has_cookie());
    EXPECT_EQ(received.cookie(), source.cookie());

    ASSERT_TRUE(received.has_token());
    EXPECT_EQ(received.token(), source.token());

    ASSERT_TRUE(received.has_display_frame_token());
    EXPECT_EQ(received.display_frame_token(), source.display_frame_token());

    ASSERT_TRUE(received.has_pid());
    EXPECT_EQ(received.pid(), source.pid());

    ASSERT_TRUE(received.has_layer_name());
    EXPECT_EQ(received.layer_name(), source.layer_name());
}

void validateTraceEvent(const ProtoActualSurfaceFrameStart& received,
                        const ProtoActualSurfaceFrameStart& source) {
    ASSERT_TRUE(received.has_cookie());
    EXPECT_EQ(received.cookie(), source.cookie());

    ASSERT_TRUE(received.has_token());
    EXPECT_EQ(received.token(), source.token());

    ASSERT_TRUE(received.has_display_frame_token());
    EXPECT_EQ(received.display_frame_token(), source.display_frame_token());

    ASSERT_TRUE(received.has_pid());
    EXPECT_EQ(received.pid(), source.pid());

    ASSERT_TRUE(received.has_layer_name());
    EXPECT_EQ(received.layer_name(), source.layer_name());

    ASSERT_TRUE(received.has_present_type());
    EXPECT_EQ(received.present_type(), source.present_type());
    ASSERT_TRUE(received.has_on_time_finish());
    EXPECT_EQ(received.on_time_finish(), source.on_time_finish());
    ASSERT_TRUE(received.has_gpu_composition());
    EXPECT_EQ(received.gpu_composition(), source.gpu_composition());
    ASSERT_TRUE(received.has_jank_type());
    EXPECT_EQ(received.jank_type(), source.jank_type());
    ASSERT_TRUE(received.has_jank_severity_type());
    EXPECT_EQ(received.jank_severity_type(), source.jank_severity_type());
    ASSERT_TRUE(received.has_prediction_type());
    EXPECT_EQ(received.prediction_type(), source.prediction_type());
    ASSERT_TRUE(received.has_is_buffer());
    EXPECT_EQ(received.is_buffer(), source.is_buffer());
    ASSERT_TRUE(received.has_latched_fence_state());
    EXPECT_EQ(received.latched_fence_state(), source.latched_fence_state());
}

void validateTraceEvent(const ProtoFrameEnd& received, const ProtoFrameEnd& source) {
    ASSERT_TRUE(received.has_cookie());
    EXPECT_EQ(received.cookie(), source.cookie());
}

TEST_F(FrameTimelineTest, traceDisplayFrameNoSkipped) {
    // setup 2 display frames
    // DF 1: [22, 30] -> [0, 11]
    // DF 2: [82, 90] -> SF [5, 16]
    auto tracingSession = getTracingSessionForTest();
    tracingSession->StartBlocking();
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(22ms), toNs(30ms), toNs(40ms)});
    int64_t sfToken2 =
            mTokenManager->generateTokenForPredictions({toNs(82ms), toNs(90ms), toNs(100ms)});
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({0, toNs(11ms), toNs(25ms)});
    int64_t surfaceFrameToken2 =
            mTokenManager->generateTokenForPredictions({toNs(5ms), toNs(16ms), toNs(30ms)});
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);

    int64_t traceCookie = snoopCurrentTraceCookie();

    // set up 1st display frame
    FrameTimelineInfo ftInfo1;
    ftInfo1.vsyncId = surfaceFrameToken1;
    ftInfo1.inputEventId = sInputEventId;
    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo1, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame1->setAcquireFenceTime(toNs(11ms));
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(22ms), RR_11, RR_30);
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    mFrameTimeline->setSfPresent(toNs(30ms), presentFence1);
    presentFence1->signalForTest(toNs(40ms));

    // Trigger a flush by finalizing the next DisplayFrame
    auto presentFence2 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    FrameTimelineInfo ftInfo2;
    ftInfo2.vsyncId = surfaceFrameToken2;
    ftInfo2.inputEventId = sInputEventId;
    auto surfaceFrame2 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo2, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);

    // set up 2nd display frame
    surfaceFrame2->setAcquireFenceTime(toNs(16ms));
    mFrameTimeline->setSfWakeUp(sfToken2, toNs(82ms), RR_11, RR_30);
    surfaceFrame2->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame2);
    mFrameTimeline->setSfPresent(toNs(90ms), presentFence2);
    presentFence2->signalForTest(toNs(100ms));

    // the token of skipped Display Frame
    auto protoSkippedActualDisplayFrameStart =
            createProtoActualDisplayFrameStart(traceCookie + 9, 0, kSurfaceFlingerPid,
                                               FrameTimelineEvent::PRESENT_DROPPED, true, false,
                                               FrameTimelineEvent::JANK_DROPPED,
                                               FrameTimelineEvent::SEVERITY_NONE,
                                               FrameTimelineEvent::PREDICTION_VALID);
    auto protoSkippedActualDisplayFrameEnd = createProtoFrameEnd(traceCookie + 9);

    // Trigger a flush by finalizing the next DisplayFrame
    addEmptyDisplayFrame();
    flushTrace();
    tracingSession->StopBlocking();

    auto packets = readFrameTimelinePacketsBlocking(tracingSession.get());
    // 8 Valid Display Frames + 8 Valid Surface Frames + no Skipped Display Frames
    EXPECT_EQ(packets.size(), 16u);
}

TEST_F(FrameTimelineTest, traceDisplayFrameSkipped) {
    // setup 2 display frames
    // DF 1: [22,40] -> [5, 40]
    // DF  : [36, 70] (Skipped one, added by the trace)
    // DF 2: [82, 100] -> SF [25, 70]
    auto tracingSession = getTracingSessionForTest();
    tracingSession->StartBlocking();
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(22ms), toNs(30ms), toNs(40ms)});
    int64_t sfToken2 =
            mTokenManager->generateTokenForPredictions({toNs(82ms), toNs(90ms), toNs(100ms)});
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(5ms), toNs(16ms), toNs(40ms)});
    int64_t surfaceFrameToken2 =
            mTokenManager->generateTokenForPredictions({toNs(25ms), toNs(36ms), toNs(70ms)});
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);

    int64_t traceCookie = snoopCurrentTraceCookie();

    // set up 1st display frame
    FrameTimelineInfo ftInfo1;
    ftInfo1.vsyncId = surfaceFrameToken1;
    ftInfo1.inputEventId = sInputEventId;
    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo1, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame1->setAcquireFenceTime(toNs(16ms));
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(22ms), RR_11, RR_30);
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    mFrameTimeline->setSfPresent(toNs(30ms), presentFence1);
    presentFence1->signalForTest(toNs(40ms));

    // Trigger a flush by finalizing the next DisplayFrame
    auto presentFence2 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    FrameTimelineInfo ftInfo2;
    ftInfo2.vsyncId = surfaceFrameToken2;
    ftInfo2.inputEventId = sInputEventId;
    auto surfaceFrame2 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo2, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);

    // set up 2nd display frame
    surfaceFrame2->setAcquireFenceTime(toNs(36ms));
    mFrameTimeline->setSfWakeUp(sfToken2, toNs(82ms), RR_11, RR_30);
    surfaceFrame2->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame2);
    mFrameTimeline->setSfPresent(toNs(90ms), presentFence2);
    presentFence2->signalForTest(toNs(100ms));

    // the token of skipped Display Frame
    auto protoSkippedActualDisplayFrameStart =
            createProtoActualDisplayFrameStart(traceCookie + 9, 0, kSurfaceFlingerPid,
                                               FrameTimelineEvent::PRESENT_DROPPED, true, false,
                                               FrameTimelineEvent::JANK_DROPPED,
                                               FrameTimelineEvent::SEVERITY_NONE,
                                               FrameTimelineEvent::PREDICTION_VALID);
    auto protoSkippedActualDisplayFrameEnd = createProtoFrameEnd(traceCookie + 9);

    // Trigger a flush by finalizing the next DisplayFrame
    addEmptyDisplayFrame();
    flushTrace();
    tracingSession->StopBlocking();

    auto packets = readFrameTimelinePacketsBlocking(tracingSession.get());
    // 8 Valid Display Frames + 8 Valid Surface Frames + 2 Skipped Display Frames
    EXPECT_EQ(packets.size(), 18u);

    // Packet - 16: Actual skipped Display Frame Start
    // the timestamp should be equal to the 2nd expected surface frame's end time
    const auto& packet16 = packets[16];
    ASSERT_TRUE(packet16.hasTimestamp);
    EXPECT_EQ(std::chrono::nanoseconds(packet16.timestamp), 36ms);

    const auto& event16 = packet16.event;
    const auto& actualSkippedDisplayFrameStart = event16.actual_display_frame_start();
    validateTraceEvent(actualSkippedDisplayFrameStart, protoSkippedActualDisplayFrameStart);

    // Packet - 17: Actual skipped Display Frame End
    // the timestamp should be equal to the 2nd expected surface frame's present time
    const auto& packet17 = packets[17];
    ASSERT_TRUE(packet17.hasTimestamp);
    EXPECT_EQ(std::chrono::nanoseconds(packet17.timestamp), 70ms);

    const auto& event17 = packet17.event;
    const auto& actualSkippedDisplayFrameEnd = event17.frame_end();
    validateTraceEvent(actualSkippedDisplayFrameEnd, protoSkippedActualDisplayFrameEnd);
}

TEST_F(FrameTimelineTest, traceDisplayFrame_emitsValidTracePacket) {
    auto tracingSession = getTracingSessionForTest();
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);

    tracingSession->StartBlocking();

    // Add an empty surface frame so that display frame would get traced.
    addEmptySurfaceFrame();
    int64_t displayFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(30ms), toNs(30ms)});

    // Set up the display frame
    mFrameTimeline->setSfWakeUp(displayFrameToken1, toNs(20ms), RR_11, RR_11);
    mFrameTimeline->setSfPresent(toNs(26ms), presentFence1);
    presentFence1->signalForTest(toNs(31ms));

    int64_t traceCookie = snoopCurrentTraceCookie();
    auto protoExpectedDisplayFrameStart =
            createProtoExpectedDisplayFrameStart(traceCookie + 1, displayFrameToken1,
                                                 kSurfaceFlingerPid);
    auto protoExpectedDisplayFrameEnd = createProtoFrameEnd(traceCookie + 1);
    auto protoActualDisplayFrameStart =
            createProtoActualDisplayFrameStart(traceCookie + 2, displayFrameToken1,
                                               kSurfaceFlingerPid,
                                               FrameTimelineEvent::PRESENT_ON_TIME, true, false,
                                               FrameTimelineEvent::JANK_NONE,
                                               FrameTimelineEvent::SEVERITY_NONE,
                                               FrameTimelineEvent::PREDICTION_VALID);
    auto protoActualDisplayFrameEnd = createProtoFrameEnd(traceCookie + 2);

    addEmptyDisplayFrame();
    flushTrace();
    tracingSession->StopBlocking();

    auto packets = readFrameTimelinePacketsBlocking(tracingSession.get());
    EXPECT_EQ(packets.size(), 4u);

    // Packet - 0 : ExpectedDisplayFrameStart
    const auto& packet0 = packets[0];
    ASSERT_TRUE(packet0.hasTimestamp);
    EXPECT_EQ(std::chrono::nanoseconds(packet0.timestamp), 10ms);

    const auto& event0 = packet0.event;
    ASSERT_TRUE(event0.has_expected_display_frame_start());
    const auto& expectedDisplayFrameStart = event0.expected_display_frame_start();
    validateTraceEvent(expectedDisplayFrameStart, protoExpectedDisplayFrameStart);

    // Packet - 1 : FrameEnd (ExpectedDisplayFrame)
    const auto& packet1 = packets[1];
    ASSERT_TRUE(packet1.hasTimestamp);
    EXPECT_EQ(std::chrono::nanoseconds(packet1.timestamp), 30ms);

    const auto& event1 = packet1.event;
    ASSERT_TRUE(event1.has_frame_end());
    const auto& expectedDisplayFrameEnd = event1.frame_end();
    validateTraceEvent(expectedDisplayFrameEnd, protoExpectedDisplayFrameEnd);

    // Packet - 2 : ActualDisplayFrameStart
    const auto& packet2 = packets[2];
    ASSERT_TRUE(packet2.hasTimestamp);
    EXPECT_EQ(std::chrono::nanoseconds(packet2.timestamp), 20ms);

    const auto& event2 = packet2.event;
    ASSERT_TRUE(event2.has_actual_display_frame_start());
    const auto& actualDisplayFrameStart = event2.actual_display_frame_start();
    validateTraceEvent(actualDisplayFrameStart, protoActualDisplayFrameStart);

    // Packet - 3 : FrameEnd (ActualDisplayFrame)
    const auto& packet3 = packets[3];
    ASSERT_TRUE(packet3.hasTimestamp);
    EXPECT_EQ(std::chrono::nanoseconds(packet3.timestamp), 31ms);

    const auto& event3 = packet3.event;
    ASSERT_TRUE(event3.has_frame_end());
    const auto& actualDisplayFrameEnd = event3.frame_end();
    validateTraceEvent(actualDisplayFrameEnd, protoActualDisplayFrameEnd);
}

TEST_F(FrameTimelineTest, traceDisplayFrame_predictionExpiredDoesNotTraceExpectedTimeline) {
    auto tracingSession = getTracingSessionForTest();
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);

    tracingSession->StartBlocking();
    int64_t displayFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(25ms), toNs(30ms)});
    // Flush the token so that it would expire
    flushTokens();

    // Add an empty surface frame so that display frame would get traced.
    addEmptySurfaceFrame();

    // Set up the display frame
    mFrameTimeline->setSfWakeUp(displayFrameToken1, toNs(20ms), RR_11, RR_11);
    mFrameTimeline->setSfPresent(toNs(26ms), presentFence1);
    presentFence1->signalForTest(toNs(31ms));

    int64_t traceCookie = snoopCurrentTraceCookie();

    auto protoActualDisplayFrameStart =
            createProtoActualDisplayFrameStart(traceCookie + 1, displayFrameToken1,
                                               kSurfaceFlingerPid,
                                               FrameTimelineEvent::PRESENT_UNSPECIFIED, false,
                                               false, FrameTimelineEvent::JANK_UNKNOWN,
                                               FrameTimelineEvent::SEVERITY_UNKNOWN,
                                               FrameTimelineEvent::PREDICTION_EXPIRED);
    auto protoActualDisplayFrameEnd = createProtoFrameEnd(traceCookie + 1);

    addEmptyDisplayFrame();
    flushTrace();
    tracingSession->StopBlocking();

    auto packets = readFrameTimelinePacketsBlocking(tracingSession.get());
    // Only actual timeline packets should be in the trace
    EXPECT_EQ(packets.size(), 2u);

    // Packet - 0 : ActualDisplayFrameStart
    const auto& packet0 = packets[0];
    ASSERT_TRUE(packet0.hasTimestamp);
    EXPECT_EQ(std::chrono::nanoseconds(packet0.timestamp), 20ms);

    const auto& event0 = packet0.event;
    ASSERT_TRUE(event0.has_actual_display_frame_start());
    const auto& actualDisplayFrameStart = event0.actual_display_frame_start();
    validateTraceEvent(actualDisplayFrameStart, protoActualDisplayFrameStart);

    // Packet - 1 : FrameEnd (ActualDisplayFrame)
    const auto& packet1 = packets[1];
    ASSERT_TRUE(packet1.hasTimestamp);
    EXPECT_EQ(std::chrono::nanoseconds(packet1.timestamp), 31ms);

    const auto& event1 = packet1.event;
    ASSERT_TRUE(event1.has_frame_end());
    const auto& actualDisplayFrameEnd = event1.frame_end();
    validateTraceEvent(actualDisplayFrameEnd, protoActualDisplayFrameEnd);
}

TEST_F(FrameTimelineTest, traceDisplayFrame_withLatchCounts_emitsValidTracePacket) {
    auto tracingSession = getTracingSessionForTest();
    auto presentFence = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);

    tracingSession->StartBlocking();
    int64_t surfaceFrameToken =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(30ms)});
    int64_t displayFrameToken =
            mTokenManager->generateTokenForPredictions({toNs(40ms), toNs(50ms), toNs(60ms)});

    // cookie for trace
    int64_t traceCookie = snoopCurrentTraceCookie() + 2;

    auto protoActualDisplayFrameStart =
            createProtoActualDisplayFrameStart(traceCookie, displayFrameToken, kSurfaceFlingerPid,
                                               FrameTimelineEvent::PRESENT_ON_TIME, true, false,
                                               FrameTimelineEvent::JANK_NONE,
                                               FrameTimelineEvent::SEVERITY_NONE,
                                               FrameTimelineEvent::PREDICTION_VALID,
                                               /*latchedUnsignaledCount*/ 1,
                                               /*addressableUnsignaledLatchCount*/ 1);

    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken;
    ftInfo.inputEventId = sInputEventId;

    auto surfaceFrame =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority,
                                                       LatchedFenceState::LatchedUnsignaled,
                                                       gui::Pid::INVALID);
    surfaceFrame->setAcquireFenceTime(toNs(20ms));

    mFrameTimeline->setSfWakeUp(displayFrameToken, toNs(40ms), RR_11, RR_11);
    surfaceFrame->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame);
    mFrameTimeline->setSfPresent(toNs(50ms), presentFence);
    presentFence->signalForTest(toNs(60ms));

    addEmptyDisplayFrame();
    flushTrace();
    tracingSession->StopBlocking();

    auto packets = readFrameTimelinePacketsBlocking(tracingSession.get());
    // 4 DisplayFrame + 4 SurfaceFrame
    EXPECT_EQ(packets.size(), 8u);

    // Packet - 2 : ActualDisplayFrameStart
    const auto& packet2 = packets[2];

    const auto& event2 = packet2.event;
    ASSERT_TRUE(event2.has_actual_display_frame_start());
    const auto& actualDisplayFrameStart = event2.actual_display_frame_start();
    validateTraceEvent(actualDisplayFrameStart, protoActualDisplayFrameStart);
}

TEST_F(FrameTimelineTest, traceSurfaceFrame_withLatchedFenceState_emitsValidTracePacket) {
    auto tracingSession = getTracingSessionForTest();
    auto presentFence = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);

    tracingSession->StartBlocking();
    int64_t surfaceFrameToken =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(30ms)});
    int64_t displayFrameToken =
            mTokenManager->generateTokenForPredictions({toNs(40ms), toNs(50ms), toNs(60ms)});

    // cookie for trace
    int64_t traceCookie = snoopCurrentTraceCookie() + 2;

    auto protoActualSurfaceFrameStart =
            createProtoActualSurfaceFrameStart(traceCookie + 2, surfaceFrameToken,
                                               displayFrameToken, sPidOne, sLayerNameOne,
                                               FrameTimelineEvent::PRESENT_UNSPECIFIED, true, false,
                                               FrameTimelineEvent::JANK_NON_ANIMATING,
                                               FrameTimelineEvent::SEVERITY_NONE,
                                               FrameTimelineEvent::PREDICTION_VALID, true,
                                               ProtoActualSurfaceFrameStart::LATCHED_UNSIGNALED);

    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken;
    ftInfo.inputEventId = sInputEventId;

    auto surfaceFrame =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority,
                                                       LatchedFenceState::LatchedUnsignaled,
                                                       gui::Pid::INVALID);
    surfaceFrame->setAcquireFenceTime(toNs(20ms));

    mFrameTimeline->setSfWakeUp(displayFrameToken, toNs(40ms), RR_11, RR_11);
    surfaceFrame->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame);
    mFrameTimeline->setSfPresent(toNs(50ms), presentFence);
    presentFence->signalForTest(toNs(60ms));

    addEmptyDisplayFrame();
    flushTrace();
    tracingSession->StopBlocking();

    auto packets = readFrameTimelinePacketsBlocking(tracingSession.get());
    // 4 DisplayFrame + 4 SurfaceFrame
    EXPECT_EQ(packets.size(), 8u);

    // Packet - 6 : ActualSurfaceFrameStart
    const auto& packet6 = packets[6];

    const auto& event6 = packet6.event;
    ASSERT_TRUE(event6.has_actual_surface_frame_start());
    const auto& actualSurfaceFrameStart = event6.actual_surface_frame_start();
    validateTraceEvent(actualSurfaceFrameStart, protoActualSurfaceFrameStart);
}

TEST_F(FrameTimelineTest, traceSurfaceFrame_emitsValidTracePacket) {
    auto tracingSession = getTracingSessionForTest();
    // Layer specific increment
    EXPECT_CALL(*mTimeStats, incrementJankyFrames(_)).Times(2);
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    auto presentFence2 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);

    tracingSession->StartBlocking();
    int64_t surfaceFrameToken =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(25ms), toNs(40ms)});
    int64_t displayFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(30ms), toNs(35ms), toNs(40ms)});

    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken;
    ftInfo.inputEventId = sInputEventId;

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    auto surfaceFrame2 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame1->setActualQueueTime(toNs(10ms));
    surfaceFrame1->setDropTime(toNs(15ms));

    surfaceFrame2->setActualQueueTime(toNs(15ms));
    surfaceFrame2->setAcquireFenceTime(toNs(20ms));

    // First 2 cookies will be used by the DisplayFrame
    int64_t traceCookie = snoopCurrentTraceCookie() + 2;

    auto protoDroppedSurfaceFrameExpectedStart =
            createProtoExpectedSurfaceFrameStart(traceCookie + 1, surfaceFrameToken,
                                                 displayFrameToken1, sPidOne, sLayerNameOne);
    auto protoDroppedSurfaceFrameExpectedEnd = createProtoFrameEnd(traceCookie + 1);
    auto protoDroppedSurfaceFrameActualStart =
            createProtoActualSurfaceFrameStart(traceCookie + 2, surfaceFrameToken,
                                               displayFrameToken1, sPidOne, sLayerNameOne,
                                               FrameTimelineEvent::PRESENT_DROPPED, true, false,
                                               FrameTimelineEvent::JANK_DROPPED,
                                               FrameTimelineEvent::SEVERITY_UNKNOWN,
                                               FrameTimelineEvent::PREDICTION_VALID, true);
    auto protoDroppedSurfaceFrameActualEnd = createProtoFrameEnd(traceCookie + 2);

    auto protoPresentedSurfaceFrameExpectedStart =
            createProtoExpectedSurfaceFrameStart(traceCookie + 3, surfaceFrameToken,
                                                 displayFrameToken1, sPidOne, sLayerNameOne);
    auto protoPresentedSurfaceFrameExpectedEnd = createProtoFrameEnd(traceCookie + 3);
    auto protoPresentedSurfaceFrameActualStart =
            createProtoActualSurfaceFrameStart(traceCookie + 4, surfaceFrameToken,
                                               displayFrameToken1, sPidOne, sLayerNameOne,
                                               FrameTimelineEvent::PRESENT_ON_TIME, true, false,
                                               FrameTimelineEvent::JANK_NONE,
                                               FrameTimelineEvent::SEVERITY_NONE,
                                               FrameTimelineEvent::PREDICTION_VALID, true);
    auto protoPresentedSurfaceFrameActualEnd = createProtoFrameEnd(traceCookie + 4);

    // Set up the display frame
    mFrameTimeline->setSfWakeUp(displayFrameToken1, toNs(20ms), RR_11, RR_11);
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Dropped);
    surfaceFrame2->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    mFrameTimeline->addSurfaceFrame(surfaceFrame2);
    mFrameTimeline->setSfPresent(toNs(26ms), presentFence1);
    presentFence1->signalForTest(toNs(40ms));

    addEmptyDisplayFrame();
    flushTrace();
    tracingSession->StopBlocking();

    auto packets = readFrameTimelinePacketsBlocking(tracingSession.get());
    // 4 DisplayFrame + 4 DroppedSurfaceFrame + 4 PresentedSurfaceFrame
    EXPECT_EQ(packets.size(), 12u);

    // Packet - 4 : ExpectedSurfaceFrameStart1
    const auto& packet4 = packets[4];
    ASSERT_TRUE(packet4.hasTimestamp);
    EXPECT_EQ(std::chrono::nanoseconds(packet4.timestamp), 10ms);

    const auto& event4 = packet4.event;
    ASSERT_TRUE(event4.has_expected_surface_frame_start());
    const auto& expectedSurfaceFrameStart1 = event4.expected_surface_frame_start();
    validateTraceEvent(expectedSurfaceFrameStart1, protoDroppedSurfaceFrameExpectedStart);

    // Packet - 5 : FrameEnd (ExpectedSurfaceFrame1)
    const auto& packet5 = packets[5];
    ASSERT_TRUE(packet5.hasTimestamp);
    EXPECT_EQ(std::chrono::nanoseconds(packet5.timestamp), 25ms);

    const auto& event5 = packet5.event;
    ASSERT_TRUE(event5.has_frame_end());
    const auto& expectedSurfaceFrameEnd1 = event5.frame_end();
    validateTraceEvent(expectedSurfaceFrameEnd1, protoDroppedSurfaceFrameExpectedEnd);

    // Packet - 6 : ActualSurfaceFrameStart1
    const auto& packet6 = packets[6];
    ASSERT_TRUE(packet6.hasTimestamp);
    EXPECT_EQ(std::chrono::nanoseconds(packet6.timestamp), 10ms);

    const auto& event6 = packet6.event;
    ASSERT_TRUE(event6.has_actual_surface_frame_start());
    const auto& actualSurfaceFrameStart1 = event6.actual_surface_frame_start();
    validateTraceEvent(actualSurfaceFrameStart1, protoDroppedSurfaceFrameActualStart);

    // Packet - 7 : FrameEnd (ActualSurfaceFrame1)
    const auto& packet7 = packets[7];
    ASSERT_TRUE(packet7.hasTimestamp);
    EXPECT_EQ(std::chrono::nanoseconds(packet7.timestamp), 15ms);

    const auto& event7 = packet7.event;
    ASSERT_TRUE(event7.has_frame_end());
    const auto& actualSurfaceFrameEnd1 = event7.frame_end();
    validateTraceEvent(actualSurfaceFrameEnd1, protoDroppedSurfaceFrameActualEnd);

    // Packet - 8 : ExpectedSurfaceFrameStart2
    const auto& packet8 = packets[8];
    ASSERT_TRUE(packet8.hasTimestamp);
    EXPECT_EQ(std::chrono::nanoseconds(packet8.timestamp), 10ms);

    const auto& event8 = packet8.event;
    ASSERT_TRUE(event8.has_expected_surface_frame_start());
    const auto& expectedSurfaceFrameStart2 = event8.expected_surface_frame_start();
    validateTraceEvent(expectedSurfaceFrameStart2, protoPresentedSurfaceFrameExpectedStart);

    // Packet - 9 : FrameEnd (ExpectedSurfaceFrame2)
    const auto& packet9 = packets[9];
    ASSERT_TRUE(packet9.hasTimestamp);
    EXPECT_EQ(std::chrono::nanoseconds(packet9.timestamp), 25ms);

    const auto& event9 = packet9.event;
    ASSERT_TRUE(event9.has_frame_end());
    const auto& expectedSurfaceFrameEnd2 = event9.frame_end();
    validateTraceEvent(expectedSurfaceFrameEnd2, protoPresentedSurfaceFrameExpectedEnd);

    // Packet - 10 : ActualSurfaceFrameStart2
    const auto& packet10 = packets[10];
    ASSERT_TRUE(packet10.hasTimestamp);
    EXPECT_EQ(std::chrono::nanoseconds(packet10.timestamp), 10ms);

    const auto& event10 = packet10.event;
    ASSERT_TRUE(event10.has_actual_surface_frame_start());
    const auto& actualSurfaceFrameStart2 = event10.actual_surface_frame_start();
    validateTraceEvent(actualSurfaceFrameStart2, protoPresentedSurfaceFrameActualStart);

    // Packet - 11 : FrameEnd (ActualSurfaceFrame2)
    const auto& packet11 = packets[11];
    ASSERT_TRUE(packet11.hasTimestamp);
    EXPECT_EQ(std::chrono::nanoseconds(packet11.timestamp), 20ms);

    const auto& event11 = packet11.event;
    ASSERT_TRUE(event11.has_frame_end());
    const auto& actualSurfaceFrameEnd2 = event11.frame_end();
    validateTraceEvent(actualSurfaceFrameEnd2, protoPresentedSurfaceFrameActualEnd);
}

/*
 * Tests that SurfaceFrame scheduled with desired present time (and no vsync ID)
 * gets a synthesized vsync ID for Perfetto tracing, but still reports -1 to apps.
 */
TEST_F(FrameTimelineTest, traceSurfaceFrame_withSynthesizedVsyncId_emitsValidTracePacket) {
    SET_FLAG_FOR_TEST(window_flags::extended_jank_api, true);

    auto tracingSession = getTracingSessionForTest();
    tracingSession->StartBlocking();

    // Create a surface frame without vsync ID but with desired present time
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = FrameTimelineInfo::INVALID_VSYNC_ID;

    auto surfaceFrame =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame->setDesiredPresentTime(65);
    surfaceFrame->setPresentState(SurfaceFrame::PresentState::Presented);

    // addSurfaceFrame should trigger synthesis of vsync ID because flag is enabled and
    // desiredPresentTime is set
    mFrameTimeline->addSurfaceFrame(surfaceFrame);

    int64_t sfToken = mTokenManager->generateTokenForPredictions({62, 70, 71});
    mFrameTimeline->setSfWakeUp(sfToken, 62, RR_11, RR_11);

    // Trigger presentation of the display frame
    auto presentFence = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    mFrameTimeline->setSfPresent(70, presentFence);
    presentFence->signalForTest(73);
    addEmptyDisplayFrame();

    flushTrace();
    tracingSession->StopBlocking();

    // Ensure we actually synthesized a token and didn't stick with INVALID_VSYNC_ID
    int64_t synthesizedToken = surfaceFrame->getToken();
    EXPECT_NE(synthesizedToken, FrameTimelineInfo::INVALID_VSYNC_ID);

    // Trace packets should be emitted for the synthesized token
    bool foundSynthesizedTokenInTrace = false;
    for (const auto& packet : readFrameTimelinePacketsBlocking(tracingSession.get())) {
        const auto& event = packet.event;
        if (event.has_actual_surface_frame_start()) {
            const auto& actualStart = event.actual_surface_frame_start();
            if (actualStart.token() == synthesizedToken) {
                foundSynthesizedTokenInTrace = true;
                break;
            }
        }
    }

    // Verify that the synthesized token was used in the trace
    EXPECT_TRUE(foundSynthesizedTokenInTrace);

    // Verify that the app-visible JankData has INVALID_VSYNC_ID (-1) to verify that the
    // masking logic works
    auto jankData = getLayerOneJankData();
    EXPECT_EQ(jankData.size(), 1u);
    EXPECT_EQ(jankData[0].frameVsyncId, FrameTimelineInfo::INVALID_VSYNC_ID);
}

TEST_F(FrameTimelineTest, traceSurfaceFrame_crossProcess_emitsTracePacketsForBothPids) {
    auto tracingSession = getTracingSessionForTest();
    auto presentFence = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);

    tracingSession->StartBlocking();
    int64_t surfaceFrameToken =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(25ms), toNs(40ms)});
    int64_t displayFrameToken =
            mTokenManager->generateTokenForPredictions({toNs(30ms), toNs(35ms), toNs(40ms)});

    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken;
    ftInfo.inputEventId = sInputEventId;

    // Create a SurfaceFrame with owner PID (sPidOne) and a different origin PID (sPidTwo).
    auto surfaceFrame =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid(sPidTwo));
    surfaceFrame->setActualQueueTime(toNs(15ms));
    surfaceFrame->setAcquireFenceTime(toNs(20ms));

    mFrameTimeline->setSfWakeUp(displayFrameToken, toNs(20ms), RR_11, RR_11);
    surfaceFrame->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame);
    mFrameTimeline->setSfPresent(toNs(26ms), presentFence);
    presentFence->signalForTest(toNs(40ms));

    addEmptyDisplayFrame();
    flushTrace();
    tracingSession->StopBlocking();

    auto packets = readFrameTimelinePacketsBlocking(tracingSession.get());
    // Display frame has 4 packets.
    // The SurfaceFrame is traced twice: once for sPidOne (4 packets) and once for sPidTwo (4
    // packets). Total = 4 + 4 + 4 = 12 packets.
    EXPECT_EQ(packets.size(), 12u);
}

TEST_F(FrameTimelineTest, traceSurfaceFrame_predictionExpiredIsAppMissedDeadline) {
    auto tracingSession = getTracingSessionForTest();
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);

    tracingSession->StartBlocking();
    constexpr nsecs_t appStartTime = std::chrono::nanoseconds(10ms).count();
    constexpr nsecs_t appEndTime = std::chrono::nanoseconds(20ms).count();
    constexpr nsecs_t appPresentTime = std::chrono::nanoseconds(30ms).count();
    int64_t surfaceFrameToken =
            mTokenManager->generateTokenForPredictions({appStartTime, appEndTime, appPresentTime});

    // Flush the token so that it would expire
    flushTokens();
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken;
    ftInfo.inputEventId = 0;
    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame1->setActualQueueTime(appEndTime);
    surfaceFrame1->setAcquireFenceTime(appEndTime);

    constexpr nsecs_t sfStartTime = std::chrono::nanoseconds(20ms).count();
    constexpr nsecs_t sfEndTime = std::chrono::nanoseconds(30ms).count();
    constexpr nsecs_t sfPresentTime = std::chrono::nanoseconds(30ms).count();
    int64_t displayFrameToken =
            mTokenManager->generateTokenForPredictions({sfStartTime, sfEndTime, sfPresentTime});

    // First 2 cookies will be used by the DisplayFrame
    int64_t traceCookie = snoopCurrentTraceCookie() + 2;

    auto protoActualSurfaceFrameStart =
            createProtoActualSurfaceFrameStart(traceCookie + 1, surfaceFrameToken,
                                               displayFrameToken, sPidOne, sLayerNameOne,
                                               FrameTimelineEvent::PRESENT_UNSPECIFIED, false,
                                               false, FrameTimelineEvent::JANK_APP_DEADLINE_MISSED,
                                               FrameTimelineEvent::SEVERITY_UNKNOWN,
                                               FrameTimelineEvent::PREDICTION_EXPIRED, true);
    auto protoActualSurfaceFrameEnd = createProtoFrameEnd(traceCookie + 1);

    // Set up the display frame
    mFrameTimeline->setSfWakeUp(displayFrameToken, sfStartTime, RR_11, RR_11);
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    mFrameTimeline->setSfPresent(sfEndTime, presentFence1);
    presentFence1->signalForTest(sfPresentTime);

    addEmptyDisplayFrame();
    flushTrace();
    tracingSession->StopBlocking();

    auto packets = readFrameTimelinePacketsBlocking(tracingSession.get());
    // Display Frame 4 packets + SurfaceFrame 2 packets
    ASSERT_EQ(packets.size(), 6u);

    // Packet - 4 : ActualSurfaceFrameStart
    const auto& packet4 = packets[4];
    ASSERT_TRUE(packet4.hasTimestamp);
    EXPECT_EQ(packet4.timestamp,
              static_cast<uint64_t>(appEndTime - SurfaceFrame::kPredictionExpiredStartTimeDelta));

    const auto& event4 = packet4.event;
    ASSERT_TRUE(event4.has_actual_surface_frame_start());
    const auto& actualSurfaceFrameStart = event4.actual_surface_frame_start();
    validateTraceEvent(actualSurfaceFrameStart, protoActualSurfaceFrameStart);

    // Packet - 5 : FrameEnd (ActualSurfaceFrame)
    const auto& packet5 = packets[5];
    ASSERT_TRUE(packet5.hasTimestamp);
    EXPECT_EQ(packet5.timestamp, static_cast<uint64_t>(appEndTime));

    const auto& event5 = packet5.event;
    ASSERT_TRUE(event5.has_frame_end());
    const auto& actualSurfaceFrameEnd = event5.frame_end();
    validateTraceEvent(actualSurfaceFrameEnd, protoActualSurfaceFrameEnd);
}

TEST_F(FrameTimelineTest, traceSurfaceFrame_predictionExpiredDroppedFramesTracedProperly) {
    auto tracingSession = getTracingSessionForTest();
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);

    tracingSession->StartBlocking();
    constexpr nsecs_t appStartTime = std::chrono::nanoseconds(10ms).count();
    constexpr nsecs_t appEndTime = std::chrono::nanoseconds(20ms).count();
    constexpr nsecs_t appPresentTime = std::chrono::nanoseconds(30ms).count();
    int64_t surfaceFrameToken =
            mTokenManager->generateTokenForPredictions({appStartTime, appEndTime, appPresentTime});

    // Flush the token so that it would expire
    flushTokens();
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken;
    ftInfo.inputEventId = 0;
    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);

    constexpr nsecs_t sfStartTime = std::chrono::nanoseconds(22ms).count();
    constexpr nsecs_t sfEndTime = std::chrono::nanoseconds(30ms).count();
    constexpr nsecs_t sfPresentTime = std::chrono::nanoseconds(30ms).count();
    int64_t displayFrameToken =
            mTokenManager->generateTokenForPredictions({sfStartTime, sfEndTime, sfPresentTime});

    // First 2 cookies will be used by the DisplayFrame
    int64_t traceCookie = snoopCurrentTraceCookie() + 2;

    auto protoActualSurfaceFrameStart =
            createProtoActualSurfaceFrameStart(traceCookie + 1, surfaceFrameToken,
                                               displayFrameToken, sPidOne, sLayerNameOne,
                                               FrameTimelineEvent::PRESENT_DROPPED, false, false,
                                               FrameTimelineEvent::JANK_DROPPED,
                                               FrameTimelineEvent::SEVERITY_UNKNOWN,
                                               FrameTimelineEvent::PREDICTION_EXPIRED, true);
    auto protoActualSurfaceFrameEnd = createProtoFrameEnd(traceCookie + 1);

    // Set up the display frame
    mFrameTimeline->setSfWakeUp(displayFrameToken, sfStartTime, RR_11, RR_11);
    surfaceFrame1->setDropTime(sfStartTime);
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Dropped);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    mFrameTimeline->setSfPresent(sfEndTime, presentFence1);
    presentFence1->signalForTest(sfPresentTime);

    addEmptyDisplayFrame();
    flushTrace();
    tracingSession->StopBlocking();

    auto packets = readFrameTimelinePacketsBlocking(tracingSession.get());
    // Display Frame 4 packets + SurfaceFrame 2 packets
    ASSERT_EQ(packets.size(), 6u);

    // Packet - 4 : ActualSurfaceFrameStart
    const auto& packet4 = packets[4];
    ASSERT_TRUE(packet4.hasTimestamp);
    EXPECT_EQ(packet4.timestamp,
              static_cast<uint64_t>(sfStartTime - SurfaceFrame::kPredictionExpiredStartTimeDelta));

    const auto& event4 = packet4.event;
    ASSERT_TRUE(event4.has_actual_surface_frame_start());
    const auto& actualSurfaceFrameStart = event4.actual_surface_frame_start();
    validateTraceEvent(actualSurfaceFrameStart, protoActualSurfaceFrameStart);

    // Packet - 5 : FrameEnd (ActualSurfaceFrame)
    const auto& packet5 = packets[5];
    ASSERT_TRUE(packet5.hasTimestamp);
    EXPECT_EQ(packet5.timestamp, static_cast<uint64_t>(sfStartTime));

    const auto& event5 = packet5.event;
    ASSERT_TRUE(event5.has_frame_end());
    const auto& actualSurfaceFrameEnd = event5.frame_end();
    validateTraceEvent(actualSurfaceFrameEnd, protoActualSurfaceFrameEnd);
}

// Tests for Jank classification
TEST_F(FrameTimelineTest, jankClassification_presentOnTimeDoesNotClassify) {
    // Layer specific increment
    EXPECT_CALL(*mTimeStats, incrementJankyFrames(_));
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceFrameToken =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(30ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(22ms), toNs(30ms), toNs(30ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken;
    ftInfo.inputEventId = sInputEventId;
    auto surfaceFrame =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(22ms), RR_11, RR_11);
    surfaceFrame->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame);
    mFrameTimeline->setSfPresent(toNs(26ms), presentFence1);
    auto displayFrame = getDisplayFrame(0);
    auto& presentedSurfaceFrame = getSurfaceFrame(0, 0);
    presentFence1->signalForTest(toNs(29ms));

    // Fences haven't been flushed yet, so it should be 0
    EXPECT_EQ(displayFrame->getActuals().presentTime, 0);
    EXPECT_EQ(presentedSurfaceFrame.getActuals().presentTime, 0);

    addEmptyDisplayFrame();
    displayFrame = getDisplayFrame(0);

    // Fences have flushed, so the present timestamps should be updated
    EXPECT_EQ(displayFrame->getActuals().presentTime, toNs(29ms));
    EXPECT_EQ(presentedSurfaceFrame.getActuals().presentTime, toNs(29ms));
    EXPECT_EQ(displayFrame->getFramePresentMetadata(), FramePresentMetadata::OnTimePresent);
    EXPECT_EQ(displayFrame->getFrameReadyMetadata(), FrameReadyMetadata::OnTimeFinish);
    EXPECT_EQ(displayFrame->getJankType(), JankType::None);
    EXPECT_EQ(displayFrame->getJankSeverityType(), JankSeverityType::None);

    auto jankData = getLayerOneJankData();
    EXPECT_EQ(jankData.size(), 1u);
    EXPECT_EQ(jankData[0].jankTypeLegacy, JankType::None);
}

TEST_F(FrameTimelineTest, jankClassification_displayPowerChangeInProgress) {
    // Layer specific increment
    EXPECT_CALL(*mTimeStats, incrementJankyFrames(_));
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceFrameToken =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(30ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(22ms), toNs(30ms), toNs(30ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken;
    ftInfo.inputEventId = sInputEventId;
    auto surfaceFrame =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);

    // Set powerModeChangeInProgress = true
    FrameTimelineDisplayState displayState = {.poweredOn = true,
                                              .modeChangeInProgress = false,
                                              .powerModeChangeInProgress = true};
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(22ms), RR_11, RR_11, displayState);
    surfaceFrame->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame);
    mFrameTimeline->setSfPresent(toNs(35ms), presentFence1); // Late finish (35 > 30)
    auto displayFrame = getDisplayFrame(0);
    auto& presentedSurfaceFrame = getSurfaceFrame(0, 0);
    presentFence1->signalForTest(toNs(45ms)); // Late present (45 > 30 + 2)

    addEmptyDisplayFrame();
    displayFrame = getDisplayFrame(0);

    // Fences have flushed, so the present timestamps should be updated
    EXPECT_EQ(displayFrame->getActuals().presentTime, toNs(45ms));
    EXPECT_EQ(presentedSurfaceFrame.getActuals().presentTime, toNs(45ms));
    EXPECT_EQ(displayFrame->getFramePresentMetadata(), FramePresentMetadata::LatePresent);
    EXPECT_EQ(displayFrame->getFrameReadyMetadata(), FrameReadyMetadata::LateFinish);

    // Verify DisplayPowerModeChangeInProgress is tagged
    EXPECT_EQ(displayFrame->getJankType(), JankType::DisplayPowerModeChangeInProgress);
    EXPECT_EQ(presentedSurfaceFrame.getJankType().value(),
              JankType::DisplayPowerModeChangeInProgress);
}

TEST_F(FrameTimelineTest, jankClassification_surfaceFrameJankyDisplayPowerChangeInProgress) {
    // Layer specific increment
    EXPECT_CALL(*mTimeStats, incrementJankyFrames(_));
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    auto presentFence2 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);

    int64_t surfaceFrameToken =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(30ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(22ms), toNs(30ms), toNs(30ms)});
    int64_t sfToken2 =
            mTokenManager->generateTokenForPredictions({toNs(32ms), toNs(40ms), toNs(40ms)});

    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken;
    ftInfo.inputEventId = sInputEventId;
    auto surfaceFrame =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);

    // Set acquire fence time to toNs(35ms), which is after predictions.endTime (toNs(20ms)) -> App
    // deadline missed
    surfaceFrame->setAcquireFenceTime(toNs(35ms));

    // Frame 1: Presents on time at toNs(30ms). No surface frame added.
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(22ms), RR_11, RR_11);
    mFrameTimeline->setSfPresent(toNs(30ms), presentFence1);
    presentFence1->signalForTest(toNs(30ms));

    // Frame 2: Presents on time at toNs(40ms). Power mode change in progress.
    FrameTimelineDisplayState displayState = {.poweredOn = true,
                                              .modeChangeInProgress = false,
                                              .powerModeChangeInProgress = true};
    mFrameTimeline->setSfWakeUp(sfToken2, toNs(32ms), RR_11, RR_11, displayState);
    surfaceFrame->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame);
    mFrameTimeline->setSfPresent(toNs(40ms), presentFence2);
    presentFence2->signalForTest(toNs(40ms));

    addEmptyDisplayFrame();

    auto displayFrame1 = getDisplayFrame(0);
    auto displayFrame2 = getDisplayFrame(1);
    auto& presentedSurfaceFrame = getSurfaceFrame(1, 0);

    // Fences have flushed, so the present timestamps should be updated
    EXPECT_EQ(displayFrame1->getActuals().presentTime, toNs(30ms));
    EXPECT_EQ(displayFrame2->getActuals().presentTime, toNs(40ms));
    EXPECT_EQ(presentedSurfaceFrame.getActuals().presentTime, toNs(40ms));
    EXPECT_EQ(displayFrame2->getFramePresentMetadata(), FramePresentMetadata::OnTimePresent);
    EXPECT_EQ(displayFrame2->getFrameReadyMetadata(), FrameReadyMetadata::OnTimeFinish);

    // Verify DisplayFrame is NOT janky
    EXPECT_EQ(displayFrame2->getJankType(), JankType::None);

    // Verify SurfaceFrame is classified as DisplayPowerModeChangeInProgress
    EXPECT_EQ(presentedSurfaceFrame.getJankType().value(),
              JankType::DisplayPowerModeChangeInProgress);
}

TEST_F(FrameTimelineTest, jankClassification_displayFrameOnTimeFinishEarlyPresent) {
    Fps vsyncRate = RR_11;
    addFirstFrame(vsyncRate, /*expectedStartTime*/ toNs(20ms), /*expectedEndTime*/ toNs(22ms),
                  /*sfExpectedStartTime*/ toNs(22ms), /*sfExpectedEndTime*/ toNs(30ms),
                  /*sfExpectedPresentTime*/ toNs(40ms));

    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(22ms), toNs(30ms), toNs(40ms)});
    int64_t sfToken2 =
            mTokenManager->generateTokenForPredictions({toNs(52ms), toNs(60ms), toNs(73ms)});
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(22ms), vsyncRate, vsyncRate);
    mFrameTimeline->setSfPresent(toNs(26ms), presentFence1);
    auto displayFrame = getDisplayFrame(1);
    presentFence1->signalForTest(toNs(30ms));

    // Fences for the first frame haven't been flushed yet, so it should be 0
    EXPECT_EQ(displayFrame->getActuals().presentTime, 0);

    // Trigger a flush by finalizing the next DisplayFrame
    auto presentFence2 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    mFrameTimeline->setSfWakeUp(sfToken2, toNs(45ms), vsyncRate, vsyncRate);
    mFrameTimeline->setSfPresent(toNs(45ms), presentFence2);
    displayFrame = getDisplayFrame(1);

    // Fences for the first frame have flushed, so the present timestamps should be updated
    EXPECT_EQ(displayFrame->getActuals().presentTime, toNs(30ms));
    EXPECT_EQ(displayFrame->getFramePresentMetadata(), FramePresentMetadata::EarlyPresent);
    EXPECT_EQ(displayFrame->getFrameReadyMetadata(), FrameReadyMetadata::OnTimeFinish);
    EXPECT_EQ(displayFrame->getJankType(), JankType::SurfaceFlingerScheduling);
    EXPECT_EQ(displayFrame->getJankSeverityType(), JankSeverityType::Partial);

    // Fences for the second frame haven't been flushed yet, so it should be 0
    auto displayFrame2 = getDisplayFrame(2);
    presentFence2->signalForTest(toNs(46ms));
    EXPECT_EQ(displayFrame2->getActuals().presentTime, 0);
    addEmptyDisplayFrame();
    displayFrame2 = getDisplayFrame(2);

    // Fences for the second frame have flushed, so the present timestamps should be updated
    EXPECT_EQ(displayFrame2->getActuals().presentTime, toNs(46ms));
    EXPECT_EQ(displayFrame2->getFramePresentMetadata(), FramePresentMetadata::EarlyPresent);
    EXPECT_EQ(displayFrame2->getFrameReadyMetadata(), FrameReadyMetadata::OnTimeFinish);
    EXPECT_EQ(displayFrame2->getJankType(), JankType::PredictionError);
    EXPECT_EQ(displayFrame->getJankSeverityType(), JankSeverityType::Partial);
}

TEST_F(FrameTimelineTest, jankClassification_displayFrameOnTimeFinishLatePresent) {
    Fps vsyncRate = RR_11;
    addFirstFrame(vsyncRate, /*expectedStartTime*/ toNs(20ms), /*expectedEndTime*/ toNs(22ms),
                  /*sfExpectedStartTime*/ toNs(22ms), /*sfExpectedEndTime*/ toNs(30ms),
                  /*sfExpectedPresentTime*/ toNs(40ms));
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(22ms), toNs(30ms), toNs(40ms)});
    int64_t sfToken2 =
            mTokenManager->generateTokenForPredictions({toNs(52ms), toNs(60ms), toNs(70ms)});
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(22ms), vsyncRate, vsyncRate);
    mFrameTimeline->setSfPresent(toNs(26ms), presentFence1);
    auto displayFrame = getDisplayFrame(1);
    presentFence1->signalForTest(toNs(50ms));

    // Fences for the first frame haven't been flushed yet, so it should be 0
    EXPECT_EQ(displayFrame->getActuals().presentTime, 0);

    // Trigger a flush by finalizing the next DisplayFrame
    auto presentFence2 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    mFrameTimeline->setSfWakeUp(sfToken2, toNs(52ms), vsyncRate, vsyncRate);
    mFrameTimeline->setSfPresent(toNs(56ms), presentFence2);
    displayFrame = getDisplayFrame(1);

    // Fences for the first frame have flushed, so the present timestamps should be updated
    EXPECT_EQ(displayFrame->getActuals().presentTime, toNs(50ms));
    EXPECT_EQ(displayFrame->getFramePresentMetadata(), FramePresentMetadata::LatePresent);
    EXPECT_EQ(displayFrame->getFrameReadyMetadata(), FrameReadyMetadata::OnTimeFinish);
    EXPECT_EQ(displayFrame->getJankType(), JankType::DisplayHAL);
    EXPECT_EQ(displayFrame->getJankSeverityType(), JankSeverityType::Partial);

    // Fences for the second frame haven't been flushed yet, so it should be 0
    auto displayFrame2 = getDisplayFrame(2);
    presentFence2->signalForTest(toNs(105ms));
    EXPECT_EQ(displayFrame2->getActuals().presentTime, 0);

    addEmptyDisplayFrame();
    displayFrame2 = getDisplayFrame(2);

    // Fences for the second frame have flushed, so the present timestamps should be updated
    EXPECT_EQ(displayFrame2->getActuals().presentTime, toNs(105ms));
    EXPECT_EQ(displayFrame2->getFramePresentMetadata(), FramePresentMetadata::LatePresent);
    EXPECT_EQ(displayFrame2->getFrameReadyMetadata(), FrameReadyMetadata::OnTimeFinish);
    EXPECT_EQ(displayFrame2->getJankType(), JankType::PredictionError);
    EXPECT_EQ(displayFrame->getJankSeverityType(), JankSeverityType::Partial);
}

TEST_F(FrameTimelineTest, jankClassification_displayFrameLateFinishEarlyPresent) {
    addFirstFrame(RR_11, /*expectedStartTime*/ toNs(10ms), /*expectedEndTime*/ toNs(12ms),
                  /*sfExpectedStartTime*/ toNs(12ms), /*sfExpectedEndTime*/ toNs(18ms),
                  /*sfExpectedPresentTime*/ toNs(40ms));
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(12ms), toNs(18ms), toNs(40ms)});
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(12ms), RR_11, RR_11);

    mFrameTimeline->setSfPresent(toNs(22ms), presentFence1);
    auto displayFrame = getDisplayFrame(1);
    presentFence1->signalForTest(toNs(28ms));

    // Fences haven't been flushed yet, so it should be 0
    EXPECT_EQ(displayFrame->getActuals().presentTime, 0);

    addEmptyDisplayFrame();
    displayFrame = getDisplayFrame(1);

    // Fences have flushed, so the present timestamps should be updated
    EXPECT_EQ(displayFrame->getActuals().presentTime, toNs(28ms));
    EXPECT_EQ(displayFrame->getFramePresentMetadata(), FramePresentMetadata::EarlyPresent);
    EXPECT_EQ(displayFrame->getFrameReadyMetadata(), FrameReadyMetadata::LateFinish);
    EXPECT_EQ(displayFrame->getJankType(), JankType::SurfaceFlingerScheduling);
    EXPECT_EQ(displayFrame->getJankSeverityType(), JankSeverityType::Full);
}

TEST_F(FrameTimelineTest, jankClassification_displayFrameLateFinishLatePresent) {
    addFirstFrame(RR_11, /*expectedStartTime*/ toNs(20ms), /*expectedEndTime*/ toNs(26ms),
                  /*sfExpectedStartTime*/ toNs(22ms), /*sfExpectedEndTime*/ toNs(26ms),
                  /*sfExpectedPresentTime*/ toNs(40ms));

    /*
     * Case 1 - cpu time > vsync period but combined time > deadline > deadline -> cpudeadlinemissed
     * Case 2 - cpu time < vsync period but combined time > deadline -> gpudeadlinemissed
     * Case 3 - previous frame ran longer -> sf_stuffing
     * Case 4 - Long cpu under SF stuffing -> cpudeadlinemissed
     */
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    auto presentFence2 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    auto presentFence3 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    auto presentFence4 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    auto gpuFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    auto gpuFence2 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    auto gpuFence3 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    auto gpuFence4 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(22ms), toNs(26ms), toNs(40ms)});
    int64_t sfToken2 =
            mTokenManager->generateTokenForPredictions({toNs(52ms), toNs(60ms), toNs(60ms)});
    int64_t sfToken3 =
            mTokenManager->generateTokenForPredictions({toNs(82ms), toNs(90ms), toNs(90ms)});
    int64_t sfToken4 =
            mTokenManager->generateTokenForPredictions({toNs(112ms), toNs(120ms), toNs(120ms)});

    // case 1 - cpu time = 33 - 12 = 21, vsync period = 11
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(12ms), RR_11, RR_11);
    mFrameTimeline->setSfPresent(toNs(33ms), presentFence1, gpuFence1);
    auto displayFrame0 = getDisplayFrame(1);
    gpuFence1->signalForTest(toNs(36ms));
    presentFence1->signalForTest(toNs(52ms));

    // Fences haven't been flushed yet, so it should be 0
    EXPECT_EQ(displayFrame0->getActuals().presentTime, 0);

    // case 2 - cpu time = 56 - 52 = 4, vsync period = 30
    mFrameTimeline->setSfWakeUp(sfToken2, toNs(52ms), RR_30, RR_30);
    mFrameTimeline->setSfPresent(toNs(56ms), presentFence2, gpuFence2);
    auto displayFrame1 = getDisplayFrame(2);
    gpuFence2->signalForTest(toNs(76ms));
    presentFence2->signalForTest(toNs(90ms));

    EXPECT_EQ(displayFrame1->getActuals().presentTime, 0);
    // Fences have flushed for first displayFrame, so the present timestamps should be updated
    EXPECT_EQ(displayFrame0->getActuals().presentTime, toNs(52ms));
    EXPECT_EQ(displayFrame0->getFramePresentMetadata(), FramePresentMetadata::LatePresent);
    EXPECT_EQ(displayFrame0->getFramePresentMetadataLegacy(), FramePresentMetadata::LatePresent);
    EXPECT_EQ(displayFrame0->getFrameReadyMetadata(), FrameReadyMetadata::LateFinish);
    EXPECT_EQ(displayFrame0->getJankType(), JankType::SurfaceFlingerGpuDeadlineMissed);
    EXPECT_EQ(displayFrame0->getJankTypeLegacy(), JankType::SurfaceFlingerGpuDeadlineMissed);
    EXPECT_EQ(displayFrame0->getJankSeverityType(), JankSeverityType::Full);

    // case 3 - cpu time = 86 - 82 = 4, vsync period = 30
    mFrameTimeline->setSfWakeUp(sfToken3, toNs(106ms), RR_30, RR_30);
    mFrameTimeline->setSfPresent(toNs(112ms), presentFence3, gpuFence3);
    auto displayFrame2 = getDisplayFrame(3);
    gpuFence3->signalForTest(toNs(116ms));
    presentFence3->signalForTest(toNs(120ms));

    EXPECT_EQ(displayFrame2->getActuals().presentTime, 0);
    // Fences have flushed for second displayFrame, so the present timestamps should be updated
    EXPECT_EQ(displayFrame1->getActuals().presentTime, toNs(90ms));
    EXPECT_EQ(displayFrame1->getFramePresentMetadata(), FramePresentMetadata::LatePresent);
    EXPECT_EQ(displayFrame1->getFramePresentMetadataLegacy(), FramePresentMetadata::LatePresent);
    EXPECT_EQ(displayFrame1->getFrameReadyMetadata(), FrameReadyMetadata::LateFinish);
    EXPECT_EQ(displayFrame1->getJankType(), JankType::SurfaceFlingerGpuDeadlineMissed);
    EXPECT_EQ(displayFrame1->getJankTypeLegacy(), JankType::SurfaceFlingerGpuDeadlineMissed);
    EXPECT_EQ(displayFrame1->getJankSeverityType(), JankSeverityType::Full);

    // case 4 - cpu time = 86 - 82 = 4, vsync period = 30
    mFrameTimeline->setSfWakeUp(sfToken4, toNs(120ms), RR_30, RR_30);
    mFrameTimeline->setSfPresent(toNs(140ms), presentFence4, gpuFence4);
    auto displayFrame3 = getDisplayFrame(4);
    gpuFence4->signalForTest(toNs(156ms));
    presentFence4->signalForTest(toNs(180ms));

    EXPECT_EQ(displayFrame3->getActuals().presentTime, 0);
    // Fences have flushed for third displayFrame, so the present timestamps should be updated
    EXPECT_EQ(displayFrame2->getActuals().presentTime, toNs(120ms));
    EXPECT_EQ(displayFrame2->getFramePresentMetadata(), FramePresentMetadata::OnTimePresent);
    EXPECT_EQ(displayFrame2->getFramePresentMetadataLegacy(),
              FramePresentMetadata::LatePresent); // DIFFERS!
    EXPECT_EQ(displayFrame2->getFrameReadyMetadata(), FrameReadyMetadata::LateFinish);
    EXPECT_EQ(displayFrame2->getJankType(), JankType::SurfaceFlingerStuffing);
    EXPECT_EQ(displayFrame2->getJankTypeLegacy(), JankType::SurfaceFlingerStuffing);
    EXPECT_EQ(displayFrame2->getJankSeverityType(), JankSeverityType::Full);

    addEmptyDisplayFrame();

    // Fences have flushed for third displayFrame, so the present timestamps should be updated
    EXPECT_EQ(displayFrame3->getActuals().presentTime, toNs(180ms));
    EXPECT_EQ(displayFrame3->getFramePresentMetadata(), FramePresentMetadata::LatePresent);
    EXPECT_EQ(displayFrame3->getFramePresentMetadataLegacy(), FramePresentMetadata::LatePresent);
    EXPECT_EQ(displayFrame3->getFrameReadyMetadata(), FrameReadyMetadata::LateFinish);
    EXPECT_EQ(displayFrame3->getJankType(), JankType::SurfaceFlingerGpuDeadlineMissed);
    EXPECT_EQ(displayFrame3->getJankTypeLegacy(), JankType::SurfaceFlingerGpuDeadlineMissed);
    EXPECT_EQ(displayFrame3->getJankSeverityType(), JankSeverityType::Full);
}

TEST_F(FrameTimelineTest, jankClassification_surfaceFrameOnTimeFinishEarlyPresent) {
    addFirstFrame(RR_11, /*expectedStartTime*/ toNs(20ms), /*expectedEndTime*/ toNs(22ms),
                  /*sfExpectedStartTime*/ toNs(22ms), /*sfExpectedEndTime*/ toNs(30ms),
                  /*sfExpectedPresentTime*/ toNs(40ms));

    EXPECT_CALL(*mTimeStats, incrementJankyFrames(_));
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(22ms), toNs(30ms), toNs(40ms)});
    int64_t sfToken2 =
            mTokenManager->generateTokenForPredictions({toNs(52ms), toNs(60ms), toNs(70ms)});
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(5ms), toNs(16ms), toNs(40ms)});
    int64_t surfaceFrameToken2 =
            mTokenManager->generateTokenForPredictions({toNs(25ms), toNs(36ms), toNs(70ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken1;
    ftInfo.inputEventId = sInputEventId;
    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame1->setAcquireFenceTime(toNs(16ms));
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(22ms), RR_11, RR_11);
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    mFrameTimeline->setSfPresent(toNs(27ms), presentFence1);
    auto displayFrame1 = getDisplayFrame(1);
    auto& presentedSurfaceFrame1 = getSurfaceFrame(1, 0);
    presentFence1->signalForTest(toNs(30ms));

    // Fences for the first frame haven't been flushed yet, so it should be 0
    EXPECT_EQ(displayFrame1->getActuals().presentTime, 0);
    auto actuals1 = presentedSurfaceFrame1.getActuals();
    EXPECT_EQ(actuals1.presentTime, 0);

    // Trigger a flush by finalizing the next DisplayFrame
    auto presentFence2 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    FrameTimelineInfo ftInfo2;
    ftInfo2.vsyncId = surfaceFrameToken2;
    ftInfo2.inputEventId = sInputEventId;
    auto surfaceFrame2 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo2, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame2->setAcquireFenceTime(toNs(36ms));
    mFrameTimeline->setSfWakeUp(sfToken2, toNs(44ms), RR_11, RR_11);
    surfaceFrame2->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame2);
    mFrameTimeline->setSfPresent(toNs(44ms), presentFence2);
    auto displayFrame2 = getDisplayFrame(2);
    auto& presentedSurfaceFrame2 = getSurfaceFrame(2, 0);

    // Fences for the first frame have flushed, so the present timestamps should be updated
    EXPECT_EQ(displayFrame1->getActuals().presentTime, toNs(30ms));
    EXPECT_EQ(displayFrame1->getFramePresentMetadata(), FramePresentMetadata::EarlyPresent);
    EXPECT_EQ(displayFrame1->getFrameReadyMetadata(), FrameReadyMetadata::OnTimeFinish);
    EXPECT_EQ(displayFrame1->getJankType(), JankType::SurfaceFlingerScheduling);

    actuals1 = presentedSurfaceFrame1.getActuals();
    EXPECT_EQ(actuals1.presentTime, toNs(30ms));
    EXPECT_EQ(presentedSurfaceFrame1.getFramePresentMetadata(), FramePresentMetadata::EarlyPresent);
    EXPECT_EQ(presentedSurfaceFrame1.getFrameReadyMetadata(), FrameReadyMetadata::OnTimeFinish);
    EXPECT_EQ(presentedSurfaceFrame1.getJankType(), JankType::SurfaceFlingerScheduling);

    // Fences for the second frame haven't been flushed yet, so it should be 0
    presentFence2->signalForTest(toNs(45ms));
    EXPECT_EQ(displayFrame2->getActuals().presentTime, 0);
    auto actuals2 = presentedSurfaceFrame2.getActuals();
    EXPECT_EQ(actuals2.presentTime, 0);

    ::testing::Mock::VerifyAndClearExpectations(mTimeStats.get());

    EXPECT_CALL(*mTimeStats,
                incrementJankyFrames(TimeStats::JankyFramesInfo{RR_11, std::nullopt, sUidOne,
                                                                sLayerNameOne, sGameMode,
                                                                JankType::PredictionError,
                                                                -toNs(16ms), toNs(3ms), 0}));

    addEmptyDisplayFrame();

    // Fences for the second frame have flushed, so the present timestamps should be updated
    EXPECT_EQ(displayFrame2->getActuals().presentTime, toNs(45ms));
    EXPECT_EQ(displayFrame2->getFramePresentMetadata(), FramePresentMetadata::EarlyPresent);
    EXPECT_EQ(displayFrame2->getFrameReadyMetadata(), FrameReadyMetadata::OnTimeFinish);
    EXPECT_EQ(displayFrame2->getJankType(), JankType::PredictionError);

    actuals2 = presentedSurfaceFrame2.getActuals();
    EXPECT_EQ(actuals2.presentTime, toNs(45ms));
    EXPECT_EQ(presentedSurfaceFrame2.getFramePresentMetadata(), FramePresentMetadata::EarlyPresent);
    EXPECT_EQ(presentedSurfaceFrame2.getFrameReadyMetadata(), FrameReadyMetadata::OnTimeFinish);
    EXPECT_EQ(presentedSurfaceFrame2.getJankType(), JankType::PredictionError);
}

TEST_F(FrameTimelineTest, jankClassification_surfaceFrameOnTimeFinishLatePresent) {
    addFirstFrame(RR_11, /*expectedStartTime*/ toNs(20ms), /*expectedEndTime*/ toNs(22ms),
                  /*sfExpectedStartTime*/ toNs(22ms), /*sfExpectedEndTime*/ toNs(30ms),
                  /*sfExpectedPresentTime*/ toNs(40ms));

    EXPECT_CALL(*mTimeStats, incrementJankyFrames(_));
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(22ms), toNs(30ms), toNs(40ms)});
    int64_t sfToken2 =
            mTokenManager->generateTokenForPredictions({toNs(52ms), toNs(60ms), toNs(62ms)});
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(5ms), toNs(16ms), toNs(40ms)});
    int64_t surfaceFrameToken2 =
            mTokenManager->generateTokenForPredictions({toNs(25ms), toNs(36ms), toNs(62ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken1;
    ftInfo.inputEventId = sInputEventId;
    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame1->setAcquireFenceTime(toNs(16ms));
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(22ms), RR_11, RR_11);
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    mFrameTimeline->setSfPresent(toNs(26ms), presentFence1);
    auto displayFrame1 = getDisplayFrame(1);
    auto& presentedSurfaceFrame1 = getSurfaceFrame(1, 0);
    presentFence1->signalForTest(toNs(51ms));

    // Fences for the first frame haven't been flushed yet, so it should be 0
    EXPECT_EQ(displayFrame1->getActuals().presentTime, 0);
    auto actuals1 = presentedSurfaceFrame1.getActuals();
    EXPECT_EQ(actuals1.presentTime, 0);

    // Trigger a flush by finalizing the next DisplayFrame
    auto presentFence2 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    FrameTimelineInfo ftInfo2;
    ftInfo2.vsyncId = surfaceFrameToken2;
    ftInfo2.inputEventId = sInputEventId;
    auto surfaceFrame2 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo2, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame2->setAcquireFenceTime(toNs(36ms));
    mFrameTimeline->setSfWakeUp(sfToken2, toNs(52ms), RR_11, RR_11);
    surfaceFrame2->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame2);
    mFrameTimeline->setSfPresent(toNs(57ms), presentFence2);
    auto displayFrame2 = getDisplayFrame(2);
    auto& presentedSurfaceFrame2 = getSurfaceFrame(2, 0);

    // Fences for the first frame have flushed, so the present timestamps should be updated
    EXPECT_EQ(displayFrame1->getActuals().presentTime, toNs(51ms));
    EXPECT_EQ(displayFrame1->getFramePresentMetadata(), FramePresentMetadata::LatePresent);
    EXPECT_EQ(displayFrame1->getFrameReadyMetadata(), FrameReadyMetadata::OnTimeFinish);
    EXPECT_EQ(displayFrame1->getJankType(), JankType::DisplayHAL);
    EXPECT_EQ(displayFrame1->getJankSeverityType(), JankSeverityType::Full);

    actuals1 = presentedSurfaceFrame1.getActuals();
    EXPECT_EQ(actuals1.presentTime, toNs(51ms));
    EXPECT_EQ(presentedSurfaceFrame1.getFramePresentMetadata(), FramePresentMetadata::LatePresent);
    EXPECT_EQ(presentedSurfaceFrame1.getFrameReadyMetadata(), FrameReadyMetadata::OnTimeFinish);
    EXPECT_EQ(presentedSurfaceFrame1.getJankType(), JankType::DisplayHAL);
    EXPECT_EQ(presentedSurfaceFrame1.getJankSeverityType(), JankSeverityType::Full);

    // Fences for the second frame haven't been flushed yet, so it should be 0
    presentFence2->signalForTest(toNs(84ms));
    EXPECT_EQ(displayFrame2->getActuals().presentTime, 0);
    auto actuals2 = presentedSurfaceFrame2.getActuals();
    EXPECT_EQ(actuals2.presentTime, 0);

    ::testing::Mock::VerifyAndClearExpectations(mTimeStats.get());

    EXPECT_CALL(*mTimeStats,
                incrementJankyFrames(TimeStats::JankyFramesInfo{RR_11, std::nullopt, sUidOne,
                                                                sLayerNameOne, sGameMode,
                                                                JankType::DisplayHAL, -toNs(3ms), 0,
                                                                0}));

    addEmptyDisplayFrame();

    // Fences for the second frame have flushed, so the present timestamps should be updated
    EXPECT_EQ(displayFrame2->getActuals().presentTime, toNs(84ms));
    EXPECT_EQ(displayFrame2->getFramePresentMetadata(), FramePresentMetadata::LatePresent);
    EXPECT_EQ(displayFrame2->getFrameReadyMetadata(), FrameReadyMetadata::OnTimeFinish);
    EXPECT_EQ(displayFrame2->getJankType(), JankType::DisplayHAL);
    EXPECT_EQ(displayFrame2->getJankSeverityType(), JankSeverityType::Full);

    actuals2 = presentedSurfaceFrame2.getActuals();
    EXPECT_EQ(actuals2.presentTime, toNs(84ms));
    EXPECT_EQ(presentedSurfaceFrame2.getFramePresentMetadata(), FramePresentMetadata::LatePresent);
    EXPECT_EQ(presentedSurfaceFrame2.getFrameReadyMetadata(), FrameReadyMetadata::OnTimeFinish);
    EXPECT_EQ(presentedSurfaceFrame2.getJankType(), JankType::DisplayHAL);
    EXPECT_EQ(presentedSurfaceFrame2.getJankSeverityType(), JankSeverityType::Full);
}

TEST_F(FrameTimelineTest, jankClassification_surfaceFrameLateFinishEarlyPresent) {
    addFirstFrame(RR_11, /*expectedStartTime*/ toNs(20ms), /*expectedEndTime*/ toNs(42ms),
                  /*sfExpectedStartTime*/ toNs(42ms), /*sfExpectedEndTime*/ toNs(50ms),
                  /*sfExpectedPresentTime*/ toNs(50ms));

    EXPECT_CALL(*mTimeStats, incrementJankyFrames(_));

    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(42ms), toNs(50ms), toNs(50ms)});
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(5ms), toNs(26ms), toNs(60ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken1;
    ftInfo.inputEventId = sInputEventId;
    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame1->setAcquireFenceTime(toNs(40ms));
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(42ms), RR_11, RR_11);
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    mFrameTimeline->setSfPresent(toNs(46ms), presentFence1);
    auto displayFrame1 = getDisplayFrame(1);
    auto& presentedSurfaceFrame1 = getSurfaceFrame(1, 0);
    presentFence1->signalForTest(toNs(50ms));

    // Fences for the first frame haven't been flushed yet, so it should be 0
    EXPECT_EQ(displayFrame1->getActuals().presentTime, 0);
    auto actuals1 = presentedSurfaceFrame1.getActuals();
    EXPECT_EQ(actuals1.presentTime, 0);

    addEmptyDisplayFrame();

    // Fences for the first frame have flushed, so the present timestamps should be updated
    EXPECT_EQ(displayFrame1->getActuals().presentTime, toNs(50ms));
    EXPECT_EQ(displayFrame1->getFramePresentMetadata(), FramePresentMetadata::OnTimePresent);
    EXPECT_EQ(displayFrame1->getFrameReadyMetadata(), FrameReadyMetadata::OnTimeFinish);
    EXPECT_EQ(displayFrame1->getJankType(), JankType::None);
    EXPECT_EQ(displayFrame1->getJankSeverityType(), JankSeverityType::None);

    actuals1 = presentedSurfaceFrame1.getActuals();
    EXPECT_EQ(actuals1.presentTime, toNs(50ms));
    EXPECT_EQ(presentedSurfaceFrame1.getFramePresentMetadata(), FramePresentMetadata::EarlyPresent);
    EXPECT_EQ(presentedSurfaceFrame1.getFrameReadyMetadata(), FrameReadyMetadata::LateFinish);
    EXPECT_EQ(presentedSurfaceFrame1.getJankType(), JankType::SurfaceFlingerScheduling);
    EXPECT_EQ(presentedSurfaceFrame1.getJankSeverityType(), JankSeverityType::Partial);
}

TEST_F(FrameTimelineTest, jankClassification_surfaceFrameLateFinishLatePresent) {
    addFirstFrame(RR_11, /*expectedStartTime*/ toNs(20ms), /*expectedEndTime*/ toNs(32ms),
                  /*sfExpectedStartTime*/ toNs(32ms), /*sfExpectedEndTime*/ toNs(40ms),
                  /*sfExpectedPresentTime*/ toNs(40ms));

    // First frame - DisplayFrame is not janky. This should classify the SurfaceFrame as only
    // AppDeadlineMissed. Second frame - DisplayFrame is janky. This should propagate DisplayFrame's
    // jank to the SurfaceFrame along with AppDeadlineMissed.

    EXPECT_CALL(*mTimeStats, incrementJankyFrames(_)).Times(2);
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(32ms), toNs(40ms), toNs(40ms)});
    int64_t sfToken2 =
            mTokenManager->generateTokenForPredictions({toNs(42ms), toNs(50ms), toNs(50ms)});
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(5ms), toNs(16ms), toNs(30ms)});
    int64_t surfaceFrameToken2 =
            mTokenManager->generateTokenForPredictions({toNs(25ms), toNs(36ms), toNs(50ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken1;
    ftInfo.inputEventId = sInputEventId;
    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame1->setAcquireFenceTime(toNs(26ms));
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(32ms), RR_11, RR_11);
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    mFrameTimeline->setSfPresent(toNs(36ms), presentFence1);
    auto displayFrame1 = getDisplayFrame(1);
    auto& presentedSurfaceFrame1 = getSurfaceFrame(1, 0);
    presentFence1->signalForTest(toNs(40ms));

    // Fences for the first frame haven't been flushed yet, so it should be 0
    EXPECT_EQ(displayFrame1->getActuals().presentTime, 0);
    auto actuals1 = presentedSurfaceFrame1.getActuals();
    EXPECT_EQ(actuals1.presentTime, 0);

    // Trigger a flush by finalizing the next DisplayFrame
    auto presentFence2 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    FrameTimelineInfo ftInfo2;
    ftInfo2.vsyncId = surfaceFrameToken2;
    ftInfo2.inputEventId = sInputEventId;
    auto surfaceFrame2 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo2, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame2->setAcquireFenceTime(toNs(40ms));
    mFrameTimeline->setSfWakeUp(sfToken2, toNs(43ms), RR_11, RR_11);
    surfaceFrame2->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame2);
    mFrameTimeline->setSfPresent(toNs(56ms), presentFence2);
    auto displayFrame2 = getDisplayFrame(2);
    auto& presentedSurfaceFrame2 = getSurfaceFrame(2, 0);

    // Fences for the first frame have flushed, so the present timestamps should be updated
    EXPECT_EQ(displayFrame1->getActuals().presentTime, toNs(40ms));
    EXPECT_EQ(displayFrame1->getFramePresentMetadata(), FramePresentMetadata::OnTimePresent);
    EXPECT_EQ(displayFrame1->getFrameReadyMetadata(), FrameReadyMetadata::OnTimeFinish);
    EXPECT_EQ(displayFrame1->getJankType(), JankType::None);
    EXPECT_EQ(displayFrame1->getJankSeverityType(), JankSeverityType::None);

    actuals1 = presentedSurfaceFrame1.getActuals();
    EXPECT_EQ(actuals1.presentTime, toNs(40ms));
    EXPECT_EQ(presentedSurfaceFrame1.getFramePresentMetadata(), FramePresentMetadata::LatePresent);
    EXPECT_EQ(presentedSurfaceFrame1.getFrameReadyMetadata(), FrameReadyMetadata::LateFinish);
    EXPECT_EQ(presentedSurfaceFrame1.getJankType(), JankType::AppDeadlineMissed);
    EXPECT_EQ(presentedSurfaceFrame1.getJankSeverityType(), JankSeverityType::Partial);

    // Fences for the second frame haven't been flushed yet, so it should be 0
    presentFence2->signalForTest(toNs(70ms));
    EXPECT_EQ(displayFrame2->getActuals().presentTime, 0);
    auto actuals2 = presentedSurfaceFrame2.getActuals();
    EXPECT_EQ(actuals2.presentTime, 0);

    addEmptyDisplayFrame();

    // Fences for the second frame have flushed, so the present timestamps should be updated
    EXPECT_EQ(displayFrame2->getActuals().presentTime, toNs(70ms));
    EXPECT_EQ(displayFrame2->getFramePresentMetadata(), FramePresentMetadata::LatePresent);
    EXPECT_EQ(displayFrame2->getFrameReadyMetadata(), FrameReadyMetadata::LateFinish);
    EXPECT_EQ(displayFrame2->getJankType(), JankType::SurfaceFlingerCpuDeadlineMissed);

    actuals2 = presentedSurfaceFrame2.getActuals();
    EXPECT_EQ(actuals2.presentTime, toNs(70ms));
    EXPECT_EQ(presentedSurfaceFrame2.getFramePresentMetadata(), FramePresentMetadata::LatePresent);
    EXPECT_EQ(presentedSurfaceFrame2.getFrameReadyMetadata(), FrameReadyMetadata::LateFinish);
    EXPECT_EQ(presentedSurfaceFrame2.getJankType(),
              JankType::SurfaceFlingerCpuDeadlineMissed | JankType::AppDeadlineMissed);
}

TEST_F(FrameTimelineTest, jankClassification_multiJankBufferStuffingAndAppDeadlineMissed) {
    addFirstFrame(RR_30, /*expectedStartTime*/ toNs(38ms), /*expectedEndTime*/ toNs(40ms),
                  /*sfExpectedStartTime*/ toNs(40ms), /*sfExpectedEndTime*/ toNs(50ms),
                  /*sfExpectedPresentTime*/ toNs(60ms));
    // Layer specific increment
    EXPECT_CALL(*mTimeStats, incrementJankyFrames(_)).Times(2);
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(40ms), toNs(50ms), toNs(60ms)});
    int64_t surfaceFrameToken2 =
            mTokenManager->generateTokenForPredictions({toNs(70ms), toNs(80ms), toNs(90ms)});

    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(82ms), toNs(90ms), toNs(90ms)});
    int64_t sfToken2 =
            mTokenManager->generateTokenForPredictions({toNs(142ms), toNs(150ms), toNs(150ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken1;
    ftInfo.inputEventId = sInputEventId;
    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame1->setAcquireFenceTime(toNs(80ms));
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(82ms), RR_30, RR_30);
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    mFrameTimeline->setSfPresent(toNs(86ms), presentFence1);
    auto displayFrame1 = getDisplayFrame(1);
    auto& presentedSurfaceFrame1 = getSurfaceFrame(1, 0);
    presentFence1->signalForTest(toNs(90ms));

    // Fences for the first frame haven't been flushed yet, so it should be 0
    EXPECT_EQ(displayFrame1->getActuals().presentTime, 0);
    auto actuals1 = presentedSurfaceFrame1.getActuals();
    EXPECT_EQ(actuals1.presentTime, 0);

    // Trigger a flush by finalizing the next DisplayFrame
    auto presentFence2 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    FrameTimelineInfo ftInfo2;
    ftInfo2.vsyncId = surfaceFrameToken2;
    ftInfo2.inputEventId = sInputEventId;
    auto surfaceFrame2 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo2, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame2->setAcquireFenceTime(toNs(114ms));
    mFrameTimeline->setSfWakeUp(sfToken2, toNs(142ms), RR_30, RR_30);
    surfaceFrame2->setPresentState(SurfaceFrame::PresentState::Presented,
                                   {.latchTime = toNs(84ms), .expectedPresentTime = toNs(90ms)});
    mFrameTimeline->addSurfaceFrame(surfaceFrame2);
    mFrameTimeline->setSfPresent(toNs(146ms), presentFence2);
    auto displayFrame2 = getDisplayFrame(2);
    auto& presentedSurfaceFrame2 = getSurfaceFrame(2, 0);
    presentFence2->signalForTest(toNs(150ms));

    // Fences for the first frame have flushed, so the present timestamps should be updated
    EXPECT_EQ(displayFrame1->getActuals().presentTime, toNs(90ms));
    actuals1 = presentedSurfaceFrame1.getActuals();
    EXPECT_EQ(actuals1.endTime, toNs(80ms));
    EXPECT_EQ(actuals1.presentTime, toNs(90ms));

    EXPECT_EQ(displayFrame1->getFramePresentMetadata(), FramePresentMetadata::OnTimePresent);
    EXPECT_EQ(displayFrame1->getFrameReadyMetadata(), FrameReadyMetadata::OnTimeFinish);
    EXPECT_EQ(displayFrame1->getJankType(), JankType::None);
    EXPECT_EQ(displayFrame1->getJankSeverityType(), JankSeverityType::None);

    EXPECT_EQ(presentedSurfaceFrame1.getFramePresentMetadata(), FramePresentMetadata::LatePresent);
    EXPECT_EQ(presentedSurfaceFrame1.getFrameReadyMetadata(), FrameReadyMetadata::LateFinish);
    EXPECT_EQ(presentedSurfaceFrame1.getJankType(), JankType::AppDeadlineMissed);
    EXPECT_EQ(presentedSurfaceFrame1.getJankSeverityType(), JankSeverityType::Full);

    // Fences for the second frame haven't been flushed yet, so it should be 0
    EXPECT_EQ(displayFrame2->getActuals().presentTime, 0);
    auto actuals2 = presentedSurfaceFrame2.getActuals();
    EXPECT_EQ(actuals2.presentTime, 0);

    addEmptyDisplayFrame();

    // Fences for the second frame have flushed, so the present timestamps should be updated
    EXPECT_EQ(displayFrame2->getActuals().presentTime, toNs(150ms));
    actuals2 = presentedSurfaceFrame2.getActuals();
    EXPECT_EQ(actuals2.presentTime, toNs(150ms));

    EXPECT_EQ(displayFrame2->getFramePresentMetadata(), FramePresentMetadata::OnTimePresent);
    EXPECT_EQ(displayFrame2->getFrameReadyMetadata(), FrameReadyMetadata::OnTimeFinish);
    EXPECT_EQ(displayFrame2->getJankType(), JankType::None);

    EXPECT_EQ(presentedSurfaceFrame2.getFramePresentMetadata(), FramePresentMetadata::LatePresent);
    EXPECT_EQ(presentedSurfaceFrame2.getFrameReadyMetadata(), FrameReadyMetadata::LateFinish);
    EXPECT_EQ(presentedSurfaceFrame2.getJankType(), JankType::AppDeadlineMissed);
}

TEST_F(FrameTimelineTest, jankClassification_appDeadlineAdjustedForBufferStuffing) {
    addFirstFrame(RR_30, /*expectedStartTime*/ toNs(38ms), /*expectedEndTime*/ toNs(40ms),
                  /*sfExpectedStartTime*/ toNs(40ms), /*sfExpectedEndTime*/ toNs(50ms),
                  /*sfExpectedPresentTime*/ toNs(60ms));
    // Layer specific increment
    EXPECT_CALL(*mTimeStats, incrementJankyFrames(_)).Times(2);
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(40ms), toNs(50ms), toNs(60ms)});
    int64_t surfaceFrameToken2 =
            mTokenManager->generateTokenForPredictions({toNs(70ms), toNs(80ms), toNs(90ms)});

    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(82ms), toNs(90ms), toNs(90ms)});
    int64_t sfToken2 =
            mTokenManager->generateTokenForPredictions({toNs(112ms), toNs(120ms), toNs(120ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken1;
    ftInfo.inputEventId = sInputEventId;
    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame1->setAcquireFenceTime(toNs(80ms));
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(82ms), RR_30, RR_30);
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    mFrameTimeline->setSfPresent(toNs(86ms), presentFence1);
    auto displayFrame1 = getDisplayFrame(1);
    auto& presentedSurfaceFrame1 = getSurfaceFrame(1, 0);
    presentFence1->signalForTest(toNs(90ms));

    // Fences for the first frame haven't been flushed yet, so it should be 0
    EXPECT_EQ(displayFrame1->getActuals().presentTime, 0);
    auto actuals1 = presentedSurfaceFrame1.getActuals();
    EXPECT_EQ(actuals1.presentTime, 0);

    // Trigger a flush by finalizing the next DisplayFrame
    auto presentFence2 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    FrameTimelineInfo ftInfo2;
    ftInfo2.vsyncId = surfaceFrameToken2;
    ftInfo2.inputEventId = sInputEventId;
    auto surfaceFrame2 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo2, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame2->setAcquireFenceTime(toNs(110ms));
    mFrameTimeline->setSfWakeUp(sfToken2, toNs(112ms), RR_30, RR_30);
    // Setting previous latch time to 54, adjusted deadline will be 54 + vsyncTime(30) = 84
    surfaceFrame2->setPresentState(SurfaceFrame::PresentState::Presented,
                                   {.latchTime = toNs(84ms), .expectedPresentTime = toNs(90ms)});
    mFrameTimeline->addSurfaceFrame(surfaceFrame2);
    mFrameTimeline->setSfPresent(toNs(116ms), presentFence2);
    auto displayFrame2 = getDisplayFrame(2);
    auto& presentedSurfaceFrame2 = getSurfaceFrame(2, 0);
    presentFence2->signalForTest(toNs(120ms));

    // Fences for the first frame have flushed, so the present timestamps should be updated
    EXPECT_EQ(displayFrame1->getActuals().presentTime, toNs(90ms));
    actuals1 = presentedSurfaceFrame1.getActuals();
    EXPECT_EQ(actuals1.endTime, toNs(80ms));
    EXPECT_EQ(actuals1.presentTime, toNs(90ms));

    EXPECT_EQ(displayFrame1->getFramePresentMetadata(), FramePresentMetadata::OnTimePresent);
    EXPECT_EQ(displayFrame1->getFrameReadyMetadata(), FrameReadyMetadata::OnTimeFinish);
    EXPECT_EQ(displayFrame1->getJankType(), JankType::None);

    EXPECT_EQ(presentedSurfaceFrame1.getFramePresentMetadata(), FramePresentMetadata::LatePresent);
    EXPECT_EQ(presentedSurfaceFrame1.getFrameReadyMetadata(), FrameReadyMetadata::LateFinish);
    EXPECT_EQ(presentedSurfaceFrame1.getJankType(), JankType::AppDeadlineMissed);

    // Fences for the second frame haven't been flushed yet, so it should be 0
    EXPECT_EQ(displayFrame2->getActuals().presentTime, 0);
    auto actuals2 = presentedSurfaceFrame2.getActuals();
    EXPECT_EQ(actuals2.presentTime, 0);

    addEmptyDisplayFrame();

    // Fences for the second frame have flushed, so the present timestamps should be updated
    EXPECT_EQ(displayFrame2->getActuals().presentTime, toNs(120ms));
    actuals2 = presentedSurfaceFrame2.getActuals();
    EXPECT_EQ(actuals2.presentTime, toNs(120ms));

    EXPECT_EQ(displayFrame2->getFramePresentMetadata(), FramePresentMetadata::OnTimePresent);
    EXPECT_EQ(displayFrame2->getFrameReadyMetadata(), FrameReadyMetadata::OnTimeFinish);
    EXPECT_EQ(displayFrame2->getJankType(), JankType::None);

    EXPECT_EQ(presentedSurfaceFrame2.getFramePresentMetadata(),
              FramePresentMetadata::OnTimePresent);
    EXPECT_EQ(presentedSurfaceFrame2.getFrameReadyMetadata(), FrameReadyMetadata::LateFinish);
    EXPECT_EQ(presentedSurfaceFrame2.getJankType(), JankType::BufferStuffing);
}

TEST_F(FrameTimelineTest, jankClassification_appVsyncResyncJitter) {
    const auto refreshRate = Fps::fromPeriodNsecs(toNs(10ms));

    FrameTimelineInfo ftInfo1;
    ftInfo1.vsyncId =
            mTokenManager->generateTokenForPredictions({toNs(8ms), toNs(9ms), toNs(10ms)});
    ftInfo1.inputEventId = sInputEventId;
    ftInfo1.vsyncResyncedJitterNanos = 0;

    FrameTimelineInfo ftInfo2;
    ftInfo2.vsyncId =
            mTokenManager->generateTokenForPredictions({toNs(18ms), toNs(19ms), toNs(20ms)});
    ftInfo2.inputEventId = sInputEventId;
    ftInfo2.vsyncResyncedJitterNanos = 0;

    // ftInfo3 was resynced
    FrameTimelineInfo ftInfo3;
    ftInfo3.vsyncId =
            mTokenManager->generateTokenForPredictions({toNs(28ms), toNs(29ms), toNs(30ms)});
    ftInfo3.inputEventId = sInputEventId;
    ftInfo3.vsyncResyncedJitterNanos = toNs(10ms);

    // ftInfo4 is skipped as the app main thread was busy;
    FrameTimelineInfo ftInfo5;
    ftInfo5.vsyncId =
            mTokenManager->generateTokenForPredictions({toNs(38ms), toNs(39ms), toNs(50ms)});
    ftInfo5.inputEventId = sInputEventId;
    ftInfo5.vsyncResyncedJitterNanos = 0;

    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(11ms), toNs(20ms)});
    int64_t sfToken2 =
            mTokenManager->generateTokenForPredictions({toNs(20ms), toNs(21ms), toNs(30ms)});
    int64_t sfToken3 =
            mTokenManager->generateTokenForPredictions({toNs(30ms), toNs(31ms), toNs(40ms)});
    int64_t sfToken4 =
            mTokenManager->generateTokenForPredictions({toNs(40ms), toNs(41ms), toNs(50ms)});

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo1, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame1->setAcquireFenceTime(toNs(10ms));
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(10ms), refreshRate, refreshRate);
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    mFrameTimeline->setSfPresent(toNs(20ms), presentFence1);
    presentFence1->signalForTest(toNs(20ms));

    auto surfaceFrame2 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo2, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame2->setAcquireFenceTime(toNs(20ms));
    mFrameTimeline->setSfWakeUp(sfToken2, toNs(20ms), refreshRate, refreshRate);
    surfaceFrame2->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame2);
    auto presentFence2 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    mFrameTimeline->setSfPresent(toNs(30ms), presentFence2);
    presentFence2->signalForTest(toNs(30ms));

    auto surfaceFrame3 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo3, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame3->setAcquireFenceTime(toNs(30ms));
    mFrameTimeline->setSfWakeUp(sfToken3, toNs(30ms), refreshRate, refreshRate);
    surfaceFrame3->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame3);
    auto presentFence3 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    mFrameTimeline->setSfPresent(toNs(40ms), presentFence3);
    presentFence3->signalForTest(toNs(40ms));

    auto surfaceFrame5 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo5, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame5->setAcquireFenceTime(toNs(50ms));
    mFrameTimeline->setSfWakeUp(sfToken4, toNs(40ms), refreshRate, refreshRate);
    surfaceFrame5->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame5);
    auto presentFence4 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    mFrameTimeline->setSfPresent(toNs(50ms), presentFence4);
    presentFence4->signalForTest(toNs(50ms));

    addEmptyDisplayFrame();

    EXPECT_EQ(*surfaceFrame1->getJankType(), JankType::NonAnimating);
    EXPECT_EQ(surfaceFrame1->getFramePresentMetadata(), FramePresentMetadata::UnknownPresent);
    EXPECT_FLOAT_EQ(*surfaceFrame1->getJankSeverityScore(), 0);

    EXPECT_EQ(*surfaceFrame2->getJankType(), JankType::BufferStuffing);
    EXPECT_EQ(surfaceFrame2->getFramePresentMetadata(), FramePresentMetadata::OnTimePresent);
    EXPECT_FLOAT_EQ(*surfaceFrame2->getJankSeverityScore(), 0);

    EXPECT_EQ(*surfaceFrame3->getJankType(),
              JankType::AppResyncedJitter | JankType::SurfaceFlingerScheduling);
    EXPECT_EQ(surfaceFrame3->getFramePresentMetadata(), FramePresentMetadata::EarlyPresent);

    const float w_s = std::log2((/*presentDelay*/ 10.f + /*interval*/ 10.f) /
                                /*interval*/ 10.f);
    const float w_f = std::sqrt(/*interval*/ static_cast<float>(toNs(10ms)) /
                                static_cast<float>((120_Hz).getPeriodNsecs()));
    EXPECT_FLOAT_EQ(*surfaceFrame3->getJankSeverityScore(), w_s * w_f);

    EXPECT_EQ(*surfaceFrame5->getJankType(), JankType::None);
    EXPECT_EQ(surfaceFrame5->getFramePresentMetadata(), FramePresentMetadata::OnTimePresent);
    EXPECT_FLOAT_EQ(*surfaceFrame5->getJankSeverityScore(), 0);
}

TEST_F(FrameTimelineTest, jankClassification_pacingJankWithOnTimeFrame_noJitter) {
    const auto refreshRate = Fps::fromPeriodNsecs(toNs(16ms));

    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(980ms), toNs(990ms), toNs(1000ms)});
    int64_t surfaceFrameToken2 =
            mTokenManager->generateTokenForPredictions({toNs(996ms), toNs(1006ms), toNs(1016ms)});

    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(992ms), toNs(1000ms), toNs(1000ms)});
    int64_t sfToken2 =
            mTokenManager->generateTokenForPredictions({toNs(1008ms), toNs(1016ms), toNs(1016ms)});

    FrameTimelineInfo ftInfo1;
    ftInfo1.vsyncId = surfaceFrameToken1;
    ftInfo1.inputEventId = sInputEventId;
    ftInfo1.animationTime = 0;

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo1, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame1->setAcquireFenceTime(toNs(990ms));
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(992ms), refreshRate, refreshRate);
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    mFrameTimeline->setSfPresent(toNs(1008ms), presentFence1);
    presentFence1->signalForTest(toNs(1008ms));

    FrameTimelineInfo ftInfo2;
    ftInfo2.vsyncId = surfaceFrameToken2;
    ftInfo2.inputEventId = sInputEventId;
    ftInfo2.animationTime = toNs(16ms);

    auto surfaceFrame2 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo2, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame2->setAcquireFenceTime(toNs(1006ms));
    mFrameTimeline->setSfWakeUp(sfToken2, toNs(1008ms), refreshRate, refreshRate);
    surfaceFrame2->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame2);
    auto presentFence2 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    mFrameTimeline->setSfPresent(toNs(1016ms), presentFence2);
    presentFence2->signalForTest(toNs(1016ms));

    addEmptyDisplayFrame();

    EXPECT_EQ(surfaceFrame1->getFramePresentMetadata(), FramePresentMetadata::UnknownPresent);
    EXPECT_EQ(surfaceFrame1->getFrameReadyMetadata(), FrameReadyMetadata::OnTimeFinish);
    EXPECT_EQ(*surfaceFrame1->getJankType(), JankType::NonAnimating);

    EXPECT_EQ(surfaceFrame2->getFramePresentMetadata(), FramePresentMetadata::EarlyPresent);
    EXPECT_EQ(surfaceFrame2->getFrameReadyMetadata(), FrameReadyMetadata::OnTimeFinish);
    EXPECT_EQ(*surfaceFrame2->getJankType(), JankType::SurfaceFlingerScheduling);

    const float w_s = std::log2(1.5f);
    const float w_f = std::sqrt(static_cast<float>(toNs(16ms)) /
                                static_cast<float>((120_Hz).getPeriodNsecs()));
    EXPECT_NEAR(*surfaceFrame2->getJankSeverityScore(), w_s * w_f, 0.001f);
}

TEST_F(FrameTimelineTest, jankClassification_pacingJankWithOnTimeFrame_withJitter) {
    const auto refreshRate = Fps::fromPeriodNsecs(toNs(16ms));

    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(980ms), toNs(990ms), toNs(1000ms)});
    int64_t surfaceFrameToken2 =
            mTokenManager->generateTokenForPredictions({toNs(996ms), toNs(1006ms), toNs(1016ms)});

    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(992ms), toNs(1000ms), toNs(1000ms)});
    int64_t sfToken2 =
            mTokenManager->generateTokenForPredictions({toNs(1008ms), toNs(1016ms), toNs(1016ms)});

    FrameTimelineInfo ftInfo1;
    ftInfo1.vsyncId = surfaceFrameToken1;
    ftInfo1.inputEventId = sInputEventId;
    ftInfo1.animationTime = 0;
    ftInfo1.vsyncResyncedJitterNanos = 0;

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo1, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame1->setAcquireFenceTime(toNs(990ms));
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(992ms), refreshRate, refreshRate);
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    mFrameTimeline->setSfPresent(toNs(1008ms), presentFence1);
    presentFence1->signalForTest(toNs(1008ms));

    FrameTimelineInfo ftInfo2;
    ftInfo2.vsyncId = surfaceFrameToken2;
    ftInfo2.inputEventId = sInputEventId;
    ftInfo2.animationTime = toNs(16ms);
    ftInfo2.vsyncResyncedJitterNanos = toNs(8ms); // vsyncJitter = 8

    auto surfaceFrame2 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo2, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame2->setAcquireFenceTime(toNs(1006ms));
    mFrameTimeline->setSfWakeUp(sfToken2, toNs(1008ms), refreshRate, refreshRate);
    surfaceFrame2->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame2);
    auto presentFence2 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    mFrameTimeline->setSfPresent(toNs(1016ms), presentFence2);
    presentFence2->signalForTest(toNs(1016ms));

    addEmptyDisplayFrame();

    EXPECT_EQ(surfaceFrame1->getFramePresentMetadata(), FramePresentMetadata::UnknownPresent);
    EXPECT_EQ(surfaceFrame1->getFrameReadyMetadata(), FrameReadyMetadata::OnTimeFinish);
    EXPECT_EQ(*surfaceFrame1->getJankType(), JankType::NonAnimating);

    EXPECT_EQ(surfaceFrame2->getFramePresentMetadata(), FramePresentMetadata::EarlyPresent);
    EXPECT_EQ(surfaceFrame2->getFrameReadyMetadata(), FrameReadyMetadata::OnTimeFinish);
    EXPECT_EQ(*surfaceFrame2->getJankType(),
              JankType::SurfaceFlingerScheduling | JankType::AppResyncedJitter);

    const float w_s = 1.0f; // log2(1 + 8/8) = 1
    const float w_f = std::sqrt(static_cast<float>(toNs(8ms)) /
                                static_cast<float>((120_Hz).getPeriodNsecs()));
    EXPECT_NEAR(*surfaceFrame2->getJankSeverityScore(), w_s * w_f, 0.001f);
}

TEST_F(FrameTimelineTest, jankClassification_displayFrameLateFinishLatePresent_GpuAndCpuMiss) {
    addFirstFrame(RR_11, /*expectedStartTime*/ toNs(20ms), /*expectedEndTime*/ toNs(22ms),
                  /*sfExpectedStartTime*/ toNs(22ms), /*sfExpectedEndTime*/ toNs(26ms),
                  /*sfExpectedPresentTime*/ toNs(40ms));
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    auto presentFence2 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    auto gpuFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(22ms), toNs(26ms), toNs(40ms)});
    int64_t sfToken2 =
            mTokenManager->generateTokenForPredictions({toNs(52ms), toNs(60ms), toNs(60ms)});

    // Case 1: cpu time = 33 - 12 = 21, vsync period = 11
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(12ms), RR_11, RR_11);
    mFrameTimeline->setSfPresent(toNs(33ms), presentFence1, gpuFence1);
    auto displayFrame = getDisplayFrame(1);
    gpuFence1->signalForTest(toNs(36ms));
    presentFence1->signalForTest(toNs(52ms));

    // Fences haven't been flushed yet, so it should be 0
    EXPECT_EQ(displayFrame->getActuals().presentTime, 0);

    addEmptyDisplayFrame(toNs(53ms));
    displayFrame = getDisplayFrame(1);

    // Fences have flushed, so the present timestamps should be updated
    EXPECT_EQ(displayFrame->getActuals().presentTime, toNs(52ms));
    EXPECT_EQ(displayFrame->getFramePresentMetadata(), FramePresentMetadata::LatePresent);
    EXPECT_EQ(displayFrame->getFrameReadyMetadata(), FrameReadyMetadata::LateFinish);
    EXPECT_EQ(displayFrame->getJankType(), JankType::SurfaceFlingerGpuDeadlineMissed);
    EXPECT_EQ(displayFrame->getJankSeverityType(), JankSeverityType::Full);

    // Case 2: No GPU fence so it will not use GPU composition.
    mFrameTimeline->setSfWakeUp(sfToken2, toNs(52ms), RR_30, RR_30);
    mFrameTimeline->setSfPresent(toNs(66ms), presentFence2);
    auto displayFrame2 = getDisplayFrame(3); // 3 because of previous empty frame
    presentFence2->signalForTest(toNs(90ms));

    // Fences for the frame haven't been flushed yet, so it should be 0
    EXPECT_EQ(displayFrame2->getActuals().presentTime, 0);

    addEmptyDisplayFrame(toNs(91ms));

    // Fences have flushed, so the present timestamps should be updated
    EXPECT_EQ(displayFrame2->getActuals().presentTime, toNs(90ms));
    EXPECT_EQ(displayFrame2->getFramePresentMetadata(), FramePresentMetadata::LatePresent);
    EXPECT_EQ(displayFrame2->getFrameReadyMetadata(), FrameReadyMetadata::LateFinish);
    EXPECT_EQ(displayFrame2->getJankType(), JankType::SurfaceFlingerCpuDeadlineMissed);
    EXPECT_EQ(displayFrame2->getJankSeverityType(), JankSeverityType::Full);
}

TEST_F(FrameTimelineTest, jankClassification_presentFenceError) {
    auto erroneousPresentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    auto erroneousPresentFence2 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    auto validPresentFence = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(22ms), toNs(26ms), toNs(40ms)});
    int64_t sfToken2 =
            mTokenManager->generateTokenForPredictions({toNs(52ms), toNs(60ms), toNs(60ms)});
    int64_t sfToken3 =
            mTokenManager->generateTokenForPredictions({toNs(72ms), toNs(80ms), toNs(80ms)});

    mFrameTimeline->setSfWakeUp(sfToken1, toNs(22ms), RR_11, RR_11);
    mFrameTimeline->setSfPresent(toNs(26ms), erroneousPresentFence1);

    mFrameTimeline->setSfWakeUp(sfToken2, toNs(52ms), RR_11, RR_11);
    mFrameTimeline->setSfPresent(toNs(60ms), erroneousPresentFence2);

    mFrameTimeline->setSfWakeUp(sfToken3, toNs(72ms), RR_11, RR_11);
    mFrameTimeline->setSfPresent(toNs(80ms), validPresentFence);

    erroneousPresentFence2->signalForTest(toNs(2ms));
    validPresentFence->signalForTest(toNs(80ms));

    addEmptyDisplayFrame();

    {
        auto displayFrame = getDisplayFrame(0);
        EXPECT_EQ(displayFrame->getActuals().presentTime, toNs(26ms));
        EXPECT_EQ(displayFrame->getFramePresentMetadata(), FramePresentMetadata::UnknownPresent);
        EXPECT_EQ(displayFrame->getFrameReadyMetadata(), FrameReadyMetadata::UnknownFinish);
        EXPECT_EQ(displayFrame->getJankType(), JankType::Unknown | JankType::DisplayHAL);
        EXPECT_EQ(displayFrame->getJankSeverityType(), JankSeverityType::Unknown);
    }
    {
        auto displayFrame = getDisplayFrame(1);
        EXPECT_EQ(displayFrame->getActuals().presentTime, toNs(60ms));
        EXPECT_EQ(displayFrame->getFramePresentMetadata(), FramePresentMetadata::UnknownPresent);
        EXPECT_EQ(displayFrame->getFrameReadyMetadata(), FrameReadyMetadata::UnknownFinish);
        EXPECT_EQ(displayFrame->getJankType(), JankType::Unknown | JankType::DisplayHAL);
        EXPECT_EQ(displayFrame->getJankSeverityType(), JankSeverityType::Unknown);
    }
    {
        auto displayFrame = getDisplayFrame(2);
        EXPECT_EQ(displayFrame->getActuals().presentTime, toNs(80ms));
        EXPECT_EQ(displayFrame->getFramePresentMetadata(), FramePresentMetadata::OnTimePresent);
        EXPECT_EQ(displayFrame->getFrameReadyMetadata(), FrameReadyMetadata::OnTimeFinish);
        EXPECT_EQ(displayFrame->getJankType(), JankType::None);
        EXPECT_EQ(displayFrame->getJankSeverityType(), JankSeverityType::None);
    }
}

TEST_F(FrameTimelineTest, computeFps_noLayerIds_returnsZero) {
    EXPECT_EQ(mFrameTimeline->computeFps({}), 0.0f);
}

TEST_F(FrameTimelineTest, computeFps_singleDisplayFrame_returnsZero) {
    const auto oneHundredMs = std::chrono::nanoseconds(100ms).count();

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(FrameTimelineInfo(), gui::Pid(sPidOne),
                                                       sUidOne, sLayerIdOne, sLayerNameOne,
                                                       sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    presentFence1->signalForTest(oneHundredMs);
    mFrameTimeline->setSfPresent(oneHundredMs, presentFence1);

    EXPECT_EQ(mFrameTimeline->computeFps({sLayerIdOne}), 0.0f);
}

TEST_F(FrameTimelineTest, computeFps_twoDisplayFrames_oneLayer) {
    const auto oneHundredMs = std::chrono::nanoseconds(100ms).count();
    const auto twoHundredMs = std::chrono::nanoseconds(200ms).count();
    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(FrameTimelineInfo(), gui::Pid(sPidOne),
                                                       sUidOne, sLayerIdOne, sLayerNameOne,
                                                       sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    presentFence1->signalForTest(oneHundredMs);
    mFrameTimeline->setSfPresent(oneHundredMs, presentFence1);

    auto surfaceFrame2 =
            mFrameTimeline->createSurfaceFrameForToken(FrameTimelineInfo(), gui::Pid(sPidOne),
                                                       sUidOne, sLayerIdOne, sLayerNameOne,
                                                       sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    auto presentFence2 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    surfaceFrame2->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame2);
    presentFence2->signalForTest(twoHundredMs);
    mFrameTimeline->setSfPresent(twoHundredMs, presentFence2);

    EXPECT_EQ(mFrameTimeline->computeFps({sLayerIdOne}), 10.0);
}

TEST_F(FrameTimelineTest, computeFps_twoDisplayFrames_twoLayers) {
    const auto oneHundredMs = std::chrono::nanoseconds(100ms).count();
    const auto twoHundredMs = std::chrono::nanoseconds(200ms).count();
    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(FrameTimelineInfo(), gui::Pid(sPidOne),
                                                       sUidOne, sLayerIdOne, sLayerNameOne,
                                                       sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    presentFence1->signalForTest(oneHundredMs);
    mFrameTimeline->setSfPresent(oneHundredMs, presentFence1);

    auto surfaceFrame2 =
            mFrameTimeline->createSurfaceFrameForToken(FrameTimelineInfo(), gui::Pid(sPidOne),
                                                       sUidOne, sLayerIdTwo, sLayerNameTwo,
                                                       sLayerNameTwo,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    auto presentFence2 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    surfaceFrame2->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame2);
    presentFence2->signalForTest(twoHundredMs);
    mFrameTimeline->setSfPresent(twoHundredMs, presentFence2);

    EXPECT_EQ(mFrameTimeline->computeFps({sLayerIdOne, sLayerIdTwo}), 10.0f);
}

TEST_F(FrameTimelineTest, computeFps_filtersOutLayers) {
    const auto oneHundredMs = std::chrono::nanoseconds(100ms).count();
    const auto twoHundredMs = std::chrono::nanoseconds(200ms).count();
    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(FrameTimelineInfo(), gui::Pid(sPidOne),
                                                       sUidOne, sLayerIdOne, sLayerNameOne,
                                                       sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    presentFence1->signalForTest(oneHundredMs);
    mFrameTimeline->setSfPresent(oneHundredMs, presentFence1);

    auto surfaceFrame2 =
            mFrameTimeline->createSurfaceFrameForToken(FrameTimelineInfo(), gui::Pid(sPidOne),
                                                       sUidOne, sLayerIdTwo, sLayerNameTwo,
                                                       sLayerNameTwo,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    auto presentFence2 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    surfaceFrame2->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame2);
    presentFence2->signalForTest(twoHundredMs);
    mFrameTimeline->setSfPresent(twoHundredMs, presentFence2);

    EXPECT_EQ(mFrameTimeline->computeFps({sLayerIdOne}), 0.0f);
}

TEST_F(FrameTimelineTest, computeFps_averagesOverMultipleFrames) {
    const auto oneHundredMs = std::chrono::nanoseconds(100ms).count();
    const auto twoHundredMs = std::chrono::nanoseconds(200ms).count();
    const auto threeHundredMs = std::chrono::nanoseconds(300ms).count();
    const auto fiveHundredMs = std::chrono::nanoseconds(500ms).count();
    const auto sixHundredMs = std::chrono::nanoseconds(600ms).count();
    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(FrameTimelineInfo(), gui::Pid(sPidOne),
                                                       sUidOne, sLayerIdOne, sLayerNameOne,
                                                       sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    presentFence1->signalForTest(oneHundredMs);
    mFrameTimeline->setSfPresent(oneHundredMs, presentFence1);

    auto surfaceFrame2 =
            mFrameTimeline->createSurfaceFrameForToken(FrameTimelineInfo(), gui::Pid(sPidOne),
                                                       sUidOne, sLayerIdOne, sLayerNameOne,
                                                       sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    auto presentFence2 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    surfaceFrame2->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame2);
    presentFence2->signalForTest(twoHundredMs);
    mFrameTimeline->setSfPresent(twoHundredMs, presentFence2);

    auto surfaceFrame3 =
            mFrameTimeline->createSurfaceFrameForToken(FrameTimelineInfo(), gui::Pid(sPidOne),
                                                       sUidOne, sLayerIdTwo, sLayerNameTwo,
                                                       sLayerNameTwo,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    auto presentFence3 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    surfaceFrame3->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame3);
    presentFence3->signalForTest(threeHundredMs);
    mFrameTimeline->setSfPresent(threeHundredMs, presentFence3);

    auto surfaceFrame4 =
            mFrameTimeline->createSurfaceFrameForToken(FrameTimelineInfo(), gui::Pid(sPidOne),
                                                       sUidOne, sLayerIdOne, sLayerNameOne,
                                                       sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    auto presentFence4 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    surfaceFrame4->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame4);
    presentFence4->signalForTest(fiveHundredMs);
    mFrameTimeline->setSfPresent(fiveHundredMs, presentFence4);

    auto surfaceFrame5 =
            mFrameTimeline->createSurfaceFrameForToken(FrameTimelineInfo(), gui::Pid(sPidOne),
                                                       sUidOne, sLayerIdOne, sLayerNameOne,
                                                       sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    auto presentFence5 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    // Dropped frames will be excluded from fps computation
    surfaceFrame5->setPresentState(SurfaceFrame::PresentState::Dropped);
    mFrameTimeline->addSurfaceFrame(surfaceFrame5);
    presentFence5->signalForTest(sixHundredMs);
    mFrameTimeline->setSfPresent(sixHundredMs, presentFence5);

    EXPECT_EQ(mFrameTimeline->computeFps({sLayerIdOne}), 5.0f);
}

TEST_F(FrameTimelineTest, getMinTime) {
    // Use SurfaceFrame::getBaseTime to test the getMinTime.
    FrameTimelineInfo ftInfo;

    // Valid prediction state test.
    ftInfo.vsyncId = 0L;
    mTokenManager->generateTokenForPredictions({toNs(10ms)});
    auto surfaceFrame =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    ASSERT_EQ(surfaceFrame->getBaseTime(), toNs(10ms));

    // Test prediction state which is not valid.
    ftInfo.vsyncId = FrameTimelineInfo::INVALID_VSYNC_ID;
    surfaceFrame =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    // Start time test.
    surfaceFrame->setActualStartTime(toNs(200ms));
    ASSERT_EQ(surfaceFrame->getBaseTime(), toNs(200ms));

    // End time test.
    surfaceFrame->setAcquireFenceTime(toNs(100ms));
    ASSERT_EQ(surfaceFrame->getBaseTime(), toNs(100ms));

    // Present time test.
    auto presentFence = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    surfaceFrame->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame);
    presentFence->signalForTest(std::chrono::nanoseconds(50ms).count());
    mFrameTimeline->setSfPresent(toNs(50ms), presentFence);
    ASSERT_EQ(surfaceFrame->getBaseTime(), toNs(50ms));
}

TEST_F(FrameTimelineTest, surfaceFrameRenderRateUsingDisplayRate) {
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t token1 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(30ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = token1;
    ftInfo.inputEventId = sInputEventId;
    auto surfaceFrame =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);

    mFrameTimeline->setSfWakeUp(token1, toNs(20ms), RR_30, RR_11);
    surfaceFrame->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame);
    presentFence1->signalForTest(std::chrono::nanoseconds(50ms).count());
    mFrameTimeline->setSfPresent(toNs(50ms), presentFence1);

    EXPECT_EQ(surfaceFrame->getRenderRate().getPeriodNsecs(), toNs(11ms));
}

TEST_F(FrameTimelineTest, surfaceFrameRenderRateUsingAppFrameRate) {
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t token1 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(30ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = token1;
    ftInfo.inputEventId = sInputEventId;
    auto surfaceFrame =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame->setRenderRate(RR_30);
    mFrameTimeline->setSfWakeUp(token1, toNs(20ms), RR_11, RR_11);
    surfaceFrame->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame);
    presentFence1->signalForTest(std::chrono::nanoseconds(50ms).count());
    mFrameTimeline->setSfPresent(toNs(50ms), presentFence1);

    EXPECT_EQ(surfaceFrame->getRenderRate().getPeriodNsecs(), toNs(30ms));
}

TEST_F(FrameTimelineTest, presviousSurfaceFrame) {
    int64_t token1 = mTokenManager->generateTokenForPredictions({toNs(1ms), toNs(1ms), toNs(1ms)});
    FrameTimelineInfo ftInfo1;
    ftInfo1.vsyncId = token1;
    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo1, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);

    int64_t token2 = mTokenManager->generateTokenForPredictions({toNs(2ms), toNs(2ms), toNs(2ms)});
    FrameTimelineInfo ftInfo2;
    ftInfo2.vsyncId = token2;
    auto surfaceFrame2 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo2, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);

    int64_t token3 = mTokenManager->generateTokenForPredictions({toNs(3ms), toNs(3ms), toNs(3ms)});
    FrameTimelineInfo ftInfo3;
    ftInfo3.vsyncId = token3;
    auto surfaceFrame3 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo3, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdTwo, sLayerNameTwo, sLayerNameTwo,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);

    int64_t token4 = mTokenManager->generateTokenForPredictions({toNs(4ms), toNs(4ms), toNs(4ms)});
    FrameTimelineInfo ftInfo4;
    ftInfo4.vsyncId = token4;
    auto surfaceFrame4 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo4, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdTwo, sLayerNameTwo, sLayerNameTwo,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);

    mFrameTimeline->setSfWakeUp(token1, toNs(20ms), RR_30, RR_11);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    mFrameTimeline->addSurfaceFrame(surfaceFrame2);
    mFrameTimeline->addSurfaceFrame(surfaceFrame3);
    mFrameTimeline->addSurfaceFrame(surfaceFrame4);

    auto prevSurfaceFrame1 = previousSurfaceFrame(surfaceFrame1);
    auto prevSurfaceFrame2 = previousSurfaceFrame(surfaceFrame2);
    auto prevSurfaceFrame3 = previousSurfaceFrame(surfaceFrame3);
    auto prevSurfaceFrame4 = previousSurfaceFrame(surfaceFrame4);

    ASSERT_EQ(prevSurfaceFrame1, nullptr);
    ASSERT_NE(prevSurfaceFrame2, nullptr);
    ASSERT_EQ(prevSurfaceFrame3, nullptr);
    ASSERT_NE(prevSurfaceFrame4, nullptr);

    ASSERT_EQ(prevSurfaceFrame2->getToken(), token1);
    ASSERT_EQ(prevSurfaceFrame4->getToken(), token3);
}

TEST_F(FrameTimelineTest, negativeContentPriorityIsNonAnimating) {
    Fps refreshRate = RR_11;
    addFirstFrame(refreshRate, /*expectedStartTime*/ toNs(10ms), /*expectedEndTime*/ toNs(20ms),
                  /*sfExpectedStartTime*/ toNs(52ms), /*sfExpectedEndTime*/ toNs(60ms),
                  /*sfExpectedPresentTime*/ toNs(60ms));

    EXPECT_CALL(*mTimeStats,
                incrementJankyFrames(TimeStats::JankyFramesInfo{refreshRate, std::nullopt, sUidOne,
                                                                sLayerNameOne, sGameMode,
                                                                JankType::NonAnimating, -toNs(4ms),
                                                                0, toNs(25ms)}));
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(60ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(82ms), toNs(90ms), toNs(90ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken1;
    ftInfo.inputEventId = sInputEventId;

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       /*systemContentPriority*/ -5,
                                                       LatchedFenceState::Unset, gui::Pid::INVALID);
    surfaceFrame1->setAcquireFenceTime(toNs(45ms));
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(52ms), refreshRate, refreshRate);

    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    presentFence1->signalForTest(toNs(90ms));
    mFrameTimeline->setSfPresent(toNs(86ms), presentFence1);

    EXPECT_EQ(surfaceFrame1->getJankType(), JankType::NonAnimating);

    auto jankData = getLayerOneJankData();
    EXPECT_EQ(jankData.size(), 2u);
    EXPECT_EQ(jankData[0].jankType, JankType::None);
    EXPECT_EQ(jankData[0].presentDelayNs, 0);
    EXPECT_EQ(jankData[1].jankType, JankType::NonAnimating);
    EXPECT_EQ(jankData[1].presentDelayNs, toNs(30ms));
}

TEST_F(FrameTimelineTest, presentFenceSignaled_reportsNoJankOnLongDequeueBuffer) {
    Fps refreshRate = RR_11;
    addFirstFrame(refreshRate, /*expectedStartTime*/ toNs(10ms), /*expectedEndTime*/ toNs(20ms),
                  /*sfExpectedStartTime*/ toNs(52ms), /*sfExpectedEndTime*/ toNs(60ms),
                  /*sfExpectedPresentTime*/ toNs(60ms));

    EXPECT_CALL(*mTimeStats,
                incrementJankyFrames(TimeStats::JankyFramesInfo{refreshRate, std::nullopt, sUidOne,
                                                                sLayerNameOne, sGameMode,
                                                                JankType::DisplayHAL, -toNs(4ms), 0,
                                                                toNs(25ms)}));
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(60ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(82ms), toNs(90ms), toNs(90ms)});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceFrameToken1;
    ftInfo.inputEventId = sInputEventId;
    ftInfo.dequeueBufferDurationNanos = toNs(30ms);

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame1->setAcquireFenceTime(toNs(45ms));
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(52ms), refreshRate, refreshRate);

    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    presentFence1->signalForTest(toNs(90ms));
    mFrameTimeline->setSfPresent(toNs(86ms), presentFence1);

    EXPECT_EQ(surfaceFrame1->getJankType(), JankType::DisplayHAL);

    auto jankData = getLayerOneJankData();
    EXPECT_EQ(jankData.size(), 2u);
    EXPECT_EQ(jankData[0].jankType, JankType::None);
    EXPECT_EQ(jankData[0].presentDelayNs, 0);
    EXPECT_EQ(jankData[1].jankType, JankType::DisplayHAL);
    EXPECT_EQ(jankData[1].presentDelayNs, toNs(30ms));
}

TEST_F(FrameTimelineTest, latchUnsignaledMetrics) {
    Fps refreshRate = Fps::fromPeriodNsecs(toNs(11ms));
    FenceToFenceTimeMap fenceFactory;

    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(30ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(22ms), toNs(26ms), toNs(30ms)});

    FrameTimelineInfo ftInfo1;
    ftInfo1.vsyncId = surfaceFrameToken1;

    // SurfaceFrame 1: Latched unsignaled, no jank
    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo1, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority,
                                                       LatchedFenceState::LatchedUnsignaled,
                                                       gui::Pid::INVALID);
    surfaceFrame1->setAcquireFenceTime(toNs(25ms));
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);

    // SurfaceFrame 2: Fence was unsignaled at latch, but ready for previous frame
    int64_t surfaceFrameToken2 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(30ms)});
    FrameTimelineInfo ftInfo2;
    ftInfo2.vsyncId = surfaceFrameToken2;
    auto surfaceFrame2 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo2, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdTwo, sLayerNameTwo, sLayerNameTwo,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority,
                                                       LatchedFenceState::DelayLatchFenceUnsignaled,
                                                       gui::Pid::INVALID);
    // Fence signaled at 15, which is more than one render period (11) before present (30)
    surfaceFrame2->setAcquireFenceTime(toNs(15ms));
    surfaceFrame2->setPresentState(SurfaceFrame::PresentState::Presented);

    // SurfaceFrame 4: Delayed, and eventually latched unsignaled, no jank
    int64_t surfaceFrameToken4 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(30ms)});
    FrameTimelineInfo ftInfo4;
    ftInfo4.vsyncId = surfaceFrameToken4;
    auto surfaceFrame4 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo4, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdTwo, sLayerNameTwo, sLayerNameTwo,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority,
                                                       LatchedFenceState::
                                                               DelayLatchFenceLatchedUnsignaled,
                                                       gui::Pid::INVALID);
    surfaceFrame4->setAcquireFenceTime(toNs(25ms));
    surfaceFrame4->setPresentState(SurfaceFrame::PresentState::Presented);

    mFrameTimeline->setSfWakeUp(sfToken1, toNs(22ms), refreshRate, refreshRate);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    mFrameTimeline->addSurfaceFrame(surfaceFrame2);
    mFrameTimeline->addSurfaceFrame(surfaceFrame4);

    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    presentFence1->signalForTest(toNs(30ms));
    mFrameTimeline->setSfPresent(toNs(26ms), presentFence1);

    auto displayFrame = getDisplayFrame(0);
    EXPECT_EQ(displayFrame->getLatchedUnsignaledCount(), 2u);
    // surfaceFrame1: LatchedUnsignaled (Yes)
    // surfaceFrame2: 30 - 15 = 15 >= 11 (Yes)
    // surfaceFrame4: DelayLatchFenceLatchedUnsignaled (Yes)
    EXPECT_EQ(displayFrame->getAddressableUnsignaledLatchCount(), 3u);

    // Case 2: Latched unsignaled, but janky
    int64_t surfaceFrameToken3 =
            mTokenManager->generateTokenForPredictions({toNs(40ms), toNs(50ms), toNs(60ms)});
    int64_t sfToken2 =
            mTokenManager->generateTokenForPredictions({toNs(52ms), toNs(56ms), toNs(60ms)});
    FrameTimelineInfo ftInfo3;
    ftInfo3.vsyncId = surfaceFrameToken3;
    auto surfaceFrame3 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo3, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority,
                                                       LatchedFenceState::LatchedUnsignaled,
                                                       gui::Pid::INVALID);
    surfaceFrame3->setAcquireFenceTime(toNs(55ms));
    surfaceFrame3->setPresentState(SurfaceFrame::PresentState::Presented);

    mFrameTimeline->setSfWakeUp(sfToken2, toNs(52ms), refreshRate, refreshRate);
    mFrameTimeline->addSurfaceFrame(surfaceFrame3);

    auto presentFence2 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    // Signal late to cause jank (75 > 60 + threshold)
    presentFence2->signalForTest(toNs(75ms));
    mFrameTimeline->setSfPresent(toNs(56ms), presentFence2);

    displayFrame = getDisplayFrame(1);
    EXPECT_GT(displayFrame->getJankType(), JankType::None);
    EXPECT_EQ(displayFrame->getLatchedUnsignaledCount(), 0u);
    // surfaceFrame3: LatchedUnsignaled (Yes)
    EXPECT_EQ(displayFrame->getAddressableUnsignaledLatchCount(), 0u);
}

TEST_F(FrameTimelineTest, jankScoreIsCorrectAfterInvalidPresentTime) {
    auto presentFence1 = std::make_shared<FenceTime>(sp<Fence>::make(dup(0)));
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(30ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(22ms), toNs(26ms), toNs(30ms)});

    mFrameTimeline->setSfWakeUp(sfToken1, toNs(22ms), 120_Hz, 120_Hz);
    FrameTimelineInfo ftInfo1;
    ftInfo1.vsyncId = surfaceFrameToken1;
    ftInfo1.inputEventId = 0;
    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo1, gui::Pid(10), 0, 1, "layer1",
                                                       "layer1", true, GameMode::Unsupported, 0,
                                                       LatchedFenceState::Unset, gui::Pid::INVALID);
    surfaceFrame1->setActualQueueTime(toNs(15ms));
    surfaceFrame1->setAcquireFenceTime(toNs(20ms));
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);

    // Signal with -1 (invalid)
    presentFence1->signalForTest(-1);
    mFrameTimeline->setSfPresent(toNs(26ms), presentFence1);

    // Frame 2: Late present
    auto presentFence2 = std::make_shared<FenceTime>(sp<Fence>::make(dup(0)));
    int64_t surfaceFrameToken2 =
            mTokenManager->generateTokenForPredictions({toNs(40ms), toNs(50ms), toNs(60ms)});
    int64_t sfToken2 =
            mTokenManager->generateTokenForPredictions({toNs(52ms), toNs(56ms), toNs(60ms)});

    mFrameTimeline->setSfWakeUp(sfToken2, toNs(52ms), 120_Hz, 120_Hz);
    FrameTimelineInfo ftInfo2;
    ftInfo2.vsyncId = surfaceFrameToken2;
    ftInfo2.inputEventId = 0;
    auto surfaceFrame2 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo2, gui::Pid(10), 0, 1, "layer1",
                                                       "layer1", true, GameMode::Unsupported, 0,
                                                       LatchedFenceState::Unset, gui::Pid::INVALID);
    surfaceFrame2->setActualQueueTime(toNs(45ms));
    surfaceFrame2->setAcquireFenceTime(toNs(50ms));
    surfaceFrame2->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame2);

    // Signal with 75 (late by 15ms)
    presentFence2->signalForTest(toNs(75ms));
    mFrameTimeline->setSfPresent(toNs(56ms), presentFence2);

    addEmptyDisplayFrame();

    auto displayFrame1 = getDisplayFrame(1);
    EXPECT_LT(displayFrame1->getJankScore(), 2.0f);
}

TEST_F(FrameTimelineTest, animationTimeNegative_usesLegacyLogic) {
    Fps refreshRate = RR_11;

    EXPECT_CALL(*mTimeStats, incrementJankyFrames(_)).Times(AtLeast(0));

    addFirstFrame(refreshRate, toNs(10ms), toNs(20ms), toNs(22ms), toNs(26ms), toNs(30ms));

    auto presentFence = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceToken =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(30ms)});
    int64_t sfToken =
            mTokenManager->generateTokenForPredictions({toNs(22ms), toNs(26ms), toNs(30ms)});

    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceToken;
    ftInfo.inputEventId = sInputEventId;
    ftInfo.animationTime = SurfaceFrame::kUnspecifiedAnimationTime;

    auto surfaceFrame =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);

    mFrameTimeline->setSfWakeUp(sfToken, toNs(22ms), refreshRate, refreshRate);
    surfaceFrame->setAcquireFenceTime(toNs(20ms));
    surfaceFrame->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame);

    presentFence->signalForTest(toNs(30ms));
    mFrameTimeline->setSfPresent(toNs(26ms), presentFence);

    addEmptyDisplayFrame();

    ASSERT_TRUE(surfaceFrame->getJankType().has_value());
    EXPECT_EQ(*surfaceFrame->getJankType(), JankType::None);
}

TEST_F(FrameTimelineTest, animationTimeZero_classifiedAsNonAnimating) {
    Fps refreshRate = RR_11;

    EXPECT_CALL(*mTimeStats, incrementJankyFrames(_)).Times(AtLeast(0));

    auto presentFence = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceToken =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(30ms)});
    int64_t sfToken =
            mTokenManager->generateTokenForPredictions({toNs(22ms), toNs(26ms), toNs(30ms)});

    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceToken;
    ftInfo.inputEventId = sInputEventId;
    ftInfo.animationTime = SurfaceFrame::kFirstFrameAnimationTime;

    auto surfaceFrame =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);

    mFrameTimeline->setSfWakeUp(sfToken, toNs(22ms), refreshRate, refreshRate);
    surfaceFrame->setAcquireFenceTime(toNs(20ms));
    surfaceFrame->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame);

    presentFence->signalForTest(toNs(30ms));
    mFrameTimeline->setSfPresent(toNs(26ms), presentFence);

    addEmptyDisplayFrame();

    ASSERT_TRUE(surfaceFrame->getJankType().has_value());
    auto jankData = getLayerOneJankData();
    ASSERT_EQ(jankData.size(), 1u);

    EXPECT_EQ(*surfaceFrame->getJankType(), JankType::NonAnimating);
    EXPECT_EQ(jankData[0].actualPresentDeltaNs, refreshRate.getPeriodNsecs());
}

TEST_F(FrameTimelineTest, animationTimePositive_updatesExpectedPresentDeltaAndScore) {
    Fps refreshRate = RR_11;

    EXPECT_CALL(*mTimeStats, incrementJankyFrames(_)).Times(AtLeast(0));

    // Frame 1
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceToken1 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(30ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(22ms), toNs(26ms), toNs(30ms)});

    FrameTimelineInfo ftInfo1;
    ftInfo1.vsyncId = surfaceToken1;
    ftInfo1.animationTime = toNs(30ms);

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo1, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);

    mFrameTimeline->setSfWakeUp(sfToken1, toNs(22ms), refreshRate, refreshRate);
    surfaceFrame1->setAcquireFenceTime(toNs(20ms));
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    presentFence1->signalForTest(toNs(30ms));
    mFrameTimeline->setSfPresent(toNs(26ms), presentFence1);

    // Frame 2
    auto presentFence2 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceToken2 =
            mTokenManager->generateTokenForPredictions({toNs(40ms), toNs(50ms), toNs(60ms)});
    int64_t sfToken2 =
            mTokenManager->generateTokenForPredictions({toNs(52ms), toNs(56ms), toNs(60ms)});

    FrameTimelineInfo ftInfo2;
    ftInfo2.vsyncId = surfaceToken2;
    ftInfo2.animationTime = toNs(65ms);

    auto surfaceFrame2 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo2, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);

    mFrameTimeline->setSfWakeUp(sfToken2, toNs(52ms), refreshRate, refreshRate);
    surfaceFrame2->setAcquireFenceTime(toNs(50ms));
    surfaceFrame2->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame2);

    presentFence2->signalForTest(toNs(80ms));
    mFrameTimeline->setSfPresent(toNs(56ms), presentFence2);

    addEmptyDisplayFrame();

    ASSERT_TRUE(surfaceFrame2->getJankSeverityScore().has_value());
    EXPECT_NEAR(*surfaceFrame2->getJankSeverityScore(), 1.054561f, 0.1f);
}

TEST_F(FrameTimelineTest, animationCounterZeroMatch_notClassifiedAsFirstFrame) {
    Fps refreshRate = RR_11;

    EXPECT_CALL(*mTimeStats, incrementJankyFrames(_)).Times(AtLeast(0));

    // Frame 1: animationCounter = 0
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceToken1 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(30ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(22ms), toNs(26ms), toNs(30ms)});

    FrameTimelineInfo ftInfo1;
    ftInfo1.vsyncId = surfaceToken1;
    ftInfo1.animationCounter = 0;

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo1, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);

    mFrameTimeline->setSfWakeUp(sfToken1, toNs(22ms), refreshRate, refreshRate);
    surfaceFrame1->setAcquireFenceTime(toNs(20ms));
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    presentFence1->signalForTest(toNs(30ms));
    mFrameTimeline->setSfPresent(toNs(26ms), presentFence1);

    // Frame 2: animationCounter = 0 (still 0, matches previous, should NOT be first frame)
    auto presentFence2 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceToken2 =
            mTokenManager->generateTokenForPredictions({toNs(40ms), toNs(50ms), toNs(60ms)});
    int64_t sfToken2 =
            mTokenManager->generateTokenForPredictions({toNs(52ms), toNs(56ms), toNs(60ms)});

    FrameTimelineInfo ftInfo2;
    ftInfo2.vsyncId = surfaceToken2;
    ftInfo2.animationCounter = 0;

    auto surfaceFrame2 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo2, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);

    mFrameTimeline->setSfWakeUp(sfToken2, toNs(52ms), refreshRate, refreshRate);
    surfaceFrame2->setAcquireFenceTime(toNs(50ms));
    surfaceFrame2->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame2);

    // Delay the present by 20ns (expected 60, actual 80)
    presentFence2->signalForTest(toNs(80ms));
    mFrameTimeline->setSfPresent(toNs(56ms), presentFence2);

    addEmptyDisplayFrame();

    auto jankData = getLayerOneJankData();
    // We expect 2 frames of jank data
    ASSERT_EQ(jankData.size(), 2u);

    // Frame 2 should have actualPresentDeltaNs == expectedPresentDeltaNs + presentDelay (30 + 20 =
    // 50) because it is NOT considered first frame of animation.
    EXPECT_EQ(jankData[1].actualPresentDeltaNs, toNs(50ms));
}

TEST_F(FrameTimelineTest, animationCounterMismatch_classifiedAsFirstFrame) {
    Fps refreshRate = RR_11;

    EXPECT_CALL(*mTimeStats, incrementJankyFrames(_)).Times(AtLeast(0));

    // Frame 1: animationCounter = 1
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceToken1 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(30ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(22ms), toNs(26ms), toNs(30ms)});

    FrameTimelineInfo ftInfo1;
    ftInfo1.vsyncId = surfaceToken1;
    ftInfo1.animationCounter = 1;

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo1, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);

    mFrameTimeline->setSfWakeUp(sfToken1, toNs(22ms), refreshRate, refreshRate);
    surfaceFrame1->setAcquireFenceTime(toNs(20ms));
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    presentFence1->signalForTest(toNs(30ms));
    mFrameTimeline->setSfPresent(toNs(26ms), presentFence1);

    // Frame 2: animationCounter = 2 (mismatch!)
    auto presentFence2 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceToken2 =
            mTokenManager->generateTokenForPredictions({toNs(40ms), toNs(50ms), toNs(60ms)});
    int64_t sfToken2 =
            mTokenManager->generateTokenForPredictions({toNs(52ms), toNs(56ms), toNs(60ms)});

    FrameTimelineInfo ftInfo2;
    ftInfo2.vsyncId = surfaceToken2;
    ftInfo2.animationCounter = 2;

    auto surfaceFrame2 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo2, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);

    mFrameTimeline->setSfWakeUp(sfToken2, toNs(52ms), refreshRate, refreshRate);
    surfaceFrame2->setAcquireFenceTime(toNs(50ms));
    surfaceFrame2->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame2);

    // Delay the present by 20ns (expected 60, actual 80)
    presentFence2->signalForTest(toNs(80ms));
    mFrameTimeline->setSfPresent(toNs(56ms), presentFence2);

    addEmptyDisplayFrame();

    auto jankData = getLayerOneJankData();
    ASSERT_EQ(jankData.size(), 2u);

    // Frame 2 should have actualPresentDeltaNs == expectedPresentDeltaNs
    // (refreshRate.getPeriodNsecs()) because it is considered first frame of animation.
    EXPECT_EQ(jankData[1].actualPresentDeltaNs, refreshRate.getPeriodNsecs());
}

TEST_F(FrameTimelineTest, animationCounterMatch_notClassifiedAsFirstFrame) {
    Fps refreshRate = RR_11;

    EXPECT_CALL(*mTimeStats, incrementJankyFrames(_)).Times(AtLeast(0));

    // Frame 1: animationCounter = 1
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceToken1 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(30ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(22ms), toNs(26ms), toNs(30ms)});

    FrameTimelineInfo ftInfo1;
    ftInfo1.vsyncId = surfaceToken1;
    ftInfo1.animationCounter = 1;

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo1, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);

    mFrameTimeline->setSfWakeUp(sfToken1, toNs(22ms), refreshRate, refreshRate);
    surfaceFrame1->setAcquireFenceTime(toNs(20ms));
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    presentFence1->signalForTest(toNs(30ms));
    mFrameTimeline->setSfPresent(toNs(26ms), presentFence1);

    // Frame 2: animationCounter = 1 (match!)
    auto presentFence2 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceToken2 =
            mTokenManager->generateTokenForPredictions({toNs(40ms), toNs(50ms), toNs(60ms)});
    int64_t sfToken2 =
            mTokenManager->generateTokenForPredictions({toNs(52ms), toNs(56ms), toNs(60ms)});

    FrameTimelineInfo ftInfo2;
    ftInfo2.vsyncId = surfaceToken2;
    ftInfo2.animationCounter = 1;

    auto surfaceFrame2 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo2, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);

    mFrameTimeline->setSfWakeUp(sfToken2, toNs(52ms), refreshRate, refreshRate);
    surfaceFrame2->setAcquireFenceTime(toNs(50ms));
    surfaceFrame2->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame2);

    // Delay the present by 20ns (expected 60, actual 80)
    presentFence2->signalForTest(toNs(80ms));
    mFrameTimeline->setSfPresent(toNs(56ms), presentFence2);

    addEmptyDisplayFrame();

    auto jankData = getLayerOneJankData();
    ASSERT_EQ(jankData.size(), 2u);

    // Frame 2 should have actualPresentDeltaNs == expectedPresentDeltaNs + presentDelay (30 + 20 =
    // 50) because it is NOT considered first frame of animation.
    EXPECT_EQ(jankData[1].actualPresentDeltaNs, toNs(50ms));
}

TEST_F(FrameTimelineTest, animationTimeDeltaLarge_classifiedAsNonAnimating) {
    Fps refreshRate = RR_11;

    EXPECT_CALL(*mTimeStats, incrementJankyFrames(_)).Times(AtLeast(0));

    // Time T0 = 100ms
    nsecs_t t0 = toNs(100ms);
    // Time T1 = 130ms (30ms delta)
    nsecs_t t1 = t0 + toNs(30ms);
    // Time T2 = 160ms (60ms delta from T0, 30ms from T1)
    nsecs_t t2 = t0 + toNs(60ms);

    // --- Display Frame 1 (T0) ---
    // Layer 1 Frame 1
    int64_t token11 =
            mTokenManager->generateTokenForPredictions({t0 + toNs(10ms), t0 + toNs(20ms),
                                                        t0 + toNs(30ms)});
    FrameTimelineInfo ftInfo11;
    ftInfo11.vsyncId = token11;
    ftInfo11.animationTime = t0 + toNs(30ms);
    auto surfaceFrame11 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo11, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame11->setAcquireFenceTime(t0 + toNs(20ms));
    surfaceFrame11->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame11);

    // Layer 2 Frame 1
    int64_t token21 =
            mTokenManager->generateTokenForPredictions({t0 + toNs(10ms), t0 + toNs(20ms),
                                                        t0 + toNs(30ms)});
    FrameTimelineInfo ftInfo21;
    ftInfo21.vsyncId = token21;
    ftInfo21.animationTime = t0 + toNs(30ms);
    auto surfaceFrame21 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo21, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdTwo, sLayerNameTwo, sLayerNameTwo,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame21->setAcquireFenceTime(t0 + toNs(20ms));
    surfaceFrame21->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame21);

    // SF Frame 1
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({t0 + toNs(22ms), t0 + toNs(26ms),
                                                        t0 + toNs(30ms)});
    mFrameTimeline->setSfWakeUp(sfToken1, t0 + toNs(22ms), refreshRate, refreshRate);
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    presentFence1->signalForTest(t0 + toNs(30ms));
    mFrameTimeline->setSfPresent(t0 + toNs(26ms), presentFence1);

    // --- Display Frame 2 (T1) ---
    // Layer 2 Frame 2 (keep display rate high, delta = 30ms)
    int64_t token22 =
            mTokenManager->generateTokenForPredictions({t1 + toNs(10ms), t1 + toNs(20ms),
                                                        t1 + toNs(30ms)});
    FrameTimelineInfo ftInfo22;
    ftInfo22.vsyncId = token22;
    ftInfo22.animationTime = t1 + toNs(30ms);
    auto surfaceFrame22 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo22, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdTwo, sLayerNameTwo, sLayerNameTwo,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame22->setAcquireFenceTime(t1 + toNs(20ms));
    surfaceFrame22->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame22);

    // SF Frame 2
    int64_t sfToken2 =
            mTokenManager->generateTokenForPredictions({t1 + toNs(22ms), t1 + toNs(26ms),
                                                        t1 + toNs(30ms)});
    mFrameTimeline->setSfWakeUp(sfToken2, t1 + toNs(22ms), refreshRate, refreshRate);
    auto presentFence2 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    presentFence2->signalForTest(t1 + toNs(30ms));
    mFrameTimeline->setSfPresent(t1 + toNs(26ms), presentFence2);

    // --- Display Frame 3 (T2) ---
    // Layer 1 Frame 2 (Delta = 60ms > 50ms)
    int64_t token12 =
            mTokenManager->generateTokenForPredictions({t2 + toNs(10ms), t2 + toNs(20ms),
                                                        t2 + toNs(30ms)});
    FrameTimelineInfo ftInfo12;
    ftInfo12.vsyncId = token12;
    ftInfo12.animationTime = t2 + toNs(30ms);
    auto surfaceFrame12 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo12, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame12->setAcquireFenceTime(t2 + toNs(20ms));
    surfaceFrame12->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame12);

    // Layer 2 Frame 3 (Delta = 30ms < 50ms)
    int64_t token23 =
            mTokenManager->generateTokenForPredictions({t2 + toNs(10ms), t2 + toNs(20ms),
                                                        t2 + toNs(30ms)});
    FrameTimelineInfo ftInfo23;
    ftInfo23.vsyncId = token23;
    ftInfo23.animationTime = t2 + toNs(30ms);
    auto surfaceFrame23 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo23, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdTwo, sLayerNameTwo, sLayerNameTwo,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    surfaceFrame23->setAcquireFenceTime(t2 + toNs(20ms));
    surfaceFrame23->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame23);

    // SF Frame 3 (Expected delta from SF Frame 2 is 30ms < 50ms, so SF is not NonAnimating)
    int64_t sfToken3 =
            mTokenManager->generateTokenForPredictions({t2 + toNs(22ms), t2 + toNs(26ms),
                                                        t2 + toNs(30ms)});
    mFrameTimeline->setSfWakeUp(sfToken3, t2 + toNs(22ms), refreshRate, refreshRate);
    auto presentFence3 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    presentFence3->signalForTest(t2 + toNs(30ms));
    mFrameTimeline->setSfPresent(t2 + toNs(26ms), presentFence3);

    addEmptyDisplayFrame(t2 + toNs(100ms));

    // Without fix: surfaceFrame12 will be classified as EarlyPresent (because usesAnimationTime
    // is true and it forces it, despite being on time) -> SurfaceFlingerScheduling.
    // With fix: surfaceFrame12 will be classified as UnknownPresent (because usesAnimationTime
    // is true but delta 60ms >= 50ms, so we don't force it) -> NonAnimating.
    ASSERT_NE(surfaceFrame12->getJankType(), std::nullopt);
    EXPECT_EQ(*surfaceFrame12->getJankType(), JankType::NonAnimating);
}

class FrameTimelineReliableFenceTest : public FrameTimelineTest,
                                       public ::testing::WithParamInterface<bool> {};

TEST_P(FrameTimelineReliableFenceTest, classifyJank_desiredPresentTime_noPrediction) {
    SET_FLAG_FOR_TEST(window_flags::extended_jank_api, true);
    const bool hasReliablePresentFences = GetParam();
    mFrameTimeline->setHasReliablePresentFences(hasReliablePresentFences);

    // Create a surface frame that has no vsync ID (prediction) but does have a desired present time
    auto surfaceFrame =
            mFrameTimeline->createSurfaceFrameForToken({}, gui::Pid(sPidOne), sUidOne, sLayerIdOne,
                                                       sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid(sPidOne));
    surfaceFrame->setDesiredPresentTime(65);
    surfaceFrame->setPresentState(SurfaceFrame::PresentState::Presented);

    int64_t sfToken = mTokenManager->generateTokenForPredictions({62, 70, 71});
    mFrameTimeline->setSfWakeUp(sfToken, 62, RR_11, RR_11);
    mFrameTimeline->addSurfaceFrame(surfaceFrame);

    // Trigger presentation of the display frame
    auto presentFence = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    mFrameTimeline->setSfPresent(70, presentFence);
    presentFence->signalForTest(73);
    addEmptyDisplayFrame();

    // Verify that the JankData reported for this frame includes the correct desired and actual
    // present time values
    auto jankData = getLayerOneJankData();
    EXPECT_EQ(jankData.size(), 1u);
    EXPECT_EQ(jankData[0].frameVsyncId, FrameTimelineInfo::INVALID_VSYNC_ID);
    EXPECT_EQ(jankData[0].desiredPresentTimeNs, 65);
    EXPECT_EQ(jankData[0].presentTimeNs,
              hasReliablePresentFences ? 73 : gui::JankData::PRESENTATION_TIME_UNKNOWN);
}

INSTANTIATE_TEST_SUITE_P(ReliableFences, FrameTimelineReliableFenceTest, ::testing::Bool());

TEST_F(FrameTimelineTest, droppedFrame_withDesiredPresentTime_reportsJankData) {
    SET_FLAG_FOR_TEST(window_flags::extended_jank_api, true);

    // Create a surface frame scheduled with a desired present time
    auto surfaceFrame =
            mFrameTimeline->createSurfaceFrameForToken({}, gui::Pid(sPidOne), sUidOne, sLayerIdOne,
                                                       sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid(sPidOne));
    surfaceFrame->setDesiredPresentTime(100);

    // Simulate that the frame is dropped (skipped)
    surfaceFrame->setPresentState(SurfaceFrame::PresentState::Dropped);

    int64_t sfToken = mTokenManager->generateTokenForPredictions({62, 70, 71});
    mFrameTimeline->setSfWakeUp(sfToken, 62, RR_11, RR_11);
    mFrameTimeline->addSurfaceFrame(surfaceFrame);

    // Trigger presentation of the display frame
    auto presentFence = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    mFrameTimeline->setSfPresent(70, presentFence);
    presentFence->signalForTest(73);
    addEmptyDisplayFrame();

    // Verify that dropped (skipped) frames that use PTS still report JankData
    auto jankData = getLayerOneJankData();
    EXPECT_EQ(jankData.size(), 1u);
    EXPECT_EQ(jankData[0].frameVsyncId, FrameTimelineInfo::INVALID_VSYNC_ID);
    EXPECT_EQ(jankData[0].desiredPresentTimeNs, 100);
    EXPECT_EQ(jankData[0].presentTimeNs, 0);
}

TEST_F(FrameTimelineTest, droppedFrame_withoutSchedulingHint_doesNotReportJankData) {
    SET_FLAG_FOR_TEST(window_flags::extended_jank_api, true);

    // Create a surface frame without vsync ID or desired present time
    auto surfaceFrame =
            mFrameTimeline->createSurfaceFrameForToken({}, gui::Pid(sPidOne), sUidOne, sLayerIdOne,
                                                       sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid(sPidOne));

    // Simulate that the frame is dropped (skipped)
    surfaceFrame->setPresentState(SurfaceFrame::PresentState::Dropped);

    int64_t sfToken = mTokenManager->generateTokenForPredictions({62, 70, 71});
    mFrameTimeline->setSfWakeUp(sfToken, 62, RR_11, RR_11);
    mFrameTimeline->addSurfaceFrame(surfaceFrame);

    // Trigger presentation of the display frame
    auto presentFence = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    mFrameTimeline->setSfPresent(70, presentFence);
    presentFence->signalForTest(73);
    addEmptyDisplayFrame();

    // Verify that no JankData is reported since it lacked any scheduling hint
    auto jankData = getLayerOneJankData();
    EXPECT_EQ(jankData.size(), 0u);
}

TEST_F(FrameTimelineTest, droppedFrame_withExpiredPrediction_reportsJankData) {
    SET_FLAG_FOR_TEST(window_flags::extended_jank_api, true);

    int64_t token = mTokenManager->generateTokenForPredictions({0, 0, 0});
    flushTokens();

    // Create a surface frame with an expired vsync ID
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = token;
    auto surfaceFrame =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid(sPidOne));

    // Simulate that the frame is dropped (skipped)
    surfaceFrame->setPresentState(SurfaceFrame::PresentState::Dropped);

    int64_t sfToken = mTokenManager->generateTokenForPredictions({62, 70, 71});
    mFrameTimeline->setSfWakeUp(sfToken, 62, RR_11, RR_11);
    mFrameTimeline->addSurfaceFrame(surfaceFrame);

    // Trigger presentation of the display frame
    auto presentFence = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    mFrameTimeline->setSfPresent(70, presentFence);
    presentFence->signalForTest(73);
    addEmptyDisplayFrame();

    // Verify that dropped frames that use vsync ID scheduling (even expired) still report JankData
    auto jankData = getLayerOneJankData();
    EXPECT_EQ(jankData.size(), 1u);
    EXPECT_EQ(jankData[0].frameVsyncId, token);
    EXPECT_EQ(jankData[0].presentTimeNs, 0);
}

TEST_F(FrameTimelineTest, droppedFrame_withValidPrediction_reportsJankData) {
    SET_FLAG_FOR_TEST(window_flags::extended_jank_api, true);

    int64_t token = mTokenManager->generateTokenForPredictions({10, 20, 30});
    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = token;

    // Create a surface frame with a valid vsync ID prediction
    auto surfaceFrame =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid(sPidOne));
    surfaceFrame->setAcquireFenceTime(15);

    // Simulate that the frame is dropped (skipped)
    surfaceFrame->setPresentState(SurfaceFrame::PresentState::Dropped);

    int64_t sfToken = mTokenManager->generateTokenForPredictions({62, 70, 71});
    mFrameTimeline->setSfWakeUp(sfToken, 62, RR_11, RR_11);
    mFrameTimeline->addSurfaceFrame(surfaceFrame);

    // Trigger presentation of the display frame
    auto presentFence = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    mFrameTimeline->setSfPresent(70, presentFence);
    presentFence->signalForTest(73);
    addEmptyDisplayFrame();

    // Verify that dropped frames that use vsync ID scheduling still report JankData
    auto jankData = getLayerOneJankData();
    EXPECT_EQ(jankData.size(), 1u);
    EXPECT_EQ(jankData[0].frameVsyncId, token);
    EXPECT_EQ(jankData[0].presentTimeNs, 0);
}

TEST_F(FrameTimelineTest, jankDataPresentTimes_invalidFence) {
    SET_FLAG_FOR_TEST(window_flags::extended_jank_api, true);

    // Create a surface frame scheduled with a desired present time
    auto surfaceFrame =
            mFrameTimeline->createSurfaceFrameForToken({}, gui::Pid(sPidOne), sUidOne, sLayerIdOne,
                                                       sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid(sPidOne));
    surfaceFrame->setDesiredPresentTime(65);
    surfaceFrame->setPresentState(SurfaceFrame::PresentState::Presented);

    int64_t sfToken = mTokenManager->generateTokenForPredictions({62, 70, 71});
    mFrameTimeline->setSfWakeUp(sfToken, 62, RR_11, RR_11);
    mFrameTimeline->addSurfaceFrame(surfaceFrame);

    // Pass null FenceTime to simulate invalid present fence
    mFrameTimeline->setSfPresent(70, nullptr);

    // Trigger flush with a signaled fence for the next frame
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    presentFence1->signalForTest(2500);
    mFrameTimeline->setSfPresent(2500, presentFence1);

    // Verify that the JankData reported has presentTimeNs =
    // gui::JankData::PRESENTATION_TIME_UNKNOWN
    auto jankData = getLayerOneJankData();
    ASSERT_EQ(jankData.size(), 1u);
    EXPECT_EQ(jankData[0].desiredPresentTimeNs, 65);
    EXPECT_EQ(jankData[0].presentTimeNs, gui::JankData::PRESENTATION_TIME_UNKNOWN);
}

TEST_F(FrameTimelineTest, jankSeverityCutOff_minorJank_demotesToNone) {
    // 60Hz refresh rate (16.66ms period)
    Fps refreshRate = Fps::fromPeriodNsecs(toNs(16666us));

    // Add First Frame manually with animationTime
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceToken1 = mTokenManager->generateTokenForPredictions(
            {toNs(10ms) - toNs(16ms) - toNs(666us), toNs(20ms) - toNs(16ms) - toNs(666us),
             toNs(30ms) - toNs(16ms) - toNs(666us)});
    int64_t sfToken1 = mTokenManager->generateTokenForPredictions(
            {toNs(22ms) - toNs(16ms) - toNs(666us), toNs(26ms) - toNs(16ms) - toNs(666us),
             toNs(30ms) - toNs(16ms) - toNs(666us)});
    FrameTimelineInfo ftInfo1;
    ftInfo1.vsyncId = surfaceToken1;
    ftInfo1.animationTime = toNs(30ms) - toNs(16ms) - toNs(666us); // 13.33ms

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo1, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(22ms) - toNs(16ms) - toNs(666us), refreshRate,
                                refreshRate);
    surfaceFrame1->setAcquireFenceTime(toNs(20ms) - toNs(16ms) - toNs(666us));
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    presentFence1->signalForTest(toNs(30ms) - toNs(16ms) - toNs(666us));
    mFrameTimeline->setSfPresent(toNs(26ms) - toNs(16ms) - toNs(666us), presentFence1);

    EXPECT_CALL(*mTimeStats, incrementJankyFrames(_)).Times(AtLeast(0));

    auto presentFence = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    // Frame 2 expected present: 30,000,000 ns (30ms).
    // Expected present delta = 30ms - 13.33ms = 16.66ms >= 1ms.

    int64_t surfaceToken =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(30ms)});
    int64_t sfToken =
            mTokenManager->generateTokenForPredictions({toNs(22ms), toNs(26ms), toNs(30ms)});

    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceToken;
    // Use a very negative jitter to force a low severity score (< 0.1) for a janky frame
    ftInfo.vsyncResyncedJitterNanos = -toNs(1000ms); // -1s
    ftInfo.animationTime = toNs(30ms);               // Make animationTimeValid true

    auto surfaceFrame =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);

    mFrameTimeline->setSfWakeUp(sfToken, toNs(22ms), refreshRate, refreshRate);
    surfaceFrame->setAcquireFenceTime(toNs(20ms));
    surfaceFrame->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame);

    // Actual present: 36,000,000 ns (36ms).
    // Delay = 6.0ms. This is > 0.3 * 16.66ms (5ms), so it is NOT smooth (janky).
    // Score should be ~0.0938 < 0.1 due to negative jitter.
    presentFence->signalForTest(toNs(36ms));
    mFrameTimeline->setSfPresent(toNs(26ms), presentFence);

    addEmptyDisplayFrame(toNs(36ms) + toNs(100ms));

    // Should be demoted to None because of low severity score
    ASSERT_NE(surfaceFrame->getJankType(), std::nullopt);
    EXPECT_EQ(*surfaceFrame->getJankType(), JankType::None);

    // Severity score should still be available and correct (non-zero)
    ASSERT_TRUE(surfaceFrame->getJankSeverityScore().has_value());
    EXPECT_NEAR(*surfaceFrame->getJankSeverityScore(), 0.0938f, 0.001f);
}

TEST_F(FrameTimelineTest, jankSeverityCutOff_severeJank_retainsOriginalJankType) {
    // 60Hz refresh rate (16.66ms period)
    Fps refreshRate = Fps::fromPeriodNsecs(toNs(16666us));

    // Add First Frame manually with animationTime
    auto presentFence1 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceToken1 = mTokenManager->generateTokenForPredictions(
            {toNs(10ms) - toNs(16ms) - toNs(666us), toNs(20ms) - toNs(16ms) - toNs(666us),
             toNs(30ms) - toNs(16ms) - toNs(666us)});
    int64_t sfToken1 = mTokenManager->generateTokenForPredictions(
            {toNs(22ms) - toNs(16ms) - toNs(666us), toNs(26ms) - toNs(16ms) - toNs(666us),
             toNs(30ms) - toNs(16ms) - toNs(666us)});
    FrameTimelineInfo ftInfo1;
    ftInfo1.vsyncId = surfaceToken1;
    ftInfo1.animationTime = toNs(30ms) - toNs(16ms) - toNs(666us); // 13.33ms

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo1, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(22ms) - toNs(16ms) - toNs(666us), refreshRate,
                                refreshRate);
    surfaceFrame1->setAcquireFenceTime(toNs(20ms) - toNs(16ms) - toNs(666us));
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    presentFence1->signalForTest(toNs(30ms) - toNs(16ms) - toNs(666us));
    mFrameTimeline->setSfPresent(toNs(26ms) - toNs(16ms) - toNs(666us), presentFence1);

    EXPECT_CALL(*mTimeStats, incrementJankyFrames(_)).Times(AtLeast(0));

    auto presentFence = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    // Frame 2 expected present: 30,000,000 ns (30ms).
    // Expected present delta = 30ms - 13.33ms = 16.66ms >= 1ms.

    int64_t surfaceToken =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(30ms)});
    int64_t sfToken =
            mTokenManager->generateTokenForPredictions({toNs(22ms), toNs(26ms), toNs(30ms)});

    FrameTimelineInfo ftInfo;
    ftInfo.vsyncId = surfaceToken;
    ftInfo.vsyncResyncedJitterNanos = 0;
    ftInfo.animationTime = toNs(30ms); // Make animationTimeValid true

    auto surfaceFrame =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);

    mFrameTimeline->setSfWakeUp(sfToken, toNs(22ms), refreshRate, refreshRate);
    surfaceFrame->setAcquireFenceTime(toNs(20ms));
    surfaceFrame->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame);

    // Actual present: 36,000,000 ns (36ms).
    // Delay = 6.0ms. This is > 0.3 * 16.66ms (5ms), so it is NOT smooth (janky).
    // Score should be ~0.6273 >= 0.1.
    presentFence->signalForTest(toNs(36ms));
    mFrameTimeline->setSfPresent(toNs(26ms), presentFence);

    addEmptyDisplayFrame(toNs(36ms) + toNs(100ms));

    // Should RETAIN original jank type (DisplayHAL in this case, since SF finished on time but
    // display was late)
    ASSERT_NE(surfaceFrame->getJankType(), std::nullopt);
    EXPECT_NE(*surfaceFrame->getJankType(), JankType::NonAnimating);
    EXPECT_TRUE(*surfaceFrame->getJankType() & JankType::DisplayHAL);

    ASSERT_TRUE(surfaceFrame->getJankSeverityScore().has_value());
    EXPECT_NEAR(*surfaceFrame->getJankSeverityScore(), 0.6273f, 0.01f);
}

TEST_F(FrameTimelineTest, isolateDisplayRefresh_pendingValidFenceNotFlushedByNoFence) {
    SET_FLAG_FOR_TEST(flags::isolate_display_refresh, true);

    // Frame 0: Valid present fence, initially pending.
    auto presentFence0 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceFrameToken0 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(30ms)});
    int64_t sfToken0 =
            mTokenManager->generateTokenForPredictions({toNs(22ms), toNs(26ms), toNs(30ms)});
    FrameTimelineInfo ftInfo0;
    ftInfo0.vsyncId = surfaceFrameToken0;
    ftInfo0.inputEventId = sInputEventId;

    auto surfaceFrame0 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo0, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    mFrameTimeline->setSfWakeUp(sfToken0, toNs(22ms), RR_11, RR_11);
    surfaceFrame0->setAcquireFenceTime(toNs(20ms));
    surfaceFrame0->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame0);
    mFrameTimeline->setSfPresent(toNs(26ms), presentFence0);

    // Frame 1: Invalid present fence (NO_FENCE).
    auto presentFence1 = FenceTime::NO_FENCE;
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(40ms), toNs(50ms), toNs(60ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(52ms), toNs(56ms), toNs(60ms)});
    FrameTimelineInfo ftInfo1;
    ftInfo1.vsyncId = surfaceFrameToken1;
    ftInfo1.inputEventId = sInputEventId;

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo1, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(52ms), RR_11, RR_11);
    surfaceFrame1->setAcquireFenceTime(toNs(50ms));
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);
    mFrameTimeline->setSfPresent(toNs(56ms), presentFence1);

    auto displayFrame0 = getDisplayFrame(0);

    // With isolate_display_refresh enabled, Frame 0 should NOT be flushed as invalid
    // just because Frame 1 had NO_FENCE.
    EXPECT_EQ(displayFrame0->getActuals().presentTime, 0);
    EXPECT_EQ(surfaceFrame0->getActuals().presentTime, 0);

    // Now signal Frame 0's fence.
    presentFence0->signalForTest(toNs(30ms));

    // Flush by adding an empty display frame.
    addEmptyDisplayFrame();

    // Frame 0 should now be updated with its actual signal timestamp.
    EXPECT_EQ(displayFrame0->getActuals().presentTime, toNs(30ms));
    EXPECT_EQ(surfaceFrame0->getActuals().presentTime, toNs(30ms));
    EXPECT_EQ(surfaceFrame0->getJankType(), JankType::None);
}

TEST_F(FrameTimelineTest, isolateDisplayRefresh_disabled_noFenceFlushesPendingFenceAsInvalid) {
    SET_FLAG_FOR_TEST(flags::isolate_display_refresh, false);

    // Frame 0: Valid present fence, initially pending.
    auto presentFence0 = fenceFactory.createFenceTimeForTest(Fence::NO_FENCE);
    int64_t surfaceFrameToken0 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(30ms)});
    int64_t sfToken0 =
            mTokenManager->generateTokenForPredictions({toNs(22ms), toNs(26ms), toNs(30ms)});
    FrameTimelineInfo ftInfo0;
    ftInfo0.vsyncId = surfaceFrameToken0;
    ftInfo0.inputEventId = sInputEventId;

    auto surfaceFrame0 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo0, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    mFrameTimeline->setSfWakeUp(sfToken0, toNs(22ms), RR_11, RR_11);
    surfaceFrame0->setAcquireFenceTime(toNs(20ms));
    surfaceFrame0->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame0);
    mFrameTimeline->setSfPresent(toNs(26ms), presentFence0);

    // Frame 1: Invalid present fence (NO_FENCE).
    auto presentFence1 = FenceTime::NO_FENCE;
    int64_t surfaceFrameToken1 =
            mTokenManager->generateTokenForPredictions({toNs(40ms), toNs(50ms), toNs(60ms)});
    int64_t sfToken1 =
            mTokenManager->generateTokenForPredictions({toNs(52ms), toNs(56ms), toNs(60ms)});
    FrameTimelineInfo ftInfo1;
    ftInfo1.vsyncId = surfaceFrameToken1;
    ftInfo1.inputEventId = sInputEventId;

    auto surfaceFrame1 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo1, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    mFrameTimeline->setSfWakeUp(sfToken1, toNs(52ms), RR_11, RR_11);
    surfaceFrame1->setAcquireFenceTime(toNs(50ms));
    surfaceFrame1->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame1);

    // When isolate_display_refresh is disabled, setSfPresent with NO_FENCE
    // will immediately flush earlier pending fences as SIGNAL_TIME_INVALID.
    mFrameTimeline->setSfPresent(toNs(56ms), presentFence1);

    auto displayFrame0 = getDisplayFrame(0);

    // Frame 0 was prematurely flushed with invalid signal time (-1)
    EXPECT_EQ(displayFrame0->getActuals().presentTime, toNs(26ms));
    EXPECT_EQ(surfaceFrame0->getActuals().presentTime, -1);
    EXPECT_EQ(surfaceFrame0->getJankType(), JankType::Unknown);
}

TEST_F(FrameTimelineTest, isolateDisplayRefresh_invalidFenceWithNoPendingFenceFlushedImmediately) {
    SET_FLAG_FOR_TEST(flags::isolate_display_refresh, true);

    // Frame 0: Invalid present fence (NO_FENCE) with no prior pending fences.
    auto presentFence0 = FenceTime::NO_FENCE;
    int64_t surfaceFrameToken0 =
            mTokenManager->generateTokenForPredictions({toNs(10ms), toNs(20ms), toNs(30ms)});
    int64_t sfToken0 =
            mTokenManager->generateTokenForPredictions({toNs(22ms), toNs(26ms), toNs(30ms)});
    FrameTimelineInfo ftInfo0;
    ftInfo0.vsyncId = surfaceFrameToken0;
    ftInfo0.inputEventId = sInputEventId;

    auto surfaceFrame0 =
            mFrameTimeline->createSurfaceFrameForToken(ftInfo0, gui::Pid(sPidOne), sUidOne,
                                                       sLayerIdOne, sLayerNameOne, sLayerNameOne,
                                                       /*isBuffer*/ true, sGameMode,
                                                       sContentPriority, LatchedFenceState::Unset,
                                                       gui::Pid::INVALID);
    mFrameTimeline->setSfWakeUp(sfToken0, toNs(22ms), RR_11, RR_11);
    surfaceFrame0->setAcquireFenceTime(toNs(20ms));
    surfaceFrame0->setPresentState(SurfaceFrame::PresentState::Presented);
    mFrameTimeline->addSurfaceFrame(surfaceFrame0);

    // When isolate_display_refresh is enabled and there are no prior pending fences,
    // NO_FENCE should be processed immediately.
    mFrameTimeline->setSfPresent(toNs(26ms), presentFence0);

    auto displayFrame0 = getDisplayFrame(0);
    EXPECT_EQ(displayFrame0->getActuals().presentTime, toNs(26ms));
    EXPECT_EQ(surfaceFrame0->getActuals().presentTime, -1);
    EXPECT_EQ(surfaceFrame0->getJankType(), JankType::Unknown);
}

} // namespace android::scheduler
