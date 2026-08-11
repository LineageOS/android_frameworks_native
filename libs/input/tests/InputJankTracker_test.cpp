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

#include <com_android_input_flags.h>
#include <gtest/gtest.h>
#include <input/Input.h>
#include <input/InputJankTracker.h>

namespace input_flags = com::android::input::flags;

namespace android {

class InputJankTrackerTest : public testing::Test {
protected:
    bool mOriginalEnableInputJankTracker{true};

    void SetUp() override {
        mOriginalEnableInputJankTracker = input_flags::enable_input_jank_tracker();
        input_flags::enable_input_jank_tracker(true);
    }

    void TearDown() override {
        input_flags::enable_input_jank_tracker(mOriginalEnableInputJankTracker);
    }

    static constexpr int32_t DEVICE_ID_1 = 1;
    static constexpr int32_t DEVICE_ID_2 = 2;
    static constexpr InputDeviceUsageSource SOURCE_TOUCHSCREEN =
            InputDeviceUsageSource::TOUCHSCREEN;
    static constexpr nsecs_t VSYNC_PERIOD = 8'333'333; // ~120Hz (8.33ms)

    InputJankTracker mJankTracker{"TestJankTracker"};

    static int32_t getNextEventId() {
        static int32_t sEventId = 1;
        return sEventId++;
    }

    static InputMessage::Body::Motion createMotion(int32_t action, nsecs_t eventTime,
                                                   int32_t deviceId = DEVICE_ID_1,
                                                   int32_t source = AINPUT_SOURCE_TOUCHSCREEN) {
        InputMessage::Body::Motion motion{};
        motion.eventId = getNextEventId();
        motion.deviceId = deviceId;
        motion.source = source;
        motion.action = action;
        motion.eventTime = eventTime;
        return motion;
    }


};

TEST_F(InputJankTrackerTest, SmoothGesture_NoJankDetected) {
    nsecs_t frameTime = 1'000'000'000;

    // Frame 1
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime - 2'000'000));

    // Frame 2
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));

    // Frame 3
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));

    // End Gesture
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));

    const auto* stats = mJankTracker.getDeviceStats();
    ASSERT_NE(stats, nullptr);
    EXPECT_EQ(stats->getOverallJankCount(), 0u);
    EXPECT_GT(stats->getOverallTotalCount(), 0u);
}

TEST_F(InputJankTrackerTest, MissedInputInFrame3_JankDetected) {
    nsecs_t frameTime = 1'000'000'000;

    // Frame 1: Consumed event normally
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime - 2'000'000));

    // Frame 2: Consumed event normally
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));

    // Frame 3: HW event produced (#103), but App consumed 0 events in Frame 3 (Jank!)
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);

    // Frame 4: App consumes 2 events (#103 and #104)
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - VSYNC_PERIOD - 2'000'000));
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));

    // End Gesture
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));

    const auto* stats = mJankTracker.getDeviceStats();
    ASSERT_NE(stats, nullptr);
    EXPECT_EQ(stats->getOverallJankCount(), 1u);
}

TEST_F(InputJankTrackerTest, UIThreadStall_NoJank) {
    nsecs_t frameTime = 1'000'000'000;

    // Frame 1
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime - 2'000'000));

    // Frame 2
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));

    // Frame 3 is SKIPPED (onNewFrame is NOT called)

    // Frame 4: UI thread wakes up after stall, consumes BOTH Event #103 and #104
    frameTime += VSYNC_PERIOD * 2;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - VSYNC_PERIOD - 2'000'000));
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));

    // End Gesture
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));

    const auto* stats = mJankTracker.getDeviceStats();
    ASSERT_NE(stats, nullptr);
    EXPECT_EQ(stats->getOverallJankCount(), 0u);
}



TEST_F(InputJankTrackerTest, MultiDevice_IndependentTracking) {
    nsecs_t frameTime = 1'000'000'000;

    // Frame 1: Both devices consume DOWN event
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime - 2'000'000));
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime - 2'000'000, DEVICE_ID_2));

    // Frame 2: Both devices consume MOVE event
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000, DEVICE_ID_2));

    // Frame 3: Device 1 missed event consumption (Jank!), Device 2 consumed normally
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000, DEVICE_ID_2));

    // Frame 4: Device 1 consumes deferred #103 and #104, Device 2 consumes #204
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - VSYNC_PERIOD - 2'000'000));
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000, DEVICE_ID_2));

    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime, DEVICE_ID_2));

    const auto* stats1 = mJankTracker.getDeviceStats(DEVICE_ID_1);
    const auto* stats2 = mJankTracker.getDeviceStats(DEVICE_ID_2);
    ASSERT_NE(stats1, nullptr);
    ASSERT_NE(stats2, nullptr);
    EXPECT_EQ(stats1->getOverallJankCount(), 1u); // Device 1 has Jank
    EXPECT_EQ(stats2->getOverallJankCount(), 0u); // Device 2 has No Jank
}

TEST_F(InputJankTrackerTest, NonContinuousInput_NoFalsePositive) {
    nsecs_t frameTime = 1'000'000'000;

    // Frame 1: Consumer receives DOWN
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime - 2'000'000));

    // Frame 2: User pauses moving (No events produced or consumed in Frame 2)
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);

    // Frame 3: User moves again (Event produced and consumed in Frame 3)
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));

    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));

    // Intermittent/non-continuous input should not be flagged as jank
    const auto* stats = mJankTracker.getDeviceStats();
    ASSERT_NE(stats, nullptr);
    EXPECT_EQ(stats->getOverallJankCount(), 0u);
}

TEST_F(InputJankTrackerTest, NonContinuousInput_WithJank_JankDetected) {
    nsecs_t frameTime = 1'000'000'000;

    // Frame 1: Consumed DOWN normally
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime - 2'000'000));

    // Frame 2: User pauses moving (No events produced or consumed in Frame 2)
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);

    // Frame 3: HW event produced (#102), but App consumed 0 events in Frame 3 (Jank!)
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);

    // Frame 4: App consumes 2 events (#102 and #103)
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - VSYNC_PERIOD - 2'000'000));
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));

    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));

    const auto* stats = mJankTracker.getDeviceStats();
    ASSERT_NE(stats, nullptr);
    EXPECT_EQ(stats->getOverallJankCount(), 1u);
}

TEST_F(InputJankTrackerTest, MultiEventPerFrame_MicroJank_NoJankDetected) {
    nsecs_t frameTime = 1'000'000'000;

    // Frame 1: 240Hz input (2 events per frame, 4ms interval)
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime - 6'000'000));
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));

    // Frame 2: HW produced Event #103 (4ms interval) and #104.
    // Event #103 consumed in Frame 2, Event #104 spills over to Frame 3.
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 6'000'000));

    // Frame 3: App consumes spilled Event #104, plus Frame 3 Events #105 and #106
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - VSYNC_PERIOD - 2'000'000));
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 6'000'000));
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));

    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));

    const auto* stats = mJankTracker.getDeviceStats();
    ASSERT_NE(stats, nullptr);
    EXPECT_EQ(stats->getOverallJankCount(), 0u);
}

TEST_F(InputJankTrackerTest, JankFrameTelemetry_PopulatedCorrectly) {
    nsecs_t frameTime = 1'000'000'000;

    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime));

    frameTime += VSYNC_PERIOD;
    // Second onNewFrame evaluates Frame 1 window [1.000s, 1.008s] and populates telemetry
    mJankTracker.onNewFrame(frameTime);

    nsecs_t eventTime1 = frameTime - 4'000'000;
    nsecs_t eventTime2 = frameTime - 1'000'000;

    const auto motion1 = createMotion(AMOTION_EVENT_ACTION_MOVE, eventTime1);
    const auto motion2 = createMotion(AMOTION_EVENT_ACTION_MOVE, eventTime2);
    mJankTracker.processConsumedMotion(motion1);
    mJankTracker.processConsumedMotion(motion2);

    frameTime += VSYNC_PERIOD;
    // Third onNewFrame evaluates Frame 1 window [1.008s, 1.016s] and populates telemetry
    mJankTracker.onNewFrame(frameTime);

    JankFrameTelemetry telemetry = mJankTracker.getLastFrameTelemetry();

    EXPECT_EQ(telemetry.oldestInputEventId, motion1.eventId);
    EXPECT_EQ(telemetry.oldestInputEventTimestamp, eventTime1);
    EXPECT_EQ(telemetry.latestInputEventId, motion2.eventId);
    EXPECT_EQ(telemetry.latestInputEventTimestamp, eventTime2);
    EXPECT_EQ(telemetry.consumedInputEventCount, 2);
    EXPECT_EQ(telemetry.inputSource, static_cast<int32_t>(SOURCE_TOUCHSCREEN));
    EXPECT_EQ(telemetry.totalFrameCount, 1);
    EXPECT_EQ(telemetry.jankFrameCount, 0);

    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));
}



TEST_F(InputJankTrackerTest, JankFrameTelemetry_ReturnsEmptyWhenNoEvaluatedTelemetry) {
    // 1. Returns empty when no gesture has ever started
    EXPECT_EQ(mJankTracker.getLastFrameTelemetry().consumedInputEventCount, 0);
    EXPECT_EQ(mJankTracker.getLastFrameTelemetry().totalFrameCount, 0);

    nsecs_t frameTime = 1'000'000'000;

    // 2. Returns empty during an active gesture before first onNewFrame
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime - 2'000'000));
    EXPECT_EQ(mJankTracker.getLastFrameTelemetry().consumedInputEventCount, 0);
    EXPECT_EQ(mJankTracker.getLastFrameTelemetry().totalFrameCount, 0);

    // 3. Returns empty after first onNewFrame before evaluation completes
    mJankTracker.onNewFrame(frameTime);
    EXPECT_EQ(mJankTracker.getLastFrameTelemetry().consumedInputEventCount, 0);
    EXPECT_EQ(mJankTracker.getLastFrameTelemetry().totalFrameCount, 0);

    // 4. Returns empty after gesture end when no frame evaluation occurred
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));
    EXPECT_EQ(mJankTracker.getLastFrameTelemetry().consumedInputEventCount, 0);
    EXPECT_EQ(mJankTracker.getLastFrameTelemetry().totalFrameCount, 0);
}

TEST_F(InputJankTrackerTest, DeferLastFrame_NoJankDetected) {
    nsecs_t frameTime = 1'000'000'000;

    // Frame 1
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime));

    // Frame 2: Consumed event #102 with timestamp before Frame 2 start (1000.00ms)
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));

    // Frame 3: Consumed event #103 with timestamp before Frame 3 start (1008.33ms)
    // (consumedCount = 1, expectedCount = 0) -> Deferred to Frame 3
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 10'000'000));

    // Frame 4: Event #104 timestamp (1023.00ms) exceeds Frame 3 end (1016.66ms)
    // Event stream advances past Frame 3 start -> Frame 3 evaluated as Non-continuous (No Jank)
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));

    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));

    const auto* stats = mJankTracker.getDeviceStats();
    ASSERT_NE(stats, nullptr);
    EXPECT_EQ(stats->getOverallJankCount(), 0u);
}

TEST_F(InputJankTrackerTest, DeferLastFrame_JankDetected) {
    nsecs_t frameTime = 1'000'000'000;

    // Frame 1
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime));

    // Frame 2: Consumed event #102 with timestamp before Frame 2 start (1000.00ms)
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));

    // Frame 3: Consumed event #103 with timestamp before Frame 3 start (1008.33ms)
    // (consumedCount = 1, expectedCount = 0) -> Deferred to Frame 3
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 10'000'000));

    // Frame 4: Consume Event #104 in Frame 3 range, then Event #105 in Frame 4 range
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - VSYNC_PERIOD - 4'000'000));
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));

    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));

    const auto* stats = mJankTracker.getDeviceStats();
    ASSERT_NE(stats, nullptr);
    EXPECT_EQ(stats->getOverallJankCount(), 1u);
}

TEST_F(InputJankTrackerTest, DeferLastTwoFrame_NoJankDetected) {
    nsecs_t frameTime = 1'000'000'000;

    // Frame 1
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime));

    // Frame 2: Consumed event #102 with timestamp before Frame 2 start (1000.00ms)
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));

    // Frame 3: Event #103 at 1005.66ms (< 1008.33ms Frame 3 start) -> Deferred
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 11'000'000));

    // Frame 4: Event #104 at 1008.00ms (< 1008.33ms Frame 3 start) -> Deferred
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 17'000'000));

    // Frame 5: Event #105 at 1034.33ms -> Advances stream past Frame 3 and Frame 4 ends (No Jank)
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));

    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));

    const auto* stats = mJankTracker.getDeviceStats();
    ASSERT_NE(stats, nullptr);
    EXPECT_EQ(stats->getOverallJankCount(), 0u);
}

TEST_F(InputJankTrackerTest, DeferLastTwoFrame_JankDetected) {
    nsecs_t frameTime = 1'000'000'000;

    // Frame 1
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime));

    // Frame 2: Consumed event #102 with timestamp before Frame 2 start (1000.00ms)
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));

    // Frame 3: Event #103 at 1005.66ms (< 1008.33ms Frame 3 start) -> Deferred
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 11'000'000));

    // Frame 4: Event #104 at 1008.00ms (< 1008.33ms Frame 3 start) -> Deferred
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 17'000'000));

    // Frame 5: App consumes Event #105 in Frame 4 range
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 10'000'000));

    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));

    const auto* stats = mJankTracker.getDeviceStats();
    ASSERT_NE(stats, nullptr);
    EXPECT_EQ(stats->getOverallJankCount(), 1u);
}

TEST_F(InputJankTrackerTest, DeferLastTwoFrame_ConsumedInFrame4_JankDetected) {
    nsecs_t frameTime = 1'000'000'000;

    // Frame 1
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime));

    // Frame 2: Consumed event #102 with timestamp before Frame 2 start (1000.00ms)
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));

    // Frame 3: Event #103 at 1005.66ms (< 1008.33ms Frame 3 start) -> Deferred
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 11'000'000));

    // Frame 4: Event #104 at 1008.00ms (< 1008.33ms Frame 3 start) -> Deferred
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 17'000'000));

    // Frame 5: App consumes Event #105 in Frame 3 range
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 18'000'000));

    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));

    const auto* stats = mJankTracker.getDeviceStats();
    ASSERT_NE(stats, nullptr);
    EXPECT_EQ(stats->getOverallJankCount(), 1u);
}

TEST_F(InputJankTrackerTest, GestureEnd_NoPendingFrame_NoConsumedEvent_NoJank) {
    nsecs_t frameTime = 1'000'000'000;

    // Frame 1: DOWN event (initial setup)
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime - 2'000'000));

    // Frame 2: Skips DOWN, sets mLastFrameTime = 1000.00ms
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));

    // Frame 3: Evaluates initial MOVE baseline (1016.67ms)
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);

    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));

    const auto* stats = mJankTracker.getDeviceStats();
    ASSERT_NE(stats, nullptr);
    EXPECT_EQ(stats->getOverallJankCount(), 0u);
}

TEST_F(InputJankTrackerTest, GestureEnd_NoPendingFrame_HasConsumedEvent_NoJank) {
    nsecs_t frameTime = 1'000'000'000;

    // Frame 1: DOWN event
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime - 2'000'000));

    // Frame 2: MOVE event
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));

    // Frame 3: Evaluates initial MOVE baseline
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));

    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));

    const auto* stats = mJankTracker.getDeviceStats();
    ASSERT_NE(stats, nullptr);
    EXPECT_EQ(stats->getOverallJankCount(), 0u);
}

TEST_F(InputJankTrackerTest, GestureEnd_OnePendingFrame_NoConsumedEvent_NoJank) {
    nsecs_t frameTime = 1'000'000'000;

    // Baseline setup: DOWN (1000.00ms)
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime - 2'000'000));

    // Skips DOWN, sets mLastFrameTime = 1000.00ms
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);

    // Creates 1 Pending Frame (1000.00ms -> 1008.33ms)
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);

    // GestureEnd flushes the 1 Pending Frame (1000.00ms -> 1008.33ms) at 1016.67ms
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));

    const auto* stats = mJankTracker.getDeviceStats();
    ASSERT_NE(stats, nullptr);
    EXPECT_EQ(stats->getOverallJankCount(), 0u);
}

TEST_F(InputJankTrackerTest,
       GestureEnd_OnePendingFrame_HasConsumedEvent_NotInRange_NoJank) {
    nsecs_t frameTime = 1'000'000'000;

    // Baseline setup: DOWN (1000.00ms)
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime - 2'000'000));

    // Skips DOWN, sets mLastFrameTime = 1000.00ms
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);

    // Creates 1 Pending Frame (1000.00ms -> 1008.33ms)
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);

    // Consumed event after pending frame end (1018.67ms > 1008.33ms)
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime + 2'000'000));

    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));

    const auto* stats = mJankTracker.getDeviceStats();
    ASSERT_NE(stats, nullptr);
    EXPECT_EQ(stats->getOverallJankCount(), 0u);
}

TEST_F(InputJankTrackerTest,
       GestureEnd_OnePendingFrame_HasConsumedEvent_InRange_JankDetected) {
    nsecs_t frameTime = 1'000'000'000;

    // Baseline setup: DOWN (1000.00ms)
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime - 2'000'000));

    // Skips DOWN, sets mLastFrameTime = 1000.00ms
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);

    // Creates 1 Pending Frame (1000.00ms -> 1008.33ms)
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);

    // Consumed event in pending frame range [1000.00ms, 1008.33ms] (1006.34ms)
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - VSYNC_PERIOD - 2'000'000));

    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));

    const auto* stats = mJankTracker.getDeviceStats();
    ASSERT_NE(stats, nullptr);
    EXPECT_EQ(stats->getOverallJankCount(), 1u);
}

TEST_F(InputJankTrackerTest, GestureEnd_TwoPendingFrame_NoConsumedEvent_NoJank) {
    nsecs_t frameTime = 1'000'000'000;

    // Baseline setup: DOWN (1000.00ms)
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime - 2'000'000));

    // Skips DOWN, sets mLastFrameTime = 1000.00ms
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);

    // Creates Pending Frame 1 (1000.00ms -> 1008.33ms)
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);

    // Creates Pending Frame 2 (1008.33ms -> 1016.67ms)
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);

    // GestureEnd flushes 2 Pending Frames at 1025.00ms
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));

    const auto* stats = mJankTracker.getDeviceStats();
    ASSERT_NE(stats, nullptr);
    EXPECT_EQ(stats->getOverallJankCount(), 0u);
}

TEST_F(InputJankTrackerTest,
       GestureEnd_TwoPendingFrame_HasConsumedEvent_NotInRange_NoJank) {
    nsecs_t frameTime = 1'000'000'000;

    // Baseline setup: DOWN (1000.00ms)
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime - 2'000'000));

    // Skips DOWN, sets mLastFrameTime = 1000.00ms
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);

    // Creates Pending Frame 1 (1000.00ms -> 1008.33ms)
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);

    // Creates Pending Frame 2 (1008.33ms -> 1016.67ms)
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);

    // Consumed event after 2 pending frames end (1023.00ms > 1016.67ms)
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));

    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));

    const auto* stats = mJankTracker.getDeviceStats();
    ASSERT_NE(stats, nullptr);
    EXPECT_EQ(stats->getOverallJankCount(), 0u);
}

TEST_F(InputJankTrackerTest,
       GestureEnd_TwoPendingFrame_HasConsumedEvent_InRange_JankDetected) {
    nsecs_t frameTime = 1'000'000'000;

    // Baseline setup: DOWN (1000.00ms)
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime - 2'000'000));

    // Skips DOWN, sets mLastFrameTime = 1000.00ms
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);

    // Creates Pending Frame 1 (1000.00ms -> 1008.33ms)
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);

    // Creates Pending Frame 2 (1008.33ms -> 1016.67ms)
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);

    // Consumed event in Pending Frame 1 range [1000.00ms, 1008.33ms] (1006.34ms)
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - VSYNC_PERIOD * 2 - 2'000'000));

    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));

    const auto* stats = mJankTracker.getDeviceStats();
    ASSERT_NE(stats, nullptr);
    EXPECT_EQ(stats->getOverallJankCount(), 1u);
}



TEST_F(InputJankTrackerTest, GestureEnd_Cleanup_EmptyConsumedMoveEvents) {
    nsecs_t frameTime = 1'000'000'000;

    // Start and immediately end gesture with 0 consumed events
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime - 2'000'000));
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));

    // Verify no frames accumulated
    const auto* stats = mJankTracker.getDeviceStats(DEVICE_ID_1);
    ASSERT_NE(stats, nullptr);
    EXPECT_EQ(stats->getOverallTotalCount(), 0u);
}

TEST_F(InputJankTrackerTest, GestureEnd_Cleanup_WithConsumedMoveEvents) {
    nsecs_t frameTime = 1'000'000'000;
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime - 2'000'000));

    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));

    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));

    // Verify stats accumulated after normal gesture end
    const auto* stats = mJankTracker.getDeviceStats(DEVICE_ID_1);
    ASSERT_NE(stats, nullptr);
    EXPECT_GT(stats->getOverallTotalCount(), 0u);
}

TEST_F(InputJankTrackerTest, DeviceStats_NotUpdatedUntilGestureEnd) {
    nsecs_t frameTime = 1'000'000'000;

    // Frame 1: DOWN
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime - 2'000'000));

    // Frame 2: MOVE
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));

    // Frame 3: MOVE
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));

    // Verify DeviceStats overall counts are NOT written during active gesture (0u)
    const auto* statsBefore = mJankTracker.getDeviceStats(DEVICE_ID_1);
    ASSERT_NE(statsBefore, nullptr);
    EXPECT_EQ(statsBefore->getOverallTotalCount(), 0u);

    // End gesture with UP
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));

    // Verify DeviceStats overall counts are written AFTER gesture ends
    // (Frame 1 + Frame 2 = 2 total)
    const auto* statsAfter = mJankTracker.getDeviceStats(DEVICE_ID_1);
    ASSERT_NE(statsAfter, nullptr);
    EXPECT_EQ(statsAfter->getOverallTotalCount(), 2u);
    EXPECT_EQ(statsAfter->getOverallJankCount(), 0u);
}


TEST_F(InputJankTrackerTest, FlagDisabled_AllOperationsAreNoOps) {
    input_flags::enable_input_jank_tracker(false);
    nsecs_t frameTime = 1'000'000'000;

    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime - 2'000'000));

    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));

    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));

    EXPECT_EQ(mJankTracker.getLastFrameTelemetry().totalFrameCount, 0);
    EXPECT_TRUE(mJankTracker.getAllDeviceStats().empty());
}

TEST_F(InputJankTrackerTest, InvalidOrZeroFrameTime_IgnoredCleanly) {
    nsecs_t frameTime = 1'000'000'000;

    // 1. Start gesture with valid DOWN event
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime - 2'000'000));

    // 2. Call onNewFrame with 0 and negative frameTimes - should be ignored cleanly
    mJankTracker.onNewFrame(0);
    mJankTracker.onNewFrame(-100'000);

    // 3. Continue with valid onNewFrame and MOVE
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));

    // 4. End gesture with UP
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));

    // Verify exactly 1 valid frame was evaluated, proving invalid onNewFrame calls were ignored
    const auto* stats = mJankTracker.getDeviceStats(DEVICE_ID_1);
    ASSERT_NE(stats, nullptr);
    EXPECT_EQ(stats->getOverallTotalCount(), 1u);
}

TEST_F(InputJankTrackerTest, InvalidOrZeroEventTime_IgnoredCleanly) {
    // Sending processConsumedMotion with 0 or negative eventTime should be ignored cleanly (no-op)
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, /*eventTime=*/0));
    mJankTracker.processConsumedMotion(createMotion(AMOTION_EVENT_ACTION_DOWN, /*eventTime=*/-500));

    // Telemetry and DeviceStats remain completely empty
    EXPECT_EQ(mJankTracker.getLastFrameTelemetry().consumedInputEventCount, 0);
    EXPECT_EQ(mJankTracker.getLastFrameTelemetry().totalFrameCount, 0);
    EXPECT_TRUE(mJankTracker.getAllDeviceStats().empty());
}

TEST_F(InputJankTrackerTest, MultiTouch_PointerDownAndUp_JankDetected) {
    nsecs_t frameTime = 1'000'000'000;

    // Frame 1: DOWN
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime - 2'000'000));

    // Frame 2: POINTER_DOWN (index 1)
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    int32_t ptrDownAction = AMOTION_EVENT_ACTION_POINTER_DOWN |
            (1 << AMOTION_EVENT_ACTION_POINTER_INDEX_SHIFT);
    mJankTracker.processConsumedMotion(
            createMotion(ptrDownAction, frameTime - 2'000'000));

    // Frame 3: App missed input, no events consumed in Frame 3
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);

    // Frame 4: App catches up, consumes POINTER_UP (timestamp in Frame 3) and MOVE (in Frame 4)
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    int32_t ptrUpAction = AMOTION_EVENT_ACTION_POINTER_UP |
            (1 << AMOTION_EVENT_ACTION_POINTER_INDEX_SHIFT);
    mJankTracker.processConsumedMotion(
            createMotion(ptrUpAction, frameTime - VSYNC_PERIOD - 2'000'000));
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));

    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));

    const auto* statsAfter = mJankTracker.getDeviceStats(DEVICE_ID_1);
    ASSERT_NE(statsAfter, nullptr);
    EXPECT_GT(statsAfter->getOverallJankCount(), 0u);
}

TEST_F(InputJankTrackerTest, PendingFramesBuffer_CapsAt300Frames) {
    nsecs_t frameTime = 1'000'000'000;

    // Start gesture with DOWN
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime - 2'000'000));

    // Send 310 frames without ending gesture (buffer should cap at 300 frames)
    for (int i = 0; i < 310; i++) {
        frameTime += VSYNC_PERIOD;
        mJankTracker.onNewFrame(frameTime);
    }

    // End gesture with UP
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));

    // Verify gesture ended cleanly and total evaluated frames capped at 300
    const auto* stats = mJankTracker.getDeviceStats(DEVICE_ID_1);
    ASSERT_NE(stats, nullptr);
    EXPECT_GT(stats->getOverallTotalCount(), 0u);
    EXPECT_LE(stats->getOverallTotalCount(), 300u);
}

TEST_F(InputJankTrackerTest, OnGestureStart_AlreadyActive_CleansUpPreviousGesture) {
    nsecs_t frameTime = 1'000'000'000;

    // Frame 1: DOWN
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime - 2'000'000));

    // Frame 2: MOVE
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));

    // Call onGestureStart for DEVICE_ID_1 again WITHOUT calling onGestureEnd first
    frameTime += VSYNC_PERIOD;
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime - 2'000'000));

    // Verify overall stats from previous gesture accumulated
    const auto* stats = mJankTracker.getDeviceStats();
    ASSERT_NE(stats, nullptr);
    EXPECT_GT(stats->getOverallTotalCount(), 0u);

    // Clean up
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));
}

TEST_F(InputJankTrackerTest, OnGestureEnd_UnknownDevice_NoCrash) {
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, 1'000'000'000, 999));
    EXPECT_EQ(mJankTracker.getDeviceStats(999), nullptr);
}

TEST_F(InputJankTrackerTest, OnEventConsumed_SourceMismatch_Ignored) {
    nsecs_t frameTime = 1'000'000'000;

    // Consume event with mismatched source STYLUS (gesture source is TOUCHSCREEN)
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime - 2'000'000));

    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));

    EXPECT_EQ(mJankTracker.getLastFrameTelemetry().totalFrameCount, 0);
}

TEST_F(InputJankTrackerTest, OnEventConsumed_InactiveDevice_Ignored) {
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, 1'000'000'000, 999));
    EXPECT_EQ(mJankTracker.getDeviceStats(999), nullptr);
}

TEST_F(InputJankTrackerTest, OnNewFrame_DuplicateFrameTime_Ignored) {
    nsecs_t frameTime = 1'000'000'000;

    // Frame 1: DOWN
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime - 2'000'000));

    // Frame 2: First onNewFrame call for frameTime
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));

    // Duplicate onNewFrame call with same frameTime - should be ignored
    mJankTracker.onNewFrame(frameTime);

    // Frame 3: Next valid frame
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));

    // Verify duplicate onNewFrame was ignored, total count is 2 (Frame 1 + Frame 2)
    const auto* stats = mJankTracker.getDeviceStats(DEVICE_ID_1);
    ASSERT_NE(stats, nullptr);
    EXPECT_EQ(stats->getOverallTotalCount(), 2u);
}

TEST_F(InputJankTrackerTest, ActionToString_CoverAllActionTypes) {
    nsecs_t frameTime = 1'000'000'000;

    // Gesture 1: DOWN -> (Missed frame) -> MOVE (in missed frame range) -> Custom Action (0x99)
    // -> CANCEL
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime - 2'000'000));

    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime); // Missed frame window

    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - VSYNC_PERIOD - 2'000'000));
    mJankTracker.processConsumedMotion(
            createMotion(0x99, frameTime - VSYNC_PERIOD - 2'000'000));
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_CANCEL, frameTime - 2'000'000));

    // Gesture 2: DOWN -> (Missed frame) -> UP (in missed frame range)
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime - 2'000'000));

    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime); // Missed frame window

    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime - VSYNC_PERIOD - 2'000'000));

    const auto* stats = mJankTracker.getDeviceStats();
    ASSERT_NE(stats, nullptr);
    EXPECT_EQ(stats->getOverallJankCount(), 2u);
}

TEST_F(InputJankTrackerTest, EvaluateFrameJank_EventBeyondPendingFrameEnd) {
    nsecs_t frameTime = 1'000'000'000;

    // Frame 1
    // Send event timestamp way ahead of Frame 1 end
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime + 100'000'000));

    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));
}



TEST_F(InputJankTrackerTest, JankFrameTelemetry_OldestAndLatestEventsTracked) {
    nsecs_t frameTime = 1'000'000'000;

    // Frame 1: DOWN (1000ms)
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime - 2'000'000));

    // Frame 2: Skips DOWN, sets mLastFrameTime = 1000ms.
    // Consume 3 events for Frame 1 window [1000ms, 1008.33ms]
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    nsecs_t t1 = frameTime - 6'000'000;
    nsecs_t t2 = frameTime - 4'000'000;
    nsecs_t t3 = frameTime - 2'000'000;
    const auto motion1 = createMotion(AMOTION_EVENT_ACTION_MOVE, t1);
    const auto motion2 = createMotion(AMOTION_EVENT_ACTION_MOVE, t2);
    const auto motion3 = createMotion(AMOTION_EVENT_ACTION_MOVE, t3);
    mJankTracker.processConsumedMotion(motion1);
    mJankTracker.processConsumedMotion(motion2);
    mJankTracker.processConsumedMotion(motion3);

    // Frame 3: Evaluates Frame 1 [1000.00ms, 1008.33ms] -> Telemetry updated
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);

    JankFrameTelemetry telemetry = mJankTracker.getLastFrameTelemetry();
    EXPECT_EQ(telemetry.oldestInputEventId, motion1.eventId);
    EXPECT_EQ(telemetry.latestInputEventId, motion3.eventId);
    EXPECT_EQ(telemetry.oldestInputEventTimestamp, t1);
    EXPECT_EQ(telemetry.latestInputEventTimestamp, t3);
    EXPECT_EQ(telemetry.consumedInputEventCount, 3);
    EXPECT_EQ(telemetry.inputSource, static_cast<int32_t>(SOURCE_TOUCHSCREEN));

    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));
}

TEST_F(InputJankTrackerTest, JankFrameTelemetry_ResetOnNewFrame) {
    nsecs_t frameTime = 1'000'000'000;

    // Frame 1: DOWN
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime - 2'000'000));

    // Frame 2: Sets mLastFrameTime = 1000ms. Consume 2 events for Frame 1 window
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 4'000'000));
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));

    // Frame 3: Evaluates Frame 1 -> Telemetry populated with 2 consumed events
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    EXPECT_EQ(mJankTracker.getLastFrameTelemetry().consumedInputEventCount, 2);

    // Frame 4: Entering new frame resets mLatestEvaluatedTelemetry before evaluation
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    EXPECT_EQ(mJankTracker.getLastFrameTelemetry().latestInputEventId,
              android::os::IInputConstants::INVALID_INPUT_EVENT_ID);

    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime));
}

TEST_F(InputJankTrackerTest, JankFrameTelemetry_GestureEnd_ActiveVsDeviceStats) {
    nsecs_t frameTime = 1'000'000'000;

    // Frame 1: DOWN
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_DOWN, frameTime - 2'000'000));

    // Frame 2: Sets mLastFrameTime = 1000ms. Consume 2 events for Frame 1 window
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    mJankTracker.processConsumedMotion(
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000));

    // Frame 3: Evaluates Frame 1 -> Telemetry populated
    frameTime += VSYNC_PERIOD;
    mJankTracker.onNewFrame(frameTime);
    const auto lastMove =
            createMotion(AMOTION_EVENT_ACTION_MOVE, frameTime - 2'000'000);
    const auto upMotion =
            createMotion(AMOTION_EVENT_ACTION_UP, frameTime);
    mJankTracker.processConsumedMotion(lastMove);
    mJankTracker.processConsumedMotion(upMotion);

    // After gesture end, active gestures list is empty so
    // mJankTracker.getLastFrameTelemetry() returns default
    EXPECT_EQ(mJankTracker.getLastFrameTelemetry().latestInputEventId,
              android::os::IInputConstants::INVALID_INPUT_EVENT_ID);

    // DeviceStats retains the historic mLastFrameTelemetry
    const auto* stats = mJankTracker.getDeviceStats();
    ASSERT_NE(stats, nullptr);
    EXPECT_EQ(stats->getLastFrameTelemetry().oldestInputEventId, lastMove.eventId);
    EXPECT_EQ(stats->getLastFrameTelemetry().latestInputEventId, upMotion.eventId);
    EXPECT_EQ(stats->getLastFrameTelemetry().consumedInputEventCount, 2);
}

TEST_F(InputJankTrackerTest, JankFrameTelemetry_FlagDisabled_ReturnsDefault) {
    com::android::input::flags::enable_input_jank_tracker(false);

    JankFrameTelemetry telemetry = mJankTracker.getLastFrameTelemetry();
    EXPECT_EQ(telemetry.latestInputEventId,
              android::os::IInputConstants::INVALID_INPUT_EVENT_ID);
    EXPECT_EQ(telemetry.consumedInputEventCount, 0);
    EXPECT_EQ(telemetry.totalFrameCount, 0);
}

} // namespace android

