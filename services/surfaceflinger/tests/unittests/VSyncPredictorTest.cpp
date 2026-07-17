/*
 * Copyright 2019 The Android Open Source Project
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

// TODO(b/129481165): remove the #pragma below and fix conversion issues
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wconversion"
#pragma clang diagnostic ignored "-Wextra"

#undef LOG_TAG
#define LOG_TAG "LibSurfaceFlingerUnittests"
#define LOG_NDEBUG 0

#include <common/test/FlagUtils.h>
#include "Scheduler/VSyncPredictor.h"
#include "mock/DisplayHardware/MockDisplayMode.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <algorithm>
#include <chrono>
#include <optional>
#include <utility>

#include <com_android_graphics_surfaceflinger_flags.h>

using namespace testing;
using namespace std::literals;
using namespace com::android::graphics::surfaceflinger;

using NotifyExpectedPresentConfig =
        ::aidl::android::hardware::graphics::composer3::VrrConfig::NotifyExpectedPresentConfig;

using android::mock::createDisplayMode;
using android::mock::createDisplayModeBuilder;
using android::mock::createVrrDisplayMode;

namespace android::scheduler {

namespace {
MATCHER_P2(IsCloseTo, value, tolerance, "is within tolerance") {
    return arg <= value + tolerance && arg >= value - tolerance;
}

MATCHER_P(FpsMatcher, value, "equals") {
    using fps_approx_ops::operator==;
    return arg == value;
}

std::vector<nsecs_t> generateVsyncTimestamps(size_t count, nsecs_t period, nsecs_t bias) {
    std::vector<nsecs_t> vsyncs(count);
    std::generate(vsyncs.begin(), vsyncs.end(),
                  [&, n = 0]() mutable { return n++ * period + bias; });
    return vsyncs;
}

constexpr PhysicalDisplayId DEFAULT_DISPLAY_ID = PhysicalDisplayId::fromPort(42u);

ftl::NonNull<DisplayModePtr> displayMode(nsecs_t period) {
    const int32_t kGroup = 0;
    const auto kResolution = ui::Size(1920, 1080);
    const auto refreshRate = Fps::fromPeriodNsecs(period);
    return ftl::as_non_null(createDisplayMode(DisplayModeId(0), refreshRate, kGroup, kResolution,
                                              DEFAULT_DISPLAY_ID));
}

class TestClock : public Clock {
public:
    TestClock() = default;

    nsecs_t now() const override { return mNow; }
    void setNow(nsecs_t now) { mNow = now; }

private:
    nsecs_t mNow = 0;
};

class ClockWrapper : public Clock {
public:
    ClockWrapper(std::shared_ptr<Clock> const& clock) : mClock(clock) {}

    nsecs_t now() const { return mClock->now(); }

private:
    std::shared_ptr<Clock> const mClock;
};

} // namespace

struct VSyncPredictorTest : testing::Test {
    bool isVSyncInPhase(VSyncPredictor& predictor, nsecs_t timePoint, Fps frameRate) {
        return predictor.isVSyncInPhase(timePoint, frameRate);
    }

    void verifyAccuracy(int minSamples, nsecs_t slope, nsecs_t intercept, nsecs_t timePoint) {
        tracker.setDisplayModePtr(displayMode(slope));

        // Generate timestamps to create a model with the given slope and intercept.
        // We choose a large base index to ensure oldestTS is greater than timePoint.
        const int64_t i_base = 2 * timePoint / slope;
        nsecs_t oldestTS = 0;
        for (size_t i = 0; i < minSamples; ++i) {
            nsecs_t timestamp = intercept + slope * (i_base + i);
            if (i == 0) oldestTS = timestamp;
            tracker.addVsyncTimestamp(timestamp);
        }

        const auto model = tracker.getVSyncPredictionModel();
        nsecs_t accuracy = 0;
        {
            std::lock_guard lock(tracker.mMutex);
            accuracy = tracker.getModelAccuracyLocked(timePoint).modelErrorNs;
        }

        EXPECT_LT(accuracy, model.slope);

        const nsecs_t zeroPoint = oldestTS + model.intercept;
        const double delta = static_cast<double>(timePoint - zeroPoint);
        const double d_slope = static_cast<double>(model.slope);
        const int64_t ordinal = static_cast<int64_t>(std::ceil(delta / d_slope));

        const nsecs_t vsync1 = zeroPoint + ordinal * model.slope;
        const nsecs_t vsync0 = vsync1 - model.slope;
        const nsecs_t expected_accuracy = std::min(timePoint - vsync0, vsync1 - timePoint);

        EXPECT_EQ(accuracy, expected_accuracy);
    }

    nsecs_t mNow = 0;
    nsecs_t mPeriod = 1000;
    ftl::NonNull<DisplayModePtr> mMode = displayMode(mPeriod);
    static constexpr size_t kHistorySize = 10;
    static constexpr size_t kMinimumSamplesForPrediction = 6;
    static constexpr size_t kOutlierTolerancePercent = 25;
    static constexpr nsecs_t mMaxRoundingError = 100;

    std::shared_ptr<TestClock> mClock{std::make_shared<TestClock>()};

    VSyncPredictor tracker{std::make_unique<ClockWrapper>(mClock), mMode, kHistorySize,
                           kMinimumSamplesForPrediction, kOutlierTolerancePercent};
};

TEST_F(VSyncPredictorTest, reportsAnticipatedPeriod) {
    auto model = tracker.getVSyncPredictionModel();

    EXPECT_THAT(model.slope, Eq(mPeriod));
    EXPECT_THAT(model.intercept, Eq(0));

    auto const changedPeriod = 2000;
    tracker.setDisplayModePtr(displayMode(changedPeriod));
    model = tracker.getVSyncPredictionModel();
    EXPECT_THAT(model.slope, Eq(changedPeriod));
    EXPECT_THAT(model.intercept, Eq(0));
}

TEST_F(VSyncPredictorTest, reportsSamplesNeededWhenHasNoDataPoints) {
    for (auto i = 0u; i < kMinimumSamplesForPrediction; i++) {
        EXPECT_TRUE(tracker.needsMoreSamples());
        tracker.addVsyncTimestamp(mNow += mPeriod);
    }
    EXPECT_FALSE(tracker.needsMoreSamples());
}

TEST_F(VSyncPredictorTest, reportsSamplesNeededAfterExplicitRateChange) {
    for (auto i = 0u; i < kMinimumSamplesForPrediction; i++) {
        tracker.addVsyncTimestamp(mNow += mPeriod);
    }
    EXPECT_FALSE(tracker.needsMoreSamples());

    auto const changedPeriod = mPeriod * 2;
    tracker.setDisplayModePtr(displayMode(changedPeriod));
    EXPECT_TRUE(tracker.needsMoreSamples());

    for (auto i = 0u; i < kMinimumSamplesForPrediction; i++) {
        EXPECT_TRUE(tracker.needsMoreSamples());
        tracker.addVsyncTimestamp(mNow += changedPeriod);
    }
    EXPECT_FALSE(tracker.needsMoreSamples());
}

TEST_F(VSyncPredictorTest, transitionsToModelledPointsAfterSynthetic) {
    auto last = mNow;
    auto const bias = 10;
    for (auto i = 0u; i < kMinimumSamplesForPrediction; i++) {
        EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow), Eq(last + mPeriod));
        mNow += mPeriod - bias;
        last = mNow;
        tracker.addVsyncTimestamp(mNow);
        mNow += bias;
    }

    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow), Eq(mNow + mPeriod - bias));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow + 100), Eq(mNow + mPeriod - bias));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow + 990), Eq(mNow + 2 * mPeriod - bias));
}

TEST_F(VSyncPredictorTest, uponNotifiedOfInaccuracyUsesSynthetic) {
    auto const slightlyLessPeriod = mPeriod - 10;
    auto const changedPeriod = mPeriod - 1;
    for (auto i = 0u; i < kMinimumSamplesForPrediction; i++) {
        tracker.addVsyncTimestamp(mNow += slightlyLessPeriod);
    }

    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow), Eq(mNow + slightlyLessPeriod));
    tracker.setDisplayModePtr(displayMode(changedPeriod));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow), Eq(mNow + changedPeriod));
}

// b/159882858
TEST_F(VSyncPredictorTest, updatesTimebaseForSyntheticAfterIdleTime) {
    for (auto i = 0u; i < kMinimumSamplesForPrediction; i++) {
        EXPECT_TRUE(tracker.addVsyncTimestamp(mNow += mPeriod));
    }

    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow), Eq(mNow + mPeriod));

    auto const halfPeriod = mPeriod >> 2;
    nsecs_t relativelyLongGapWithDrift = mPeriod * 100 + halfPeriod;

    EXPECT_FALSE(tracker.addVsyncTimestamp(mNow += relativelyLongGapWithDrift));

    tracker.resetModel();
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow), Eq(mNow + mPeriod));
}

TEST_F(VSyncPredictorTest, uponBadVsyncWillSwitchToSyntheticWhileRecalibrating) {
    auto const slightlyMorePeriod = mPeriod + 10;
    for (auto i = 0u; i < kMinimumSamplesForPrediction; i++) {
        EXPECT_TRUE(tracker.addVsyncTimestamp(mNow += slightlyMorePeriod));
    }

    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow), Eq(mNow + slightlyMorePeriod));

    auto const halfPeriod = mPeriod >> 2;
    EXPECT_FALSE(tracker.addVsyncTimestamp(mNow += halfPeriod));

    tracker.resetModel();
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow), Eq(mNow + mPeriod));
}

TEST_F(VSyncPredictorTest, adaptsToFenceTimelines_60hzHighVariance) {
    // these are precomputed simulated 16.6s vsyncs with uniform distribution +/- 1.6ms error
    std::vector<nsecs_t> const simulatedVsyncs{
            15492949,  32325658,  49534984,  67496129,  84652891,
            100332564, 117737004, 132125931, 149291099, 165199602,
    };
    auto constexpr idealPeriod = 16600000;
    auto constexpr expectedPeriod = 16639242;
    auto constexpr expectedIntercept = 1049341;

    tracker.setDisplayModePtr(displayMode(idealPeriod));
    for (auto const& timestamp : simulatedVsyncs) {
        tracker.addVsyncTimestamp(timestamp);
    }
    auto [slope, intercept] = tracker.getVSyncPredictionModel();
    EXPECT_THAT(slope, IsCloseTo(expectedPeriod, mMaxRoundingError));
    EXPECT_THAT(intercept, IsCloseTo(expectedIntercept, mMaxRoundingError));
}

TEST_F(VSyncPredictorTest, adaptsToFenceTimelines_90hzLowVariance) {
    // these are precomputed simulated 11.1 vsyncs with uniform distribution +/- 1ms error
    std::vector<nsecs_t> const simulatedVsyncs{
            11167047, 22603464, 32538479, 44938134, 56321268,
            66730346, 78062637, 88171429, 99707843, 111397621,
    };
    auto idealPeriod = 11110000;
    auto expectedPeriod = 11089413;
    auto expectedIntercept = 94421;

    tracker.setDisplayModePtr(displayMode(idealPeriod));
    for (auto const& timestamp : simulatedVsyncs) {
        tracker.addVsyncTimestamp(timestamp);
    }
    auto [slope, intercept] = tracker.getVSyncPredictionModel();
    EXPECT_THAT(slope, IsCloseTo(expectedPeriod, mMaxRoundingError));
    EXPECT_THAT(intercept, IsCloseTo(expectedIntercept, mMaxRoundingError));
}

TEST_F(VSyncPredictorTest, adaptsToFenceTimelinesDiscontinuous_22hzLowVariance) {
    // these are 11.1s vsyncs with low variance, randomly computed, between -1 and 1ms
    std::vector<nsecs_t> const simulatedVsyncs{
            45259463,   // 0
            91511026,   // 1
            136307650,  // 2
            1864501714, // 40
            1908641034, // 41
            1955278544, // 42
            4590180096, // 100
            4681594994, // 102
            5499224734, // 120
            5591378272, // 122
    };
    auto idealPeriod = 45454545;

    tracker.setDisplayModePtr(displayMode(idealPeriod));
    for (auto const& timestamp : simulatedVsyncs) {
        tracker.addVsyncTimestamp(timestamp);
    }
    auto [slope, intercept] = tracker.getVSyncPredictionModel();
    EXPECT_EQ(slope, idealPeriod);
    EXPECT_EQ(intercept, 0);
}

TEST_F(VSyncPredictorTest, againstOutliersDiscontinuous_500hzLowVariance) {
    std::vector<nsecs_t> const simulatedVsyncs{
            1992548,    // 0
            4078038,    // 1
            6165794,    // 2
            7958171,    // 3
            10193537,   // 4
            2401840200, // 1200
            2403000000, // an outlier that should be excluded (1201 and a half)
            2405803629, // 1202
            2408028599, // 1203
            2410121051, // 1204
    };
    auto idealPeriod = 2000000;

    tracker.setDisplayModePtr(displayMode(idealPeriod));
    for (auto const& timestamp : simulatedVsyncs) {
        tracker.addVsyncTimestamp(timestamp);
    }

    auto [slope, intercept] = tracker.getVSyncPredictionModel();
    EXPECT_EQ(slope, idealPeriod);
    EXPECT_EQ(intercept, 0);
}

TEST_F(VSyncPredictorTest, recoverAfterDriftedVSyncAreReplacedWithCorrectVSync) {
    auto constexpr idealPeriodNs = 4166666;
    auto constexpr minFrameIntervalNs = 8333333;
    auto constexpr idealPeriod = Fps::fromPeriodNsecs(idealPeriodNs);
    auto constexpr minFrameRate = Fps::fromPeriodNsecs(minFrameIntervalNs);
    hal::VrrConfig vrrConfig{.minFrameIntervalNs = minFrameIntervalNs};
    ftl::NonNull<DisplayModePtr> mode =
            ftl::as_non_null(createVrrDisplayMode(DisplayModeId(0), idealPeriod, vrrConfig));
    VSyncPredictor vrrTracker{std::make_unique<ClockWrapper>(mClock), mode, kHistorySize,
                              kMinimumSamplesForPrediction, kOutlierTolerancePercent};
    vrrTracker.setRenderRate(minFrameRate, /*applyImmediately*/ true, /*frameRateOverrides*/ {});
    // Curated list of VSyncs that causes the VSync drift.
    std::vector<nsecs_t> const simulatedVsyncs{74473665741, 74481774375, 74489911818, 74497993491,
                                               74506000833, 74510002150, 74513904390, 74517748707,
                                               74521550947, 74525383187, 74529165427, 74533067667,
                                               74536751484, 74540653724, 74544282649, 74548084889,
                                               74551917129, 74555699369, 74559601609, 74563601611,
                                               74567503851, 74571358168, 74575260408, 74578889333,
                                               74582691573, 74586523813, 74590306053, 74593589870,
                                               74597492110, 74601121035, 74604923275, 74608755515,
                                               74612537755, 74616166680, 74619795605, 74623424530,
                                               74627043455, 74630645695, 74634245935, 74637778175,
                                               74641291992, 74644794232, 74648275157, 74651575397,
                                               74654807637, 74658007877, 74661176117, 74664345357};
    for (auto const& timestamp : simulatedVsyncs) {
        vrrTracker.addVsyncTimestamp(timestamp);
    }
    auto slope = vrrTracker.getVSyncPredictionModel().slope;
    // Without using the idealPeriod for the calculation of the VSync predictor mode the
    // the slope would be 3343031
    EXPECT_THAT(slope, IsCloseTo(4347805, mMaxRoundingError));
    EXPECT_FALSE(vrrTracker.needsMoreSamples());

    auto lastVsync = 74664345357;
    // Add valid VSyncs to replace the drifted VSyncs
    for (int i = 0; i <= kHistorySize; i++) {
        lastVsync += minFrameIntervalNs;
        EXPECT_TRUE(vrrTracker.addVsyncTimestamp(lastVsync));
    }
    EXPECT_FALSE(vrrTracker.needsMoreSamples());
    slope = vrrTracker.getVSyncPredictionModel().slope;
    // Corrected slop is closer to the idealPeriod
    // when valid vsync are inserted otherwise this would still be 3349673
    EXPECT_THAT(slope, IsCloseTo(idealPeriodNs, mMaxRoundingError));
}

TEST_F(VSyncPredictorTest, vsyncsOutsideThresholdDoesNotCauseIncorrectPrediction) {
    auto constexpr idealPeriodNs = 8'333'333;
    auto constexpr minFrameIntervalNs = 8'333'333;
    auto constexpr idealPeriod = Fps::fromPeriodNsecs(idealPeriodNs);
    auto constexpr minFrameRate = Fps::fromPeriodNsecs(minFrameIntervalNs);
    hal::VrrConfig vrrConfig{.minFrameIntervalNs = minFrameIntervalNs};
    ftl::NonNull<DisplayModePtr> mode =
            ftl::as_non_null(createVrrDisplayMode(DisplayModeId(0), idealPeriod, vrrConfig));
    VSyncPredictor vrrTracker{std::make_unique<ClockWrapper>(mClock), mode, /*kHistorySize*/ 20,
                              kMinimumSamplesForPrediction, kOutlierTolerancePercent};
    vrrTracker.setRenderRate(minFrameRate, /*applyImmediately*/ true, /*frameRateOverrides*/ {});
    // Curated list of VSyncs that causes the VSync drift.
    std::vector<nsecs_t> const simulatedVsyncs{138174900755, 138191459948, 138208044322,
                                               138224542110, 138274263073, 138307385130,
                                               138340504271, 138373601849, 138406810105,
                                               138423328802, 138456671277, 138506075624,
                                               138539229192, 138555729687, 138572333412,
                                               138605437709, 138638546223, 138672005027,
                                               138704890886, 138737991954, 138771032579,
                                               138804248803, 138837327631, 138870443751,
                                               138903534923, 138936635912, 138969775912,
                                               139002829688, 139036008100};
    for (auto const timestamp : simulatedVsyncs) {
        vrrTracker.addVsyncTimestamp(timestamp);
    }
    auto model = vrrTracker.getVSyncPredictionModel();
    // slope would be 8278833 otherwise
    EXPECT_THAT(model.slope, IsCloseTo(8277270, mMaxRoundingError));
    // intercept would be 41881 otherwise
    EXPECT_THAT(model.intercept, IsCloseTo(-4026, mMaxRoundingError));
    EXPECT_FALSE(vrrTracker.needsMoreSamples());

    EXPECT_TRUE(vrrTracker.addVsyncTimestamp(139069133230));
    EXPECT_FALSE(vrrTracker.needsMoreSamples());
    model = vrrTracker.getVSyncPredictionModel();
    // slope would be 8309405 otherwise with just idealPeriod
    EXPECT_THAT(model.slope, IsCloseTo(8278712, mMaxRoundingError));
    // intercept would be -178060 otherwise
    EXPECT_THAT(model.intercept, IsCloseTo(-21585, mMaxRoundingError));
}

TEST_F(VSyncPredictorTest, handlesVsyncChange) {
    auto const fastPeriod = 100;
    auto const fastTimeBase = 100;
    auto const slowPeriod = 400;
    auto const slowTimeBase = 800;
    auto const simulatedVsyncsFast =
            generateVsyncTimestamps(kMinimumSamplesForPrediction, fastPeriod, fastTimeBase);
    auto const simulatedVsyncsSlow =
            generateVsyncTimestamps(kMinimumSamplesForPrediction, slowPeriod, slowTimeBase);

    tracker.setDisplayModePtr(displayMode(fastPeriod));
    for (auto const& timestamp : simulatedVsyncsFast) {
        tracker.addVsyncTimestamp(timestamp);
    }

    auto const mMaxRoundingError = 100;
    auto model = tracker.getVSyncPredictionModel();
    EXPECT_THAT(model.slope, IsCloseTo(fastPeriod, mMaxRoundingError));
    EXPECT_THAT(model.intercept, IsCloseTo(0, mMaxRoundingError));

    tracker.setDisplayModePtr(displayMode(slowPeriod));
    for (auto const& timestamp : simulatedVsyncsSlow) {
        tracker.addVsyncTimestamp(timestamp);
    }
    model = tracker.getVSyncPredictionModel();
    EXPECT_THAT(model.slope, IsCloseTo(slowPeriod, mMaxRoundingError));
    EXPECT_THAT(model.intercept, IsCloseTo(0, mMaxRoundingError));
}

TEST_F(VSyncPredictorTest, willBeAccurateUsingPriorResultsForRate) {
    auto const fastPeriod = 101000;
    auto const fastTimeBase = fastPeriod - 500;
    auto const fastPeriod2 = 99000;

    auto const slowPeriod = 400000;
    auto const slowTimeBase = 800000 - 201;
    auto const simulatedVsyncsFast =
            generateVsyncTimestamps(kMinimumSamplesForPrediction, fastPeriod, fastTimeBase);
    auto const simulatedVsyncsSlow =
            generateVsyncTimestamps(kMinimumSamplesForPrediction, slowPeriod, slowTimeBase);
    auto const simulatedVsyncsFast2 =
            generateVsyncTimestamps(kMinimumSamplesForPrediction, fastPeriod2, fastTimeBase);

    auto idealPeriod = 100000;
    tracker.setDisplayModePtr(displayMode(idealPeriod));
    for (auto const& timestamp : simulatedVsyncsFast) {
        tracker.addVsyncTimestamp(timestamp);
    }
    auto model = tracker.getVSyncPredictionModel();
    EXPECT_THAT(model.slope, Eq(fastPeriod));
    EXPECT_THAT(model.intercept, Eq(0));

    tracker.setDisplayModePtr(displayMode(slowPeriod));
    for (auto const& timestamp : simulatedVsyncsSlow) {
        tracker.addVsyncTimestamp(timestamp);
    }

    // we had a model for 100ns mPeriod before, use that until the new samples are
    // sufficiently built up
    tracker.setDisplayModePtr(displayMode(idealPeriod));
    model = tracker.getVSyncPredictionModel();
    EXPECT_THAT(model.slope, Eq(fastPeriod));
    EXPECT_THAT(model.intercept, Eq(0));

    for (auto const& timestamp : simulatedVsyncsFast2) {
        tracker.addVsyncTimestamp(timestamp);
    }
    model = tracker.getVSyncPredictionModel();
    EXPECT_THAT(model.slope, Eq(fastPeriod2));
    EXPECT_THAT(model.intercept, Eq(0));
}

TEST_F(VSyncPredictorTest, idealModelPredictionsBeforeRegressionModelIsBuilt) {
    auto const simulatedVsyncs =
            generateVsyncTimestamps(kMinimumSamplesForPrediction + 1, mPeriod, 0);
    nsecs_t const mNow = 0;
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow), Eq(mPeriod));

    nsecs_t const aBitOfTime = 422;

    for (auto i = 0; i < kMinimumSamplesForPrediction; i++) {
        tracker.addVsyncTimestamp(simulatedVsyncs[i]);
        EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(simulatedVsyncs[i] + aBitOfTime),
                    Eq(mPeriod + simulatedVsyncs[i]));
    }

    for (auto i = kMinimumSamplesForPrediction; i < simulatedVsyncs.size(); i++) {
        tracker.addVsyncTimestamp(simulatedVsyncs[i]);
        EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(simulatedVsyncs[i] + aBitOfTime),
                    Eq(mPeriod + simulatedVsyncs[i]));
    }
}

// See b/145667109, and comment in prod code under test.
TEST_F(VSyncPredictorTest, doesNotPredictBeforeTimePointWithHigherIntercept) {
    std::vector<nsecs_t> const simulatedVsyncs{
            158929578733000,
            158929306806205, // oldest TS in ringbuffer
            158929650879052, 158929661969209, 158929684198847, 158929695268171, 158929706370359,
    };
    auto const idealPeriod = 11111111;

    tracker.setDisplayModePtr(displayMode(idealPeriod));
    for (auto const& timestamp : simulatedVsyncs) {
        tracker.addVsyncTimestamp(timestamp);
    }

    auto [slope, intercept] = tracker.getVSyncPredictionModel();
    EXPECT_THAT(slope, IsCloseTo(11603853, mMaxRoundingError));
    EXPECT_THAT(intercept, IsCloseTo(1016896, mMaxRoundingError));

    // (timePoint - oldestTS) % expectedPeriod works out to be: 10702663
    // (timePoint - oldestTS) / expectedPeriod works out to be: 37.96
    // so failure to account for the offset will floor the ordinal to 37, which was in the past.
    auto const timePoint = 158929728723871;
    auto const prediction = tracker.nextAnticipatedVSyncTimeFrom(timePoint);
    EXPECT_THAT(prediction, Ge(timePoint));
}

// See b/151146131
TEST_F(VSyncPredictorTest, hasEnoughPrecision) {
    const auto mode = displayMode(mPeriod);
    VSyncPredictor tracker{std::make_unique<ClockWrapper>(mClock), mode, 20,
                           kMinimumSamplesForPrediction, kOutlierTolerancePercent};
    std::vector<nsecs_t> const simulatedVsyncs{840873348817, 840890049444, 840906762675,
                                               840923581635, 840940161584, 840956868096,
                                               840973702473, 840990256277, 841007116851,
                                               841023722530, 841040452167, 841057073002,
                                               841073800920, 841090474360, 841107278632,
                                               841123898634, 841140750875, 841157287127,
                                               841591357014, 840856664232

    };
    auto const idealPeriod = 16666666;
    auto const expectedPeriod = 16698426;
    auto const expectedIntercept = 58055;

    tracker.setDisplayModePtr(displayMode(idealPeriod));
    for (auto const& timestamp : simulatedVsyncs) {
        tracker.addVsyncTimestamp(timestamp);
    }

    auto [slope, intercept] = tracker.getVSyncPredictionModel();
    EXPECT_THAT(slope, IsCloseTo(expectedPeriod, mMaxRoundingError));
    EXPECT_THAT(intercept, IsCloseTo(expectedIntercept, mMaxRoundingError));
}

TEST_F(VSyncPredictorTest, resetsWhenInstructed) {
    auto const idealPeriod = 10000;
    auto const realPeriod = 10500;
    tracker.setDisplayModePtr(displayMode(idealPeriod));
    for (auto i = 0; i < kMinimumSamplesForPrediction; i++) {
        tracker.addVsyncTimestamp(i * realPeriod);
    }

    EXPECT_THAT(tracker.getVSyncPredictionModel().slope, IsCloseTo(realPeriod, mMaxRoundingError));
    tracker.resetModel();
    EXPECT_THAT(tracker.getVSyncPredictionModel().slope, IsCloseTo(idealPeriod, mMaxRoundingError));
}

TEST_F(VSyncPredictorTest, slopeAlwaysValid) {
    constexpr auto kNumVsyncs = 100;
    auto invalidPeriod = mPeriod;
    auto now = 0;
    for (int i = 0; i < kNumVsyncs; i++) {
        tracker.addVsyncTimestamp(now);
        now += invalidPeriod;
        invalidPeriod *= 0.9f;

        auto [slope, intercept] = tracker.getVSyncPredictionModel();
        EXPECT_THAT(slope, IsCloseTo(mPeriod, mPeriod * kOutlierTolerancePercent / 100.f));

        // When VsyncPredictor returns the period it means that it doesn't know how to predict and
        // it needs to get more samples
        if (slope == mPeriod && intercept == 0) {
            EXPECT_TRUE(tracker.needsMoreSamples());
        }
    }
}

constexpr nsecs_t operator""_years(unsigned long long years) noexcept {
    using namespace std::chrono_literals;
    return years * 365 * 24 * 3600 *
            std::chrono::duration_cast<std::chrono::nanoseconds>(1s).count();
}
TEST_F(VSyncPredictorTest, aPhoneThatHasBeenAroundAWhileCanStillComputePeriod) {
    constexpr nsecs_t timeBase = 100_years;

    for (auto i = 0; i < kHistorySize; i++) {
        tracker.addVsyncTimestamp(timeBase + i * mPeriod);
    }
    auto [slope, intercept] = tracker.getVSyncPredictionModel();
    EXPECT_THAT(slope, IsCloseTo(mPeriod, mMaxRoundingError));
    EXPECT_THAT(intercept, Eq(0));
}

TEST_F(VSyncPredictorTest, isVSyncInPhase) {
    auto last = mNow;
    auto const bias = 10;
    for (auto i = 0u; i < kMinimumSamplesForPrediction; i++) {
        EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow), Eq(last + mPeriod));
        mNow += mPeriod - bias;
        last = mNow;
        tracker.addVsyncTimestamp(mNow);
        mNow += bias;
    }

    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow), Eq(mNow + mPeriod - bias));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow + 100), Eq(mNow + mPeriod - bias));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow + 990), Eq(mNow + 2 * mPeriod - bias));

    const auto maxDivisor = 5;
    const auto maxPeriods = 15;
    for (int divisor = 1; divisor < maxDivisor; divisor++) {
        for (int i = 0; i < maxPeriods; i++) {
            const bool expectedInPhase = ((kMinimumSamplesForPrediction - 1 + i) % divisor) == 0;
            EXPECT_THAT(expectedInPhase,
                        isVSyncInPhase(tracker, mNow + i * mPeriod - bias,
                                       Fps::fromPeriodNsecs(divisor * mPeriod)))
                    << "vsync at " << mNow + (i + 1) * mPeriod - bias << " is "
                    << (expectedInPhase ? "not " : "") << "in phase for divisor " << divisor;
        }
    }
}

TEST_F(VSyncPredictorTest, isVSyncInPhaseWithRenderRate) {
    auto last = mNow;
    for (auto i = 0u; i < kMinimumSamplesForPrediction; i++) {
        EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow), Eq(last + mPeriod));
        mNow += mPeriod;
        last = mNow;
        tracker.addVsyncTimestamp(mNow);
    }

    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow), Eq(mNow + mPeriod));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow + mPeriod), Eq(mNow + 2 * mPeriod));

    const auto renderRateFps = Fps::fromPeriodNsecs(mPeriod * 2);
    tracker.setRenderRate(renderRateFps, /*applyImmediately*/ true, /*frameRateOverrides*/ {});

    EXPECT_FALSE(isVSyncInPhase(tracker, mNow, renderRateFps));
    EXPECT_TRUE(isVSyncInPhase(tracker, mNow + mPeriod, renderRateFps));
    EXPECT_FALSE(isVSyncInPhase(tracker, mNow + 2 * mPeriod, renderRateFps));
    EXPECT_TRUE(isVSyncInPhase(tracker, mNow + 3 * mPeriod, renderRateFps));
}

TEST_F(VSyncPredictorTest, isVSyncInPhaseForDivisors) {
    auto last = mNow;
    for (auto i = 0u; i < kMinimumSamplesForPrediction; i++) {
        EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow), Eq(last + mPeriod));
        mNow += mPeriod;
        last = mNow;
        tracker.addVsyncTimestamp(mNow);
    }

    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow), Eq(mNow + mPeriod));

    EXPECT_TRUE(isVSyncInPhase(tracker, mNow + 1 * mPeriod, Fps::fromPeriodNsecs(mPeriod * 2)));
    EXPECT_FALSE(isVSyncInPhase(tracker, mNow + 2 * mPeriod, Fps::fromPeriodNsecs(mPeriod * 2)));
    EXPECT_TRUE(isVSyncInPhase(tracker, mNow + 3 * mPeriod, Fps::fromPeriodNsecs(mPeriod * 2)));

    EXPECT_FALSE(isVSyncInPhase(tracker, mNow + 5 * mPeriod, Fps::fromPeriodNsecs(mPeriod * 4)));
    EXPECT_TRUE(isVSyncInPhase(tracker, mNow + 3 * mPeriod, Fps::fromPeriodNsecs(mPeriod * 4)));
    EXPECT_FALSE(isVSyncInPhase(tracker, mNow + 4 * mPeriod, Fps::fromPeriodNsecs(mPeriod * 4)));
    EXPECT_FALSE(isVSyncInPhase(tracker, mNow + 6 * mPeriod, Fps::fromPeriodNsecs(mPeriod * 4)));
    EXPECT_TRUE(isVSyncInPhase(tracker, mNow + 7 * mPeriod, Fps::fromPeriodNsecs(mPeriod * 4)));
}

TEST_F(VSyncPredictorTest, inconsistentVsyncValueIsFlushedEventually) {
    EXPECT_TRUE(tracker.addVsyncTimestamp(600));
    EXPECT_TRUE(tracker.needsMoreSamples());

    EXPECT_FALSE(tracker.addVsyncTimestamp(mNow += mPeriod));

    for (auto i = 0u; i < kMinimumSamplesForPrediction; i++) {
        EXPECT_TRUE(tracker.needsMoreSamples());
        EXPECT_TRUE(tracker.addVsyncTimestamp(mNow += mPeriod));
    }

    EXPECT_FALSE(tracker.needsMoreSamples());
}

TEST_F(VSyncPredictorTest, knownVsyncIsUpdated) {
    EXPECT_TRUE(tracker.addVsyncTimestamp(600));
    EXPECT_TRUE(tracker.needsMoreSamples());
    EXPECT_EQ(600, tracker.nextAnticipatedVSyncTimeFrom(mNow));

    EXPECT_FALSE(tracker.addVsyncTimestamp(mNow += mPeriod));
    EXPECT_EQ(mNow + 1000, tracker.nextAnticipatedVSyncTimeFrom(mNow));

    for (auto i = 0u; i < kMinimumSamplesForPrediction; i++) {
        EXPECT_TRUE(tracker.needsMoreSamples());
        EXPECT_TRUE(tracker.addVsyncTimestamp(mNow += mPeriod));
        EXPECT_EQ(mNow + 1000, tracker.nextAnticipatedVSyncTimeFrom(mNow));
    }

    EXPECT_FALSE(tracker.needsMoreSamples());
    EXPECT_EQ(mNow + 1000, tracker.nextAnticipatedVSyncTimeFrom(mNow));
}

TEST_F(VSyncPredictorTest, robustToDuplicateTimestamps_60hzRealTraceData) {
    // these are real vsync timestamps from b/190331974 which caused vsync predictor
    // period to spike to 18ms due to very close timestamps
    std::vector<nsecs_t> const simulatedVsyncs{
            198353408177, 198370074844, 198371400000, 198374274000, 198390941000, 198407565000,
            198540887994, 198607538588, 198624218276, 198657655939, 198674224176, 198690880955,
            198724204319, 198740988133, 198758166681, 198790869196, 198824205052, 198840871678,
            198857715631, 198890885797, 198924199640, 198940873834, 198974204401,
    };
    auto constexpr idealPeriod = 16'666'666;

    tracker.setDisplayModePtr(displayMode(idealPeriod));
    for (auto const& timestamp : simulatedVsyncs) {
        tracker.addVsyncTimestamp(timestamp);
    }
    auto [slope, intercept] = tracker.getVSyncPredictionModel();
    EXPECT_THAT(slope, IsCloseTo(16664349, mMaxRoundingError));
    EXPECT_THAT(intercept, IsCloseTo(38082, mMaxRoundingError));
}

TEST_F(VSyncPredictorTest, setRenderRateIsRespected) {
    auto last = mNow;
    for (auto i = 0u; i < kMinimumSamplesForPrediction; i++) {
        EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow), Eq(last + mPeriod));
        mNow += mPeriod;
        last = mNow;
        tracker.addVsyncTimestamp(mNow);
    }

    tracker.setRenderRate(Fps::fromPeriodNsecs(3 * mPeriod), /*applyImmediately*/ false,
                          /*frameRateOverrides*/ {});

    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow), Eq(mNow + 3 * mPeriod));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow + 100), Eq(mNow + 3 * mPeriod));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow + 1100), Eq(mNow + 3 * mPeriod));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow + 2100), Eq(mNow + 3 * mPeriod));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow + 3100), Eq(mNow + 6 * mPeriod));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow + 4100), Eq(mNow + 6 * mPeriod));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow + 5100), Eq(mNow + 6 * mPeriod));
}

TEST_F(VSyncPredictorTest, setRenderRateIsIgnoredIfNotDivisor) {
    auto last = mNow;
    for (auto i = 0u; i < kMinimumSamplesForPrediction; i++) {
        EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow), Eq(last + mPeriod));
        mNow += mPeriod;
        last = mNow;
        tracker.addVsyncTimestamp(mNow);
    }

    tracker.setRenderRate(Fps::fromPeriodNsecs(3.5f * mPeriod), /*applyImmediately*/ false,
                          /*frameRateOverrides*/ {});

    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow), Eq(mNow + mPeriod));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow + 100), Eq(mNow + mPeriod));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow + 1100), Eq(mNow + 2 * mPeriod));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow + 2100), Eq(mNow + 3 * mPeriod));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow + 3100), Eq(mNow + 4 * mPeriod));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow + 4100), Eq(mNow + 5 * mPeriod));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(mNow + 5100), Eq(mNow + 6 * mPeriod));
}

TEST_F(VSyncPredictorTest, setRenderRateWhenRenderRateGoesDown) {
    const int32_t kGroup = 0;
    const auto kResolution = ui::Size(1920, 1080);
    const auto vsyncRate = Fps::fromPeriodNsecs(500);
    const auto minFrameRate = Fps::fromPeriodNsecs(1000);
    hal::VrrConfig vrrConfig;
    vrrConfig.minFrameIntervalNs = minFrameRate.getPeriodNsecs();
    const ftl::NonNull<DisplayModePtr> kMode =
            ftl::as_non_null(createDisplayModeBuilder(DisplayModeId(0), vsyncRate, kGroup,
                                                      kResolution, DEFAULT_DISPLAY_ID)
                                     .setVrrConfig(std::move(vrrConfig))
                                     .build());

    VSyncPredictor vrrTracker{std::make_unique<ClockWrapper>(mClock), kMode, kHistorySize,
                              kMinimumSamplesForPrediction, kOutlierTolerancePercent};

    Fps frameRate = Fps::fromPeriodNsecs(1000);
    vrrTracker.setRenderRate(frameRate, /*applyImmediately*/ false, /*frameRateOverrides*/ {});
    vrrTracker.addVsyncTimestamp(0);
    EXPECT_EQ(1000, vrrTracker.nextAnticipatedVSyncTimeFrom(700));
    EXPECT_EQ(2000, vrrTracker.nextAnticipatedVSyncTimeFrom(1000, 1000));

    frameRate = Fps::fromPeriodNsecs(3000);
    vrrTracker.setRenderRate(frameRate, /*applyImmediately*/ false, /*frameRateOverrides*/ {});
    EXPECT_TRUE(isVSyncInPhase(vrrTracker, 2000, frameRate));
}

TEST_F(VSyncPredictorTest, setRenderRateHighIsAppliedImmediately) {
    const int32_t kGroup = 0;
    const auto kResolution = ui::Size(1920, 1080);
    const auto vsyncRate = Fps::fromPeriodNsecs(500);
    const auto minFrameRate = Fps::fromPeriodNsecs(1000);
    hal::VrrConfig vrrConfig;
    vrrConfig.minFrameIntervalNs = minFrameRate.getPeriodNsecs();
    const ftl::NonNull<DisplayModePtr> kMode =
            ftl::as_non_null(createDisplayModeBuilder(DisplayModeId(0), vsyncRate, kGroup,
                                                      kResolution, DEFAULT_DISPLAY_ID)
                                     .setVrrConfig(std::move(vrrConfig))
                                     .build());

    VSyncPredictor vrrTracker{std::make_unique<ClockWrapper>(mClock), kMode, kHistorySize,
                              kMinimumSamplesForPrediction, kOutlierTolerancePercent};

    vrrTracker.setRenderRate(Fps::fromPeriodNsecs(1000), /*applyImmediately*/ false,
                             /*frameRateOverrides*/ {});
    vrrTracker.addVsyncTimestamp(0);
    EXPECT_EQ(1000, vrrTracker.nextAnticipatedVSyncTimeFrom(700));
    EXPECT_EQ(2000, vrrTracker.nextAnticipatedVSyncTimeFrom(1000, 1000));

    // commit to a vsync in the future
    EXPECT_EQ(6000, vrrTracker.nextAnticipatedVSyncTimeFrom(5000, 5000));

    vrrTracker.setRenderRate(Fps::fromPeriodNsecs(2000), /*applyImmediately*/ false,
                             /*frameRateOverrides*/ {});
    EXPECT_EQ(5000, vrrTracker.nextAnticipatedVSyncTimeFrom(4000, 4000));
    EXPECT_EQ(6000, vrrTracker.nextAnticipatedVSyncTimeFrom(5000, 5000));
    EXPECT_EQ(8000, vrrTracker.nextAnticipatedVSyncTimeFrom(6000, 6000));

    EXPECT_EQ(12000, vrrTracker.nextAnticipatedVSyncTimeFrom(10000, 10000));

    vrrTracker.setRenderRate(Fps::fromPeriodNsecs(3500), /*applyImmediately*/ false,
                             /*frameRateOverrides*/ {});
    EXPECT_EQ(5000, vrrTracker.nextAnticipatedVSyncTimeFrom(4000, 4000));
    EXPECT_EQ(6000, vrrTracker.nextAnticipatedVSyncTimeFrom(5000, 5000));
    EXPECT_EQ(8000, vrrTracker.nextAnticipatedVSyncTimeFrom(6000, 6000));
    EXPECT_EQ(10000, vrrTracker.nextAnticipatedVSyncTimeFrom(8000, 8000));
    EXPECT_EQ(12000, vrrTracker.nextAnticipatedVSyncTimeFrom(10000, 10000));
    EXPECT_EQ(15500, vrrTracker.nextAnticipatedVSyncTimeFrom(12000, 12000));
    EXPECT_EQ(19000, vrrTracker.nextAnticipatedVSyncTimeFrom(15500, 15500));

    vrrTracker.setRenderRate(Fps::fromPeriodNsecs(2500), /*applyImmediately*/ false,
                             /*frameRateOverrides*/ {});
    EXPECT_EQ(5000, vrrTracker.nextAnticipatedVSyncTimeFrom(4000, 4000));
    EXPECT_EQ(6000, vrrTracker.nextAnticipatedVSyncTimeFrom(5000, 5000));
    EXPECT_EQ(8000, vrrTracker.nextAnticipatedVSyncTimeFrom(6000, 6000));
    EXPECT_EQ(10000, vrrTracker.nextAnticipatedVSyncTimeFrom(8000, 8000));
    EXPECT_EQ(12000, vrrTracker.nextAnticipatedVSyncTimeFrom(10000, 10000));
    EXPECT_EQ(15500, vrrTracker.nextAnticipatedVSyncTimeFrom(12000, 12000));
    EXPECT_EQ(19000, vrrTracker.nextAnticipatedVSyncTimeFrom(15500, 15500));
    EXPECT_EQ(21500, vrrTracker.nextAnticipatedVSyncTimeFrom(19000, 19000));

    vrrTracker.setRenderRate(Fps::fromPeriodNsecs(1000), /*applyImmediately*/ false,
                             /*frameRateOverrides*/ {});
    EXPECT_EQ(5500, vrrTracker.nextAnticipatedVSyncTimeFrom(4000, 4000));
    EXPECT_EQ(6500, vrrTracker.nextAnticipatedVSyncTimeFrom(5000, 5000));
    EXPECT_EQ(7500, vrrTracker.nextAnticipatedVSyncTimeFrom(6000, 6000));
    EXPECT_EQ(9500, vrrTracker.nextAnticipatedVSyncTimeFrom(8000, 8000));
    EXPECT_EQ(11500, vrrTracker.nextAnticipatedVSyncTimeFrom(10000, 10000));
    EXPECT_EQ(13500, vrrTracker.nextAnticipatedVSyncTimeFrom(12000, 12000));
    EXPECT_EQ(16500, vrrTracker.nextAnticipatedVSyncTimeFrom(15500, 15500));
    EXPECT_EQ(20500, vrrTracker.nextAnticipatedVSyncTimeFrom(19000, 19000));

    // matches the previous cadence
    EXPECT_EQ(21500, vrrTracker.nextAnticipatedVSyncTimeFrom(20500, 20500));
}

TEST_F(VSyncPredictorTest, minFramePeriodDoesntApplyWhenSameWithRefreshRate) {
    const int32_t kGroup = 0;
    const auto kResolution = ui::Size(1920, 1080);
    const auto vsyncRate = Fps::fromPeriodNsecs(1000);
    const auto minFrameRate = Fps::fromPeriodNsecs(1000);
    hal::VrrConfig vrrConfig;
    vrrConfig.minFrameIntervalNs = minFrameRate.getPeriodNsecs();
    const ftl::NonNull<DisplayModePtr> kMode =
            ftl::as_non_null(createDisplayModeBuilder(DisplayModeId(0), vsyncRate, kGroup,
                                                      kResolution, DEFAULT_DISPLAY_ID)
                                     .setVrrConfig(std::move(vrrConfig))
                                     .build());

    VSyncPredictor vrrTracker{std::make_unique<ClockWrapper>(mClock), kMode, kHistorySize,
                              kMinimumSamplesForPrediction, kOutlierTolerancePercent};

    vrrTracker.setRenderRate(Fps::fromPeriodNsecs(1000), /*applyImmediately*/ false,
                             /*frameRateOverrides*/ {});
    vrrTracker.addVsyncTimestamp(0);
    EXPECT_EQ(1000, vrrTracker.nextAnticipatedVSyncTimeFrom(700));
    EXPECT_EQ(2000, vrrTracker.nextAnticipatedVSyncTimeFrom(1000, 1000));

    // Assume that the last vsync is wrong due to a vsync drift. It shouldn't matter.
    EXPECT_EQ(2000, vrrTracker.nextAnticipatedVSyncTimeFrom(1000, 1700));
}

TEST_F(VSyncPredictorTest, setRenderRateExplicitAppliedImmediately) {
    const int32_t kGroup = 0;
    const auto kResolution = ui::Size(1920, 1080);
    const auto vsyncRate = Fps::fromPeriodNsecs(500);
    const auto minFrameRate = Fps::fromPeriodNsecs(1000);
    hal::VrrConfig vrrConfig;
    vrrConfig.minFrameIntervalNs = minFrameRate.getPeriodNsecs();
    const ftl::NonNull<DisplayModePtr> kMode =
            ftl::as_non_null(createDisplayModeBuilder(DisplayModeId(0), vsyncRate, kGroup,
                                                      kResolution, DEFAULT_DISPLAY_ID)
                                     .setVrrConfig(std::move(vrrConfig))
                                     .build());

    VSyncPredictor vrrTracker{std::make_unique<ClockWrapper>(mClock), kMode, kHistorySize,
                              kMinimumSamplesForPrediction, kOutlierTolerancePercent};

    vrrTracker.setRenderRate(Fps::fromPeriodNsecs(1000), /*applyImmediately*/ false,
                             /*frameRateOverrides*/ {});
    vrrTracker.addVsyncTimestamp(0);
    EXPECT_EQ(1000, vrrTracker.nextAnticipatedVSyncTimeFrom(700));
    EXPECT_EQ(2000, vrrTracker.nextAnticipatedVSyncTimeFrom(1000, 1000));

    // commit to a vsync in the future
    EXPECT_EQ(6000, vrrTracker.nextAnticipatedVSyncTimeFrom(5000, 2000));

    vrrTracker.setRenderRate(Fps::fromPeriodNsecs(2000), /*applyImmediately*/ true,
                             /*frameRateOverrides*/ {});
    EXPECT_EQ(5000, vrrTracker.nextAnticipatedVSyncTimeFrom(4000));
    EXPECT_EQ(7000, vrrTracker.nextAnticipatedVSyncTimeFrom(5000, 5000));
    EXPECT_EQ(9000, vrrTracker.nextAnticipatedVSyncTimeFrom(7000, 7000));
}

TEST_F(VSyncPredictorTest, setRenderRateFreezesAtAlignedSequence) {
    const auto refreshRate = Fps::fromPeriodNsecs(500);
    auto minFrameRate = Fps::fromPeriodNsecs(1000);
    const auto override1 = Fps::fromPeriodNsecs(2000);
    const auto override2 = Fps::fromPeriodNsecs(4000);
    const std::vector<FrameRateOverride> frameRateOverrides =
            {{.uid = 1, .frameRateHz = override1.getValue()},
             {.uid = 2, .frameRateHz = override2.getValue()}};

    hal::VrrConfig vrrConfig{.minFrameIntervalNs =
                                     static_cast<int32_t>(minFrameRate.getPeriodNsecs())};

    ftl::NonNull<DisplayModePtr> mode =
            ftl::as_non_null(createVrrDisplayMode(DisplayModeId(0), refreshRate, vrrConfig));
    VSyncPredictor vrrTracker{std::make_unique<ClockWrapper>(mClock), mode, kHistorySize,
                              kMinimumSamplesForPrediction, kOutlierTolerancePercent};
    vrrTracker.setRenderRate(override1, /*applyImmediately*/ false, frameRateOverrides);

    EXPECT_THAT(vrrTracker.nextAnticipatedVSyncTimeFrom(500), Eq(1000));
    EXPECT_THAT(vrrTracker.nextAnticipatedVSyncTimeFrom(1000), Eq(3000));

    vrrTracker.setRenderRate(override2, /*applyImmediately*/ false, frameRateOverrides);
    EXPECT_THAT(vrrTracker.nextAnticipatedVSyncTimeFrom(3000), Eq(5000));
    // Aligns on the second vsync after setRenderRate and now rate is 4000
    EXPECT_THAT(vrrTracker.nextAnticipatedVSyncTimeFrom(5000), Eq(9000));
    EXPECT_THAT(vrrTracker.nextAnticipatedVSyncTimeFrom(9000), Eq(13000));

    vrrTracker.setRenderRate(override1, /*applyImmediately*/ false, frameRateOverrides);
    // Aligns immediately for 2000 rate as it aligns on each 4000
    EXPECT_THAT(vrrTracker.nextAnticipatedVSyncTimeFrom(13000), Eq(15000));
    EXPECT_THAT(vrrTracker.nextAnticipatedVSyncTimeFrom(15000), Eq(17000));
}

TEST_F(VSyncPredictorTest, setFrameRateOverridesUpdatesTimelinePhase) {
    SET_FLAG_FOR_TEST(flags::bugfix_vsync_predictor_phase_mismatch, true);
    const auto refreshRate = Fps::fromPeriodNsecs(500);
    const auto minFrameRate = Fps::fromPeriodNsecs(1000);
    const auto override1 = Fps::fromPeriodNsecs(2000);
    const auto override2 = Fps::fromPeriodNsecs(4000);
    const std::vector<FrameRateOverride> initialOverrides = {
            {.uid = 1, .frameRateHz = override1.getValue()}};
    const std::vector<FrameRateOverride> updatedOverrides = {{.uid = 1,
                                                              .frameRateHz = override1.getValue()},
                                                             {.uid = 2,
                                                              .frameRateHz = override2.getValue()}};

    hal::VrrConfig vrrConfig{.minFrameIntervalNs =
                                     static_cast<int32_t>(minFrameRate.getPeriodNsecs())};

    ftl::NonNull<DisplayModePtr> mode =
            ftl::as_non_null(createVrrDisplayMode(DisplayModeId(0), refreshRate, vrrConfig));
    VSyncPredictor vrrTracker{std::make_unique<ClockWrapper>(mClock), mode, kHistorySize,
                              kMinimumSamplesForPrediction, kOutlierTolerancePercent};

    vrrTracker.setRenderRate(override1, /*applyImmediately*/ false, initialOverrides);
    EXPECT_THAT(vrrTracker.nextAnticipatedVSyncTimeFrom(500), Eq(1000));
    EXPECT_TRUE(vrrTracker.isVsyncValid(TimePoint::fromNs(4750), 1));

    // Update overrides on the tracker without calling setRenderRate directly
    vrrTracker.setFrameRateOverrides(updatedOverrides);
    vrrTracker.setRenderRate(override2, /*applyImmediately*/ false, {});
    EXPECT_THAT(vrrTracker.nextAnticipatedVSyncTimeFrom(3000), Eq(5000));
    EXPECT_THAT(vrrTracker.nextAnticipatedVSyncTimeFrom(5000), Eq(9000));
    EXPECT_TRUE(vrrTracker.isVsyncValid(TimePoint::fromNs(8750), 2));
}

TEST_F(VSyncPredictorTest, setRenderRateClearsFrameRateOverrides) {
    SET_FLAG_FOR_TEST(flags::bugfix_vsync_predictor_phase_mismatch, true);
    const auto refreshRate = Fps::fromPeriodNsecs(500);
    const auto minFrameRate = Fps::fromPeriodNsecs(1000);
    const auto overrideFps = Fps::fromPeriodNsecs(2000);
    const std::vector<FrameRateOverride> initialOverrides = {
            {.uid = 1, .frameRateHz = overrideFps.getValue()}};

    hal::VrrConfig vrrConfig{.minFrameIntervalNs =
                                     static_cast<int32_t>(minFrameRate.getPeriodNsecs())};
    ftl::NonNull<DisplayModePtr> mode =
            ftl::as_non_null(createVrrDisplayMode(DisplayModeId(0), refreshRate, vrrConfig));
    VSyncPredictor vrrTracker{std::make_unique<ClockWrapper>(mClock), mode, kHistorySize,
                              kMinimumSamplesForPrediction, kOutlierTolerancePercent};

    vrrTracker.setRenderRate(overrideFps, /*applyImmediately*/ false, initialOverrides);
    EXPECT_THAT(vrrTracker.nextAnticipatedVSyncTimeFrom(500), Eq(1000));

    EXPECT_TRUE(vrrTracker.isVsyncValid(TimePoint::fromNs(4750), 1));

    // Transition with explicitly empty overrides
    vrrTracker.setRenderRate(minFrameRate, /*applyImmediately*/ false, /*frameRateOverrides*/ {});

    // Overrides are now cleared: all vsyncs are valid for UID 1
    EXPECT_TRUE(vrrTracker.isVsyncValid(TimePoint::fromNs(5250), 1));
}

TEST_F(VSyncPredictorTest, setFrameRateOverridesOnlyAffectsActiveTimeline) {
    SET_FLAG_FOR_TEST(flags::bugfix_vsync_predictor_phase_mismatch, true);
    const auto refreshRate = Fps::fromPeriodNsecs(500);
    const auto minFrameRate = Fps::fromPeriodNsecs(1000);
    const auto override30 = Fps::fromPeriodNsecs(2000);
    const auto override60 = Fps::fromPeriodNsecs(1000);

    const std::vector<FrameRateOverride> oldOverrides = {
            {.uid = 1, .frameRateHz = override30.getValue()}};
    const std::vector<FrameRateOverride> newOverrides = {
            {.uid = 1, .frameRateHz = override60.getValue()}};

    hal::VrrConfig vrrConfig{.minFrameIntervalNs =
                                     static_cast<int32_t>(minFrameRate.getPeriodNsecs())};
    ftl::NonNull<DisplayModePtr> mode =
            ftl::as_non_null(createVrrDisplayMode(DisplayModeId(0), refreshRate, vrrConfig));
    VSyncPredictor vrrTracker{std::make_unique<ClockWrapper>(mClock), mode, kHistorySize,
                              kMinimumSamplesForPrediction, kOutlierTolerancePercent};

    vrrTracker.setRenderRate(override30, /*applyImmediately*/ false, oldOverrides);
    EXPECT_THAT(vrrTracker.nextAnticipatedVSyncTimeFrom(500), Eq(1000));

    // Create Timeline 1 with oldOverrides
    vrrTracker.setRenderRate(minFrameRate, /*applyImmediately*/ false, oldOverrides);

    // Update active timeline overrides to newOverrides (UID 1 -> 60Hz)
    vrrTracker.setFrameRateOverrides(newOverrides);

    // Active Timeline 1 validates against newOverrides (seq 7 + 1 = 8 -> 3750ns)
    EXPECT_TRUE(vrrTracker.isVsyncValid(TimePoint::fromNs(3750), 1));
}

TEST_F(VSyncPredictorTest, purgeAfterInactivityPreservesActiveOverrides) {
    SET_FLAG_FOR_TEST(flags::bugfix_vsync_predictor_phase_mismatch, true);
    const auto refreshRate = Fps::fromPeriodNsecs(500);
    const auto minFrameRate = Fps::fromPeriodNsecs(1000);
    const auto overrideFps = Fps::fromPeriodNsecs(2000);
    const std::vector<FrameRateOverride> overrides = {
            {.uid = 1, .frameRateHz = overrideFps.getValue()}};

    hal::VrrConfig vrrConfig{.minFrameIntervalNs =
                                     static_cast<int32_t>(minFrameRate.getPeriodNsecs())};
    ftl::NonNull<DisplayModePtr> mode =
            ftl::as_non_null(createVrrDisplayMode(DisplayModeId(0), refreshRate, vrrConfig));
    VSyncPredictor vrrTracker{std::make_unique<ClockWrapper>(mClock), mode, kHistorySize,
                              kMinimumSamplesForPrediction, kOutlierTolerancePercent};

    vrrTracker.setRenderRate(overrideFps, /*applyImmediately*/ false, overrides);
    EXPECT_THAT(vrrTracker.nextAnticipatedVSyncTimeFrom(500), Eq(1000));

    // Inactivity gap exceeding kEnoughFramesToBreakPhase (100ms)
    mClock->setNow(100000);

    const auto nextVsync = vrrTracker.nextAnticipatedVSyncTimeFrom(100000);
    EXPECT_GE(nextVsync, 100000);

    // Active overrides preserved on newly constructed timeline (100500 + 1500 = 102000ns, seq 204)
    EXPECT_TRUE(vrrTracker.isVsyncValid(TimePoint::fromNs(nextVsync + 1500), 1));
}

TEST_F(VSyncPredictorTest, freezeSequencePhaseUsesOldTimelineOverridesOnly) {
    SET_FLAG_FOR_TEST(flags::bugfix_vsync_predictor_phase_mismatch, true);
    const auto refreshRate = Fps::fromPeriodNsecs(500);
    const auto minFrameRate = Fps::fromPeriodNsecs(1000);
    const auto renderRate1 = Fps::fromPeriodNsecs(2000);
    const auto renderRate2 = Fps::fromPeriodNsecs(4000);
    const auto override8000 = Fps::fromPeriodNsecs(8000);

    const std::vector<FrameRateOverride> newOverrides = {
            {.uid = 1, .frameRateHz = override8000.getValue()}};

    hal::VrrConfig vrrConfig{.minFrameIntervalNs =
                                     static_cast<int32_t>(minFrameRate.getPeriodNsecs())};
    ftl::NonNull<DisplayModePtr> mode =
            ftl::as_non_null(createVrrDisplayMode(DisplayModeId(0), refreshRate, vrrConfig));
    VSyncPredictor vrrTracker{std::make_unique<ClockWrapper>(mClock), mode, kHistorySize,
                              kMinimumSamplesForPrediction, kOutlierTolerancePercent};

    vrrTracker.setRenderRate(renderRate1, /*applyImmediately*/ false, /*frameRateOverrides*/ {});
    EXPECT_THAT(vrrTracker.nextAnticipatedVSyncTimeFrom(500), Eq(1000));

    vrrTracker.setRenderRate(renderRate2, /*applyImmediately*/ false, newOverrides);
    EXPECT_THAT(vrrTracker.nextAnticipatedVSyncTimeFrom(1000), Eq(5000));
}

TEST_F(VSyncPredictorTest, clearTimestampsPreservesActiveOverrides) {
    SET_FLAG_FOR_TEST(flags::bugfix_vsync_predictor_phase_mismatch, true);
    const auto refreshRate = Fps::fromPeriodNsecs(500);
    const auto minFrameRate = Fps::fromPeriodNsecs(1000);
    const auto overrideFps = Fps::fromPeriodNsecs(2000);
    const std::vector<FrameRateOverride> overrides = {
            {.uid = 1, .frameRateHz = overrideFps.getValue()}};

    hal::VrrConfig vrrConfig{.minFrameIntervalNs =
                                     static_cast<int32_t>(minFrameRate.getPeriodNsecs())};
    ftl::NonNull<DisplayModePtr> mode =
            ftl::as_non_null(createVrrDisplayMode(DisplayModeId(0), refreshRate, vrrConfig));
    VSyncPredictor vrrTracker{std::make_unique<ClockWrapper>(mClock), mode, kHistorySize,
                              kMinimumSamplesForPrediction, kOutlierTolerancePercent};

    vrrTracker.setRenderRate(overrideFps, /*applyImmediately*/ false, overrides);
    vrrTracker.addVsyncTimestamp(1000);
    EXPECT_THAT(vrrTracker.nextAnticipatedVSyncTimeFrom(1000), Eq(1500));

    mClock->setNow(1000);
    vrrTracker.resetModel();

    const auto nextVsync = vrrTracker.nextAnticipatedVSyncTimeFrom(1000);
    EXPECT_TRUE(vrrTracker.isVsyncValid(TimePoint::fromNs(nextVsync), 1));
}

TEST_F(VSyncPredictorTest, selectsClosestVsyncAfterInactivity) {
    const int32_t kGroup = 0;
    const auto kResolution = ui::Size(1920, 1080);
    const auto vsyncRate = Fps::fromPeriodNsecs(500);
    const auto minFrameRate = Fps::fromPeriodNsecs(1000);
    hal::VrrConfig vrrConfig;
    vrrConfig.minFrameIntervalNs = minFrameRate.getPeriodNsecs();
    const ftl::NonNull<DisplayModePtr> kMode =
            ftl::as_non_null(createDisplayModeBuilder(DisplayModeId(0), vsyncRate, kGroup,
                                                      kResolution, DEFAULT_DISPLAY_ID)
                                     .setVrrConfig(std::move(vrrConfig))
                                     .build());

    VSyncPredictor vrrTracker{std::make_unique<ClockWrapper>(mClock), kMode, kHistorySize,
                              kMinimumSamplesForPrediction, kOutlierTolerancePercent};

    vrrTracker.setRenderRate(Fps::fromPeriodNsecs(5000), /*applyImmediately*/ false,
                             /*frameRateOverrides*/ {});
    vrrTracker.addVsyncTimestamp(0);
    EXPECT_EQ(5000, vrrTracker.nextAnticipatedVSyncTimeFrom(4700));
    EXPECT_EQ(10000, vrrTracker.nextAnticipatedVSyncTimeFrom(5000, 5000));

    mClock->setNow(50000);
    EXPECT_EQ(50500, vrrTracker.nextAnticipatedVSyncTimeFrom(50000, 10000));
}

TEST_F(VSyncPredictorTest, returnsCorrectVsyncWhenLastIsNot) {
    const int32_t kGroup = 0;
    const auto kResolution = ui::Size(1920, 1080);
    const auto vsyncRate = Fps::fromPeriodNsecs(500);
    const auto minFrameRate = Fps::fromPeriodNsecs(1000);
    hal::VrrConfig vrrConfig;
    vrrConfig.minFrameIntervalNs = minFrameRate.getPeriodNsecs();
    const ftl::NonNull<DisplayModePtr> kMode =
            ftl::as_non_null(createDisplayModeBuilder(DisplayModeId(0), vsyncRate, kGroup,
                                                      kResolution, DEFAULT_DISPLAY_ID)
                                     .setVrrConfig(std::move(vrrConfig))
                                     .build());

    VSyncPredictor vrrTracker{std::make_unique<ClockWrapper>(mClock), kMode, kHistorySize,
                              kMinimumSamplesForPrediction, kOutlierTolerancePercent};

    vrrTracker.setRenderRate(Fps::fromPeriodNsecs(1000), /*applyImmediately*/ false,
                             /*frameRateOverrides*/ {});
    vrrTracker.addVsyncTimestamp(0);
    EXPECT_EQ(2500, vrrTracker.nextAnticipatedVSyncTimeFrom(1234, 1234));
}

TEST_F(VSyncPredictorTest, adjustsVrrTimeline) {
    const int32_t kGroup = 0;
    const auto kResolution = ui::Size(1920, 1080);
    const auto refreshRate = Fps::fromPeriodNsecs(500);
    const auto minFrameRate = Fps::fromPeriodNsecs(1000);
    hal::VrrConfig vrrConfig;
    vrrConfig.minFrameIntervalNs = minFrameRate.getPeriodNsecs();
    const ftl::NonNull<DisplayModePtr> kMode =
            ftl::as_non_null(createDisplayModeBuilder(DisplayModeId(0), refreshRate, kGroup,
                                                      kResolution, DEFAULT_DISPLAY_ID)
                                     .setVrrConfig(std::move(vrrConfig))
                                     .build());

    VSyncPredictor vrrTracker{std::make_unique<ClockWrapper>(mClock), kMode, kHistorySize,
                              kMinimumSamplesForPrediction, kOutlierTolerancePercent};

    vrrTracker.setRenderRate(minFrameRate, /*applyImmediately*/ false, /*frameRateOverrides*/ {});
    vrrTracker.addVsyncTimestamp(0);
    EXPECT_EQ(1000, vrrTracker.nextAnticipatedVSyncTimeFrom(700));
    EXPECT_EQ(2000, vrrTracker.nextAnticipatedVSyncTimeFrom(1000));

    vrrTracker.onFrameBegin(TimePoint::fromNs(2000),
                            {TimePoint::fromNs(1500), TimePoint::fromNs(1500)});
    EXPECT_EQ(3500, vrrTracker.nextAnticipatedVSyncTimeFrom(2000, 2000));
    EXPECT_EQ(4500, vrrTracker.nextAnticipatedVSyncTimeFrom(3500, 3500));

    // Miss when starting 4500 and expect the next vsync will be at 5000 (next one)
    vrrTracker.onFrameBegin(TimePoint::fromNs(3500),
                            {TimePoint::fromNs(2500), TimePoint::fromNs(2500)});
    vrrTracker.onFrameMissed(TimePoint::fromNs(4500));
    EXPECT_EQ(5000, vrrTracker.nextAnticipatedVSyncTimeFrom(4500, 4500));
    EXPECT_EQ(6000, vrrTracker.nextAnticipatedVSyncTimeFrom(5000, 5000));

    vrrTracker.onFrameBegin(TimePoint::fromNs(7000),
                            {TimePoint::fromNs(6500), TimePoint::fromNs(6500)});
    EXPECT_EQ(8500, vrrTracker.nextAnticipatedVSyncTimeFrom(8000, 7000));
    EXPECT_EQ(9500, vrrTracker.nextAnticipatedVSyncTimeFrom(9000, 7000));
}

TEST_F(VSyncPredictorTest, adjustsVrrTimelineTwoClients) {
    const int32_t kGroup = 0;
    const auto kResolution = ui::Size(1920, 1080);
    const auto refreshRate = Fps::fromPeriodNsecs(500);
    const auto minFrameRate = Fps::fromPeriodNsecs(1000);
    hal::VrrConfig vrrConfig;
    vrrConfig.minFrameIntervalNs = minFrameRate.getPeriodNsecs();
    const ftl::NonNull<DisplayModePtr> kMode =
            ftl::as_non_null(createDisplayModeBuilder(DisplayModeId(0), refreshRate, kGroup,
                                                      kResolution, DEFAULT_DISPLAY_ID)
                                     .setVrrConfig(std::move(vrrConfig))
                                     .build());

    VSyncPredictor vrrTracker{std::make_unique<ClockWrapper>(mClock), kMode, kHistorySize,
                              kMinimumSamplesForPrediction, kOutlierTolerancePercent};

    vrrTracker.setRenderRate(minFrameRate, /*applyImmediately*/ false, /*frameRateOverrides*/ {});
    vrrTracker.addVsyncTimestamp(0);

    // App runs ahead
    EXPECT_EQ(3000, vrrTracker.nextAnticipatedVSyncTimeFrom(2700));
    EXPECT_EQ(4000, vrrTracker.nextAnticipatedVSyncTimeFrom(3000, 3000));
    EXPECT_EQ(5000, vrrTracker.nextAnticipatedVSyncTimeFrom(4000, 4000));

    // SF starts to catch up
    EXPECT_EQ(3000, vrrTracker.nextAnticipatedVSyncTimeFrom(2700));
    vrrTracker.onFrameBegin(TimePoint::fromNs(3000), {TimePoint::fromNs(0), TimePoint::fromNs(0)});

    // SF misses last frame (3000) and observes that when committing (4000)
    EXPECT_EQ(6000, vrrTracker.nextAnticipatedVSyncTimeFrom(5000, 5000));
    EXPECT_EQ(4000, vrrTracker.nextAnticipatedVSyncTimeFrom(3700));
    vrrTracker.onFrameMissed(TimePoint::fromNs(4000));

    // SF wakes up again instead of the (4000) missed frame
    EXPECT_EQ(4500, vrrTracker.nextAnticipatedVSyncTimeFrom(4000, 4000));
    vrrTracker.onFrameBegin(TimePoint::fromNs(4500),
                            {TimePoint::fromNs(4500), TimePoint::fromNs(4500)});

    // Timeline shifted. The app needs to get the next frame at (7500) as its last frame (6500) will
    // be presented at (7500)
    EXPECT_EQ(7500, vrrTracker.nextAnticipatedVSyncTimeFrom(6000, 6000));
    EXPECT_EQ(5500, vrrTracker.nextAnticipatedVSyncTimeFrom(4500, 4500));
    vrrTracker.onFrameBegin(TimePoint::fromNs(5500),
                            {TimePoint::fromNs(4500), TimePoint::fromNs(4500)});

    EXPECT_EQ(8500, vrrTracker.nextAnticipatedVSyncTimeFrom(7500, 7500));
    EXPECT_EQ(6500, vrrTracker.nextAnticipatedVSyncTimeFrom(5500, 5500));
    vrrTracker.onFrameBegin(TimePoint::fromNs(6500),
                            {TimePoint::fromNs(5500), TimePoint::fromNs(5500)});
}

TEST_F(VSyncPredictorTest, renderRateIsPreservedForCommittedVsyncs) {
    tracker.addVsyncTimestamp(1000);

    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(1), Eq(1000));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(5001), Eq(6000));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(6001), Eq(7000));

    tracker.setRenderRate(Fps::fromPeriodNsecs(2000), /*applyImmediately*/ false,
                          /*frameRateOverrides*/ {});
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(1), Eq(1000));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(5001), Eq(6000));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(6001), Eq(7000));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(7001), Eq(9000));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(8001), Eq(9000));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(9001), Eq(11000));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(10001), Eq(11000));

    tracker.setRenderRate(Fps::fromPeriodNsecs(3000), /*applyImmediately*/ false,
                          /*frameRateOverrides*/ {});
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(1), Eq(1000));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(5001), Eq(6000));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(6001), Eq(7000));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(7001), Eq(9000));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(8001), Eq(9000));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(9001), Eq(11000));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(10001), Eq(11000));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(11001), Eq(14000));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(12001), Eq(14000));

    // Check the purge logic works
    mClock->setNow(20000);
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(1), Eq(2000));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(5001), Eq(8000));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(6001), Eq(8000));
}

// b/329310308
TEST_F(VSyncPredictorTest, renderRateChangeAfterAppliedImmediately) {
    tracker.addVsyncTimestamp(1000);

    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(1), Eq(1000));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(1001), Eq(2000));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(2001), Eq(3000));

    tracker.setRenderRate(Fps::fromPeriodNsecs(2000), /*applyImmediately*/ true,
                          /*frameRateOverrides*/ {});
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(1), Eq(1000));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(1001), Eq(3000));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(3001), Eq(5000));

    tracker.setRenderRate(Fps::fromPeriodNsecs(4000), /*applyImmediately*/ false,
                          /*frameRateOverrides*/ {});
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(1), Eq(1000));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(1001), Eq(3000));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(3001), Eq(5000));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(5001), Eq(9000));
    EXPECT_THAT(tracker.nextAnticipatedVSyncTimeFrom(9001), Eq(13000));
}

TEST_F(VSyncPredictorTest, timelineNotAdjustedForEarlyPresent) {
    const int32_t kGroup = 0;
    const auto kResolution = ui::Size(1920, 1080);
    const auto refreshRate = Fps::fromPeriodNsecs(500);
    const auto minFrameRate = Fps::fromPeriodNsecs(1000);
    hal::VrrConfig vrrConfig;
    vrrConfig.minFrameIntervalNs = minFrameRate.getPeriodNsecs();
    const ftl::NonNull<DisplayModePtr> kMode =
            ftl::as_non_null(createDisplayModeBuilder(DisplayModeId(0), refreshRate, kGroup,
                                                      kResolution, DEFAULT_DISPLAY_ID)
                                     .setVrrConfig(std::move(vrrConfig))
                                     .build());

    VSyncPredictor vrrTracker{std::make_unique<ClockWrapper>(mClock), kMode, kHistorySize,
                              kMinimumSamplesForPrediction, kOutlierTolerancePercent};

    vrrTracker.setRenderRate(minFrameRate, /*applyImmediately*/ false, /*frameRateOverrides*/ {});
    vrrTracker.addVsyncTimestamp(0);
    EXPECT_EQ(1000, vrrTracker.nextAnticipatedVSyncTimeFrom(700));

    constexpr auto kLastConfirmedExpectedPresentTime = TimePoint::fromNs(1000);
    constexpr auto kLastActualSignalTime = TimePoint::fromNs(700); // presented early
    vrrTracker.onFrameBegin(TimePoint::fromNs(1400),
                            {kLastActualSignalTime, kLastConfirmedExpectedPresentTime});
    EXPECT_EQ(2000, vrrTracker.nextAnticipatedVSyncTimeFrom(1400, 1000));
    EXPECT_EQ(3000, vrrTracker.nextAnticipatedVSyncTimeFrom(2000, 1000));
}

TEST_F(VSyncPredictorTest, adjustsOnlyMinFrameViolatingVrrTimeline) {
    const auto refreshRate = Fps::fromPeriodNsecs(500);
    auto minFrameRate = Fps::fromPeriodNsecs(1000);
    hal::VrrConfig vrrConfig{.minFrameIntervalNs =
                                     static_cast<int32_t>(minFrameRate.getPeriodNsecs())};
    ftl::NonNull<DisplayModePtr> mode =
            ftl::as_non_null(createVrrDisplayMode(DisplayModeId(0), refreshRate, vrrConfig));
    VSyncPredictor vrrTracker{std::make_unique<ClockWrapper>(mClock), mode, kHistorySize,
                              kMinimumSamplesForPrediction, kOutlierTolerancePercent};
    vrrTracker.setRenderRate(minFrameRate, /*applyImmediately*/ false, /*frameRateOverrides*/ {});
    vrrTracker.addVsyncTimestamp(0);

    EXPECT_EQ(1000, vrrTracker.nextAnticipatedVSyncTimeFrom(700));
    EXPECT_EQ(2000, vrrTracker.nextAnticipatedVSyncTimeFrom(1000));
    auto lastConfirmedSignalTime = TimePoint::fromNs(1500);
    auto lastConfirmedExpectedPresentTime = TimePoint::fromNs(1000);
    vrrTracker.onFrameBegin(TimePoint::fromNs(2000),
                            {lastConfirmedSignalTime, lastConfirmedExpectedPresentTime});
    EXPECT_EQ(3500, vrrTracker.nextAnticipatedVSyncTimeFrom(3000, 1500));

    minFrameRate = Fps::fromPeriodNsecs(2000);
    vrrTracker.setRenderRate(minFrameRate, /*applyImmediately*/ false, /*frameRateOverrides*/ {});
    lastConfirmedSignalTime = TimePoint::fromNs(2500);
    lastConfirmedExpectedPresentTime = TimePoint::fromNs(2500);
    vrrTracker.onFrameBegin(TimePoint::fromNs(3000),
                            {lastConfirmedSignalTime, lastConfirmedExpectedPresentTime});
    // Enough time without adjusting vsync to present with new rate on time, no need of adjustment
    EXPECT_EQ(5500, vrrTracker.nextAnticipatedVSyncTimeFrom(4000, 3500));
}

// Checks that when timePoint is before a theoretical VSync (and older than oldestTS), snapToVsync
// correctly predicts the "next" future VSync.
TEST_F(VSyncPredictorTest, reportsCorrectAccuracyForPastTimePointBeforeVSync) {
    SET_FLAG_FOR_TEST(flags::get_display_known_vsync_sample_enabled, true);

    const nsecs_t slope = 8333333;
    const nsecs_t intercept = 10000;
    const nsecs_t theoretical_vsync = intercept + slope * 10;
    const nsecs_t timePoint = theoretical_vsync - 100;

    verifyAccuracy(kMinimumSamplesForPrediction, slope, intercept, timePoint);
}

// Checks that when timePoint is after a theoretical VSync (and older than oldestTS), snapToVsync
// correctly predicts the "second" future VSync (not the one just passed).
TEST_F(VSyncPredictorTest, reportsCorrectAccuracyForPastTimePointAfterVSync) {
    SET_FLAG_FOR_TEST(flags::get_display_known_vsync_sample_enabled, true);

    const nsecs_t slope = 8333333;
    const nsecs_t intercept = 10000;
    const nsecs_t theoretical_vsync = intercept + slope * 10;
    const nsecs_t timePoint = theoretical_vsync + 100;

    verifyAccuracy(kMinimumSamplesForPrediction, slope, intercept, timePoint);
}

TEST_F(VSyncPredictorTest, synchronizesWithSingleSample) {
    SET_FLAG_FOR_TEST(flags::use_last_vsync_predict, true);
    auto constexpr kPeriod = 10'000'000;
    auto constexpr kRefreshRate = Fps::fromPeriodNsecs(kPeriod);
    hal::VrrConfig vrrConfig{.minFrameIntervalNs = kPeriod};
    const auto mode =
            ftl::as_non_null(createVrrDisplayMode(DisplayModeId(0), kRefreshRate, vrrConfig));

    constexpr size_t kHistorySize = 1;
    constexpr size_t kMinSamples = 1;
    VSyncPredictor vrrTracker{std::make_unique<ClockWrapper>(mClock), mode, kHistorySize,
                              kMinSamples, kOutlierTolerancePercent};

    EXPECT_TRUE(vrrTracker.needsMoreSamples());

    // First sample synchronizes
    nsecs_t timestamp = 1'000'000'000;
    EXPECT_TRUE(vrrTracker.addVsyncTimestamp(timestamp));
    EXPECT_FALSE(vrrTracker.needsMoreSamples());
    EXPECT_TRUE(vrrTracker.isCurrentMode(mode));

    // Subsequent valid samples also accepted and update the model
    for (int i = 1; i < 5; i++) {
        timestamp += kPeriod;
        EXPECT_TRUE(vrrTracker.addVsyncTimestamp(timestamp));
        EXPECT_FALSE(vrrTracker.needsMoreSamples());
        EXPECT_THAT(vrrTracker.nextAnticipatedVSyncTimeFrom(timestamp), Eq(timestamp + kPeriod));
    }

    // Outlier sample (e.g., 50% out of phase) is rejected
    const auto outlierTimestamp = timestamp + kPeriod + (kPeriod / 2);
    EXPECT_FALSE(vrrTracker.addVsyncTimestamp(outlierTimestamp));

    // Model still predicts based on the last valid sample
    EXPECT_THAT(vrrTracker.nextAnticipatedVSyncTimeFrom(timestamp), Eq(timestamp + kPeriod));
}

TEST_F(VSyncPredictorTest, filterBadVsyncWithSingleSample) {
    SET_FLAG_FOR_TEST(flags::use_last_vsync_predict, true);
    auto constexpr kPeriod = 8'000'000;
    auto constexpr kRefreshRate = Fps::fromPeriodNsecs(kPeriod);
    hal::VrrConfig vrrConfig{.minFrameIntervalNs = kPeriod};
    const auto mode =
            ftl::as_non_null(createVrrDisplayMode(DisplayModeId(0), kRefreshRate, vrrConfig));

    constexpr size_t kHistorySize = 1;
    constexpr size_t kMinSamples = 1;
    VSyncPredictor vrrTracker{std::make_unique<ClockWrapper>(mClock), mode, kHistorySize,
                              kMinSamples, kOutlierTolerancePercent};

    // Initial timestamp is accepted.
    EXPECT_TRUE(vrrTracker.addVsyncTimestamp(0));
    EXPECT_THAT(vrrTracker.nextAnticipatedVSyncTimeFrom(0), Eq(kPeriod));

    // ts=12 is rejected (not a multiple of 8ms from 0), but stored in history.
    EXPECT_FALSE(vrrTracker.addVsyncTimestamp(12'000'000));
    EXPECT_THAT(vrrTracker.nextAnticipatedVSyncTimeFrom(12'000'000), Eq(16'000'000));

    // ts=16 aligns with 0ms (2 * 8ms), so it's accepted.
    EXPECT_TRUE(vrrTracker.addVsyncTimestamp(16'000'000));
    EXPECT_THAT(vrrTracker.nextAnticipatedVSyncTimeFrom(16'000'000), Eq(24'000'000));

    // ts=24 aligns with 16ms, so it's accepted.
    EXPECT_TRUE(vrrTracker.addVsyncTimestamp(24'000'000));
    EXPECT_THAT(vrrTracker.nextAnticipatedVSyncTimeFrom(24'000'000), Eq(32'000'000));

    // ts=28 is rejected (misaligned with 16ms and 24ms).
    EXPECT_FALSE(vrrTracker.addVsyncTimestamp(28'000'000));
    EXPECT_THAT(vrrTracker.nextAnticipatedVSyncTimeFrom(28'000'000), Eq(32'000'000));

    // ts=36 aligns with the previously rejected 28ms (8ms apart), so it's accepted.
    EXPECT_TRUE(vrrTracker.addVsyncTimestamp(36'000'000));
    EXPECT_THAT(vrrTracker.nextAnticipatedVSyncTimeFrom(36'000'000), Eq(44'000'000));

    // Duplicate detection.
    EXPECT_FALSE(vrrTracker.addVsyncTimestamp(36'100'000));

    // Valid pulse after duplicate.
    EXPECT_TRUE(vrrTracker.addVsyncTimestamp(44'000'000));

    // Reset after idle gap (> 200ms).
    mClock->setNow(300'000'000);
    EXPECT_TRUE(vrrTracker.addVsyncTimestamp(300'000'000));

    // Mode switch: 125Hz (8ms) -> 60Hz (16.66ms).
    auto constexpr kNewPeriod = 16'666'666;
    auto constexpr kNewRefreshRate = Fps::fromPeriodNsecs(kNewPeriod);
    hal::VrrConfig newVrrConfig{.minFrameIntervalNs = kNewPeriod};
    const auto newMode =
            ftl::as_non_null(createVrrDisplayMode(DisplayModeId(1), kNewRefreshRate, newVrrConfig));

    vrrTracker.setDisplayModePtr(newMode);

    // ts=310 is rejected (misaligned with 300ms using 16.66ms period).
    EXPECT_FALSE(vrrTracker.addVsyncTimestamp(310'000'000));

    // ts=326.66 aligns with 310ms, so it's accepted.
    EXPECT_TRUE(vrrTracker.addVsyncTimestamp(310'000'000 + kNewPeriod));
    EXPECT_THAT(vrrTracker.nextAnticipatedVSyncTimeFrom(326'666'666),
                Eq(310'000'000 + 2 * kNewPeriod));
}
TEST_F(VSyncPredictorTest, virtualDisplayIsSynthetic) {
    const auto virtualId = GpuVirtualDisplayId(42);
    auto const mode = ftl::as_non_null(
            createDisplayMode(DisplayModeId(0), 60_Hz, 0, ui::Size(1920, 1080), virtualId));
    auto predictor = std::make_unique<VSyncPredictor>(std::make_unique<ClockWrapper>(mClock), mode,
                                                      kHistorySize, kMinimumSamplesForPrediction,
                                                      kOutlierTolerancePercent);

    // Because it is synthetic, it should instantly not need more samples.
    EXPECT_FALSE(predictor->needsMoreSamples());

    // Check if it can predict without any samples
    const nsecs_t now = 1000000;
    mClock->setNow(now);
    const nsecs_t nextVsync = predictor->nextAnticipatedVSyncTimeFrom(now);
    EXPECT_GE(nextVsync, now);
    EXPECT_LE(nextVsync, now + mode->getVsyncRate().getPeriodNsecs());

    EXPECT_FALSE(predictor->needsMoreSamples());
}

} // namespace android::scheduler

// TODO(b/129481165): remove the #pragma below and fix conversion issues
#pragma clang diagnostic pop // ignored "-Wconversion -Wextra"
