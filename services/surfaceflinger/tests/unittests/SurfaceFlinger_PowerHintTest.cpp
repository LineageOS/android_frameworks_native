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

#undef LOG_TAG
#define LOG_TAG "SurfaceFlingerPowerHintTest"

#include <chrono>

#include <common/test/FlagUtils.h>
#include <utils/Looper.h>

#include "CommitAndCompositeTest.h"
#include "DisplayHardware/Hal.h"
#include "PowerAdvisor/Workload.h"

using namespace std::chrono_literals;
using testing::_;
using testing::Return;

namespace android {
namespace {

class SurfaceFlingerPowerHintTest : public CommitAndCompositeTest {};

TEST_F(SurfaceFlingerPowerHintTest, sendDurationsIncludingHwcWaitTime) {
    ON_CALL(*mPowerAdvisor, usePowerHintSession()).WillByDefault(Return(true));

    EXPECT_CALL(*mPowerAdvisor, updateTargetWorkDuration(_)).Times(1);
    EXPECT_CALL(*mDisplaySurface,
                prepareFrame(compositionengine::DisplaySurface::CompositionType::Hwc))
            .Times(1);
    EXPECT_CALL(*mComposer, presentOrValidateDisplay(HWC_DISPLAY, _, _, _, _, _, _, _))
            .WillOnce([] {
                constexpr Duration kMockHwcRunTime = 20ms;
                std::this_thread::sleep_for(kMockHwcRunTime);
                return hardware::graphics::composer::hal::Error::NONE;
            });
    EXPECT_CALL(*mPowerAdvisor, reportActualWorkDuration()).Times(1);

    const TimePoint frameTime = scheduler::SchedulerClock::now();
    constexpr Period kMockVsyncPeriod = 15ms;
    mFlinger.commitAndComposite(frameTime, VsyncId{123}, frameTime + kMockVsyncPeriod);
}

TEST_F(SurfaceFlingerPowerHintTest, inactiveOnDisplayDoze) {
    EXPECT_CALL(*mPowerAdvisor, setOptimizeForPerformance(true)).Times(1);
    mFlinger.applyOptimizationPolicy(__func__);

    mDisplay->setPowerMode(hal::PowerMode::DOZE);
    EXPECT_CALL(*mPowerAdvisor, setOptimizeForPerformance(false)).Times(1);
    mFlinger.applyOptimizationPolicy(__func__);
}

TEST_F(SurfaceFlingerPowerHintTest, mainThreadIdleTimerFeature) {
    SET_FLAG_FOR_TEST(com::android::graphics::surfaceflinger::flags::main_thread_idle_timer, true);

    EXPECT_CALL(*mPowerAdvisor, setExpensiveRenderingExpected(_, false)).Times(testing::AtLeast(1));
    ON_CALL(*mPowerAdvisor, isUsingExpensiveRendering()).WillByDefault(Return(true));

    // Ensure the idle timer is set up
    mFlinger.setupPowerIdleTimer();

    // Initial state
    mFlinger.flinger()->scheduleCommit(SurfaceFlinger::FrameHint::kActive);

    EXPECT_FALSE(mFlinger.mutableIdleTimerActive().load());

    // Do a commit and composite, which should call startIdleTimer
    mFlinger.commitAndComposite();

    EXPECT_TRUE(mFlinger.mutableIdleTimerActive().load());

    // Verify disableExpensiveRendering by firing the timer
    mFlinger.mutablePowerIdleTimerHandler()->handleMessage(Message());
}

TEST_F(SurfaceFlingerPowerHintTest, mainThreadIdleTimerCancellation) {
    SET_FLAG_FOR_TEST(com::android::graphics::surfaceflinger::flags::main_thread_idle_timer, true);

    // Ensure the idle timer is set up
    mFlinger.setupPowerIdleTimer();

    // Do a commit and composite to transition the system to an idle state
    mFlinger.commitAndComposite();

    // Verify the timer became active
    EXPECT_TRUE(mFlinger.mutableIdleTimerActive().load());

    // PowerAdvisor to be notified to reset the CPU load
    EXPECT_CALL(*mPowerAdvisor, notifyDisplayUpdateImminentAndCpuReset()).Times(1);

    // Trigger the cancellation by scheduling an active commit
    mFlinger.flinger()->scheduleCommit(SurfaceFlinger::FrameHint::kActive);

    // Verify the timer is no longer active
    EXPECT_FALSE(mFlinger.mutableIdleTimerActive().load());
}


TEST_F(SurfaceFlingerPowerHintTest, colorLayerNotEffectsWorkload) {
    // Ensure our display will include the layer
    mDisplay->setLayerFilter({ui::DEFAULT_LAYER_STACK, true});

    // Add a color layer
    uint32_t layerId = 1;
    mFlinger.addLayer(layerId);
    QueuedTransactionState transaction;
    transaction.states.emplace_back();
    transaction.states[0].layerId = layerId;
    transaction.states[0].state.what =
            layer_state_t::eColorChanged | layer_state_t::eLayerStackChanged;
    transaction.states[0].state.color.rgb = half3(1.0f, 0.0f, 0.0f);
    transaction.states[0].state.layerStack = ui::DEFAULT_LAYER_STACK;
    mFlinger.setTransactionStateInternal(transaction);

    ftl::Flags<adpf::Workload> compositedWorkload;
    EXPECT_CALL(*mPowerAdvisor, setCompositedWorkload(_))
            .WillOnce(testing::SaveArg<0>(&compositedWorkload));

    mFlinger.commitAndComposite();

    ASSERT_FALSE(compositedWorkload.test(adpf::Workload::EFFECTS));
}

} // namespace
} // namespace android
