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
#define LOG_TAG "SurfaceFlingerVirtualDisplayPresentTest"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <common/test/FlagUtils.h>
#include "CommitAndCompositeTest.h"
#include "compositionengine/mock/DisplaySurface.h"
#include "mock/MockFrameTimeline.h"
#include "mock/MockVSyncTracker.h"
#include "mock/system/window/MockNativeWindow.h"

namespace android {
namespace {

using testing::_;
using testing::Return;
using testing::ReturnRefOfCopy;

class SurfaceFlingerVirtualDisplayPresentTest : public CommitAndCompositeTest {
protected:
    void SetUp() override {
        CommitAndCompositeTest::SetUp();
        SET_FLAG_FOR_TEST(com::android::graphics::surfaceflinger::flags::vd_aware_scheduler, true);
    }

    sp<DisplayDevice> injectVirtualDisplay(
            GpuVirtualDisplayId displayId, Fps refreshRate,
            std::shared_ptr<mock::VSyncTracker> vsyncTracker,
            sp<compositionengine::mock::DisplaySurface> vdDisplaySurface = nullptr) {
        auto compositionDisplay = compositionengine::impl::
                createDisplay(mFlinger.getCompositionEngine(),
                              compositionengine::DisplayCreationArgsBuilder()
                                      .setId(DisplayIdVariant(displayId))
                                      .setPixels({1080, 1920})
                                      .build());

        const auto virtualDisplayIdVariant =
                *asVirtualDisplayIdVariant(DisplayIdVariant(displayId));
        constexpr DisplayModeId kModeId{0};
        auto mode = DisplayMode::Builder(virtualDisplayIdVariant)
                            .setId(kModeId)
                            .setResolution({1080, 1920})
                            .setVsyncPeriod(refreshRate.getPeriodNsecs())
                            .setGroup(0)
                            .build();
        DisplayModes modes = ftl::init::map(kModeId, std::move(mode));
        auto selector = std::make_shared<scheduler::RefreshRateSelector>(modes, kModeId);

        // Use FakeDisplayDeviceInjector but skip its scheduler registration
        // (it would register with a fake PhysicalDisplayId, overwriting the real one).
        auto injector =
                TestableSurfaceFlinger::FakeDisplayDeviceInjector(mFlinger, compositionDisplay,
                                                                  std::nullopt /* connectionType */,
                                                                  std::nullopt /* port */,
                                                                  std::nullopt /* hwcDisplayId */,
                                                                  false /* isPrimary */);
        injector.setRefreshRateSelector(selector);
        injector.setNativeWindow(sp<mock::NativeWindow>::make());
        if (!vdDisplaySurface) {
            vdDisplaySurface = sp<compositionengine::mock::DisplaySurface>::make();
            ON_CALL(*vdDisplaySurface, getClientTargetAcquireFence())
                    .WillByDefault(ReturnRefOfCopy(sp<Fence>(Fence::NO_FENCE)));
        }
        injector.setDisplaySurface(vdDisplaySurface);
        injector.skipSchedulerRegistration();

        auto display = injector.inject();

        // Manually register with the scheduler using the VD's actual DisplayIdVariant.
        mFlinger.mutableScheduler().registerDisplay(DisplayIdVariant(displayId),
                                                    ui::DisplayConnectionType::Internal, selector,
                                                    std::make_unique<mock::VsyncController>(),
                                                    std::move(vsyncTracker));

        return display;
    }
};

TEST_F(SurfaceFlingerVirtualDisplayPresentTest, virtualDisplayActualPresentTimeFlagEnabled) {
    SET_FLAG_FOR_TEST(com::android::graphics::surfaceflinger::flags::vd_aware_scheduler, true);

    auto mockVsyncTracker = std::make_shared<mock::VSyncTracker>();
    const GpuVirtualDisplayId virtualDisplayId(123u);
    auto vd = injectVirtualDisplay(virtualDisplayId, 60_Hz, mockVsyncTracker);

    ftl::FakeGuard guard(kMainThreadContext);
    mFlinger.scheduler()->forcePacesetterDisplay(virtualDisplayId);

    const TimePoint now = TimePoint::now();
    const TimePoint expectedPresentTime = now + 10ms;
    const TimePoint nextAnticipatedVSync = now + 16ms;

    EXPECT_CALL(*mockVsyncTracker, nextAnticipatedVSyncTimeFrom(_, _))
            .WillRepeatedly(Return(nextAnticipatedVSync.ns()));

    EXPECT_CALL(mFlinger.mutableFrameTimeline(),
                setSfPresent(nextAnticipatedVSync.ns(),
                             testing::
                                     ResultOf([](const std::shared_ptr<FenceTime>&
                                                         f) { return f ? f->getSignalTime() : -1; },
                                              nextAnticipatedVSync.ns()),
                             _))
            .Times(1);

    mFlinger.commitAndComposite(now, VsyncId{123}, expectedPresentTime);
}

TEST_F(SurfaceFlingerVirtualDisplayPresentTest,
       virtualDisplayActualPresentTimeFlagEnabled_ExpectedTimeIsLarger) {
    SET_FLAG_FOR_TEST(com::android::graphics::surfaceflinger::flags::vd_aware_scheduler, true);

    auto mockVsyncTracker = std::make_shared<mock::VSyncTracker>();
    const GpuVirtualDisplayId virtualDisplayId(123u);
    auto vd = injectVirtualDisplay(virtualDisplayId, 60_Hz, mockVsyncTracker);

    ftl::FakeGuard guard(kMainThreadContext);
    mFlinger.scheduler()->forcePacesetterDisplay(virtualDisplayId);

    const TimePoint now = TimePoint::now();
    const TimePoint expectedPresentTime = now + 20ms;
    const TimePoint nextAnticipatedVSync = now + 16ms;

    EXPECT_CALL(*mockVsyncTracker, nextAnticipatedVSyncTimeFrom(_, _))
            .WillRepeatedly(Return(nextAnticipatedVSync.ns()));

    EXPECT_CALL(mFlinger.mutableFrameTimeline(),
                setSfPresent(expectedPresentTime.ns(),
                             testing::
                                     ResultOf([](const std::shared_ptr<FenceTime>&
                                                         f) { return f ? f->getSignalTime() : -1; },
                                              expectedPresentTime.ns()),
                             _))
            .Times(1);

    mFlinger.commitAndComposite(now, VsyncId{123}, expectedPresentTime);
}

TEST_F(SurfaceFlingerVirtualDisplayPresentTest, virtualDisplayActualPresentTimeFlagDisabled) {
    SET_FLAG_FOR_TEST(com::android::graphics::surfaceflinger::flags::vd_aware_scheduler, false);

    const GpuVirtualDisplayId virtualDisplayId(123u);
    auto vd = injectVirtualDisplay(virtualDisplayId, 60_Hz, std::make_shared<mock::VSyncTracker>());

    ftl::FakeGuard guard(kMainThreadContext);
    mFlinger.scheduler()->forcePacesetterDisplay(virtualDisplayId);

    const TimePoint now = TimePoint::now();
    const TimePoint expectedPresentTime = now + 10ms;

    EXPECT_CALL(mFlinger.mutableFrameTimeline(), setSfPresent(testing::Ge(now.ns()), _, _))
            .Times(1);

    mFlinger.commitAndComposite(now, VsyncId{123}, expectedPresentTime);
}

TEST_F(SurfaceFlingerVirtualDisplayPresentTest,
       virtualDisplayPacesetterPassesGpuCompositionDoneFenceToFrameTimeline) {
    SET_FLAG_FOR_TEST(com::android::graphics::surfaceflinger::flags::vd_aware_scheduler, true);

    auto mockVsyncTracker = std::make_shared<mock::VSyncTracker>();
    const GpuVirtualDisplayId virtualDisplayId(123u);

    auto vdDisplaySurface = sp<compositionengine::mock::DisplaySurface>::make();
    sp<Fence> gpuFence = sp<Fence>::make();
    EXPECT_CALL(*vdDisplaySurface, getClientTargetAcquireFence())
            .WillRepeatedly(ReturnRefOfCopy(gpuFence));

    auto vd = injectVirtualDisplay(virtualDisplayId, 60_Hz, mockVsyncTracker, vdDisplaySurface);

    ftl::FakeGuard guard(kMainThreadContext);
    mFlinger.scheduler()->forcePacesetterDisplay(virtualDisplayId);

    const TimePoint now = TimePoint::now();
    const TimePoint expectedPresentTime = now + 10ms;
    const TimePoint nextAnticipatedVSync = now + 16ms;

    EXPECT_CALL(*mockVsyncTracker, nextAnticipatedVSyncTimeFrom(_, _))
            .WillRepeatedly(Return(nextAnticipatedVSync.ns()));

    EXPECT_CALL(mFlinger.mutableFrameTimeline(),
                setSfPresent(nextAnticipatedVSync.ns(), _, testing::NotNull()))
            .Times(1);

    mFlinger.commitAndComposite(now, VsyncId{123}, expectedPresentTime);
}

} // namespace
} // namespace android
