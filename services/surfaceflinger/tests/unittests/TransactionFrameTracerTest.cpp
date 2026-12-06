/*
 * Copyright (C) 2021 The Android Open Source Project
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
#define LOG_TAG "LibSurfaceFlingerUnittests"

#include <com_android_graphics_surfaceflinger_flags.h>
#include <common/test/FlagUtils.h>
#include <compositionengine/mock/Display.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <gui/SurfaceComposerClient.h>
#include <log/log.h>
#include <renderengine/ExternalTexture.h>
#include <renderengine/mock/FakeExternalTexture.h>
#include <renderengine/mock/RenderEngine.h>
#include <utils/String8.h>

#include "FakeDisplayInjector.h"
#include "TestableSurfaceFlinger.h"
#include "mock/DisplayHardware/MockComposer.h"
#include "mock/DisplayHardware/MockHWC2.h"
#include "mock/PowerAdvisor/MockPowerAdvisor.h"
#include "mock/system/window/MockNativeWindow.h"

namespace android {

using testing::_;
using testing::Mock;
using testing::Return;
using testing::StartsWith;

using PresentState = scheduler::SurfaceFrame::PresentState;

class TransactionFrameTracerTest : public testing::Test {
public:
    TransactionFrameTracerTest() {
        const ::testing::TestInfo* const test_info =
                ::testing::UnitTest::GetInstance()->current_test_info();
        ALOGD("**** Setting up for %s.%s\n", test_info->test_case_name(), test_info->name());
        mFlinger.setupMockScheduler();
        auto composer = std::make_unique<testing::NiceMock<Hwc2::mock::Composer>>();
        mMockComposer = composer.get();
        mFlinger.setupComposer(std::move(composer));
        mFlinger.setupRenderEngine(std::unique_ptr<renderengine::RenderEngine>(mRenderEngine));
    }

    ~TransactionFrameTracerTest() {
        const ::testing::TestInfo* const test_info =
                ::testing::UnitTest::GetInstance()->current_test_info();
        ALOGD("**** Tearing down after %s.%s\n", test_info->test_case_name(), test_info->name());
    }

    sp<Layer> createLayer() {
        sp<Client> client;
        LayerCreationArgs args(mFlinger.flinger(), client, "buffer-state-layer", 0,
                               LayerMetadata());
        return sp<Layer>::make(args);
    }

    void commitTransaction(Layer* layer) { layer->commitTransaction(); }

    TestableSurfaceFlinger mFlinger;
    Hwc2::mock::Composer* mMockComposer = nullptr;
    renderengine::mock::RenderEngine* mRenderEngine = new renderengine::mock::RenderEngine();

    FenceToFenceTimeMap fenceFactory;

    void BLASTTransactionSendsFrameTracerEvents() {
        sp<Layer> layer = createLayer();

        sp<Fence> fence(sp<Fence>::make());
        int32_t layerId = layer->getSequence();
        uint64_t bufferId = 42;
        uint64_t frameNumber = 5;
        nsecs_t dequeueTime = 10;
        nsecs_t postTime = 20;
        EXPECT_CALL(*mFlinger.getFrameTracer(), traceNewLayer(layerId, "buffer-state-layer"));
        EXPECT_CALL(*mFlinger.getFrameTracer(),
                    traceTimestamp(layerId, bufferId, frameNumber, dequeueTime,
                                   FrameTracer::FrameEvent::DEQUEUE, /*duration*/ 0));
        EXPECT_CALL(*mFlinger.getFrameTracer(),
                    traceTimestamp(layerId, bufferId, frameNumber, postTime,
                                   FrameTracer::FrameEvent::QUEUE, /*duration*/ 0));
        BufferData bufferData;
        bufferData.acquireFence = fence;
        bufferData.frameNumber = frameNumber;
        bufferData.flags |= BufferData::BufferDataChange::fenceChanged;
        bufferData.flags |= BufferData::BufferDataChange::frameNumberChanged;
        std::shared_ptr<renderengine::ExternalTexture> externalTexture = std::make_shared<
                renderengine::mock::FakeExternalTexture>(1U /*width*/, 1U /*height*/, bufferId,
                                                         HAL_PIXEL_FORMAT_RGBA_8888,
                                                         0ULL /*usage*/);
        layer->setBuffer(externalTexture, bufferData, postTime, /*desiredPresentTime*/ 30, false,
                         FrameTimelineInfo{}, gui::GameMode::Unsupported,
                         gui::ISystemContentPriorityConstants::Unset, LatchedFenceState::Unset,
                         gui::Pid::INVALID);

        commitTransaction(layer.get());
        nsecs_t latchTime = 25;
        nsecs_t expectedPresentTime = 30;
        EXPECT_CALL(*mFlinger.getFrameTracer(),
                    traceFence(layerId, bufferId, frameNumber, _,
                               FrameTracer::FrameEvent::ACQUIRE_FENCE, /*startTime*/ 0));
        EXPECT_CALL(*mFlinger.getFrameTracer(),
                    traceTimestamp(layerId, bufferId, frameNumber, latchTime,
                                   FrameTracer::FrameEvent::LATCH, /*duration*/ 0));
        layer->latchBufferStatsAndHandles(latchTime, expectedPresentTime);

        auto glDoneFence = fenceFactory.createFenceTimeForTest(fence);
        auto presentFence = fenceFactory.createFenceTimeForTest(fence);
        CompositorTiming compositorTiming;
        EXPECT_CALL(*mFlinger.getFrameTracer(),
                    traceFence(layerId, bufferId, frameNumber, presentFence,
                               FrameTracer::FrameEvent::PRESENT_FENCE, /*startTime*/ 0));
        testing::NiceMock<compositionengine::mock::Display> mockDisplay;
        layer->onCompositionPresented(mockDisplay, Fps(), std::nullopt, true, glDoneFence,
                                      presentFence, compositorTiming, gui::GameMode::Unsupported);
    }
};

TEST_F(TransactionFrameTracerTest, BLASTTransactionSendsFrameTracerEvents) {
    BLASTTransactionSendsFrameTracerEvents();
}

TEST_F(TransactionFrameTracerTest, onCompositionPresented_skipsHwcCallsIfDisplayOff) {
    SET_FLAG_FOR_TEST(com::android::graphics::surfaceflinger::flags::
                              bugfix_clear_present_fence_when_display_off,
                      true);

    adpf::mock::PowerAdvisor powerAdvisor;
    sp<mock::NativeWindow> nativeWindow = sp<mock::NativeWindow>::make();
    FakeDisplayInjector injector(mFlinger, powerAdvisor, nativeWindow);

    PhysicalDisplayId displayId = PhysicalDisplayId::fromPort(1);
    auto display =
            injector.injectInternalDisplay([](FakeDisplayDeviceInjector&) {},
                                           {.displayId = displayId, .port = 1, .hwcDisplayId = 0});

    // Mock HWC2::Display to make HWComposer::isConnected return true
    auto hwcDisplay = std::make_shared<testing::NiceMock<HWC2::mock::Display>>();
    EXPECT_CALL(*hwcDisplay, isConnected()).WillRepeatedly(Return(true));
    EXPECT_CALL(*hwcDisplay, isVsyncPeriodSwitchSupported()).WillRepeatedly(Return(true));
    EXPECT_CALL(*hwcDisplay, getId()).WillRepeatedly(Return(0ULL)); // hwcDisplayId is 0

    // Inject hwcDisplay into HWComposer's mDisplayData
    auto [it, inserted] = mFlinger.mutableHwcDisplayData().try_emplace(displayId);
    it->second.hwcDisplay = hwcDisplay;

    sp<Layer> layer = createLayer();

    uint64_t bufferId = 42;
    uint64_t frameNumber = 5;
    nsecs_t dequeueTime = 10;
    nsecs_t postTime = 20;
    BufferData bufferData;
    bufferData.acquireFence = Fence::NO_FENCE;
    bufferData.frameNumber = frameNumber;
    bufferData.flags |= BufferData::BufferDataChange::fenceChanged;
    bufferData.flags |= BufferData::BufferDataChange::frameNumberChanged;
    bufferData.dequeueTime = dequeueTime;
    std::shared_ptr<renderengine::ExternalTexture> externalTexture =
            std::make_shared<renderengine::mock::FakeExternalTexture>(1U /*width*/, 1U /*height*/,
                                                                      bufferId,
                                                                      HAL_PIXEL_FORMAT_RGBA_8888,
                                                                      0ULL /*usage*/);
    auto externalTextureCopy = externalTexture;
    layer->setBuffer(externalTextureCopy, bufferData, postTime, /*desiredPresentTime*/ 30, false,
                     FrameTimelineInfo{}, gui::GameMode::Unsupported,
                     gui::ISystemContentPriorityConstants::Unset, LatchedFenceState::Unset,
                     gui::Pid::INVALID);

    commitTransaction(layer.get());
    nsecs_t latchTime = 25;
    nsecs_t expectedPresentTime = 30;
    bool recomputeVisibleRegions = false;
    layer->latchBufferImpl(recomputeVisibleRegions, latchTime, expectedPresentTime, false);

    auto glDoneFence = std::make_shared<FenceTime>(Fence::NO_FENCE);
    auto presentFence = std::make_shared<FenceTime>(Fence::NO_FENCE);
    CompositorTiming compositorTiming;

    // Case 1: Display is ON.
    display->setPowerMode(hal::PowerMode::ON);

    // We expect HWC calls because present fence is invalid.
    EXPECT_CALL(*mMockComposer, isSupported(Hwc2::Composer::OptionalFeature::RefreshRateSwitching))
            .WillRepeatedly(Return(true));
    EXPECT_CALL(*mMockComposer, getDisplayVsyncPeriod(0, _))
            .WillOnce(testing::DoAll(testing::SetArgPointee<1>(16666666u),
                                     Return(Hwc2::V2_4::Error::NONE)));

    layer->onCompositionPresented(*display->getCompositionDisplay(),
                                  display->refreshRateSelector().getActiveMode().fps,
                                  display->getPhysicalId(), display->isPoweredOn(), glDoneFence,
                                  presentFence, compositorTiming, gui::GameMode::Unsupported);
    Mock::VerifyAndClearExpectations(mMockComposer);

    // Reset for Case 2 (enable mFrameLatencyNeeded again)
    bufferData.frameNumber++;
    layer->setBuffer(externalTexture, bufferData, postTime, /*desiredPresentTime*/ 30, false,
                     FrameTimelineInfo{}, gui::GameMode::Unsupported,
                     gui::ISystemContentPriorityConstants::Unset, LatchedFenceState::Unset,
                     gui::Pid::INVALID);
    commitTransaction(layer.get());
    layer->latchBufferImpl(recomputeVisibleRegions, latchTime, expectedPresentTime, false);

    // Case 2: Display is OFF.
    display->setPowerMode(hal::PowerMode::OFF);

    // We expect NO HWC calls even if present fence is invalid.
    EXPECT_CALL(*mMockComposer, getDisplayVsyncPeriod(_, _)).Times(0);

    layer->onCompositionPresented(*display->getCompositionDisplay(),
                                  display->refreshRateSelector().getActiveMode().fps,
                                  display->getPhysicalId(), display->isPoweredOn(), glDoneFence,
                                  presentFence, compositorTiming, gui::GameMode::Unsupported);
    Mock::VerifyAndClearExpectations(mMockComposer);
}

} // namespace android
