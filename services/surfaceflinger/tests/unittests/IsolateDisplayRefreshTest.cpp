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
#define LOG_TAG "LibSurfaceFlingerUnittests"

#include <com_android_graphics_surfaceflinger_flags.h>
#include <common/test/FlagUtils.h>
#include "DisplayTransactionTestHelpers.h"

namespace android {
namespace {

using namespace com::android::graphics::surfaceflinger;
using namespace android::surfaceflinger;
using namespace android::surfaceflinger::frontend;
using namespace ftl::flag_operators;
using testing::_;
using testing::DoAll;
using testing::Mock;
using testing::Return;
using testing::SetArgPointee;

using PhysicalDisplay = PrimaryDisplayVariant;
using VirtualDisplay = HwcVirtualDisplayVariant<1024, 768, Secure::FALSE>;

constexpr hal::HWLayerId PHYSICAL_HWC_LAYER = 5001;
constexpr hal::HWLayerId VIRTUAL_HWC_LAYER = 5002;
constexpr uint32_t PHYSICAL_LAYER_ID = 1;
constexpr uint32_t VIRTUAL_LAYER_ID = 2;
constexpr uint32_t INVISIBLE_LAYER_ID = 3;
constexpr ui::LayerStack PHYSICAL_LAYER_STACK = ui::LayerStack::fromValue(0);
constexpr ui::LayerStack VIRTUAL_LAYER_STACK = ui::LayerStack::fromValue(1);

class IsolateDisplayRefreshTest : public DisplayTransactionTest {
public:
    IsolateDisplayRefreshTest() : DisplayTransactionTest(false) {
        FlagManager::getMutableInstance().setUnitTestMode();
    }

    void SetUp() override {
        // Inject physical display
        PhysicalDisplay::injectHwcDisplay<hal::PowerMode::ON>(this);
        auto physicalInjector = PhysicalDisplay::makeFakeExistingDisplayInjector(this);
        injectMockScheduler(getPhysicalDisplayId());
        physicalInjector.setRefreshRateSelector(mFlinger.scheduler()->refreshRateSelector());
        physicalInjector.setPowerMode(hal::PowerMode::ON);
        mPhysicalDisplay = physicalInjector.inject();

        // Set layer stack for physical display (current state only to trigger update)
        physicalInjector.mutableCurrentDisplayState().layerStack = PHYSICAL_LAYER_STACK;

        // Inject virtual display
        VirtualDisplay::injectHwcDisplay<hal::PowerMode::ON>(this);
        auto virtualInjector = VirtualDisplay::makeFakeExistingDisplayInjector(this);
        mVirtualDisplay = virtualInjector.inject();

        // Set layer stack for virtual display (current state only to trigger update)
        virtualInjector.mutableCurrentDisplayState().layerStack = VIRTUAL_LAYER_STACK;

        // Force display transaction processing during commit
        mFlinger.mutableTransactionFlags() |= eDisplayTransactionNeeded;

        // Add layers to SF (they will be processed during commit)
        addLayerToSF(PHYSICAL_LAYER_ID, PHYSICAL_LAYER_STACK);
        addLayerToSF(VIRTUAL_LAYER_ID, VIRTUAL_LAYER_STACK);
        addInvisibleLayerToSF(INVISIBLE_LAYER_ID, PHYSICAL_LAYER_STACK);

        constexpr hal::HWDisplayId kPhysicalDisplayHwcId = PhysicalDisplay::HWC_DISPLAY_ID;
        constexpr hal::HWDisplayId kVirtualDisplayHwcId = VirtualDisplay::HWC_DISPLAY_ID;

        // Expectations for warm-up frame:
        // 1. HWC layer creation for both displays
        EXPECT_CALL(*mComposer, createLayer(kPhysicalDisplayHwcId, _))
                .WillRepeatedly(
                        DoAll(SetArgPointee<1>(PHYSICAL_HWC_LAYER), Return(hal::Error::NONE)));
        EXPECT_CALL(*mComposer, createLayer(kVirtualDisplayHwcId, _))
                .WillRepeatedly(
                        DoAll(SetArgPointee<1>(VIRTUAL_HWC_LAYER), Return(hal::Error::NONE)));

        // 2. Present for both displays
        EXPECT_CALL(*mComposer,
                    presentOrValidateDisplay(kPhysicalDisplayHwcId, _, _, _, _, _, _, _))
                .WillOnce(Return(hal::Error::NONE));
        EXPECT_CALL(*mComposer, presentOrValidateDisplay(kVirtualDisplayHwcId, _, _, _, _, _, _, _))
                .WillOnce(Return(hal::Error::NONE));

        // Teardown expectations for layers
        EXPECT_CALL(*mComposer, destroyLayer(_, _)).WillRepeatedly(Return(hal::Error::NONE));

        // Warm-up frame (this will process display changes and set layer filters on DisplayDevices)
        mFlinger.commit(true);

        // Verify and clear warm-up expectations
        Mock::VerifyAndClearExpectations(mComposer);
    }

    static PhysicalDisplayId getPhysicalDisplayId() {
        return asPhysicalDisplayId(PhysicalDisplay::DISPLAY_ID::get()).value();
    }

    void addLayerToSF(uint32_t layerId, ui::LayerStack layerStack) {
        // Create RequestedLayerState with proper layer stack and geometry
        LayerCreationArgs args(std::make_optional(layerId));
        args.flinger = mFlinger.flinger();
        auto layer = std::make_unique<frontend::RequestedLayerState>(args);
        layer->layerStack = layerStack;
        layer->crop = FloatRect(0, 0, 100, 100);
        layer->color = half4(1.0f, 0.0f, 0.0f, 1.0f);
        layer->changes |=
                RequestedLayerState::Changes::Geometry | RequestedLayerState::Changes::Hierarchy;

        // Create and inject legacy Layer
        auto legacyLayer = sp<Layer>::make(args);
        mFlinger.injectLegacyLayer(legacyLayer);

        // Add to new layers
        mFlinger.addLayer(layer);
    }

    void addInvisibleLayerToSF(uint32_t layerId, ui::LayerStack layerStack) {
        LayerCreationArgs args(std::make_optional(layerId));
        args.flinger = mFlinger.flinger();
        auto layer = std::make_unique<frontend::RequestedLayerState>(args);
        layer->layerStack = layerStack;
        layer->crop = FloatRect(0, 0, 10, 10);
        layer->flags = layer_state_t::eLayerHidden;
        layer->changes |=
                RequestedLayerState::Changes::Geometry | RequestedLayerState::Changes::Hierarchy;

        auto legacyLayer = sp<Layer>::make(args);
        mFlinger.injectLegacyLayer(legacyLayer);
        mFlinger.addLayer(layer);
    }

    void updateInvisibleLayer() {
        QueuedTransactionState transaction;
        transaction.states.emplace_back();
        transaction.states[0].layerId = INVISIBLE_LAYER_ID;
        transaction.states[0].state.what = layer_state_t::eCropChanged;
        transaction.states[0].state.crop = FloatRect(0, 0, 50, 50);
        mFlinger.setTransactionStateInternal(transaction);
    }

    void updateInvisibleLayerBuffer() {
        sp<GraphicBuffer> buffer =
                sp<GraphicBuffer>::make(100, 100, PIXEL_FORMAT_RGBA_8888,
                                        GRALLOC_USAGE_HW_COMPOSER | GRALLOC_USAGE_SW_READ_OFTEN |
                                                GRALLOC_USAGE_SW_WRITE_OFTEN);
        QueuedTransactionState transaction;
        transaction.states.emplace_back();
        transaction.states[0].layerId = INVISIBLE_LAYER_ID;
        transaction.states[0].state.what = layer_state_t::eBufferChanged;
        transaction.states[0].state.bufferData = std::make_shared<BufferData>();
        transaction.states[0].state.bufferData->flags |= BufferData::BufferDataChange::fenceChanged;
        transaction.states[0].state.bufferData->acquireFence = sp<Fence>::make();
        transaction.states[0].state.bufferData->frameNumber = 1;
        transaction.states[0].state.bufferData->buffer = buffer;
        mFlinger.setTransactionStateInternal(transaction);
    }

    sp<DisplayDevice> mPhysicalDisplay;
    sp<DisplayDevice> mVirtualDisplay;
};

TEST_F(IsolateDisplayRefreshTest, testFlagDisabled) {
    SET_FLAG_FOR_TEST(flags::isolate_display_refresh, false);

    constexpr hal::HWDisplayId kPhysicalDisplayHwcId = PhysicalDisplay::HWC_DISPLAY_ID;
    constexpr hal::HWDisplayId kVirtualDisplayHwcId = VirtualDisplay::HWC_DISPLAY_ID;

    // If flag is disabled, both displays should refresh.
    // We expect present calls for both displays.
    EXPECT_CALL(*mComposer, presentOrValidateDisplay(kPhysicalDisplayHwcId, _, _, _, _, _, _, _))
            .WillOnce(Return(hal::Error::NONE));
    EXPECT_CALL(*mComposer, presentOrValidateDisplay(kVirtualDisplayHwcId, _, _, _, _, _, _, _))
            .WillOnce(Return(hal::Error::NONE));

    // Mark virtual display dirty, physical clean.
    mVirtualDisplay->getCompositionDisplay()->editState().dirtyRegion = Region(Rect(0, 0, 10, 10));
    mPhysicalDisplay->getCompositionDisplay()->editState().dirtyRegion = Region(Rect::EMPTY_RECT);

    // Trigger composite
    mFlinger.commit(true);
}

TEST_F(IsolateDisplayRefreshTest, testFlagEnabledOnlyVirtualDirty) {
    SET_FLAG_FOR_TEST(flags::isolate_display_refresh, true);

    constexpr hal::HWDisplayId kPhysicalDisplayHwcId = PhysicalDisplay::HWC_DISPLAY_ID;
    constexpr hal::HWDisplayId kVirtualDisplayHwcId = VirtualDisplay::HWC_DISPLAY_ID;

    // If flag is enabled and only virtual display is dirty, only virtual display should refresh.
    // We expect present call for virtual display, but NOT physical display.
    EXPECT_CALL(*mComposer, presentOrValidateDisplay(kPhysicalDisplayHwcId, _, _, _, _, _, _, _))
            .Times(0);
    EXPECT_CALL(*mComposer, presentOrValidateDisplay(kVirtualDisplayHwcId, _, _, _, _, _, _, _))
            .WillOnce(Return(hal::Error::NONE));

    // Mark virtual display dirty, physical clean.
    mVirtualDisplay->getCompositionDisplay()->editState().dirtyRegion = Region(Rect(0, 0, 10, 10));
    mPhysicalDisplay->getCompositionDisplay()->editState().dirtyRegion = Region(Rect::EMPTY_RECT);

    // Trigger composite
    mFlinger.commit(true);
}

TEST_F(IsolateDisplayRefreshTest, testFlagEnabledPhysicalDisplayRefreshesWhenGeometryDirty) {
    SET_FLAG_FOR_TEST(flags::isolate_display_refresh, true);

    constexpr hal::HWDisplayId kPhysicalDisplayHwcId = PhysicalDisplay::HWC_DISPLAY_ID;
    constexpr hal::HWDisplayId kVirtualDisplayHwcId = VirtualDisplay::HWC_DISPLAY_ID;

    // Physical display MUST present when geometryDirty is true even if dirtyRegion is empty.
    // Clean virtual display MUST remain isolated (Times(0)).
    EXPECT_CALL(*mComposer, presentOrValidateDisplay(kPhysicalDisplayHwcId, _, _, _, _, _, _, _))
            .WillOnce(Return(hal::Error::NONE));
    EXPECT_CALL(*mComposer, presentOrValidateDisplay(kVirtualDisplayHwcId, _, _, _, _, _, _, _))
            .Times(0);

    mPhysicalDisplay->getCompositionDisplay()->editState().geometryDirty = true;
    mVirtualDisplay->getCompositionDisplay()->editState().dirtyRegion = Region(Rect::EMPTY_RECT);
    mPhysicalDisplay->getCompositionDisplay()->editState().dirtyRegion = Region(Rect::EMPTY_RECT);

    mFlinger.commit(true);
}

TEST_F(IsolateDisplayRefreshTest, testFlagEnabledVirtualDisplayRefreshesWhenGeometryDirty) {
    SET_FLAG_FOR_TEST(flags::isolate_display_refresh, true);

    constexpr hal::HWDisplayId kPhysicalDisplayHwcId = PhysicalDisplay::HWC_DISPLAY_ID;
    constexpr hal::HWDisplayId kVirtualDisplayHwcId = VirtualDisplay::HWC_DISPLAY_ID;

    // Virtual display MUST present when its geometryDirty is true even if dirtyRegion is empty.
    // Clean physical display MUST remain isolated (Times(0)).
    EXPECT_CALL(*mComposer, presentOrValidateDisplay(kVirtualDisplayHwcId, _, _, _, _, _, _, _))
            .WillOnce(Return(hal::Error::NONE));
    EXPECT_CALL(*mComposer, presentOrValidateDisplay(kPhysicalDisplayHwcId, _, _, _, _, _, _, _))
            .Times(0);

    mVirtualDisplay->getCompositionDisplay()->editState().geometryDirty = true;
    mVirtualDisplay->getCompositionDisplay()->editState().dirtyRegion = Region(Rect::EMPTY_RECT);
    mPhysicalDisplay->getCompositionDisplay()->editState().dirtyRegion = Region(Rect::EMPTY_RECT);

    mFlinger.commit(true);
}

TEST_F(IsolateDisplayRefreshTest, testFlagDisabledPhysicalDisplayRefreshesWhenVisibleRegionsDirty) {
    SET_FLAG_FOR_TEST(flags::isolate_display_refresh, false);

    constexpr hal::HWDisplayId kPhysicalDisplayHwcId = PhysicalDisplay::HWC_DISPLAY_ID;
    constexpr hal::HWDisplayId kVirtualDisplayHwcId = VirtualDisplay::HWC_DISPLAY_ID;

    // When flag is disabled, physical display should present.
    EXPECT_CALL(*mComposer, presentOrValidateDisplay(kPhysicalDisplayHwcId, _, _, _, _, _, _, _))
            .WillOnce(Return(hal::Error::NONE));
    EXPECT_CALL(*mComposer, presentOrValidateDisplay(kVirtualDisplayHwcId, _, _, _, _, _, _, _))
            .WillOnce(Return(hal::Error::NONE));

    mFlinger.mutableVisibleRegionsDirty() = true;
    mVirtualDisplay->getCompositionDisplay()->editState().dirtyRegion = Region(Rect::EMPTY_RECT);
    mPhysicalDisplay->getCompositionDisplay()->editState().dirtyRegion = Region(Rect::EMPTY_RECT);

    mFlinger.commit(true);
}

TEST_F(IsolateDisplayRefreshTest, testFlagEnabledPhysicalRefreshesOnInvisibleChange) {
    SET_FLAG_FOR_TEST(flags::isolate_display_refresh, true);

    constexpr hal::HWDisplayId kPhysicalDisplayHwcId = PhysicalDisplay::HWC_DISPLAY_ID;
    constexpr hal::HWDisplayId kVirtualDisplayHwcId = VirtualDisplay::HWC_DISPLAY_ID;
    constexpr hal::HWLayerId kNewHwcLayer = 5003;

    EXPECT_CALL(*mComposer, createLayer(_, _))
            .WillRepeatedly(DoAll(SetArgPointee<1>(kNewHwcLayer), Return(hal::Error::NONE)));
    EXPECT_CALL(*mComposer, destroyLayer(_, _)).WillRepeatedly(Return(hal::Error::NONE));

    EXPECT_CALL(*mComposer, presentOrValidateDisplay(kPhysicalDisplayHwcId, _, _, _, _, _, _, _))
            .WillOnce(Return(hal::Error::NONE));
    EXPECT_CALL(*mComposer, presentOrValidateDisplay(kVirtualDisplayHwcId, _, _, _, _, _, _, _))
            .Times(0);

    updateInvisibleLayer();
    mVirtualDisplay->getCompositionDisplay()->editState().dirtyRegion = Region(Rect::EMPTY_RECT);
    mPhysicalDisplay->getCompositionDisplay()->editState().dirtyRegion = Region(Rect::EMPTY_RECT);

    mFlinger.commit(true);
}

TEST_F(IsolateDisplayRefreshTest, testFlagDisabledBothRefreshOnInvisibleChange) {
    SET_FLAG_FOR_TEST(flags::isolate_display_refresh, false);

    constexpr hal::HWDisplayId kPhysicalDisplayHwcId = PhysicalDisplay::HWC_DISPLAY_ID;
    constexpr hal::HWDisplayId kVirtualDisplayHwcId = VirtualDisplay::HWC_DISPLAY_ID;
    constexpr hal::HWLayerId kNewHwcLayer = 5004;

    EXPECT_CALL(*mComposer, createLayer(_, _))
            .WillRepeatedly(DoAll(SetArgPointee<1>(kNewHwcLayer), Return(hal::Error::NONE)));
    EXPECT_CALL(*mComposer, destroyLayer(_, _)).WillRepeatedly(Return(hal::Error::NONE));

    EXPECT_CALL(*mComposer, presentOrValidateDisplay(kPhysicalDisplayHwcId, _, _, _, _, _, _, _))
            .WillOnce(Return(hal::Error::NONE));
    EXPECT_CALL(*mComposer, presentOrValidateDisplay(kVirtualDisplayHwcId, _, _, _, _, _, _, _))
            .WillOnce(Return(hal::Error::NONE));

    updateInvisibleLayer();
    mVirtualDisplay->getCompositionDisplay()->editState().dirtyRegion = Region(Rect::EMPTY_RECT);
    mPhysicalDisplay->getCompositionDisplay()->editState().dirtyRegion = Region(Rect::EMPTY_RECT);

    mFlinger.commit(true);
}

TEST_F(IsolateDisplayRefreshTest, testFlagEnabledPhysicalRefreshesOnInvisibleBufferLatch) {
    SET_FLAG_FOR_TEST(flags::isolate_display_refresh, true);

    constexpr hal::HWDisplayId kPhysicalDisplayHwcId = PhysicalDisplay::HWC_DISPLAY_ID;
    constexpr hal::HWDisplayId kVirtualDisplayHwcId = VirtualDisplay::HWC_DISPLAY_ID;
    constexpr hal::HWLayerId kNewHwcLayer = 5005;

    EXPECT_CALL(*mComposer, createLayer(_, _))
            .WillRepeatedly(DoAll(SetArgPointee<1>(kNewHwcLayer), Return(hal::Error::NONE)));
    EXPECT_CALL(*mComposer, destroyLayer(_, _)).WillRepeatedly(Return(hal::Error::NONE));

    EXPECT_CALL(*mComposer, presentOrValidateDisplay(kPhysicalDisplayHwcId, _, _, _, _, _, _, _))
            .WillOnce(Return(hal::Error::NONE));
    EXPECT_CALL(*mComposer, presentOrValidateDisplay(kVirtualDisplayHwcId, _, _, _, _, _, _, _))
            .Times(0);

    updateInvisibleLayerBuffer();
    mVirtualDisplay->getCompositionDisplay()->editState().dirtyRegion = Region(Rect::EMPTY_RECT);
    mPhysicalDisplay->getCompositionDisplay()->editState().dirtyRegion = Region(Rect::EMPTY_RECT);

    mFlinger.commit(true);
}

TEST_F(IsolateDisplayRefreshTest, testFlagEnabledSecondaryPhysicalDisplayPresentFenceFallback) {
    SET_FLAG_FOR_TEST(flags::isolate_display_refresh, true);

    constexpr hal::HWDisplayId kPrimaryDisplayHwcId = PhysicalDisplay::HWC_DISPLAY_ID;
    constexpr hal::HWDisplayId kSecondaryDisplayHwcId = OuterDisplayVariant::HWC_DISPLAY_ID;

    OuterDisplayVariant::injectHwcDisplay<hal::PowerMode::ON>(this);
    auto secondaryInjector = OuterDisplayVariant::makeFakeExistingDisplayInjector(this);
    secondaryInjector.setPowerMode(hal::PowerMode::ON);
    auto secondaryDisplay = secondaryInjector.inject();

    EXPECT_CALL(*mComposer, presentOrValidateDisplay(kSecondaryDisplayHwcId, _, _, _, _, _, _, _))
            .WillOnce(DoAll(SetArgPointee<6>(dup(0)), SetArgPointee<7>(1u),
                            Return(hal::Error::NONE)));
    EXPECT_CALL(*mComposer, presentOrValidateDisplay(kPrimaryDisplayHwcId, _, _, _, _, _, _, _))
            .Times(0);

    EXPECT_CALL(*mComposer, destroyLayer(_, _)).WillRepeatedly(Return(hal::Error::NONE));

    auto mockFrameTimeline = mFlinger.getMockFrameTimeline();
    testing::Mock::AllowLeak(mockFrameTimeline);
    EXPECT_CALL(*mockFrameTimeline, setSfPresent(_, _, _))
            .WillOnce([](nsecs_t, const std::shared_ptr<FenceTime>& presentFence,
                         const std::shared_ptr<FenceTime>&) {
                EXPECT_NE(presentFence, FenceTime::NO_FENCE);
                EXPECT_TRUE(presentFence->isValid());
            });

    secondaryDisplay->getCompositionDisplay()->editState().dirtyRegion = Region(Rect(0, 0, 10, 10));
    mPhysicalDisplay->getCompositionDisplay()->editState().dirtyRegion = Region(Rect::EMPTY_RECT);
    mVirtualDisplay->getCompositionDisplay()->editState().dirtyRegion = Region(Rect::EMPTY_RECT);

    mFlinger.commit(true);
    testing::Mock::VerifyAndClearExpectations(mockFrameTimeline);
}
} // namespace
} // namespace android
