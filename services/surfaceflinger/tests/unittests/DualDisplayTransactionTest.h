/*
 * Copyright 2023 The Android Open Source Project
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

#pragma once

#include "DisplayTransactionTestHelpers.h"

namespace android {

template <hal::PowerMode kInnerDisplayPowerMode, hal::PowerMode kOuterDisplayPowerMode,
          bool kExpectSetPowerModeOnce = true>
struct DualDisplayTransactionTest : DisplayTransactionTest {
    static constexpr bool kWithMockScheduler = false;
    DualDisplayTransactionTest() : DisplayTransactionTest(kWithMockScheduler) {}

    void SetUp() override {
        injectMockScheduler(getInnerDisplayId());

        mInnerDisplaySurface = sp<compositionengine::mock::DisplaySurface>::make();
        mOuterDisplaySurface = sp<compositionengine::mock::DisplaySurface>::make();

        // Also we should ensure expected behavior on these mock display surfaces regarding
        // getClientTargetAcquireFence, just like we do for the base class default
        // mDisplaySurface.
        EXPECT_CALL(*mInnerDisplaySurface, getClientTargetAcquireFence())
                .WillRepeatedly(testing::ReturnRef(Fence::NO_FENCE));
        EXPECT_CALL(*mOuterDisplaySurface, getClientTargetAcquireFence())
                .WillRepeatedly(testing::ReturnRef(Fence::NO_FENCE));

        {
            InnerDisplayVariant::injectHwcDisplay<kInnerDisplayPowerMode, kExpectSetPowerModeOnce>(
                    this);

            auto injector =
                    InnerDisplayVariant::makeFakeExistingDisplayInjector(this,
                                                                         mInnerDisplaySurface);
            injector.setRefreshRateSelector(mFlinger.scheduler()->refreshRateSelector());
            injector.setPowerMode(kInnerDisplayPowerMode);
            mInnerDisplay = injector.inject();
        }
        {
            OuterDisplayVariant::injectHwcDisplay<kOuterDisplayPowerMode, kExpectSetPowerModeOnce>(
                    this);

            auto injector =
                    OuterDisplayVariant::makeFakeExistingDisplayInjector(this,
                                                                         mOuterDisplaySurface);
            injector.setPowerMode(kOuterDisplayPowerMode);
            mOuterDisplay = injector.inject();
        }
    }

    static PhysicalDisplayId getInnerDisplayId() {
        static PhysicalDisplayId kInnerDisplayId =
                asPhysicalDisplayId(InnerDisplayVariant::DISPLAY_ID::get()).value();
        return kInnerDisplayId;
    }

    static PhysicalDisplayId getOuterDisplayId() {
        static PhysicalDisplayId kOuterDisplayId =
                asPhysicalDisplayId(OuterDisplayVariant::DISPLAY_ID::get()).value();
        return kOuterDisplayId;
    }

    sp<DisplayDevice> mInnerDisplay;
    sp<DisplayDevice> mOuterDisplay;
    sp<compositionengine::mock::DisplaySurface> mInnerDisplaySurface;
    sp<compositionengine::mock::DisplaySurface> mOuterDisplaySurface;
};

} // namespace android
