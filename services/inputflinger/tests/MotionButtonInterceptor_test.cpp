/*
 * Copyright (C) 2026 The Android Open Source Project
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

#include "MotionButtonInterceptor.h"

#include <android/input.h>
#include <android/keycodes.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <input/Input.h>
#include <MotionButtonInterceptorPolicyInterface.h>
#include <NotifyArgs.h>
#include <NotifyArgsBuilders.h>

#include <cstdint>
#include <memory>
#include <variant>
#include <vector>

#include "TestInputListener.h"

namespace android {

class MockMotionButtonInterceptorPolicy : public MotionButtonInterceptorPolicyInterface {
public:
    MOCK_METHOD(void, notifyButtonIntercepted, (DeviceId deviceId, int32_t button, int32_t action),
                (override));
};

template <typename... V>
struct Visitor : V... {
    using V::operator()...;
};
template <typename... V>
Visitor(V...) -> Visitor<V...>;

class MotionButtonInterceptorTest : public testing::Test {
protected:
    TestInputListener mTestListener;
    MockMotionButtonInterceptorPolicy mPolicy;
    std::unique_ptr<MotionButtonInterceptor> mInterceptor;

    void SetUp() override {
        mInterceptor = std::make_unique<MotionButtonInterceptor>(mTestListener, mPolicy);
    }
};

TEST_F(MotionButtonInterceptorTest, ForwardsArgsToInnerListener) {
    const std::vector<NotifyArgs> allArgs{
            NotifyInputDevicesChangedArgs{},
            NotifyWindowInfosArgs{},
            KeyArgsBuilder(AKEY_EVENT_ACTION_DOWN, AINPUT_SOURCE_KEYBOARD)
                    .deviceId(2)
                    .keyCode(AKEYCODE_A)
                    .eventTime(1000)
                    .build(),
            MotionArgsBuilder(AMOTION_EVENT_ACTION_DOWN, AINPUT_SOURCE_MOUSE)
                    .deviceId(3)
                    .eventTime(2000)
                    .pointer(PointerBuilder(0, ToolType::MOUSE).x(100.f).y(200.f))
                    .build(),
            NotifySwitchArgs{},
            NotifySensorArgs{},
            NotifyVibratorStateArgs{},
            NotifyDeviceResetArgs{},
            NotifyPointerCaptureChangedArgs{}
    };

    for (const auto& notifyArgs : allArgs) {
        mInterceptor->notify(notifyArgs);

        std::visit(Visitor{
                           [&](const NotifyInputDevicesChangedArgs& args) {
                               mTestListener.assertNotifyInputDevicesChangedWasCalled();
                           },
                           [&](const NotifyWindowInfosArgs& args) {
                               mTestListener.assertNotifyWindowInfosWasCalled();
                           },
                           [&](const NotifyKeyArgs& args) {
                               mTestListener.assertNotifyKeyWasCalled(testing::Eq(args));
                           },
                           [&](const NotifyMotionArgs& args) {
                               mTestListener.assertNotifyMotionWasCalled(testing::Eq(args));
                           },
                           [&](const NotifySwitchArgs& args) {
                               mTestListener.assertNotifySwitchWasCalled(testing::Eq(args));
                           },
                           [&](const NotifySensorArgs& args) {
                               mTestListener.assertNotifySensorWasCalled();
                           },
                           [&](const NotifyVibratorStateArgs& args) {
                               mTestListener.assertNotifyVibratorStateWasCalled();
                           },
                           [&](const NotifyDeviceResetArgs& args) {
                               mTestListener.assertNotifyDeviceResetWasCalled(testing::Eq(args));
                           },
                           [&](const NotifyPointerCaptureChangedArgs& args) {
                               mTestListener.assertNotifyCaptureWasCalled();
                           },
                           [&](const auto& args) {
                               FAIL() << "Unexpected argument args during visitor test execution.";
                           },
                   },
                   notifyArgs);
    }
}

} // namespace android
