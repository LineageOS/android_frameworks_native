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

#pragma once

#include <InputListener.h>
#include <MotionButtonInterceptorPolicyInterface.h>
#include <NotifyArgs.h>

#include <string>

namespace android {

class MotionButtonInterceptor : public InputListenerInterface {
public:
    explicit MotionButtonInterceptor(InputListenerInterface& nextListener,
                                     MotionButtonInterceptorPolicyInterface& policy);
    virtual ~MotionButtonInterceptor() = default;

    void notifyInputDevicesChanged(const NotifyInputDevicesChangedArgs& args) override {
        mNextListener.notify(args);
    }
    void notifyWindowInfos(const NotifyWindowInfosArgs& args) override {
        mNextListener.notify(args);
    }
    void notifyKey(const NotifyKeyArgs& args) override {
        mNextListener.notify(args);
    }
    void notifyMotion(const NotifyMotionArgs& args) override;
    void notifySwitch(const NotifySwitchArgs& args) override {
        mNextListener.notify(args);
    }
    void notifySensor(const NotifySensorArgs& args) override {
        mNextListener.notify(args);
    }
    void notifyVibratorState(const NotifyVibratorStateArgs& args) override {
        mNextListener.notify(args);
    }
    void notifyDeviceReset(const NotifyDeviceResetArgs& args) override {
        mNextListener.notify(args);
    }
    void notifyPointerCaptureChanged(const NotifyPointerCaptureChangedArgs& args) override {
        mNextListener.notify(args);
    }

    void dump(std::string& dump) const;

private:
    InputListenerInterface& mNextListener;
    [[maybe_unused]] MotionButtonInterceptorPolicyInterface& mPolicy;
};

} // namespace android
