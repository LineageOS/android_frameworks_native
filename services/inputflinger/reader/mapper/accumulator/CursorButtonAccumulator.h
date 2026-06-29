/*
 * Copyright (C) 2019 The Android Open Source Project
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

#include <input/Input.h>
#include <stdint.h>
#include <flat_set>

namespace android {

class InputDeviceContext;
struct RawEvent;

/* Keeps track of the state of mouse or touch pad buttons. */
class CursorButtonAccumulator {
public:
    CursorButtonAccumulator();
    void reset(const InputDeviceContext& deviceContext);

    void process(const RawEvent& rawEvent);

    uint32_t getButtonState() const;

    inline bool isLeftPressed() const { return isButtonPressed(CursorButton::LEFT); }
    inline bool isRightPressed() const { return isButtonPressed(CursorButton::RIGHT); }
    inline bool isMiddlePressed() const { return isButtonPressed(CursorButton::MIDDLE); }
    inline bool isBackPressed() const { return isButtonPressed(CursorButton::BACK); }
    inline bool isSidePressed() const { return isButtonPressed(CursorButton::SIDE); }
    inline bool isForwardPressed() const { return isButtonPressed(CursorButton::FORWARD); }
    inline bool isExtraPressed() const { return isButtonPressed(CursorButton::EXTRA); }
    inline bool isTaskPressed() const { return isButtonPressed(CursorButton::TASK); }

    void setSwapLeftRightButtons(bool shouldSwap);

private:
    std::flat_set<CursorButton> mButtons;
    inline bool isButtonPressed(CursorButton button) const { return mButtons.contains(button); }

    bool mSwapLeftRightButtons = false;

    std::flat_set<CursorButton> clearButtons();
};

} // namespace android
