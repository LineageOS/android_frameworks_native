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

#include "CursorButtonAccumulator.h"

#include <ftl/enum.h>
#include <optional>
#include "EventHub.h"
#include "InputDevice.h"

namespace android {

CursorButtonAccumulator::CursorButtonAccumulator() {
    clearButtons();
}

void CursorButtonAccumulator::reset(const InputDeviceContext& deviceContext) {
    mButtons.clear();
    for (CursorButton button : ftl::enum_range<CursorButton>()) {
        // Double-check that this specific integer actually has a mapped enum name
        // (This protects us if the enum ever has gaps in the future)
        if (ftl::enum_name(button).has_value()) {
            if (deviceContext.isKeyPressed(ftl::to_underlying(button))) {
                mButtons.insert(button);
            }
        }
    }
}

std::flat_set<CursorButton> CursorButtonAccumulator::clearButtons() {
    std::flat_set<CursorButton> cleared = std::move(mButtons);
    mButtons.clear();
    return cleared;
}

void CursorButtonAccumulator::setSwapLeftRightButtons(bool shouldSwap) {
    mSwapLeftRightButtons = shouldSwap;
}

void CursorButtonAccumulator::process(const RawEvent& rawEvent) {
    if (rawEvent.type == EV_KEY) {
        CursorButton button = static_cast<CursorButton>(rawEvent.code);
        if (ftl::enum_name(button).has_value()) {
            // This is a valid mouse button
            if (rawEvent.value) {
                mButtons.insert(button);
            } else {
                mButtons.erase(button);
            }
        }
    }
}

uint32_t CursorButtonAccumulator::getButtonState() const {
    uint32_t result = 0;
    if (isLeftPressed()) {
        result |= mSwapLeftRightButtons ? AMOTION_EVENT_BUTTON_SECONDARY
                                        : AMOTION_EVENT_BUTTON_PRIMARY;
    }
    if (isRightPressed()) {
        result |= mSwapLeftRightButtons ? AMOTION_EVENT_BUTTON_PRIMARY
                                        : AMOTION_EVENT_BUTTON_SECONDARY;
    }
    if (isMiddlePressed()) {
        result |= AMOTION_EVENT_BUTTON_TERTIARY;
    }
    if (isBackPressed()) {
        result |= AMOTION_EVENT_BUTTON_BACK;
    }
    if (isSidePressed()) {
        result |= AMOTION_EVENT_BUTTON_SIDE;
    }
    if (isForwardPressed()) {
        result |= AMOTION_EVENT_BUTTON_FORWARD;
    }
    if (isExtraPressed()) {
        result |= AMOTION_EVENT_BUTTON_EXTRA;
    }
    if (isTaskPressed()) {
        result |= AMOTION_EVENT_BUTTON_TASK;
    }
    return result;
}

} // namespace android
