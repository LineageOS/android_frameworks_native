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

#pragma once

#include <android/input.h>
#include <ftl/enum.h>
#include <ftl/flags.h>
#include <ostream>

namespace android {

// Type-safe wrapper for Android motion event button states, also known as AMOTION_EVENT_BUTTON_*
// values.
enum class MotionEventButton : uint32_t {
    PRIMARY = AMOTION_EVENT_BUTTON_PRIMARY,
    SECONDARY = AMOTION_EVENT_BUTTON_SECONDARY,
    TERTIARY = AMOTION_EVENT_BUTTON_TERTIARY,
    BACK = AMOTION_EVENT_BUTTON_BACK,
    FORWARD = AMOTION_EVENT_BUTTON_FORWARD,
    STYLUS_PRIMARY = AMOTION_EVENT_BUTTON_STYLUS_PRIMARY,
    STYLUS_SECONDARY = AMOTION_EVENT_BUTTON_STYLUS_SECONDARY,
    SIDE = AMOTION_EVENT_BUTTON_SIDE,
    EXTRA = AMOTION_EVENT_BUTTON_EXTRA,
};

inline std::ostream& operator<<(std::ostream& stream, const MotionEventButton& button) {
    return stream << ftl::flag_string(button);
}

} // namespace android
