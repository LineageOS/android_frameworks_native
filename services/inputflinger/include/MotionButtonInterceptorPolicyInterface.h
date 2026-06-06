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

#include <input/Input.h>
#include <ui/DisplayId.h>

#include <cstdint>

namespace android {

class MotionButtonInterceptorPolicyInterface {
public:
    virtual ~MotionButtonInterceptorPolicyInterface() = default;
    /**
     * Notifies the policy that a customizable mouse button click has been intercepted.
     * This callback is fired synchronously on the InputReader thread.
     * The policy must offload any heavy system shortcut processing to an
     * asynchronous handler thread to prevent blocking the InputReader thread.
     * TODO(b/515115106): Make MotionButtonInterceptor asynchronous.
     */
    virtual void notifyButtonIntercepted(DeviceId deviceId, int32_t button, int32_t action,
                                         ui::LogicalDisplayId displayId) = 0;
};

} // namespace android
