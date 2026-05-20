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

#define LOG_TAG "MotionButtonInterceptor"

#include "MotionButtonInterceptor.h"

#include <InputListener.h>
#include <MotionButtonInterceptorPolicyInterface.h>
#include <NotifyArgs.h>
#include <log/log.h>

#include <string>

namespace android {

MotionButtonInterceptor::MotionButtonInterceptor(
        InputListenerInterface& nextListener,
        MotionButtonInterceptorPolicyInterface& policy)
      : mNextListener(nextListener), mPolicy(policy) {}

void MotionButtonInterceptor::notifyMotion(const NotifyMotionArgs& args) {
    // TODO: b/496909866 - Add button interception logic.
    mNextListener.notify(args);
}

void MotionButtonInterceptor::dump(std::string& dump) const {
    dump += "MotionButtonInterceptor:\n";
}

} // namespace android
