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

#include <gui/IConsumerListener.h>

#ifndef NO_BINDER
#include <android/gui/IBLASTBufferQueue.h>
#else
#include <utils/RefBase.h>
namespace android::gui {
class IBLASTBufferQueue : public RefBase {};
}
#endif

namespace android {

// IBLASTBufferQueue is forward-declared in IConsumerListener.h, so we need to
// include the implementation here
sp<gui::IBLASTBufferQueue> ConsumerListener::getBLASTBufferQueue() const {
    return nullptr;
}

} // namespace android
