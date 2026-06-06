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

#include "PullResultReceiver.h"

namespace aidl {
namespace android {
namespace frameworks {
namespace stats {

PullResultReceiver::PullResultReceiver(PullCallback callback) : mPullFinishCallback(callback) {
}

::ndk::ScopedAStatus PullResultReceiver::pullFinished(int32_t atomTag,
                                                      VendorPullAtomReturnCode code,
                                                      const std::vector<VendorAtom>& result) {
    mPullFinishCallback(atomTag, code, result);
    return ::ndk::ScopedAStatus::ok();
}

}  // namespace stats
}  // namespace frameworks
}  // namespace android
}  // namespace aidl
