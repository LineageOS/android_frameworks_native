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

#define DEBUG false  // STOPSHIP if true

#include "Log.h"
#include "PullCallbackRegistry.h"

#include <algorithm>

namespace aidl {
namespace android {
namespace frameworks {
namespace stats {

bool PullCallbackRegistry::setCallback(int32_t atomTag, const VendorCallback& callback,
                                     const std::optional<VendorPullAtomMetadata>& metadata,
                                     int32_t uid) {
    VLOG("PullCallbackRegistry::setCallback for atom tag %d, uid %d", atomTag, uid);
    std::lock_guard lock(mMutex);

    auto it = mCallbackMap.find(atomTag);
    if (it != mCallbackMap.end()) {
        if (it->second.uid != uid) {
            ALOGE("PullCallbackRegistry::setCallback failed: uid %d tried to update atom %d "
                  "owned by uid %d",
                  uid, atomTag, it->second.uid);
            return false;
        }
    }

    // From the metadata only timeout is important
    int64_t timeoutMillis = kDefaultTimeoutMillis;
    if (metadata) {
        timeoutMillis = std::min(metadata->timeoutMillis, kMaxTimeoutMillis);
    }

    mCallbackMap[atomTag] = {callback, timeoutMillis, uid};
    return true;
}

bool PullCallbackRegistry::removeCallback(int32_t atomTag, int32_t uid) {
    VLOG("PullCallbackRegistry::removeCallback for atom tag %d, uid %d", atomTag, uid);
    std::lock_guard lock(mMutex);

    auto it = mCallbackMap.find(atomTag);
    if (it != mCallbackMap.end()) {
        if (it->second.uid != uid) {
            ALOGE("PullCallbackRegistry::removeCallback failed: uid %d tried to remove atom %d "
                  "owned by uid %d",
                  uid, atomTag, it->second.uid);
            return false;
        }
        mCallbackMap.erase(it);
        return true;
    }
    return false;
}

std::optional<PullCallbackRegistry::CallbackData> PullCallbackRegistry::getCallback(
        int32_t atomTag) const {
    VLOG("PullCallbackRegistry::getCallback for atom tag %d (%d)", atomTag,
         (int)mCallbackMap.size());
    std::lock_guard lock(mMutex);

    auto it = mCallbackMap.find(atomTag);
    if (it != mCallbackMap.end()) {
        return it->second;
    }
    return std::nullopt;
}

}  // namespace stats
}  // namespace frameworks
}  // namespace android
}  // namespace aidl
