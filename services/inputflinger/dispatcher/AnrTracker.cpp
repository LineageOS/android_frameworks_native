/*
 * Copyright (C) 2020 The Android Open Source Project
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

#include "AnrTracker.h"

#include <algorithm>
#include <limits>

namespace android::inputdispatcher {

template <typename T>
static T max(const T& a, const T& b) {
    return a < b ? b : a;
}

void AnrTracker::insert(nsecs_t timeoutTime, nsecs_t preAnrTime, sp<IBinder> token) {
    mAnrTimeouts.insert(
            Entry{.timeoutTime = timeoutTime, .token = token, .preAnrTime = preAnrTime});
    mPreAnrTimeouts.insert(std::make_pair(preAnrTime, std::move(token)));
}

/**
 * Erase a single entry only. If there are multiple duplicate entries
 * (same time, same connection), then only remove one of them.
 */
void AnrTracker::erase(nsecs_t timeoutTime, const sp<IBinder>& token) {
    auto it = mAnrTimeouts.find(Entry{.timeoutTime = timeoutTime,
                                      .token = token,
                                      // PreAnrTime is not used for lookup, so we can use 0 as a
                                      // placeholder.
                                      .preAnrTime = 0});
    if (it == mAnrTimeouts.end()) {
        return;
    }
    // Cross-erase from the pre-ANR set using the stored preAnrTime.
    auto preIt = mPreAnrTimeouts.find({it->preAnrTime, token});
    if (preIt != mPreAnrTimeouts.end()) {
        mPreAnrTimeouts.erase(preIt);
    }
    mAnrTimeouts.erase(it);
}

void AnrTracker::eraseToken(const sp<IBinder>& token) {
    for (auto it = mAnrTimeouts.begin(); it != mAnrTimeouts.end();) {
        if (it->token == token) {
            auto preIt = mPreAnrTimeouts.find({it->preAnrTime, token});
            if (preIt != mPreAnrTimeouts.end()) {
                mPreAnrTimeouts.erase(preIt);
            }
            it = mAnrTimeouts.erase(it);
        } else {
            ++it;
        }
    }
}

bool AnrTracker::empty() const {
    return mAnrTimeouts.empty();
}

// If empty() is false, return the time at which the next connection should cause an ANR
// If empty() is true, return LLONG_MAX
nsecs_t AnrTracker::firstTimeout() const {
    if (mAnrTimeouts.empty()) {
        return std::numeric_limits<nsecs_t>::max();
    }
    return mAnrTimeouts.begin()->timeoutTime;
}

const sp<IBinder>& AnrTracker::firstToken() const {
    return mAnrTimeouts.begin()->token;
}

void AnrTracker::clear() {
    mAnrTimeouts.clear();
    mPreAnrTimeouts.clear();
}

nsecs_t AnrTracker::firstPreAnrTimeout() const {
    if (mPreAnrTimeouts.empty()) {
        return std::numeric_limits<nsecs_t>::max();
    }
    return mPreAnrTimeouts.begin()->first;
}

sp<IBinder> AnrTracker::popNextPreAnr() {
    if (mPreAnrTimeouts.empty()) {
        return nullptr;
    }
    // Clear any tokens in our queue with the same value, this mirrors
    // what we do when triggering an ANR or when a channel becomes responsive.
    sp<IBinder> token = mPreAnrTimeouts.begin()->second;
    std::erase_if(mPreAnrTimeouts, [&token](const auto& item) { return item.second == token; });
    return token;
}

} // namespace android::inputdispatcher
