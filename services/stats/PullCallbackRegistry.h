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

#include <aidl/android/frameworks/stats/IVendorPullAtomCallback.h>
#include <aidl/android/frameworks/stats/VendorPullAtomMetadata.h>

#include <map>
#include <mutex>
#include <optional>
#include <memory>

#include "Utils.h"

namespace aidl {
namespace android {
namespace frameworks {
namespace stats {

// TODO (b/447079434): consider to make this member of StatsHal for lifetime management
class PullCallbackRegistry {
public:
    static PullCallbackRegistry& getInstance() {
        static PullCallbackRegistry instance;
        return instance;
    }

    using VendorCallback = std::shared_ptr<IVendorPullAtomCallback>;

    bool setCallback(int32_t atomTag, const VendorCallback& callback,
                     const std::optional<VendorPullAtomMetadata>& metadata, int32_t uid);

    bool removeCallback(int32_t atomTag, int32_t uid);

    struct CallbackData {
        VendorCallback callback;
        int64_t timeoutMillis = kDefaultTimeoutMillis;
        int32_t uid;
    };

    std::optional<CallbackData> getCallback(int32_t atomTag) const;

private:
    PullCallbackRegistry() = default;
    ~PullCallbackRegistry() = default;
    PullCallbackRegistry(const PullCallbackRegistry&) = delete;
    PullCallbackRegistry& operator=(const PullCallbackRegistry&) = delete;

    mutable std::mutex mMutex;
    std::map<int32_t, CallbackData> mCallbackMap;
};



}  // namespace stats
}  // namespace frameworks
}  // namespace android
}  // namespace aidl
