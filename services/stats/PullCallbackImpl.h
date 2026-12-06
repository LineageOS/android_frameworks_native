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

#include <stats_pull_atom_callback.h>

namespace aidl {
namespace android {
namespace frameworks {
namespace stats {

// Global callback to be used as a trampoline function to the callbacks from vendor processes.
// Made non-static and declared here so it can be tested.
AStatsManager_PullAtomCallbackReturn pullAtomCallback(int32_t atomTag, AStatsEventList* data,
                                                      void* cookie);

}  // namespace stats
}  // namespace frameworks
}  // namespace android
}  // namespace aidl
