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

#include "../compat/PipelineCallbackHandler.h"

#include <string>
#include <vector>

namespace android {
namespace renderengine {
namespace skia {

namespace SerializedKeysProtoUtils {

constexpr uint32_t kIdentityHashSize = 32;

bool WriteToFile(const std::string& path,
                 const std::array<uint8_t, kIdentityHashSize>& identityHash,
                 uint32_t unprotectedEpochOfSave,
                 const std::vector<PipelineCallbackHandler::SerializedKeyInfo>& unprotectedKeys,
                 uint32_t protectedEpochOfSave,
                 const std::vector<PipelineCallbackHandler::SerializedKeyInfo>& protectedKeys);
bool ReadFromFile(const std::string& path,
                  const std::array<uint8_t, kIdentityHashSize>& identityHash,
                  uint32_t* unprotectedEpochOfSave,
                  std::vector<PipelineCallbackHandler::SerializedKeyInfo>* unprotectedKeys,
                  uint32_t* protectedEpochOfSave,
                  std::vector<PipelineCallbackHandler::SerializedKeyInfo>* protectedKeys);

} // namespace SerializedKeysProtoUtils

} /* namespace skia */
} /* namespace renderengine */
} /* namespace android */