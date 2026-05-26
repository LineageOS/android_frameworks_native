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

#include "SerializedPipelineKeyCache.h"

#include <SkData.h>

namespace android::renderengine::skia {

using SerializedKeyInfo = PipelineCallbackHandler::SerializedKeyInfo;

static const char* kDefaultGraphiteSerializedKeyCacheFilename =
        "/data/misc/surfaceflinger/skia_graphite_serialized_keys";

SharedSkiaDiskCache SerializedPipelineKeyCache::sGraphiteSerializedPipelineKeyCache(
        kDefaultGraphiteSerializedKeyCacheFilename);

SerializedPipelineKeyCache::SerializedPipelineKeyCache() {}

void SerializedPipelineKeyCache::Enable() {
    sGraphiteSerializedPipelineKeyCache.enable();
}

void SerializedPipelineKeyCache::OverrideKeysFilename(const std::string& filename) {
    std::lock_guard lock(sGraphiteSerializedPipelineKeyCache.mMutex);
    sGraphiteSerializedPipelineKeyCache.mFilename = filename;
}

void SerializedPipelineKeyCache::DisableSaves() {
    std::lock_guard lock(sGraphiteSerializedPipelineKeyCache.mMutex);
    sGraphiteSerializedPipelineKeyCache.mSavesDisabled = true;
}

void SerializedPipelineKeyCache::EnableSaves() {
    std::lock_guard lock(sGraphiteSerializedPipelineKeyCache.mMutex);
    sGraphiteSerializedPipelineKeyCache.mSavesDisabled = false;
}

uint32_t SerializedPipelineKeyCache::NumSaves() {
    std::lock_guard lock(sGraphiteSerializedPipelineKeyCache.mMutex);
    return sGraphiteSerializedPipelineKeyCache.mNumSaves;
}

void SerializedPipelineKeyCache::ResetNumSaves() {
    std::lock_guard lock(sGraphiteSerializedPipelineKeyCache.mMutex);
    sGraphiteSerializedPipelineKeyCache.mNumSaves = 0;
}

void SerializedPipelineKeyCache::Reset() {
    std::lock_guard lock(sGraphiteSerializedPipelineKeyCache.mMutex);

    sGraphiteSerializedPipelineKeyCache.mInitialized = false;
    sGraphiteSerializedPipelineKeyCache.mUnprotectedEpochOfSave = 0;
    sGraphiteSerializedPipelineKeyCache.mUnprotectedKeys.clear();
    sGraphiteSerializedPipelineKeyCache.mProtectedEpochOfSave = 0;
    sGraphiteSerializedPipelineKeyCache.mProtectedKeys.clear();
}

void SerializedPipelineKeyCache::SetDriverVersion(uint32_t driverVersion) {
    sGraphiteSerializedPipelineKeyCache.setDriverVersion(driverVersion);
}

void SerializedPipelineKeyCache::Load(uint32_t* unprotectedEpochOfSave,
                                      std::vector<SerializedKeyInfo>* unprotectedKeys,
                                      uint32_t* protectedEpochOfSave,
                                      std::vector<SerializedKeyInfo>* protectedKeys) {
    sGraphiteSerializedPipelineKeyCache.load(unprotectedEpochOfSave, unprotectedKeys,
                                             protectedEpochOfSave, protectedKeys);
}

bool SerializedPipelineKeyCache::Store(bool isProtected, uint32_t epochOfSave,
                                       std::vector<SerializedKeyInfo>&& pipelinesToSave) {
    return sGraphiteSerializedPipelineKeyCache.store(isProtected, epochOfSave,
                                                     std::move(pipelinesToSave));
}

bool SerializedPipelineKeyCache::RemoveSerializedKeyCacheFile() {
    return sGraphiteSerializedPipelineKeyCache.removeSerializedKeyCacheFile();
}

} /* namespace android::renderengine::skia */
