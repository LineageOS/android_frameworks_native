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

static const char* kDefaultGraphiteSerializedKeyCacheFilename =
        "/data/misc/surfaceflinger/skia_graphite_serialized_keys";

SharedSkiaDiskCache SerializedPipelineKeyCache::sGraphiteSerializedPipelineKeyCache(
        kDefaultGraphiteSerializedKeyCacheFilename, SerializedPipelineKeyCache::kMaxKeySize,
        SerializedPipelineKeyCache::kMaxValueSize, SerializedPipelineKeyCache::kMaxTotalSize,
        SerializedPipelineKeyCache::kDeferredSaveDelaySeconds);

SerializedPipelineKeyCache::SerializedPipelineKeyCache() {
    static_assert(sizeof(kGraphiteSerializedPipelineKeyCacheKeyProtected) == kMaxKeySize);
    static_assert(sizeof(kGraphiteSerializedPipelineKeyCacheKeyUnprotected) == kMaxKeySize);
}

void SerializedPipelineKeyCache::Enable() {
    sGraphiteSerializedPipelineKeyCache.enable();
}

void SerializedPipelineKeyCache::OverrideFilename(const std::string& filename) {
    std::lock_guard lock(sGraphiteSerializedPipelineKeyCache.mMutex);
    sGraphiteSerializedPipelineKeyCache.mFilename = filename;
}

void SerializedPipelineKeyCache::OverrideSaveDelay(uint32_t delayMS) {
    std::lock_guard lock(sGraphiteSerializedPipelineKeyCache.mMutex);
    sGraphiteSerializedPipelineKeyCache.mDeferredSaveDelayMs = delayMS;
}

void SerializedPipelineKeyCache::DisableSaves() {
    std::lock_guard lock(sGraphiteSerializedPipelineKeyCache.mMutex);
    sGraphiteSerializedPipelineKeyCache.mDeferredSaveDelayMs = 0;
}

void SerializedPipelineKeyCache::EnableSaves() {
    std::lock_guard lock(sGraphiteSerializedPipelineKeyCache.mMutex);
    sGraphiteSerializedPipelineKeyCache.mDeferredSaveDelayMs = 1;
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
    sGraphiteSerializedPipelineKeyCache.mBlobCache.reset();
}

void SerializedPipelineKeyCache::SetDriverVersion(uint32_t driverVersion) {
    sGraphiteSerializedPipelineKeyCache.setDriverVersion(driverVersion);
}

sk_sp<SkData> SerializedPipelineKeyCache::Load(bool isProtected) {
    uint32_t key = isProtected ? kGraphiteSerializedPipelineKeyCacheKeyProtected
                               : kGraphiteSerializedPipelineKeyCacheKeyUnprotected;
    sk_sp<SkData> keyData = SkData::MakeWithoutCopy(&key, sizeof(uint32_t));

    return sGraphiteSerializedPipelineKeyCache.load(*keyData);
}

bool SerializedPipelineKeyCache::Store(bool isProtected, const SkData& data) {
    uint32_t key = isProtected ? kGraphiteSerializedPipelineKeyCacheKeyProtected
                               : kGraphiteSerializedPipelineKeyCacheKeyUnprotected;
    sk_sp<SkData> keyData = SkData::MakeWithoutCopy(&key, sizeof(uint32_t));

    return sGraphiteSerializedPipelineKeyCache.store(*keyData, data);
}

} /* namespace android::renderengine::skia */
