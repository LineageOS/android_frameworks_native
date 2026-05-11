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

#include "SharedSkiaDiskCache.h"

namespace android::renderengine::skia {

// This is just a thin wrapper around a SharedSkiaDiskCache.
//    Enable is called from Cache::initializeGraphiteDiskCaches during RE creation
//    Init is called from graphiteSerializedPipelineKeyCache when creating the Vk Graphite Context
//    Load is called from PipelineCallbackHandler::initFromDisk, also in
//        graphiteSerializedPipelineKeyCache
//    Store is called, as needed, from PipelineCallbackHandler::maybeSaveCache
//
// Note: the file name is hard-coded within this class but can be overridden for testing.
//
// The usage of the cache is highly controlled:
//     it is gated on the availability of the shader disk cache
//     the PipelineCallbackHandlers must explicitly enable it in their constructors
// Additionally, it inherits all the limitations of the SharedSkiaDiskCache:
//     the OS version must match - TODO(b/500369525 - relax this)
//     the driver version must match
class SerializedPipelineKeyCache {
public:
    static void Enable();

    static void SetDriverVersion(uint32_t driverVersion);

    static sk_sp<SkData> Load(bool isProtected);

    static bool Store(bool isProtected, const SkData& data);

    static const size_t kMaxKeySize = sizeof(uint32_t);
    // Most keys are <100B and, usually, there are < 200 keys. Each key has
    // 8B overhead and the blob header adds 16B of overhead so, usually, this
    // should be plenty of space.
    static const size_t kMaxValueSize = 32768;

    static const uint32_t kDeferredSaveDelaySeconds = 4;

private:
    // Creation and (the lack of) destruction is handled internally.
    SerializedPipelineKeyCache();

    friend class SerializedPipelineKeyCacheTestUtils;
    static void OverrideFilename(const std::string& filename); // for testing only
    static void OverrideSaveDelay(uint32_t delayMS);           // for testing only
    static void DisableSaves();                                // for testing only
    static void EnableSaves();                                 // for testing only
    static uint32_t NumSaves();                                // for testing only
    static void ResetNumSaves();                               // for testing only
    static void Reset();                                       // for testing only

    static constexpr uint32_t kGraphiteSerializedPipelineKeyCacheKeyProtected = 123456789;
    static constexpr uint32_t kGraphiteSerializedPipelineKeyCacheKeyUnprotected = 987654321;

    /**
     * The singleton SerializedPipelineKeyCache object.
     */
    static SharedSkiaDiskCache sGraphiteSerializedPipelineKeyCache;

    // We need to be prepared to store two serialized pipeline key blobs (one for unprotected, one
    // for protected), and each one could take up maxKeySize + maxValueSize. Additionally, the cache
    // needs to store a SHA256 checksum of itself (and a key).
    static const size_t kMaxTotalSize = kMaxKeySize + 256 + 2 * (kMaxKeySize + kMaxValueSize);
    static_assert(kMaxKeySize + kMaxValueSize < kMaxTotalSize);
};

} /* namespace android::renderengine::skia */
