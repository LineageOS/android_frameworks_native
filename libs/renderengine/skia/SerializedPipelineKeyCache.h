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
//    SetDriverVersion is called from graphiteSerializedPipelineKeyCache when creating the
//        Vulkan Graphite Context
//    Load is also called from graphiteSerializedPipelineKeyCache and the loaded keys are
//        provided to the PipelineCallbackHandlers' constructors
//    Store is called, as needed, from PipelineCallbackHandler::maybeSaveCache
//
// Note: the file name is hard-coded within this class but can be overridden for testing.
//
// The usage of the cache is highly controlled:
//     it is gated on the availability of the shader disk cache
//     the PipelineCallbackHandlers must explicitly enable it in their constructors
// Additionally, it inherits all the limitations of the SharedSkiaDiskCache:
//     the OS version must match - TODO(b/500369525 - relax this)
//     the SOC manufacturer and model must match
//     the driver version must match
class SerializedPipelineKeyCache {
public:
    static void Enable();

    static void SetDriverVersion(uint32_t driverVersion);

    static void Load(uint32_t* unprotectedEpochOfSave,
                     std::vector<PipelineCallbackHandler::SerializedKeyInfo>* unprotectedKeys,
                     uint32_t* protectedEpochOfSave,
                     std::vector<PipelineCallbackHandler::SerializedKeyInfo>* protectedKeys);

    static bool Store(bool isProtected, uint32_t epochOfSave,
                      std::vector<PipelineCallbackHandler::SerializedKeyInfo>&& pipelinesToSave);

    static bool RemoveSerializedKeyCacheFile();

private:
    // Creation and (the lack of) destruction is handled internally.
    SerializedPipelineKeyCache();

    friend class SerializedPipelineKeyCacheTestUtils;
    static void OverrideKeysFilename(const std::string& filename); // for testing only
    static void DisableSaves();                                    // for testing only
    static void EnableSaves();                                     // for testing only
    static uint32_t NumSaves();                                    // for testing only
    static void ResetNumSaves();                                   // for testing only
    static void Reset();                                           // for testing only
    static void WaitForSaveThreadToFinish();                       // for testing only

    /**
     * The singleton SerializedPipelineKeyCache object.
     */
    static SharedSkiaDiskCache sGraphiteSerializedPipelineKeyCache;
};

} /* namespace android::renderengine::skia */
