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

#include "compat/PipelineCallbackHandler.h"

#include <SkRefCnt.h>
#include <utils/Mutex.h>

#include <mutex>
#include <string>
#include <thread>
#include <vector>

class SkData;

namespace android::renderengine::skia {

// To use this class one should:
//     Provide a non-null filename in the constructor
//     Call enable first to enable reading and writing
//     Call setDriverVersion to provide identification information
//
// If any of those steps are skipped the load and store methods will
// be inoperative.
//
// For the setDriverVersion call, if the provided identity doesn't match the value
// stored in the file, the load will return nothing.
class SharedSkiaDiskCache {
public:
    void enable() EXCLUDES(mMutex);

    /**
     * If a valid filename has been provided and enable has been called,
     * setDriverVersion simply stores away the provided version number and
     * marks the cache as having been successfully initialized.
     *
     * When not in the initialized state the load and store methods will return without
     * performing any cache operations.
     */
    void setDriverVersion(uint32_t driverVersion) EXCLUDES(mMutex);

    /**
     * "load" attempts to retrieve all the data from the file.
     */
    void load(uint32_t* unprotectedEpochOfSave,
              std::vector<PipelineCallbackHandler::SerializedKeyInfo>* unprotectedKeys,
              uint32_t* protectedEpochOfSave,
              std::vector<PipelineCallbackHandler::SerializedKeyInfo>* protectedKeys)
            EXCLUDES(mMutex);

    /**
     * "store" takes ownership of the pipelines and may kick off a save to disk.
     */
    bool store(bool isProtected, uint32_t epochOfSave,
               std::vector<PipelineCallbackHandler::SerializedKeyInfo>&& pipelineKeysToSave)
            NO_THREAD_SAFETY_ANALYSIS;
    /**
     * Resets the cache state for testing fixtures.
     */
    void resetForTesting() EXCLUDES(mMutex);

    /**
     * Blocks until active background disk writes finish.
     * Note: In production, save threads join automatically upon destruction (RAII Rule of Zero).
     * This explicit wait is exposed strictly for GTest verification fixtures.
     */
    void waitForSaveThreadToFinish();

    bool removeSerializedKeyCacheFile() EXCLUDES(mMutex);

protected:
    // Creation and (the lack of) destruction is handled internally.
    SharedSkiaDiskCache(const char* filename);

private:
    // Copying is disallowed.
    SharedSkiaDiskCache(const SharedSkiaDiskCache&) = delete;
    void operator=(const SharedSkiaDiskCache&) = delete;

    /**
     * "saveToDisk" is a helper function that may kick off a thread to
     * actually save the keys to disk.
     */
    void saveToDisk() REQUIRES(mMutex);

    /**
     * "mMutex" prevents concurrent access to the member variables. It must be
     * locked whenever the member variables are accessed.
     */
    std::mutex mMutex;

    bool mEnabled GUARDED_BY(mMutex) = false;

    /**
     * "mInitialized" indicates whether the Cache is in the initialized
     * state.  It is initialized to false at construction time, and gets set to
     * true when setDriverVersion is called.
     * When in this state, the cache behaves as normal.  When not,
     * the load and store methods will return without performing any cache
     * operations.
     */
    bool mInitialized GUARDED_BY(mMutex) = false;

    bool mSavesDisabled GUARDED_BY(mMutex) = false; // debugging only

    /**
     * "mSavePending" indicates whether or not a threaded save operation is
     * in flight. On every store call, a deferred save is initiated if one
     * is not already in progress.
     */
    bool mSavePending GUARDED_BY(mMutex) = false;

    /**
     * The number of times the keys have actually been written out to a file.
     */
    uint32_t mNumSaves GUARDED_BY(mMutex) = 0;

    /**
     * For Vulkan, this should be the value of VkPhysicalDeviceProperties::driverVersion.
     */
    uint32_t mDriverVersion GUARDED_BY(mMutex) = 0;

    uint32_t mUnprotectedEpochOfSave GUARDED_BY(mMutex) = 0;
    uint32_t mProtectedEpochOfSave GUARDED_BY(mMutex) = 0;
    std::vector<PipelineCallbackHandler::SerializedKeyInfo> mUnprotectedKeys GUARDED_BY(mMutex);
    std::vector<PipelineCallbackHandler::SerializedKeyInfo> mProtectedKeys GUARDED_BY(mMutex);

    /**
     * "mFilename" is the name of the file for storing cache contents in between
     * program invocations.
     */
    std::string mFilename GUARDED_BY(mMutex);

    std::jthread mSaveThread;

    friend class SerializedPipelineKeyCache; // for overrideFilename for testing
    friend class SharedSkiaDiskCacheUtils;   // used for unit testing
};

} /* namespace android::renderengine::skia */
