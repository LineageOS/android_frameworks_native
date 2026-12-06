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

#include "SharedSkiaDiskCache.h"

#include "protos/SerializedKeyProtoUtils.h"

#include <SkData.h>
#include <gui/TraceUtils.h>
#include <include/gpu/graphite/Context.h>
#include <log/log.h>

#include <algorithm>
#include <array>
#include <mutex>
#include <thread>

namespace android::renderengine::skia {

SharedSkiaDiskCache::SharedSkiaDiskCache(const char* filename) : mFilename(filename) {}

void SharedSkiaDiskCache::enable() {
    std::lock_guard lock(mMutex);
    mEnabled = !mFilename.empty();
}

void SharedSkiaDiskCache::setDriverVersion(uint32_t driverVersion) {
    ATRACE_NAME("SharedSkiaDiskCache::setDriverVersion");
    std::lock_guard lock(mMutex);

    if (mEnabled) {
        mDriverVersion = driverVersion;
        mInitialized = true;
    }
}

void SharedSkiaDiskCache::load(uint32_t* unprotEpochOfSave,
                               std::vector<PipelineCallbackHandler::SerializedKeyInfo>* unprotKeys,
                               uint32_t* protEpochOfSave,
                               std::vector<PipelineCallbackHandler::SerializedKeyInfo>* protKeys) {
    ATRACE_NAME("SharedSkiaDiskCache::load");

    std::lock_guard lock(mMutex);
    if (!mInitialized) {
        return;
    }

    SerializedKeysProtoUtils::ReadFromFile(mFilename, mDriverVersion, unprotEpochOfSave, unprotKeys,
                                           protEpochOfSave, protKeys);

    // Immediately cue up the just loaded keys into the slots to be saved. If left blank and
    // one of them is filled in and triggers a save then the other one will be sheared off.
    mUnprotectedEpochOfSave = *unprotEpochOfSave;
    mUnprotectedKeys = *unprotKeys;
    mProtectedEpochOfSave = *protEpochOfSave;
    mProtectedKeys = *protKeys;
}

void SharedSkiaDiskCache::saveToDisk() {
    ATRACE_NAME("SharedSkiaDiskCache::saveToDisk");

    if (!mInitialized || mSavePending || mSavesDisabled) {
        return;
    }

    mSavePending = true;

    mSaveThread = std::jthread([this]() {
        // The main thread contention we expect is between the lock here, in the
        // WriteToFile thread, and the lock in store. We get around this by using a
        // try_to_lock in store so we shouldn't really ever be waiting. Additionally,
        // we shouldn't be calling store that often, since it is gated on the (20s
        // and 7m) delays in the PipelineCallbackHandler, so we shouldn't actually
        // ever be dropping any data.

        std::lock_guard lock(mMutex);

        /*bool result =*/SerializedKeysProtoUtils::WriteToFile(mFilename, mDriverVersion,
                                                               mUnprotectedEpochOfSave,
                                                               mUnprotectedKeys,
                                                               mProtectedEpochOfSave,
                                                               mProtectedKeys);

        ++mNumSaves;
        mSavePending = false;
    });
}

void SharedSkiaDiskCache::resetForTesting() {
    if (mSaveThread.joinable()) {
        mSaveThread.join();
    }

    std::lock_guard lock(mMutex);
    mInitialized = false;
    mUnprotectedEpochOfSave = 0;
    mUnprotectedKeys.clear();
    mProtectedEpochOfSave = 0;
    mProtectedKeys.clear();
}

void SharedSkiaDiskCache::waitForSaveThreadToFinish() {
    if (mSaveThread.joinable()) {
        mSaveThread.join();
    }
}

bool SharedSkiaDiskCache::store(
        bool isProtected, uint32_t epochOfSave,
        std::vector<PipelineCallbackHandler::SerializedKeyInfo>&& pipelineKeysToSave) {
    ATRACE_NAME("SharedSkiaDiskCache::store");

    // Note this uses try_to_lock. Please see the comment above in 'saveToDisk'.
    std::unique_lock<std::mutex> lock(mMutex, std::try_to_lock);
    if (!lock.owns_lock()) {
        return false;
    }

    if (!mInitialized) {
        return false;
    }

    if (isProtected) {
        mProtectedEpochOfSave = epochOfSave;
        mProtectedKeys = std::move(pipelineKeysToSave);
    } else {
        mUnprotectedEpochOfSave = epochOfSave;
        mUnprotectedKeys = std::move(pipelineKeysToSave);
    }

    // The disk cache is out of date - try to update it
    this->saveToDisk();
    return true;
}

bool SharedSkiaDiskCache::removeSerializedKeyCacheFile() {
    std::lock_guard lock(mMutex);

    if (unlink(mFilename.c_str()) != 0) {
        int err = errno;
        ALOGE("error unlinking serialized key cache file %s: %s (%d)", mFilename.c_str(),
              strerror(err), err);
        return err == ENOENT;
    }

    return true;
}

} /* namespace android::renderengine::skia */
