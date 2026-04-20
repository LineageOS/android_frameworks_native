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

#include "SerializedKeyProtoUtils.h"
#include "SerializedKeyProtoHeader.h"

#include <include/core/SkData.h>

#include <android-base/properties.h>
#include <fcntl.h>
#include <log/log_main.h>

namespace {

class FileDescriptor {
public:
    explicit FileDescriptor(int fd) : mFd(fd) {}
    ~FileDescriptor() {
        if (mFd != -1) {
            close(mFd);
            mFd = -1;
        }
    }
    bool valid() { return mFd != -1; }
    operator int() { return mFd; }

private:
    int mFd;
};

} // anonymous namespace

namespace android {
namespace renderengine {
namespace skia {

using SerializedKeyInfo = PipelineCallbackHandler::SerializedKeyInfo;

namespace SerializedKeysProtoUtils {

static const char* kMagicId = "sk-ser-pipe-keys";
static const uint32_t kCurrentVersion = 1;

bool WriteToFile(const std::string& path,
                 const std::array<uint8_t, kIdentityHashSize>& identityHash,
                 uint32_t unprotectedEpochOfSave,
                 const std::vector<SerializedKeyInfo>& unprotectedKeys,
                 uint32_t protectedEpochOfSave,
                 const std::vector<SerializedKeyInfo>& protectedKeys) {
    SerializedKeysProto buffer;

    buffer.set_magic_id(kMagicId);
    buffer.set_version(kCurrentVersion);

    // Currently, the cache is invalidated for each build but this will be relaxed later.
    std::string buildId = base::GetProperty("ro.build.id", "");
    buffer.set_build_id(buildId);

    buffer.set_identity_hash(identityHash.data(), identityHash.size());

    buffer.set_unprotected_epoch_of_save(unprotectedEpochOfSave);
    buffer.set_protected_epoch_of_save(protectedEpochOfSave);

    for (const SerializedKeyInfo& key : unprotectedKeys) {
        KeyDataProto* keyProto = buffer.add_unprotected_keys();

        keyProto->set_last_use_epoch(key.mLastUsageEpoch);
        keyProto->set_key_data(key.mSerializedKey->bytes(),
                               key.mSerializedKey->size()); // Copying!!!
    }

    for (const SerializedKeyInfo& key : protectedKeys) {
        KeyDataProto* keyProto = buffer.add_protected_keys();

        keyProto->set_last_use_epoch(key.mLastUsageEpoch);
        keyProto->set_key_data(key.mSerializedKey->bytes(),
                               key.mSerializedKey->size()); // Copying!!!
    }

    FileDescriptor fd{open(path.c_str(), O_CREAT | O_WRONLY | O_TRUNC, S_IRUSR)}; // -r--------

    if (!fd.valid()) {
        int err = errno;
        ALOGW("Failed to open '%s', errno=%d (%s)", path.c_str(), err, strerror(err));
        return false;
    }

    if (!buffer.SerializeToFileDescriptor(fd)) {
        ALOGW("Serialization failed '%s'", path.c_str());
        return false;
    }

    return true;
}

bool ReadFromFile(const std::string& path,
                  const std::array<uint8_t, kIdentityHashSize>& identityHash,
                  uint32_t* unprotectedEpochOfSave, std::vector<SerializedKeyInfo>* unprotectedKeys,
                  uint32_t* protectedEpochOfSave, std::vector<SerializedKeyInfo>* protectedKeys) {
    FileDescriptor fd{open(path.c_str(), O_RDONLY)};

    if (!fd.valid()) {
        int err = errno;
        // The file isn't required to exist so only log if we get an unexpected error
        if (err != ENOENT) {
            ALOGW("Failed to open '%s', errno=%d (%s)", path.c_str(), err, strerror(err));
        }
        return false;
    }

    SerializedKeysProto buffer;

    if (!buffer.ParseFromFileDescriptor(fd)) {
        ALOGW("Parse failed on '%s' error='%s'", path.c_str(),
              buffer.InitializationErrorString().c_str());
        return false;
    }

    if (buffer.magic_id() != kMagicId) {
        ALOGW("Failed to read '%s', expected %s actual %s", path.c_str(), kMagicId,
              buffer.magic_id().c_str());
        return false;
    }

    if (buffer.version() != kCurrentVersion) {
        ALOGW("Failed to read '%s', expected %u actual %u", path.c_str(), kCurrentVersion,
              buffer.version());
        return false;
    }

    std::string buildId = base::GetProperty("ro.build.id", "");
    if (buffer.build_id() != buildId) {
        // This build-id-based cache invalidation will be relaxed later.
        ALOGW("Failed to read '%s', build ID mismatch", path.c_str());
        return false;
    }

    if (buffer.identity_hash().size() != identityHash.size()) {
        ALOGW("Failed to read '%s', expected %zu actual %zu", path.c_str(), identityHash.size(),
              buffer.identity_hash().size());
        return false;
    }

    if (memcmp(identityHash.data(), buffer.identity_hash().data(), identityHash.size())) {
        ALOGW("Failed to read '%s', identity mismatch", path.c_str());
        return false;
    }

    *unprotectedEpochOfSave = buffer.unprotected_epoch_of_save();
    *protectedEpochOfSave = buffer.protected_epoch_of_save();

    unprotectedKeys->reserve(buffer.unprotected_keys().size());
    protectedKeys->reserve(buffer.protected_keys().size());

    for (const KeyDataProto& keyProto : buffer.unprotected_keys()) {
        sk_sp<SkData> tmp =
                SkData::MakeWithCopy(keyProto.key_data().data(), keyProto.key_data().size());
        unprotectedKeys->push_back({keyProto.last_use_epoch(), std::move(tmp)});
    }

    for (const KeyDataProto& keyProto : buffer.protected_keys()) {
        sk_sp<SkData> tmp =
                SkData::MakeWithCopy(keyProto.key_data().data(), keyProto.key_data().size());
        protectedKeys->push_back({keyProto.last_use_epoch(), std::move(tmp)});
    }

    return true;
}

} // namespace SerializedKeysProtoUtils

} /* namespace skia */
} /* namespace renderengine */
} /* namespace android */
