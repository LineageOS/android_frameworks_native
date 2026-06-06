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

constexpr const char* kMagicId = "sk-ser-pipe-keys";
constexpr uint32_t kCurrentVersion = 1;
constexpr const char* kBuildIDPropertyName = "ro.build.id";
constexpr const char* kSOCManufacturerPropertyName = "ro.soc.manufacturer";
constexpr const char* kSOCModelPropertyName = "ro.soc.model";

bool WriteToFile(const std::string& path, uint32_t driverVersion, uint32_t unprotectedEpochOfSave,
                 const std::vector<SerializedKeyInfo>& unprotectedKeys,
                 uint32_t protectedEpochOfSave,
                 const std::vector<SerializedKeyInfo>& protectedKeys) {
    SerializedKeysProto buffer;

    buffer.set_magic_id(kMagicId);
    buffer.set_version(kCurrentVersion);

    // Currently, the cache is invalidated for each build but this will be relaxed later.
    std::string buildId = base::GetProperty(kBuildIDPropertyName, /* default_value= */ "");
    if (buildId.empty()) {
        ALOGW("SerializedKeysProtoUtils::WriteToFile: Could not retrieve property: %s",
              kBuildIDPropertyName);
        return false;
    }
    buffer.set_build_id(buildId);

    std::string socManufacturer =
            base::GetProperty(kSOCManufacturerPropertyName, /* default_value= */ "");
    if (socManufacturer.empty()) {
        ALOGW("SerializedKeysProtoUtils::WriteToFile: Could not retrieve property: %s",
              kSOCManufacturerPropertyName);
        return false;
    }
    buffer.set_soc_manufacturer(socManufacturer);

    std::string socModel = base::GetProperty(kSOCModelPropertyName, /* default_value= */ "");
    if (socModel.empty()) {
        ALOGW("SerializedKeysProtoUtils::WriteToFile: Could not retrieve property: %s",
              kSOCModelPropertyName);
        return false;
    }
    buffer.set_soc_model(socModel);

    buffer.set_driver_version(driverVersion);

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

    FileDescriptor fd{
            open(path.c_str(), O_CREAT | O_WRONLY | O_TRUNC, S_IRUSR | S_IWUSR)}; // -rw-------

    if (!fd.valid()) {
        int err = errno;
        ALOGW("SerializedKeysProtoUtils::WriteToFile: Failed to open '%s', errno=%d (%s)",
              path.c_str(), err, strerror(err));
        return false;
    }

    if (!buffer.SerializeToFileDescriptor(fd)) {
        ALOGW("SerializedKeysProtoUtils::WriteToFile: Serialization failed '%s'", path.c_str());
        return false;
    }

    return true;
}

bool ReadFromFile(const std::string& path, uint32_t driverVersion, uint32_t* unprotectedEpochOfSave,
                  std::vector<SerializedKeyInfo>* unprotectedKeys, uint32_t* protectedEpochOfSave,
                  std::vector<SerializedKeyInfo>* protectedKeys) {
    FileDescriptor fd{open(path.c_str(), O_RDONLY)};

    if (!fd.valid()) {
        int err = errno;
        // The file isn't required to exist so only log if we get an unexpected error
        if (err != ENOENT) {
            ALOGW("SerializedKeysProtoUtils::ReadFromFile: Failed to open '%s', errno=%d (%s)",
                  path.c_str(), err, strerror(err));
        }
        return false;
    }

    SerializedKeysProto buffer;

    if (!buffer.ParseFromFileDescriptor(fd)) {
        ALOGW("SerializedKeysProtoUtils::ReadFromFile: Parse failed on '%s' error='%s'",
              path.c_str(), buffer.InitializationErrorString().c_str());
        return false;
    }

    if (buffer.magic_id() != kMagicId) {
        ALOGW("SerializedKeysProtoUtils::ReadFromFile: Failed to read '%s', magic ID mismatch "
              "(expected: %s vs file: %s)",
              path.c_str(), kMagicId, buffer.magic_id().c_str());
        return false;
    }

    if (buffer.version() != kCurrentVersion) {
        ALOGW("SerializedKeysProtoUtils::ReadFromFile: Failed to read '%s', version mismatch "
              "(expected: %u vs file: %u)",
              path.c_str(), kCurrentVersion, buffer.version());
        return false;
    }

    std::string buildId = base::GetProperty(kBuildIDPropertyName, /* default_value= */ "");
    if (buffer.build_id() != buildId) {
        // This build-id-based cache invalidation will be relaxed later.
        ALOGW("SerializedKeysProtoUtils::ReadFromFile: Failed to read '%s', build ID mismatch (os: "
              "%s vs file: %s)",
              path.c_str(), buildId.c_str(), buffer.build_id().c_str());
        return false;
    }

    std::string socManufacturer =
            base::GetProperty(kSOCManufacturerPropertyName, /* default_value= */ "");
    if (buffer.soc_manufacturer() != socManufacturer) {
        ALOGW("SerializedKeysProtoUtils::ReadFromFile: Failed to read '%s', SOC manufacturer "
              "mismatch (os: %s vs file: %s)",
              path.c_str(), socManufacturer.c_str(), buffer.soc_manufacturer().c_str());
        return false;
    }

    std::string socModel = base::GetProperty(kSOCModelPropertyName, /* default_value= */ "");
    if (buffer.soc_model() != socModel) {
        ALOGW("SerializedKeysProtoUtils::ReadFromFile: Failed to read '%s', SOC model mismatch "
              "(os: %s vs file: %s)",
              path.c_str(), socModel.c_str(), buffer.soc_model().c_str());
        return false;
    }

    if (buffer.driver_version() != driverVersion) {
        ALOGW("SerializedKeysProtoUtils::ReadFromFile: Failed to read '%s', driver version "
              "mismatch (driver: %u vs file: %u)",
              path.c_str(), driverVersion, buffer.driver_version());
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
