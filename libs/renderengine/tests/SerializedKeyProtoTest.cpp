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

#include "../skia/compat/PipelineCallbackHandler.h"
#include "../skia/protos/SerializedKeyProtoHeader.h"
#include "../skia/protos/SerializedKeyProtoUtils.h"

#include <SkData.h>

#include <dirent.h>
#include <gtest/gtest.h>
#include <log/log_main.h>
#include <openssl/sha.h>

using namespace android::renderengine::skia;
using SerializedKeyInfo = android::renderengine::skia::PipelineCallbackHandler::SerializedKeyInfo;

namespace {

std::string getExternalStorageFolder() {
    return getenv("EXTERNAL_STORAGE");
}

std::string getCacheFilename() {
    return getExternalStorageFolder() + "/serialized_keys_proto_test";
}

bool folderExist(const std::string& folderName) {
    DIR* dir = opendir(folderName.c_str());
    if (dir) {
        closedir(dir);
        return true;
    }
    return false;
}

/**
 * Attempts to delete the given file, return true if either the deletion was successful or
 * the file did not exist.
 */
bool deleteFile(const std::string& filePath) {
    int deleteResult = remove(filePath.c_str());
    return 0 == deleteResult || ENOENT == errno;
}

bool clean_up_test_dir() {
    if (!folderExist(getExternalStorageFolder())) {
        // don't run the test if external storage folder is not available
        return false;
    }

    // remove any test files from previous test run
    if (!deleteFile(getCacheFilename())) {
        return false;
    }
    return true;
}

void get_identity_hash(std::array<uint8_t, SHA256_DIGEST_LENGTH>* hash) {
    static const char* kIdentity = "driver version";

    SHA256_CTX ctx;
    SHA256_Init(&ctx);

    SHA256_Update(&ctx, kIdentity, strlen(kIdentity));
    SHA256_Final(hash->data(), &ctx);
}

} // anonymous namespace

TEST(SerializedKeyProtoTest, readWrite) {
    ASSERT_TRUE(clean_up_test_dir());

    std::string filename = getCacheFilename();

    const uint32_t kUnprotectedEpochOfSave = 2;
    uint32_t key1 = 1;
    uint64_t key2 = 2;
    const uint32_t kProtectedEpochOfSave = 15;
    uint32_t key3[3] = {3, 4, 5};
    uint32_t key4[4] = {6, 7, 8, 9};
    uint32_t key5[5] = {10, 11, 12, 13, 14};

    std::array<uint8_t, SHA256_DIGEST_LENGTH> identityHash;
    get_identity_hash(&identityHash);

    std::vector<SerializedKeyInfo> origUnprotectedKeys;
    origUnprotectedKeys.push_back({1, SkData::MakeWithoutCopy(&key1, sizeof(key1))});
    origUnprotectedKeys.push_back({2, SkData::MakeWithoutCopy(&key2, sizeof(key2))});

    std::vector<SerializedKeyInfo> origProtectedKeys;
    origProtectedKeys.push_back({3, SkData::MakeWithoutCopy(key3, sizeof(key3))});
    origProtectedKeys.push_back({4, SkData::MakeWithoutCopy(key4, sizeof(key4))});
    origProtectedKeys.push_back({5, SkData::MakeWithoutCopy(key5, sizeof(key5))});

    // Write the file
    ASSERT_TRUE(SerializedKeysProtoUtils::WriteToFile(filename, identityHash,
                                                      kUnprotectedEpochOfSave, origUnprotectedKeys,
                                                      kProtectedEpochOfSave, origProtectedKeys));

    // Read the file back in and check its contents
    {
        uint32_t unprotectedEpochOfSave = 0;
        std::vector<SerializedKeyInfo> readUnprotectedKeys;
        uint32_t protectedEpochOfSave = 0;
        std::vector<SerializedKeyInfo> readProtectedKeys;

        ASSERT_TRUE(SerializedKeysProtoUtils::ReadFromFile(filename, identityHash,
                                                           &unprotectedEpochOfSave,
                                                           &readUnprotectedKeys,
                                                           &protectedEpochOfSave,
                                                           &readProtectedKeys));

        EXPECT_EQ(unprotectedEpochOfSave, kUnprotectedEpochOfSave);
        EXPECT_EQ(origUnprotectedKeys.size(), readUnprotectedKeys.size());

        for (size_t i = 0; i < origUnprotectedKeys.size(); i++) {
            EXPECT_EQ(origUnprotectedKeys[i].mLastUsageEpoch,
                      readUnprotectedKeys[i].mLastUsageEpoch);
            EXPECT_EQ(*origUnprotectedKeys[i].mSerializedKey,
                      *readUnprotectedKeys[i].mSerializedKey);
        }

        EXPECT_EQ(protectedEpochOfSave, kProtectedEpochOfSave);
        EXPECT_EQ(origProtectedKeys.size(), readProtectedKeys.size());

        for (size_t i = 0; i < origProtectedKeys.size(); i++) {
            EXPECT_EQ(origProtectedKeys[i].mLastUsageEpoch, readProtectedKeys[i].mLastUsageEpoch);
            EXPECT_EQ(*origProtectedKeys[i].mSerializedKey, *readProtectedKeys[i].mSerializedKey);
        }
    }

    // Check that reading the file with an incompatible identity fails
    {
        uint32_t unprotectedEpochOfSave = 0;
        std::vector<SerializedKeyInfo> readUnprotectedKeys;
        uint32_t protectedEpochOfSave = 0;
        std::vector<SerializedKeyInfo> readProtectedKeys;

        std::array<uint8_t, SHA256_DIGEST_LENGTH> invalidIdentityHash{};

        ASSERT_FALSE(SerializedKeysProtoUtils::ReadFromFile(filename, invalidIdentityHash,
                                                            &unprotectedEpochOfSave,
                                                            &readUnprotectedKeys,
                                                            &protectedEpochOfSave,
                                                            &readProtectedKeys));
    }

    clean_up_test_dir();
}