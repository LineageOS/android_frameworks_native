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

#include "../skia/SharedSkiaDiskCache.h"
#include "RenderEngineTestUtils.h"

#include <SkData.h>

#include <gtest/gtest.h>
#include <chrono>
#include <thread>

using namespace std::chrono_literals;
using namespace android::renderengine::skia;
using namespace android::renderengine::testutils;

static const uint32_t kDriverVersion = 1;

namespace android::renderengine::skia {

class SharedSkiaDiskCacheUtils {
public:
    /**
     * Access the protected constructor
     */
    static SharedSkiaDiskCache Make(const std::string& filename) {
        return SharedSkiaDiskCache(filename.c_str());
    }
};

} /* namespace android::renderengine::skia */

namespace {

static const char* kTestFilename = "/skia_shared_disk_cache_test";

void write_to_cache(SharedSkiaDiskCache* cache, uint32_t epoch, uint32_t value,
                    bool expectedResult) {
    std::vector<PipelineCallbackHandler::SerializedKeyInfo> keys;

    keys.push_back({epoch, SkData::MakeWithCopy(&value, sizeof(value))});

    bool result = cache->store(/* isProtected= */ false, epoch, std::move(keys));
    ASSERT_EQ(result, expectedResult);

    // This should be plenty for file I/O to finish
    std::this_thread::sleep_for(100ms);
}

void read_from_cache(SharedSkiaDiskCache* cache, uint32_t epoch, uint32_t expectedValue,
                     bool expectedResult) {
    uint32_t unprotectedEpoch, protectedEpoch;
    std::vector<PipelineCallbackHandler::SerializedKeyInfo> unprotectedKeys, protectedKeys;

    cache->load(&unprotectedEpoch, &unprotectedKeys, &protectedEpoch, &protectedKeys);

    if (expectedResult) {
        ASSERT_EQ(unprotectedEpoch, epoch);
        ASSERT_EQ(unprotectedKeys.size(), 1u);
        if (unprotectedKeys.size()) {
            sk_sp<SkData> valueData = SkData::MakeWithoutCopy(&expectedValue, sizeof(uint32_t));
            ASSERT_EQ(epoch, unprotectedKeys[0].mLastUsageEpoch);
            ASSERT_TRUE(valueData->equals(unprotectedKeys[0].mSerializedKey.get()));
        }
    } else {
        ASSERT_TRUE(unprotectedKeys.empty());
    }
}

} // anonymous namespace

// Try using store and load without ever enabling the cache - both calls should fail
TEST(SharedSkiaDiskCacheTest, testNoEnable) {
    AutoTestCleaner cleaner(kTestFilename);

    ASSERT_TRUE(cleaner.cleanUpTestDir());

    SharedSkiaDiskCache cache = SharedSkiaDiskCacheUtils::Make(cleaner.getFullName());

    // cache.enable() would normally be called here

    cache.setDriverVersion(kDriverVersion);

    constexpr uint32_t kEpoch = 77;
    constexpr uint32_t kValue = 777;
    write_to_cache(&cache, kEpoch, kValue, /* expectedResult= */ false);
    read_from_cache(&cache, kEpoch, kValue, /* expectedResult= */ false);
}

// Try using store and load with an empty filename - both calls should fail
TEST(SharedSkiaDiskCacheTest, testNoFilename) {
    AutoTestCleaner cleaner(kTestFilename);

    ASSERT_TRUE(cleaner.cleanUpTestDir());

    const std::string kEmptyString;
    SharedSkiaDiskCache cache = SharedSkiaDiskCacheUtils::Make(kEmptyString);

    cache.enable();

    cache.setDriverVersion(kDriverVersion);

    constexpr uint32_t kEpoch = 77;
    constexpr uint32_t kValue = 777;
    write_to_cache(&cache, kEpoch, kValue, /* expectedResult= */ false);
    read_from_cache(&cache, kEpoch, kValue, /* expectedResult= */ false);
}

// Try using store and load with out calling setDriverVersion - both calls should fail
TEST(SharedSkiaDiskCacheTest, testNoSetDriverVersion) {
    AutoTestCleaner cleaner(kTestFilename);

    ASSERT_TRUE(cleaner.cleanUpTestDir());

    SharedSkiaDiskCache cache = SharedSkiaDiskCacheUtils::Make(cleaner.getFullName());

    cache.enable();

    // cache.setDriverVersion() would normally be called here

    constexpr uint32_t kEpoch = 77;
    constexpr uint32_t kValue = 777;
    write_to_cache(&cache, kEpoch, kValue, /* expectedResult= */ false);
    read_from_cache(&cache, kEpoch, kValue, /* expectedResult= */ false);
}

// Test reading from a nonexistent file
TEST(SharedSkiaDiskCacheTest, testNonexistentFile) {
    AutoTestCleaner cleaner(kTestFilename);

    ASSERT_TRUE(cleaner.cleanUpTestDir());

    SharedSkiaDiskCache cache = SharedSkiaDiskCacheUtils::Make(cleaner.getFullName());

    cache.enable();

    cache.setDriverVersion(kDriverVersion);

    constexpr uint32_t kEpoch = 77;
    constexpr uint32_t kValue = 777;
    read_from_cache(&cache, kEpoch, kValue, /* expectedResult= */ false);
}

// Test that a simple round trip works
TEST(SharedSkiaDiskCacheTest, testStoreLoad) {
    AutoTestCleaner cleaner(kTestFilename);

    ASSERT_TRUE(cleaner.cleanUpTestDir());

    SharedSkiaDiskCache cache = SharedSkiaDiskCacheUtils::Make(cleaner.getFullName());

    cache.enable();

    cache.setDriverVersion(kDriverVersion);

    constexpr uint32_t kEpoch = 77;
    constexpr uint32_t kValue = 777;
    write_to_cache(&cache, kEpoch, kValue, /* expectedResult= */ true);
    read_from_cache(&cache, kEpoch, kValue, /* expectedResult= */ true);
}

// Check that overwriting the file works
TEST(SharedSkiaDiskCacheTest, testSaveReadCycle) {
    AutoTestCleaner cleaner(kTestFilename);

    ASSERT_TRUE(cleaner.cleanUpTestDir());

    constexpr uint32_t kEpoch = 77;
    constexpr uint32_t kValue1 = 777;
    constexpr uint32_t kValue2 = 111;

    // Save in the first cache instance
    {
        SharedSkiaDiskCache cache1 = SharedSkiaDiskCacheUtils::Make(cleaner.getFullName());
        cache1.enable();

        cache1.setDriverVersion(kDriverVersion);

        write_to_cache(&cache1, kEpoch, kValue1, /* expectedResult= */ true);
    }
    // Load in the cache, verify the contents and then write out new contents
    {
        SharedSkiaDiskCache cache2 = SharedSkiaDiskCacheUtils::Make(cleaner.getFullName());
        cache2.enable();

        cache2.setDriverVersion(kDriverVersion);

        read_from_cache(&cache2, kEpoch, kValue1, /* expectedResult= */ true);
        write_to_cache(&cache2, kEpoch, kValue2, /* expectedResult= */ true);
    }
    // Reload the cache and verify the contents have updated
    {
        SharedSkiaDiskCache cache3 = SharedSkiaDiskCacheUtils::Make(cleaner.getFullName());
        cache3.enable();

        cache3.setDriverVersion(kDriverVersion);

        read_from_cache(&cache3, kEpoch, kValue2, /* expectedResult= */ true);
    }
}

// Verify that the validation correctly handles changing driver versions
TEST(SharedSkiaDiskCacheTest, testValidation) {
    AutoTestCleaner cleaner(kTestFilename);

    ASSERT_TRUE(cleaner.cleanUpTestDir());

    constexpr uint32_t kEpoch = 77;
    constexpr uint32_t kValue = 777;

    // Create the cache with the correct identity and save it to disk
    {
        SharedSkiaDiskCache cache1 = SharedSkiaDiskCacheUtils::Make(cleaner.getFullName());
        cache1.enable();

        cache1.setDriverVersion(kDriverVersion);

        write_to_cache(&cache1, kEpoch, kValue, /* expectedResult= */ true);
    }
    // Try loading with the incorrect identity - it should fail
    {
        SharedSkiaDiskCache cache2 = SharedSkiaDiskCacheUtils::Make(cleaner.getFullName());
        cache2.enable();

        const uint32_t kInvalidDriverVersion = 2048;

        cache2.setDriverVersion(kInvalidDriverVersion);

        read_from_cache(&cache2, kEpoch, kValue, /* expectedResult= */ false);
    }
    // Reload w/ correct identity and verify contents
    {
        SharedSkiaDiskCache cache3 = SharedSkiaDiskCacheUtils::Make(cleaner.getFullName());
        cache3.enable();

        cache3.setDriverVersion(kDriverVersion);

        read_from_cache(&cache3, kEpoch, kValue, /* expectedResult= */ true);
    }
}
