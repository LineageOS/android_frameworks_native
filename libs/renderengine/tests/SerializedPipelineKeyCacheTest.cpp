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

#include "../skia/SerializedPipelineKeyCache.h"
#include "../skia/compat/PipelineCallbackHandler.h"
#include "RenderEngineTestUtils.h"

#include <SkData.h>

#include <gtest/gtest.h>
#include <log/log_main.h>

#include <chrono>
#include <thread>

using namespace std::chrono_literals;
using namespace android::renderengine::testutils;

namespace android::renderengine::skia {

class SerializedPipelineKeyCacheTestUtils {
public:
    static void OverrideKeysFilename(const std::string& filename) {
        SerializedPipelineKeyCache::OverrideKeysFilename(filename);
    }

    static uint32_t NumSaves() { return SerializedPipelineKeyCache::NumSaves(); }

    static void ResetNumSaves() { SerializedPipelineKeyCache::ResetNumSaves(); }

    static void Reset() { SerializedPipelineKeyCache::Reset(); }
    static void WaitForSaveThreadToFinish() {
        SerializedPipelineKeyCache::WaitForSaveThreadToFinish();
    }

    static void DisableSaves() { SerializedPipelineKeyCache::DisableSaves(); }
    static void EnableSaves() { SerializedPipelineKeyCache::EnableSaves(); }
};

class PipelineCallbackHandlerTestUtils {
public:
    using SerializedKeyInfo = PipelineCallbackHandler::SerializedKeyInfo;

    static constexpr uint32_t kNumEpochsBetweenNewPipelineSaves =
            PipelineCallbackHandler::kNumEpochsBetweenNewPipelineSaves;
    static constexpr uint32_t kNumEpochsBetweenUsesSaves =
            PipelineCallbackHandler::kNumEpochsBetweenUsesSaves;

    struct EpochInfo {
        uint32_t mCurrentEpoch;
        uint32_t mEpochOfLastSave;
    };

    static EpochInfo GetEpochInfo(const PipelineCallbackHandler& handler) {
        std::lock_guard lock(handler.mMutex);
        return {handler.mCurrentEpoch, handler.mEpochOfLastSave};
    }

    // This helper back dates the handler's 'mLastEpochUpdateTime' so the next
    // call to PipelineCallbackHandler::updateEpoch will skip forward 'numEpochs'
    // w/o wall clock time having to pass.
    static void FastForward(PipelineCallbackHandler* handler, uint32_t numEpochs) {
        std::lock_guard<std::mutex> guard(handler->mMutex);

        std::chrono::time_point<std::chrono::steady_clock> curTime =
                std::chrono::steady_clock::now();
        handler->mLastEpochUpdateTime = curTime -
                std::chrono::seconds(PipelineCallbackHandler::kSecondsPerEpoch * numEpochs);

        uint32_t priorEpoch = handler->mCurrentEpoch;

        handler->updateEpoch();

        // check that it worked as expected
        ASSERT_EQ(handler->mCurrentEpoch - priorEpoch, numEpochs);
    }

    static void GetLiveKeyInfo(const PipelineCallbackHandler& handler,
                               std::vector<PipelineCallbackHandler::SerializedKeyInfo>* keys) {
        std::lock_guard<std::mutex> guard(handler.mMutex);

        keys->reserve(handler.mMap.size());
        for (const auto& [_, value] : handler.mMap) {
            if (value->mSerializedKey) {
                keys->push_back({value->mLastUsageEpoch, value->mSerializedKey});
            }
        }
    }

    // The serialized keys used in this test aren't real precompile serialized keys
    // so we can't use PrecompileContext::getPipelineLabel to recreate the label
    // and uniqueKey hash value from the data.
    static void Prepopulate(PipelineCallbackHandler* handler) {
        std::lock_guard<std::mutex> guard(handler->mMutex);

        std::span<const PipelineCallbackHandlerTestUtils::SerializedKeyInfo> keys =
                handler->serializedKeysFromDisk();

        for (const auto& key : keys) {
            if (!key.mSerializedKey) {
                continue;
            }
            const uint32_t* data = static_cast<const uint32_t*>(key.mSerializedKey->data());

            handler->prepopulate(std::to_string(*data), *data, key.mSerializedKey,
                                 key.mLastUsageEpoch);
        }
    }
};

} /* namespace android::renderengine::skia */

using android::renderengine::skia::PipelineCallbackHandler;
using android::renderengine::skia::PipelineCallbackHandlerTestUtils;
using android::renderengine::skia::SerializedPipelineKeyCache;
using android::renderengine::skia::SerializedPipelineKeyCacheTestUtils;

namespace {

static const char* kTestKeysFilename = "/skia_graphite_serialized_keys_test";

void add(PipelineCallbackHandler* handler, uint32_t id) {
    using skgpu::graphite::ContextOptions::PipelineCacheOp::kAddingPipeline;
    PipelineCallbackHandler::Callback(handler, kAddingPipeline, std::to_string(id), id,
                                      /* fromPrecompile= */ false,
                                      SkData::MakeWithCopy(&id, sizeof(id)));
}

void check_epochs(const PipelineCallbackHandler& handler, uint32_t expectedEpoch,
                  uint32_t expectedEpochOfLastSave) {
    PipelineCallbackHandlerTestUtils::EpochInfo info =
            PipelineCallbackHandlerTestUtils::GetEpochInfo(handler);

    ASSERT_EQ(expectedEpoch, info.mCurrentEpoch);
    ASSERT_EQ(expectedEpochOfLastSave, info.mEpochOfLastSave);
}

void check_saves(uint32_t expectedNumSaves) {
    ASSERT_EQ(expectedNumSaves, SerializedPipelineKeyCacheTestUtils::NumSaves());
}

struct KeyInfo {
    uint32_t mID;
    uint32_t mEpoch;
};

void check_keys(const PipelineCallbackHandler& handler, SkSpan<const KeyInfo> keyInfo) {
    std::vector<PipelineCallbackHandlerTestUtils::SerializedKeyInfo> keys;

    PipelineCallbackHandlerTestUtils::GetLiveKeyInfo(handler, &keys);

    ASSERT_EQ(keys.size(), keyInfo.size());

    for (const KeyInfo& info : keyInfo) {
        bool found = false;
        for (const auto& key : keys) {
            const uint32_t* data = static_cast<const uint32_t*>(key.mSerializedKey->data());

            if (info.mID == *data) {
                ASSERT_EQ(info.mEpoch, key.mLastUsageEpoch);
                found = true;
            }
        }
        ASSERT_TRUE(found);
    }
}

} // anonymous namespace

// Simple round trip to and from the cache file via the CallbackHandler.
// Along the way, verify that the epochs were restored.
TEST(SerializedPipelineKeyCacheTest, testSimpleRoundtrip) {
    constexpr uint32_t kAddWait =
            PipelineCallbackHandlerTestUtils::kNumEpochsBetweenNewPipelineSaves + 1;

    AutoTestCleaner keyCleaner(kTestKeysFilename);

    ASSERT_TRUE(keyCleaner.cleanUpTestDir());

    SerializedPipelineKeyCacheTestUtils::OverrideKeysFilename(keyCleaner.getFullName());
    SerializedPipelineKeyCacheTestUtils::ResetNumSaves();
    SerializedPipelineKeyCache::Enable();

    static const uint32_t kDriverVersion = 1;

    // Save out a file
    {
        SerializedPipelineKeyCache::SetDriverVersion(kDriverVersion);

        PipelineCallbackHandler handler1(/* isProtected= */ false, /* storeSerializedKeys= */ true,
                                         /* epochOfSave= */ 0, /* keysFromDisk= */ {});
        PipelineCallbackHandler handler2(/* isProtected= */ true, /* storeSerializedKeys= */ true,
                                         /* epochOfSave= */ 0, /* keysFromDisk= */ {});

        check_epochs(handler1, /* expectedEpoch= */ 0, /* expectedEpochOfLastSave= */ 0);
        check_epochs(handler2, /* expectedEpoch= */ 0, /* expectedEpochOfLastSave= */ 0);
        check_saves(/* expectedNumSaves= */ 0);

        add(&handler1, 1);
        add(&handler2, 3);

        PipelineCallbackHandlerTestUtils::FastForward(&handler1, kAddWait);
        PipelineCallbackHandlerTestUtils::FastForward(&handler2, kAddWait);

        check_epochs(handler1, /* expectedEpoch= */ kAddWait, /* expectedEpochOfLastSave= */ 0);
        check_epochs(handler2, /* expectedEpoch= */ kAddWait, /* expectedEpochOfLastSave= */ 0);
        check_saves(/* expectedNumSaves= */ 0);

        SerializedPipelineKeyCacheTestUtils::DisableSaves();
        add(&handler1, 2);
        SerializedPipelineKeyCacheTestUtils::EnableSaves();
        add(&handler2, 4);

        SerializedPipelineKeyCacheTestUtils::WaitForSaveThreadToFinish();

        check_epochs(handler1, /* expectedEpoch= */ kAddWait,
                     /* expectedEpochOfLastSave= */ kAddWait);
        check_epochs(handler2, /* expectedEpoch= */ kAddWait,
                     /* expectedEpochOfLastSave= */ kAddWait);
        check_saves(/* expectedNumSaves= */ 1);

        SerializedPipelineKeyCacheTestUtils::Reset();
    }
    // read it back in
    {
        SerializedPipelineKeyCache::SetDriverVersion(kDriverVersion);

        uint32_t unprotectedEpochOfSave = 0;
        std::vector<PipelineCallbackHandler::SerializedKeyInfo> unprotectedKeys;
        uint32_t protectedEpochOfSave = 0;
        std::vector<PipelineCallbackHandler::SerializedKeyInfo> protectedKeys;

        SerializedPipelineKeyCache::Load(&unprotectedEpochOfSave, &unprotectedKeys,
                                         &protectedEpochOfSave, &protectedKeys);

        PipelineCallbackHandler handler1(/* isProtected= */ false, /* storeSerializedKeys= */ true,
                                         unprotectedEpochOfSave, std::move(unprotectedKeys));
        PipelineCallbackHandler handler2(/* isProtected= */ true, /* storeSerializedKeys= */ true,
                                         protectedEpochOfSave, std::move(protectedKeys));

        PipelineCallbackHandlerTestUtils::Prepopulate(&handler1);
        PipelineCallbackHandlerTestUtils::Prepopulate(&handler2);

        // Check that the Handler's epoch was preserved
        check_epochs(handler1, /* expectedEpoch= */ kAddWait,
                     /* expectedEpochOfLastSave= */ kAddWait);
        check_epochs(handler2, /* expectedEpoch= */ kAddWait,
                     /* expectedEpochOfLastSave= */ kAddWait);
        check_saves(/* expectedNumSaves= */ 1);

        // Check that the keys' epochs were preserved
        check_keys(handler1, {{1, 0}, {2, kAddWait}});
        check_keys(handler2, {{3, 0}, {4, kAddWait}});
    }
}

// Verify that round tripping a Pipeline through the file rebases the epochs
TEST(SerializedPipelineKeyCacheTest, testEpochRebasing) {
    constexpr uint32_t kAddWait =
            PipelineCallbackHandlerTestUtils::kNumEpochsBetweenNewPipelineSaves + 1;

    AutoTestCleaner keyCleaner(kTestKeysFilename);

    ASSERT_TRUE(keyCleaner.cleanUpTestDir());

    SerializedPipelineKeyCacheTestUtils::OverrideKeysFilename(keyCleaner.getFullName());
    SerializedPipelineKeyCacheTestUtils::ResetNumSaves();
    SerializedPipelineKeyCache::Enable();

    static const uint32_t kDriverVersion = 1;

    // Save out a file
    {
        SerializedPipelineKeyCache::SetDriverVersion(kDriverVersion);

        PipelineCallbackHandler handler(/* isProtected= */ false, /* storeSerializedKeys= */ true,
                                        /* epochOfSave= */ 0, /* keysFromDisk= */ {});

        PipelineCallbackHandlerTestUtils::FastForward(&handler, kAddWait);

        check_epochs(handler, /* expectedEpoch= */ kAddWait, /* expectedEpochOfLastSave= */ 0);
        check_saves(/* expectedNumSaves= */ 0);

        // This will trigger the save
        add(&handler, 1);

        SerializedPipelineKeyCacheTestUtils::WaitForSaveThreadToFinish();

        check_epochs(handler, /* expectedEpoch= */ kAddWait,
                     /* expectedEpochOfLastSave= */ kAddWait);
        check_saves(/* expectedNumSaves= */ 1);

        check_keys(handler, {{1, kAddWait}});

        SerializedPipelineKeyCacheTestUtils::Reset();
    }

    // read it back in
    {
        SerializedPipelineKeyCache::SetDriverVersion(kDriverVersion);

        uint32_t unprotectedEpochOfSave = 0;
        std::vector<PipelineCallbackHandler::SerializedKeyInfo> unprotectedKeys;
        uint32_t protectedEpochOfSave = 0;
        std::vector<PipelineCallbackHandler::SerializedKeyInfo> protectedKeys;

        SerializedPipelineKeyCache::Load(&unprotectedEpochOfSave, &unprotectedKeys,
                                         &protectedEpochOfSave, &protectedKeys);

        PipelineCallbackHandler handler(/* isProtected= */ false, /* storeSerializedKeys= */ true,
                                        unprotectedEpochOfSave, std::move(unprotectedKeys));

        PipelineCallbackHandlerTestUtils::Prepopulate(&handler);

        // The epochs in the CallbackHandler get rebased
        check_epochs(handler, /* expectedEpoch= */ 0, /* expectedEpochOfLastSave= */ 0);
        check_saves(/* expectedNumSaves= */ 1);

        // The epoch in the Pipeline data gets rebased
        check_keys(handler, {{1, 0}});
    }
}

// Make sure we can overwrite the file. Additionally, this test verifies
// that an un-updated Handler's Keys will automatically be carried forward.
TEST(SerializedPipelineKeyCacheTest, testOverwriteFile) {
    constexpr uint32_t kAddWait =
            PipelineCallbackHandlerTestUtils::kNumEpochsBetweenNewPipelineSaves + 1;

    AutoTestCleaner cleaner(kTestKeysFilename);

    ASSERT_TRUE(cleaner.cleanUpTestDir());

    SerializedPipelineKeyCacheTestUtils::OverrideKeysFilename(cleaner.getFullName());
    SerializedPipelineKeyCacheTestUtils::ResetNumSaves();
    SerializedPipelineKeyCache::Enable();

    static const uint32_t kDriverVersion = 1;

    for (uint32_t i = 0; i < 4; ++i) {
        SerializedPipelineKeyCache::SetDriverVersion(kDriverVersion);

        uint32_t unprotectedEpochOfSave = 0;
        std::vector<PipelineCallbackHandler::SerializedKeyInfo> unprotectedKeys;
        uint32_t protectedEpochOfSave = 0;
        std::vector<PipelineCallbackHandler::SerializedKeyInfo> protectedKeys;

        SerializedPipelineKeyCache::Load(&unprotectedEpochOfSave, &unprotectedKeys,
                                         &protectedEpochOfSave, &protectedKeys);

        ASSERT_EQ(unprotectedEpochOfSave, i > 0u ? (i - 1) * kAddWait : 0u);
        ASSERT_EQ(unprotectedKeys.size(), i);
        ASSERT_EQ(protectedEpochOfSave, 0u);
        ASSERT_EQ(protectedKeys.size(), (i == 0u) ? 0u : 1u);

        PipelineCallbackHandler handler1(/* isProtected= */ false, /* storeSerializedKeys= */ true,
                                         unprotectedEpochOfSave, std::move(unprotectedKeys));
        PipelineCallbackHandler handler2(/* isProtected= */ true, /* storeSerializedKeys= */ true,
                                         protectedEpochOfSave, std::move(protectedKeys));

        PipelineCallbackHandlerTestUtils::Prepopulate(&handler1);
        PipelineCallbackHandlerTestUtils::Prepopulate(&handler2);

        check_saves(/* expectedNumSaves= */ i);

        if (i == 0) {
            // The first time around we want the protected Handler to Gather its
            // key and log it w/ the SerializedPipelineKeyCache. It should then
            // be carried through on all subseqent saves.
            SerializedPipelineKeyCacheTestUtils::DisableSaves();
            PipelineCallbackHandlerTestUtils::FastForward(&handler2, kAddWait);
            add(&handler2, 0);
            SerializedPipelineKeyCacheTestUtils::EnableSaves();
        }

        // The unprotected Handler just keeps adding a new pipeline each go round.
        PipelineCallbackHandlerTestUtils::FastForward(&handler1, kAddWait);
        add(&handler1, i);

        SerializedPipelineKeyCacheTestUtils::WaitForSaveThreadToFinish();

        check_saves(/* expectedNumSaves= */ i + 1);

        SerializedPipelineKeyCacheTestUtils::Reset();
    }
}
