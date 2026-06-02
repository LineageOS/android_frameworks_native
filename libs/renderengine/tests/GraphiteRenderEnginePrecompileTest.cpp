/*
 * Copyright 2026 The Android Open Source Project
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

// TODO(b/129481165): remove the #pragma below and fix conversion issues
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wconversion"

#include <gtest/gtest.h>

#include "../skia/Cache.h"
#include "../skia/GraphiteVkRenderEngine.h"
#include "../skia/SerializedPipelineKeyCache.h"
#include "../skia/compat/GraphitePipelineManager.h"
#include "../threaded/RenderEngineThreaded.h"
#include "RenderEngineTestUtils.h"

#include <include/gpu/graphite/PrecompileContext.h>

#include <log/log_main.h>

using namespace android::renderengine;
using namespace android::renderengine::skia;
using namespace android::renderengine::testutils;

constexpr const char* kTestKeysFilename = "/skia_graphite_serialized_keys_test";
constexpr const char* kTestSentinelFilename = "/skia_graphite_precompile_sentinel";

namespace android::renderengine::testutils {

class RETestHelper {
public:
    void initializeRenderEngine() {
        renderengine::RenderEngineCreationArgs reCreationArgs =
                renderengine::RenderEngineCreationArgs::Builder()
                        .setPixelFormat(static_cast<int>(ui::PixelFormat::RGBA_8888))
                        .setImageCacheSize(1)
                        .setEnableProtectedContext(false)
                        .setPrecacheToneMapperShaderOnly(false)
                        .setBlurAlgorithm(renderengine::RenderEngine::BlurAlgorithm::Kawase)
                        .setContextPriority(renderengine::RenderEngine::ContextPriority::Medium)
                        .setThreaded(renderengine::RenderEngine::Threaded::No)
                        .setGraphicsApi(renderengine::RenderEngine::GraphicsApi::Vk)
                        .setSkiaBackend(renderengine::RenderEngine::SkiaBackend::Graphite)
                        .build();
        mRE = renderengine::RenderEngine::create(reCreationArgs);
    }

    void resetRenderEngine() { mRE = nullptr; }

    skia::GraphiteVkRenderEngine* getGraphiteVkRenderEngine() {
        threaded::RenderEngineThreaded* reThreaded =
                static_cast<threaded::RenderEngineThreaded*>(mRE.get());

        return static_cast<skia::GraphiteVkRenderEngine*>(reThreaded->getWrappedRE());
    }

    std::unique_ptr<renderengine::RenderEngine> mRE;
};

} // namespace android::renderengine::testutils

namespace android::renderengine::skia {

class SerializedPipelineKeyCacheTestUtils {
public:
    static void OverrideKeysFilename(const std::string& filename) {
        SerializedPipelineKeyCache::OverrideKeysFilename(filename);
    }

    static uint32_t NumSaves() { return SerializedPipelineKeyCache::NumSaves(); }

    static void ResetNumSaves() { SerializedPipelineKeyCache::ResetNumSaves(); }
};

class PipelineManagerTestUtils {
public:
    static void OverrideSentinelFilename(const std::string& filename) {
        GraphitePipelineManager::OverrideSentinelFilename(filename);
    }

    static void SetAbortKeyBasedPrecompile(bool abortKeyBasedPrecompile) {
        GraphitePipelineManager::SetAbortKeyBasedPrecompile(abortKeyBasedPrecompile);
    }
};

struct CallbackHandlerStats {
    void dump(const char* label) const {
        ALOGE("robp: %s - PP0: %d PP1: %d P: %d W: %d O: %d numSaves %d", label, mPrepop0, mPrepop1,
              mPrecomp, mWarm, mOther, mNumSaves);
    }

    int mPrepop0 = 0;
    int mPrepop1 = 0;
    int mPrecomp = 0;
    int mWarm = 0;
    int mOther = 0;
    int mNumSaves = 0;
};

class PipelineCallbackHandlerTestUtils {
public:
    // This helper back dates the handler's 'mLastEpochUpdateTime' so the next
    // call to PipelineCallbackHandler::updateEpoch will skip forward 'numEpochs'
    // w/o wall clock time having to pass.
    static void FastForward(PipelineCallbackHandler* handler, bool longTime) {
        std::lock_guard<std::mutex> guard(handler->mMutex);

        uint32_t numEpochs = 0;
        if (longTime) {
            numEpochs = PipelineCallbackHandler::kTooOldInEpochs + 1;
        } else {
            numEpochs = PipelineCallbackHandler::kNumEpochsBetweenNewPipelineSaves + 1;
        }

        std::chrono::time_point<std::chrono::steady_clock> curTime =
                std::chrono::steady_clock::now();
        handler->mLastEpochUpdateTime = curTime -
                std::chrono::seconds(PipelineCallbackHandler::kSecondsPerEpoch * numEpochs);

        uint32_t priorEpoch = handler->mCurrentEpoch;

        handler->updateEpoch();

        // check that it worked as expected
        ASSERT_EQ(handler->mCurrentEpoch - priorEpoch, numEpochs);
    }

    static bool MaybeSaveCache(PipelineCallbackHandler* handler) {
        std::lock_guard<std::mutex> guard(handler->mMutex);

        return handler->maybeSaveCache();
    }

    static CallbackHandlerStats GetStats(PipelineCallbackHandler* handler) {
        constexpr std::chrono::milliseconds kZeroMS{0};
        constexpr std::chrono::milliseconds kOneMS{1};

        CallbackHandlerStats stats;

        std::lock_guard<std::mutex> guard(handler->mMutex);

        for (const auto& [_, value] : handler->mMap) {
            if (!value->mSerializedKey) {
                // We only want to count the serializeable pipelines
                continue;
            }

            if (value->mCreationTime == kZeroMS) {
                ++stats.mPrepop0;
            } else if (value->mCreationTime == kOneMS) {
                ++stats.mPrepop1;
            } else if (value->mFromPrecompile) {
                ++stats.mPrecomp;
            } else if (value->mFromWarmup) {
                ++stats.mWarm;
            } else {
                ++stats.mOther;
            }
        }

        return stats;
    }
};

class GraphiteVkRenderEngineTestUtils {
public:
    class AutoForceOnSerialization {
    public:
        AutoForceOnSerialization() { GraphiteVkRenderEngine::mForceOnStoreSerializedKeys = true; }
        ~AutoForceOnSerialization() { GraphiteVkRenderEngine::mForceOnStoreSerializedKeys = false; }
    };

    static void FastForward(GraphiteVkRenderEngine* re, bool longTime) {
        PipelineCallbackHandler* handler = re->mUnprotectedPipelineCallbackHandler.get();
        PipelineCallbackHandlerTestUtils::FastForward(handler, longTime);
    }

    static bool MaybeSaveCache(GraphiteVkRenderEngine* re) {
        PipelineCallbackHandler* handler = re->mUnprotectedPipelineCallbackHandler.get();
        return PipelineCallbackHandlerTestUtils::MaybeSaveCache(handler);
    }

    static CallbackHandlerStats GetStats(GraphiteVkRenderEngine* re) {
        PipelineCallbackHandler* handler = re->mUnprotectedPipelineCallbackHandler.get();

        CallbackHandlerStats stats;
        stats = PipelineCallbackHandlerTestUtils::GetStats(handler);
        stats.mNumSaves = SerializedPipelineKeyCacheTestUtils::NumSaves();
        return stats;
    }

    static void WaitForPrecompileThread(GraphiteVkRenderEngine* re) {
        if (re->mPrecompilePipelinesTask.joinable()) {
            re->mPrecompilePipelinesTask.join();
        }
    }
};

} // namespace android::renderengine::skia

namespace {

skia::CallbackHandlerStats prime_cache(skia::GraphiteVkRenderEngine* grVkRE) {
    PrimeCacheConfig primeCacheConfig;
    primeCacheConfig.cacheUltraHDR = false;

    auto fut = grVkRE->primeCache(primeCacheConfig);
    if (fut.valid()) {
        fut.wait();
    }

    skia::GraphiteVkRenderEngineTestUtils::WaitForPrecompileThread(grVkRE);

    return skia::GraphiteVkRenderEngineTestUtils::GetStats(grVkRE);
}

} // anonymous namespace

// This test focuses on how serialized-keys transistion from
// prepopulated to used.
// (The prime_cache helper is followed by a 'primeShaderCache' call).
TEST(GraphiteRenderEnginePrecompileTest, prepopulation) {
    if (!RenderEngine::canSupport(RenderEngine::GraphicsApi::Vk)) {
        GTEST_SKIP();
    }

    AutoTestCleaner keyCleaner(kTestKeysFilename);
    AutoTestCleaner sentinelCleaner(kTestSentinelFilename);

    ASSERT_TRUE(keyCleaner.cleanUpTestDir());
    ASSERT_TRUE(sentinelCleaner.cleanUpTestDir());

    skia::GraphiteVkRenderEngineTestUtils::AutoForceOnSerialization afos;
    SerializedPipelineKeyCacheTestUtils::OverrideKeysFilename(keyCleaner.getFullName());
    PipelineManagerTestUtils::OverrideSentinelFilename(sentinelCleaner.getFullName());
    SerializedPipelineKeyCacheTestUtils::ResetNumSaves();

    int numWarmFromFirstPass = 0;
    int numPrecompFromFirstPass = 0;

    // Here we're going to fire up a Graphite Vk RenderEngine and let primeCache do its thing.
    // It should warmup some Pipelines via draws and/or Precompile some pipelines.
    // We'll then trigger saving of the serialized pipelines keys to disk.
    {
        RETestHelper helper;

        helper.initializeRenderEngine();

        skia::GraphiteVkRenderEngine* grVkRE = helper.getGraphiteVkRenderEngine();

        prime_cache(grVkRE);

        // Wait a bit to test that a save wasn't triggered
        std::this_thread::sleep_for(100ms);

        skia::CallbackHandlerStats stats1 = skia::GraphiteVkRenderEngineTestUtils::GetStats(grVkRE);

        // Neither warmup nor precompilation should trigger a save
        ASSERT_EQ(stats1.mNumSaves, 0);

        // This should set up the callback handlers to save the file
        skia::GraphiteVkRenderEngineTestUtils::FastForward(grVkRE, /* longTime= */ false);

        skia::GraphiteVkRenderEngineTestUtils::MaybeSaveCache(grVkRE);

        // We've shortened the save delay to 1ms so this should be plenty of time.
        std::this_thread::sleep_for(100ms);

        skia::CallbackHandlerStats stats2 = skia::GraphiteVkRenderEngineTestUtils::GetStats(grVkRE);

        numWarmFromFirstPass = stats2.mWarm;
        numPrecompFromFirstPass = stats2.mPrecomp;

        // Nothing should've been prepopulated since we haven't read any keys from a file
        ASSERT_EQ(stats2.mPrepop0, 0);
        ASSERT_EQ(stats2.mPrepop1, 0);
        ASSERT_EQ(stats2.mNumSaves, 1);
    }

    // The Graphite Vk RenderEngine from the last block has been deleted. Here, we
    // reload the serialized keys from file and they get prepopulated in the Pipeline
    // callback handler. We then force the 'warmup' Pipelines to be recompiled and be
    // treated as real uses - this moves them out of the prepopulated state. Finally,
    // we age out all the pipelines and serialize an empty file.
    {
        RETestHelper helper;

        helper.initializeRenderEngine();

        skia::GraphiteVkRenderEngine* grVkRE = helper.getGraphiteVkRenderEngine();

        skia::CallbackHandlerStats stats3 = skia::GraphiteVkRenderEngineTestUtils::GetStats(grVkRE);

        // All the serializeable warmUp and precompile Pipelines from the first pass should've
        // been loaded and prepopulated.
        ASSERT_EQ(stats3.mPrepop0, numWarmFromFirstPass + numPrecompFromFirstPass);

        PrimeCacheConfig primeCacheConfig;
        primeCacheConfig.cacheUltraHDR = false;

        // Note this is primeShaderCache *not* primeCache. This will compile
        // all the Pipelines that were part of the warm up step. This will bump them all
        // out of the prepopulated state.
        skia::Cache::primeShaderCache(grVkRE, primeCacheConfig);

        skia::CallbackHandlerStats stats4 = skia::GraphiteVkRenderEngineTestUtils::GetStats(grVkRE);

        ASSERT_EQ(stats4.mPrepop0, numPrecompFromFirstPass);
        ASSERT_EQ(stats4.mPrepop1, numWarmFromFirstPass);

        // As a final test we skip forward seven days so all of the Pipelines should age
        // out and, when we save, be eliminated.
        skia::GraphiteVkRenderEngineTestUtils::FastForward(grVkRE, /* longTime= */ true);

        skia::GraphiteVkRenderEngineTestUtils::MaybeSaveCache(grVkRE);

        // We've shortened the save delay to 1ms so this should be plenty of time.
        std::this_thread::sleep_for(100ms);

        skia::CallbackHandlerStats stats5 = skia::GraphiteVkRenderEngineTestUtils::GetStats(grVkRE);

        ASSERT_EQ(stats5.mNumSaves, 2);
    }

    // Read back in the zero-sized cache file and check that everything was removed.
    {
        RETestHelper helper;

        helper.initializeRenderEngine();

        skia::GraphiteVkRenderEngine* grVkRE = helper.getGraphiteVkRenderEngine();

        skia::CallbackHandlerStats stats6 = skia::GraphiteVkRenderEngineTestUtils::GetStats(grVkRE);

        ASSERT_EQ(stats6.mPrepop0, 0);
    }
}

// This test looks very similar to the 'prepopulation' test but focuses on
// serialized-key-based precompilation occurring after a file have been saved.
// (The prime_cache helper is called twice).
TEST(GraphiteRenderEnginePrecompileTest, precompile) {
    if (!RenderEngine::canSupport(RenderEngine::GraphicsApi::Vk)) {
        GTEST_SKIP();
    }

    AutoTestCleaner keyCleaner(kTestKeysFilename);
    AutoTestCleaner sentinelCleaner(kTestSentinelFilename);

    ASSERT_TRUE(keyCleaner.cleanUpTestDir());
    ASSERT_TRUE(sentinelCleaner.cleanUpTestDir());

    skia::GraphiteVkRenderEngineTestUtils::AutoForceOnSerialization afos;
    SerializedPipelineKeyCacheTestUtils::OverrideKeysFilename(keyCleaner.getFullName());
    PipelineManagerTestUtils::OverrideSentinelFilename(sentinelCleaner.getFullName());
    SerializedPipelineKeyCacheTestUtils::ResetNumSaves();

    skia::CallbackHandlerStats stats1;

    // First we call 'primeCache' to create Pipelines with warmup and PaintOption-based
    // precompilation and then we then save the Keys out to disk.
    {
        RETestHelper helper;

        helper.initializeRenderEngine();

        skia::GraphiteVkRenderEngine* grVkRE = helper.getGraphiteVkRenderEngine();

        prime_cache(grVkRE);

        skia::GraphiteVkRenderEngineTestUtils::FastForward(grVkRE, /* longTime= */ false);

        skia::GraphiteVkRenderEngineTestUtils::MaybeSaveCache(grVkRE);

        std::this_thread::sleep_for(100ms);

        stats1 = skia::GraphiteVkRenderEngineTestUtils::GetStats(grVkRE);

        ASSERT_EQ(stats1.mNumSaves, 1);
    }

    // Next we create a new RE and it will load the serialized keys. We again call
    // primeCache but this time it should perform serialized-key-based precompilation.
    {
        RETestHelper helper;

        helper.initializeRenderEngine();

        skia::GraphiteVkRenderEngine* grVkRE = helper.getGraphiteVkRenderEngine();

        skia::CallbackHandlerStats stats2 = skia::GraphiteVkRenderEngineTestUtils::GetStats(grVkRE);

        // All the loaded keys (from the first step) should be prepopulated in the cache
        ASSERT_EQ(stats2.mPrepop0, stats1.mWarm + stats1.mPrecomp);

        skia::CallbackHandlerStats stats3 = prime_cache(grVkRE);

        // All the prepopulated keys should've been reconnected with their precompiled version
        ASSERT_EQ(stats3.mPrepop0, 0);
        ASSERT_EQ(stats3.mPrepop1, stats1.mWarm + stats1.mPrecomp);
    }
}

namespace {

// Ensure serialized-key-based precompile will be reenabled even on test
// failure
class AutoAbortKeyBasedPrecompile {
public:
    AutoAbortKeyBasedPrecompile() { PipelineManagerTestUtils::SetAbortKeyBasedPrecompile(true); }
    ~AutoAbortKeyBasedPrecompile() { PipelineManagerTestUtils::SetAbortKeyBasedPrecompile(false); }
};

} // anonymous namespace

// Basic test of the sentinel file:
//   its prescence should block serialized-key-based precompilation
//   if found on startup, both it and the key file should be deleted
TEST(GraphiteRenderEnginePrecompileTest, sentinel) {
    if (!RenderEngine::canSupport(RenderEngine::GraphicsApi::Vk)) {
        GTEST_SKIP();
    }

    AutoTestCleaner keyCleaner(kTestKeysFilename);
    AutoTestCleaner sentinelCleaner(kTestSentinelFilename);

    ASSERT_TRUE(keyCleaner.cleanUpTestDir());
    ASSERT_TRUE(sentinelCleaner.cleanUpTestDir());

    skia::GraphiteVkRenderEngineTestUtils::AutoForceOnSerialization afos;
    SerializedPipelineKeyCacheTestUtils::OverrideKeysFilename(keyCleaner.getFullName());
    PipelineManagerTestUtils::OverrideSentinelFilename(sentinelCleaner.getFullName());
    SerializedPipelineKeyCacheTestUtils::ResetNumSaves();

    skia::CallbackHandlerStats stats1;

    // First generate the usual set of Pipelines and save off a file
    {
        RETestHelper helper;

        helper.initializeRenderEngine();

        skia::GraphiteVkRenderEngine* grVkRE = helper.getGraphiteVkRenderEngine();

        skia::CallbackHandlerStats stats0 = skia::GraphiteVkRenderEngineTestUtils::GetStats(grVkRE);
        // No serialized keys
        ASSERT_TRUE(stats0.mPrepop0 == 0 && stats0.mPrepop1 == 0 && stats0.mWarm == 0 &&
                    stats0.mPrecomp == 0 && stats0.mOther == 0);

        prime_cache(grVkRE);

        skia::GraphiteVkRenderEngineTestUtils::FastForward(grVkRE, /* longTime= */ false);

        skia::GraphiteVkRenderEngineTestUtils::MaybeSaveCache(grVkRE);

        std::this_thread::sleep_for(100ms);

        stats1 = skia::GraphiteVkRenderEngineTestUtils::GetStats(grVkRE);

        // Normal warmup and PaintOption-based precompile occurred
        ASSERT_TRUE(stats1.mPrepop0 == 0 && stats1.mPrepop1 == 0 && stats1.mWarm != 0 &&
                    stats1.mPrecomp != 0 && stats1.mOther == 0);
        ASSERT_EQ(stats1.mNumSaves, 1);
        ASSERT_TRUE(keyCleaner.fileExists());
    }

    // Second, load the keys, force precompile to abort and leave the sentinel file,
    // and then try to precompile again w/o the abort. In this case the second precompile
    // should still abort due to the sentinel file's existence.
    {
        RETestHelper helper;

        helper.initializeRenderEngine();

        skia::GraphiteVkRenderEngine* grVkRE = helper.getGraphiteVkRenderEngine();

        skia::CallbackHandlerStats stats2 = skia::GraphiteVkRenderEngineTestUtils::GetStats(grVkRE);

        // All the loaded keys (from the first step) should be prepopulated in the cache
        ASSERT_EQ(stats2.mPrepop0, stats1.mWarm + stats1.mPrecomp);
        ASSERT_TRUE(stats2.mPrepop1 == 0 && stats2.mWarm == 0 && stats2.mPrecomp == 0 &&
                    stats2.mOther == 0);

        AutoAbortKeyBasedPrecompile aakbp;

        skia::CallbackHandlerStats stats3 = prime_cache(grVkRE);

        // Precompile was forced to abort so - no change
        ASSERT_EQ(stats3.mPrepop0, stats1.mWarm + stats1.mPrecomp);
        ASSERT_TRUE(stats3.mPrepop1 == 0 && stats3.mWarm == 0 && stats3.mPrecomp == 0 &&
                    stats3.mOther == 0);
        ASSERT_TRUE(sentinelCleaner.fileExists());

        PipelineManagerTestUtils::SetAbortKeyBasedPrecompile(false);

        skia::CallbackHandlerStats stats4 = prime_cache(grVkRE);

        // Precompile should've aborted on its own due the sentinel file so - no change
        ASSERT_EQ(stats4.mPrepop0, stats1.mWarm + stats1.mPrecomp);
        ASSERT_TRUE(stats4.mPrepop1 == 0 && stats4.mWarm == 0 && stats4.mPrecomp == 0 &&
                    stats4.mOther == 0);
        ASSERT_TRUE(sentinelCleaner.fileExists());
    }

    // Third, we restart but now have both a key file and a sentinel file. On
    // startup both should be deleted and prime_cache should revert to
    // running warmup and PaintOption-based precompile.
    {
        RETestHelper helper;

        ASSERT_TRUE(keyCleaner.fileExists());
        ASSERT_TRUE(sentinelCleaner.fileExists());

        helper.initializeRenderEngine();

        skia::GraphiteVkRenderEngine* grVkRE = helper.getGraphiteVkRenderEngine();

        ASSERT_TRUE(keyCleaner.fileDoesNotExist());
        ASSERT_TRUE(sentinelCleaner.fileDoesNotExist());

        skia::CallbackHandlerStats stats5 = skia::GraphiteVkRenderEngineTestUtils::GetStats(grVkRE);
        // We've reset to no serialized keys
        ASSERT_TRUE(stats5.mPrepop0 == 0 && stats5.mPrepop1 == 0 && stats5.mWarm == 0 &&
                    stats5.mPrecomp == 0 && stats5.mOther == 0);

        skia::CallbackHandlerStats stats6 = prime_cache(grVkRE);
        // Normal warmup and PaintOption-based precompile occurred
        ASSERT_TRUE(stats6.mPrepop0 == 0 && stats6.mPrepop1 == 0 && stats6.mWarm != 0 &&
                    stats6.mPrecomp != 0 && stats6.mOther == 0);
    }
}

// TODO(b/129481165): remove the #pragma below and fix conversion issues
#pragma clang diagnostic pop // ignored "-Wconversion"
