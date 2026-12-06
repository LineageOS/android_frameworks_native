/*
 * Copyright 2025 The Android Open Source Project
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

#include "PipelineCallbackHandler.h"
#include "../SerializedPipelineKeyCache.h"

#include <include/core/SkFourByteTag.h>

#include <android-base/stringprintf.h>
#include <common/trace.h>
#include <log/log_main.h>
#include <cstring>
#include "Base64.h"

#define RE_BEGIN_REQUIRE_DENSE \
    _Pragma("clang diagnostic push") _Pragma("clang diagnostic error \"-Wpadded\"")
#define RE_END_REQUIRE_DENSE _Pragma("clang diagnostic pop")

namespace android::renderengine::skia {

// This is the creation time the prepopulate method sets in the PipelineData.
// It acts as a marker that the PipelineData hasn't been created via a compilation.
// Once actually encountered, it is replaced with kOneMS.
constexpr std::chrono::milliseconds kPrepopulationCreationTime{0};
constexpr std::chrono::milliseconds kOneMS{1};

namespace {

void traceSerializedKey(sk_sp<SkData> data) {
    if (!data->size()) {
        SFTRACE_FORMAT("re_skia_serialized_key:invalid_key_empty");
        return;
    }

    std::string str;
    str.resize(Base64::EncodedSize(data->size()));
    Base64::Encode(data->data(), data->size(), str.data());

    SFTRACE_FORMAT("re_skia_serialized_key:%s", str.c_str());
}

} // anonymous namespace

PipelineCallbackHandler::PipelineCallbackHandler(bool isProtected, bool storeSerializedKeys,
                                                 uint32_t epochOfSave,
                                                 std::vector<SerializedKeyInfo>&& keysFromFile)
      : mIsProtected(isProtected),
        mStoreSerializedKeys(storeSerializedKeys),
        mKeysFromFile(std::move(keysFromFile)),
        mStartTime(std::chrono::steady_clock::now()) {
    mCurrentEpoch = epochOfSave;
    mEpochOfLastSave = epochOfSave;
    mLastEpochUpdateTime = mStartTime;

    static_assert(kNumEpochsBetweenUsesSaves > kNumEpochsBetweenNewPipelineSaves);
}

void PipelineCallbackHandler::beginWarmup() {
    std::lock_guard<std::mutex> guard(mMutex);
    mInWarmup = true;
}
void PipelineCallbackHandler::endWarmup() {
    std::lock_guard<std::mutex> guard(mMutex);
    mInWarmup = false;
}

void PipelineCallbackHandler::updateEpoch() {
    std::chrono::time_point<std::chrono::steady_clock> curTime = std::chrono::steady_clock::now();

    std::chrono::seconds deltaSeconds =
            std::chrono::duration_cast<std::chrono::seconds>(curTime - mLastEpochUpdateTime);

    uint32_t deltaEpochs = static_cast<uint32_t>(deltaSeconds.count() / kSecondsPerEpoch);

    constexpr std::chrono::seconds kActualSecondsPerEpoch(kSecondsPerEpoch);

    // Here we only count whole epochs. The partial epochs will be counted the next
    // time around. This means that 'mLastEpochUpdateTime' will always lag behind
    // now() a bit.
    mCurrentEpoch += deltaEpochs;
    mLastEpochUpdateTime += deltaEpochs * kActualSecondsPerEpoch;
}

void PipelineCallbackHandler::add(skgpu::graphite::ContextOptions::PipelineCacheOp /* op */,
                                  const std::string& label, uint32_t uniqueKeyHash,
                                  bool fromPrecompile, sk_sp<SkData> serializedKey) {
    std::lock_guard<std::mutex> guard(mMutex);

    this->updateEpoch();

    auto iter = mMap.find(PipelineKey(&label, uniqueKeyHash));
    if (iter != mMap.end()) {
        if (iter->second->mCreationTime == kPrepopulationCreationTime) {
            // This Pipeline was prepopulated. We assume the first usage is
            // Precompilation connecting the actual Pipeline (on the Skia side)
            // with its logging here. In this case we don't update 'mLastUsageEpoch'
            // and 'mUses' (since we don't count it as a real usage) but do update
            // 'mCreationTime' so we won't get here again for this Pipeline.
            iter->second->mCreationTime = kOneMS;
            return; // we never want to trigger a save when filling in prepopulated Pipelines
        } else {
            // Pre-existing Pipeline - just update its usage(s)
            iter->second->mUses++;
            iter->second->mLastUsageEpoch = mCurrentEpoch;
            deriveAndTraceUsageStats(iter->second->mUses, /*alreadyInMap=*/true);
        }
    } else {
        mPipelineAddedSinceLastSave = true;

        if (serializedKey) {
            traceSerializedKey(serializedKey);
            if (!mStoreSerializedKeys) {
                serializedKey.reset();
            }
        }

        // We don't count Pipelines created by precompilation or warmup as actually being used
        uint32_t uses = fromPrecompile || mInWarmup ? 0 : 1;

        // 0ms is disallowed here as it is a signal for prepopulation.
        std::chrono::milliseconds creationTime =
                std::max(kOneMS,
                         std::chrono::duration_cast<std::chrono::milliseconds>(
                                 std::chrono::steady_clock::now() - mStartTime));

        std::unique_ptr<PipelineData> newData =
                std::make_unique<PipelineData>(label, creationTime, std::move(serializedKey),
                                               mCurrentEpoch, uses, fromPrecompile, mInWarmup);

        deriveAndTraceUsageStats(newData->mUses, /*alreadyInMap=*/false);
        mMap.emplace(
                std::make_pair(PipelineKey(&newData->mLabel, uniqueKeyHash), std::move(newData)));
    }

    if (!fromPrecompile && !mInWarmup) {
        this->maybeSaveCache();
    }
}

// This method adds Pipelines to the cache (with their epoch) w/out going through
// Pipeline compilation. This serves to back-date their epoch in the cache.
//
// This is only ever called when initializing the cache from disk - right after the initFromDisk
// call. We should have these invariants:
//    'mStoreSerializedKeys' should be true.
//    We should not be in warmup.
//    All the pipelines should have a serialized key and an epoch earlier than 'mCurrentEpoch'.
//    There should be nothing in the cache.
void PipelineCallbackHandler::prepopulate(const std::string& label, uint32_t uniqueKeyHash,
                                          sk_sp<SkData> serializedKey, uint32_t lastUsageEpoch) {
    if (!mStoreSerializedKeys || mInWarmup || !serializedKey || lastUsageEpoch > mCurrentEpoch) {
        ALOGW("Invalid state in prepopulate: %s, %s, %s, epoch %u, mCurrentEpoch %u",
              mStoreSerializedKeys ? "storing" : "not-storing",
              mInWarmup ? "in-warm-up" : "not-in-warm-up",
              serializedKey ? "has-key" : "missing-key", lastUsageEpoch, mCurrentEpoch);
        return;
    }

    auto iter = mMap.find(PipelineKey(&label, uniqueKeyHash));
    if (iter != mMap.end()) {
        ALOGW("Found pre-existing Pipeline in prepopulate");
        return;
    } else {
        std::unique_ptr<PipelineData> newData =
                std::make_unique<PipelineData>(label, kPrepopulationCreationTime,
                                               std::move(serializedKey),
                                               lastUsageEpoch, // back dating this Pipeline
                                               /* uses= */ 0,
                                               /* fromPrecompile= */ false,
                                               /* mInWarmup= */ false);

        mMap.emplace(
                std::make_pair(PipelineKey(&newData->mLabel, uniqueKeyHash), std::move(newData)));
    }
}

void PipelineCallbackHandler::report(const char* label, std::string& result) const {
    // The assumption is that we're just doing this very infrequently so we just lock for the
    // entire method.
    std::lock_guard<std::mutex> guard(mMutex);

    std::vector<const PipelineData*> tmp;
    int precompileCount = 0, warmupCount = 0, normalCount = 0;

    tmp.reserve(mMap.size());
    for (const auto& [_, value] : mMap) {
        tmp.push_back(value.get());
        if (value->mFromPrecompile) {
            ++precompileCount;
        } else if (value->mFromWarmup) {
            ++warmupCount;
        } else {
            ++normalCount;
        }
    }

    std::sort(tmp.begin(), tmp.end(), [](const PipelineData* a, const PipelineData* b) {
        if (a->mUses != b->mUses) {
            return a->mUses > b->mUses;
        }
        return a->mLabel < b->mLabel;
    });

    base::StringAppendF(&result,
                        "%zu %s Pipelines (%d Warmup/%d Normal/%d Precompile) ----------\n",
                        tmp.size(), label, warmupCount, normalCount, precompileCount);

    for (const PipelineData* data : tmp) {
        base::StringAppendF(&result, "%c %d %.3fs %s %u %zuB\n",
                            data->mFromPrecompile ? 'P' : (data->mFromWarmup ? 'W' : 'N'),
                            data->mUses, data->mCreationTime.count() / 1000.0f,
                            data->mLabel.c_str(), data->mLastUsageEpoch,
                            data->mSerializedKey ? data->mSerializedKey->size() : 0);
    }
}

// Gather reduces the current set of tracked Pipelines down to a set to be
// serialized and returns that set. As part of this it enforces the following
// constraints:
//    Each individual serialized key is <= kMaxSerializedKeySizeInBytes
//    The total number of keys to be saved is <= kMaxNumSerializedPipelineKeys
//    The total memory required to store the set of keys is <= kMaxTotalSizeInBytes
//    All of the keys being serialized were used in the last seven days of uptime.
//
// Additionally, Gather rebases all the 'mLastUsageEpoch' values relative to
// the returned 'epochOfSave' value. This means that, when the Blob is reloaded,
// all the Pipeline epochs and 'mCurrentEpoch' will be their values from now
// minus 'rebaseEpoch'. This serves to keep the epoch values (uint32_ts) within
// range.
std::vector<PipelineCallbackHandler::SerializedKeyInfo> PipelineCallbackHandler::Gather(
        const PipelineMap& map, uint32_t currentEpoch, uint32_t* epochOfSave) {
    std::vector<SerializedKeyInfo> result;

    size_t totalMemInBlob = 0;
    uint32_t rebaseEpoch = currentEpoch;

    result.reserve(map.size());
    for (const auto& [_, value] : map) {
        if (value->mSerializedKey) {
            if (value->mSerializedKey->size() > kMaxSerializedKeySizeInBytes) {
                continue;
            }
            uint32_t epochDelta = currentEpoch - value->mLastUsageEpoch;
            if (epochDelta > kTooOldInEpochs) {
                continue;
            }
            totalMemInBlob += value->mSerializedKey->size();
            rebaseEpoch = std::min(rebaseEpoch, value->mLastUsageEpoch);
            result.push_back({value->mLastUsageEpoch, value->mSerializedKey});
        }
    }

    if (currentEpoch < rebaseEpoch) {
        ALOGW("Invalid rebaseEpoch");
        return {};
    }

    *epochOfSave = currentEpoch - rebaseEpoch;

    std::sort(result.begin(), result.end(),
              [](const SerializedKeyInfo& a, const SerializedKeyInfo& b) {
                  // Sort into MRU -> LRU order
                  return a.mLastUsageEpoch > b.mLastUsageEpoch;
              });

    while (totalMemInBlob > kMaxBlobSizeInBytes) {
        totalMemInBlob -= result.back().mSerializedKey->size();
        result.pop_back();
    }

    if (result.size() > kMaxNumSerializedPipelineKeys) {
        // If necessary, drop the less recently used Pipelines. This should be very very rare.
        ALOGW("Hit max serialized key limit - dropping less recently used Pipelines");
        result.resize(kMaxNumSerializedPipelineKeys);
    }

    // Make a final pass to rebase all the 'mLastUsageEpoch' values
    for (SerializedKeyInfo& keyInfo : result) {
        if (keyInfo.mLastUsageEpoch < rebaseEpoch) {
            ALOGW("Invalid rebaseEpoch");
            return {};
        }
        keyInfo.mLastUsageEpoch -= rebaseEpoch;
    }

    return result;
}

bool PipelineCallbackHandler::maybeSaveCache() {
    if (!mStoreSerializedKeys) {
        return false;
    }

    uint32_t epochDelta = mCurrentEpoch - mEpochOfLastSave;

    bool saveForNew = mPipelineAddedSinceLastSave && epochDelta > kNumEpochsBetweenNewPipelineSaves;
    bool saveForUses = epochDelta > kNumEpochsBetweenUsesSaves;

    if (!saveForNew && !saveForUses) {
        // In this case we don't need to create the blob.
        return false;
    }

    uint32_t epochOfSave = 0;
    std::vector<SerializedKeyInfo> pipelinesToSave = Gather(mMap, mCurrentEpoch, &epochOfSave);

    mPipelineAddedSinceLastSave = false;
    mEpochOfLastSave = mCurrentEpoch;

    return SerializedPipelineKeyCache::Store(mIsProtected, epochOfSave, std::move(pipelinesToSave));
}

void PipelineCallbackHandler::reset() {
    std::lock_guard<std::mutex> guard(mMutex);

    mMap.clear();

    if (mNumUsedPipelines.exchange(0, std::memory_order_relaxed) > 0) {
        traceUsageStat(/*areUsedPipelines=*/true, 0);
    }
    if (mNumUnusedPipelines.exchange(0, std::memory_order_relaxed) > 0) {
        traceUsageStat(/*areUsedPipelines=*/false, 0);
    }
}

void PipelineCallbackHandler::prepopulate(
        std::unique_ptr<skgpu::graphite::PrecompileContext> precompileContext) {
    std::lock_guard<std::mutex> guard(mMutex);

    for (const auto& key : mKeysFromFile) {
        uint32_t uniqueKeyHash = 0;
        std::string label = precompileContext->getPipelineLabel(key.mSerializedKey, &uniqueKeyHash);

        if (!label.empty()) {
            this->prepopulate(label, uniqueKeyHash, key.mSerializedKey, key.mLastUsageEpoch);
        }
    }
    mNumUnusedPipelines.store(static_cast<uint32_t>(mMap.size()), std::memory_order_relaxed);
}

void PipelineCallbackHandler::traceAllUsageStats() {
    uint32_t numUsed = mNumUsedPipelines.load(std::memory_order_relaxed);
    uint32_t numUnused = mNumUnusedPipelines.load(std::memory_order_relaxed);
    if (numUsed) {
        traceUsageStat(/*areUsedPipelines=*/true, numUsed);
    }
    if (numUnused) {
        traceUsageStat(/*areUsedPipelines=*/false, numUnused);
    }
}

// See assumptions about "uses" call pattern in declaration.
void PipelineCallbackHandler::deriveAndTraceUsageStats(const uint32_t uses,
                                                       const bool alreadyInMap) {
    if (uses == 0) {
        if (!alreadyInMap) {
            uint32_t numUnused = mNumUnusedPipelines.fetch_add(1, std::memory_order_relaxed) + 1;
            traceUsageStat(/*areUsedPipelines=*/false, numUnused);
        }
    } else if (uses == 1) {
        if (alreadyInMap) {
            uint32_t numUnused = mNumUnusedPipelines.fetch_sub(1, std::memory_order_relaxed) - 1;
            traceUsageStat(/*areUsedPipelines=*/false, numUnused);
        }
        uint32_t numUsed = mNumUsedPipelines.fetch_add(1, std::memory_order_relaxed) + 1;
        traceUsageStat(/*areUsedPipelines=*/true, numUsed);
    } else {
        return;
    }
}

void PipelineCallbackHandler::traceUsageStat(const bool areUsedPipelines, const uint32_t count) {
    const char* trackName = mIsProtected
            ? (areUsedPipelines ? "RE ProtCtx Pipelines-numUsed" : "RE ProtCtx Pipelines-numUnused")
            : (areUsedPipelines ? "RE Pipelines-numUsed" : "RE Pipelines-numUnused");
    SFTRACE_INT(trackName, static_cast<int32_t>(count));
}

} // namespace android::renderengine::skia
