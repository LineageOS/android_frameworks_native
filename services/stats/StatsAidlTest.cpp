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

#include <aidl/android/frameworks/stats/BnVendorPullAtomCallback.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <stats_pull_atom_callback.h>

#include <chrono>
#include <memory>
#include <thread>
#include <vector>

#include "PullCallbackImpl.h"
#include "PullCallbackRegistry.h"
#include "Utils.h"

namespace aidl {
namespace android {
namespace frameworks {
namespace stats {

using namespace testing;

using std::nullopt;

namespace {

using TimeInMillis = int32_t;

TimeInMillis getTimeInMillis() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now().time_since_epoch())
            .count();
}

class AsyncVendorPullAtomCallback : public BnVendorPullAtomCallback {
public:
    ndk::ScopedAStatus onPullAtom(
            int32_t atomTag,
            const std::shared_ptr<IVendorPullAtomResultReceiver>& resultReceiver) override {
        // spanning thread to simulate async callback behavior
        mAsyncBinderThread = std::thread(&AsyncVendorPullAtomCallback::onPullAtomImpl, this,
                                         atomTag, resultReceiver);
        return ndk::ScopedAStatus::ok();
    }

    ~AsyncVendorPullAtomCallback() override {
        if (mAsyncBinderThread.joinable()) {
            mAsyncBinderThread.join();
        }
    }

protected:
    virtual ndk::ScopedAStatus onPullAtomImpl(
            int32_t atomTag,
            const std::shared_ptr<IVendorPullAtomResultReceiver>& resultReceiver) = 0;

private:
    std::thread mAsyncBinderThread;
};

// Mock for IVendorPullAtomCallback
class MockVendorPullAtomCallback : public AsyncVendorPullAtomCallback {
public:
    MOCK_METHOD(ndk::ScopedAStatus, onPullAtomImpl,
                (int32_t atomTag,
                 const std::shared_ptr<IVendorPullAtomResultReceiver>& resultReceiver),
                (override));
};

class PullAtomCallbackTest : public Test {
protected:
    void SetUp() override {
        PullCallbackRegistry::getInstance().removeCallback(kTestPullAtomId, kTestUid);
    }

    void TearDown() override {
        PullCallbackRegistry::getInstance().removeCallback(kTestPullAtomId, kTestUid);
    }

    constexpr static int32_t kTestPullAtomId = 199999;  // valid pulled vendor atom ID
    constexpr static int32_t kTestUid = 1000;

    // Dummy pointer since the callback implementation (here MockVendorPullAtomCallback) does not
    // actually dereference/use the data ptr, while the pullAtomCallback implementation under the
    // tests does validate that ptr is not null. Using well recognized value 0xDEADBEEF to make it
    // obvious in debugging if the pointer is accidentally dereferenced.
    AStatsEventList* mDataPtr = reinterpret_cast<AStatsEventList*>(0xDEADBEEF);
};

}  // namespace

TEST_F(PullAtomCallbackTest, CallbackNotFound) {
    AStatsManager_PullAtomCallbackReturn result =
            pullAtomCallback(kTestPullAtomId, mDataPtr, nullptr);
    EXPECT_EQ(result, AStatsManager_PULL_SKIP);
}

TEST_F(PullAtomCallbackTest, SuccessfulPullEmpty) {
    auto mockCallback = ndk::SharedRefBase::make<MockVendorPullAtomCallback>();

    EXPECT_TRUE(PullCallbackRegistry::getInstance().setCallback(kTestPullAtomId, mockCallback,
                                                                nullopt, kTestUid));

    EXPECT_CALL(*mockCallback, onPullAtomImpl(kTestPullAtomId, _))
            .WillOnce([](int32_t tag,
                         const std::shared_ptr<IVendorPullAtomResultReceiver>& receiver) {
                std::vector<VendorAtom> atoms;
                receiver->pullFinished(tag, VendorPullAtomReturnCode::PULL_SUCCESS, atoms);
                return ndk::ScopedAStatus::ok();
            });

    AStatsManager_PullAtomCallbackReturn result =
            pullAtomCallback(kTestPullAtomId, mDataPtr, nullptr);

    EXPECT_EQ(result, AStatsManager_PULL_SUCCESS);
}

TEST_F(PullAtomCallbackTest, HandleSetPullCallbackEmpty) {
    EXPECT_TRUE(PullCallbackRegistry::getInstance().setCallback(kTestPullAtomId, nullptr, nullopt,
                                                                kTestUid));

    AStatsManager_PullAtomCallbackReturn result =
            pullAtomCallback(kTestPullAtomId, mDataPtr, nullptr);

    EXPECT_EQ(result, AStatsManager_PULL_SKIP);
}

TEST_F(PullAtomCallbackTest, Timeout) {
    auto mockCallback = ndk::SharedRefBase::make<MockVendorPullAtomCallback>();
    VendorPullAtomMetadata metadata{.coolDownMillis = 1000, .timeoutMillis = 100};

    EXPECT_CALL(*mockCallback, onPullAtomImpl(kTestPullAtomId, _))
            .WillOnce([](int32_t tag,
                         const std::shared_ptr<IVendorPullAtomResultReceiver>& receiver) {
                std::this_thread::sleep_for(std::chrono::milliseconds(200));
                std::vector<VendorAtom> atoms;
                receiver->pullFinished(tag, VendorPullAtomReturnCode::PULL_SUCCESS, atoms);
                return ndk::ScopedAStatus::ok();
            });

    EXPECT_TRUE(PullCallbackRegistry::getInstance().setCallback(kTestPullAtomId, mockCallback,
                                                                metadata, kTestUid));
    TimeInMillis callbackStartTime = getTimeInMillis();

    AStatsManager_PullAtomCallbackReturn result =
            pullAtomCallback(kTestPullAtomId, mDataPtr, nullptr);
    TimeInMillis callbackDuration = getTimeInMillis() - callbackStartTime;

    // ensure test finishes with timeout and verify that result is timeout.
    // allow 10% time bound for scheduling delays
    EXPECT_NEAR(callbackDuration, metadata.timeoutMillis, (int)(metadata.timeoutMillis * 0.05));
    EXPECT_EQ(result, AStatsManager_PULL_SKIP);
}

TEST_F(PullAtomCallbackTest, DefaultTimeout) {
    auto mockCallback = ndk::SharedRefBase::make<MockVendorPullAtomCallback>();

    EXPECT_CALL(*mockCallback, onPullAtomImpl(kTestPullAtomId, _))
            .WillOnce([](int32_t tag,
                         const std::shared_ptr<IVendorPullAtomResultReceiver>& receiver) {
                std::this_thread::sleep_for(
                        std::chrono::milliseconds(kDefaultTimeoutMillis + 1000));
                std::vector<VendorAtom> atoms;
                receiver->pullFinished(tag, VendorPullAtomReturnCode::PULL_SUCCESS, atoms);
                return ndk::ScopedAStatus::ok();
            });

    EXPECT_TRUE(PullCallbackRegistry::getInstance().setCallback(kTestPullAtomId, mockCallback,
                                                                nullopt, kTestUid));
    TimeInMillis callbackStartTime = getTimeInMillis();

    AStatsManager_PullAtomCallbackReturn result =
            pullAtomCallback(kTestPullAtomId, mDataPtr, nullptr);
    TimeInMillis callbackDuration = getTimeInMillis() - callbackStartTime;

    // ensure test finishes with timeout and verify that result is timeout.
    // allow 5% time bound for scheduling delays
    EXPECT_NEAR(callbackDuration, kDefaultTimeoutMillis, (int)(kDefaultTimeoutMillis * 0.05));
    EXPECT_EQ(result, AStatsManager_PULL_SKIP);
}

TEST_F(PullAtomCallbackTest, MaxTimeout) {
    auto mockCallback = ndk::SharedRefBase::make<MockVendorPullAtomCallback>();
    VendorPullAtomMetadata metadata{.coolDownMillis = 1000,
                                    .timeoutMillis = kMaxTimeoutMillis + 1000};

    EXPECT_CALL(*mockCallback, onPullAtomImpl(kTestPullAtomId, _))
            .WillOnce([](int32_t tag,
                         const std::shared_ptr<IVendorPullAtomResultReceiver>& receiver) {
                std::this_thread::sleep_for(std::chrono::milliseconds(kMaxTimeoutMillis + 1000));
                std::vector<VendorAtom> atoms;
                receiver->pullFinished(tag, VendorPullAtomReturnCode::PULL_SUCCESS, atoms);
                return ndk::ScopedAStatus::ok();
            });

    EXPECT_TRUE(PullCallbackRegistry::getInstance().setCallback(kTestPullAtomId, mockCallback,
                                                                metadata, kTestUid));
    TimeInMillis callbackStartTime = getTimeInMillis();

    AStatsManager_PullAtomCallbackReturn result =
            pullAtomCallback(kTestPullAtomId, mDataPtr, nullptr);
    TimeInMillis callbackDuration = getTimeInMillis() - callbackStartTime;

    // ensure test finishes with timeout and verify that result is timeout.
    // allow 5% time bound for scheduling delays
    EXPECT_NEAR(callbackDuration, kMaxTimeoutMillis, (int)(kMaxTimeoutMillis * 0.05));
    EXPECT_EQ(result, AStatsManager_PULL_SKIP);
}

TEST_F(PullAtomCallbackTest, BuggyPullerMultipleCallbacks) {
    auto mockCallback = ndk::SharedRefBase::make<MockVendorPullAtomCallback>();

    EXPECT_CALL(*mockCallback, onPullAtomImpl(kTestPullAtomId, _))
            .WillOnce([](int32_t tag,
                         const std::shared_ptr<IVendorPullAtomResultReceiver>& receiver) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                std::vector<VendorAtom> atoms;
                for (int i = 0; i < 1000; i++) {
                    receiver->pullFinished(tag, VendorPullAtomReturnCode::PULL_SUCCESS, atoms);
                }
                return ndk::ScopedAStatus::ok();
            });

    EXPECT_TRUE(PullCallbackRegistry::getInstance().setCallback(kTestPullAtomId, mockCallback,
                                                                nullopt, kTestUid));

    AStatsManager_PullAtomCallbackReturn result =
            pullAtomCallback(kTestPullAtomId, mDataPtr, nullptr);

    EXPECT_EQ(result, AStatsManager_PULL_SUCCESS);
}

TEST_F(PullAtomCallbackTest, BinderDeath) {
    auto mockCallback = ndk::SharedRefBase::make<MockVendorPullAtomCallback>();
    VendorPullAtomMetadata metadata{.coolDownMillis = 1000, .timeoutMillis = 1500};

    EXPECT_TRUE(PullCallbackRegistry::getInstance().setCallback(kTestPullAtomId, mockCallback,
                                                                metadata, kTestUid));

    EXPECT_CALL(*mockCallback, onPullAtomImpl(kTestPullAtomId, _))
            .WillOnce([](int32_t /*tag*/,
                         const std::shared_ptr<IVendorPullAtomResultReceiver>& /*receiver*/) {
                return ndk::ScopedAStatus::fromStatus(STATUS_DEAD_OBJECT);
            });

    AStatsManager_PullAtomCallbackReturn result =
            pullAtomCallback(kTestPullAtomId, mDataPtr, nullptr);

    EXPECT_EQ(result, AStatsManager_PULL_SKIP);
}

TEST_F(PullAtomCallbackTest, ClearCallbackFailsPull) {
    auto mockCallback = ndk::SharedRefBase::make<MockVendorPullAtomCallback>();
    VendorPullAtomMetadata metadata{.coolDownMillis = 1000, .timeoutMillis = 1500};

    EXPECT_TRUE(PullCallbackRegistry::getInstance().setCallback(kTestPullAtomId, mockCallback,
                                                                metadata, kTestUid));

    PullCallbackRegistry::getInstance().removeCallback(kTestPullAtomId, kTestUid);

    AStatsManager_PullAtomCallbackReturn result =
            pullAtomCallback(kTestPullAtomId, mDataPtr, nullptr);
    EXPECT_EQ(result, AStatsManager_PULL_SKIP);
}

TEST_F(PullAtomCallbackTest, HijackCallbackFails) {
    auto mockCallback = ndk::SharedRefBase::make<MockVendorPullAtomCallback>();
    VendorPullAtomMetadata metadata{.coolDownMillis = 1000, .timeoutMillis = 1500};

    EXPECT_TRUE(PullCallbackRegistry::getInstance().setCallback(kTestPullAtomId, mockCallback,
                                                                metadata, kTestUid));

    const int32_t kDifferentUid = 1001;
    auto mockCallback2 = ndk::SharedRefBase::make<MockVendorPullAtomCallback>();
    EXPECT_FALSE(PullCallbackRegistry::getInstance().setCallback(kTestPullAtomId, mockCallback2,
                                                                 metadata, kDifferentUid));
}

TEST_F(PullAtomCallbackTest, RemoveCallbackWrongUidFails) {
    auto mockCallback = ndk::SharedRefBase::make<MockVendorPullAtomCallback>();
    VendorPullAtomMetadata metadata{.coolDownMillis = 1000, .timeoutMillis = 1500};

    EXPECT_TRUE(PullCallbackRegistry::getInstance().setCallback(kTestPullAtomId, mockCallback,
                                                                metadata, kTestUid));

    const int32_t kDifferentUid = 1001;
    EXPECT_FALSE(
            PullCallbackRegistry::getInstance().removeCallback(kTestPullAtomId, kDifferentUid));

    auto callback = PullCallbackRegistry::getInstance().getCallback(kTestPullAtomId);
    EXPECT_TRUE(callback.has_value());
}

TEST(PulledAtomRangeTest, ValidRanges) {
    EXPECT_TRUE(isPulledVendorAtom(150000));
    EXPECT_TRUE(isPulledVendorAtom(199999));
    EXPECT_TRUE(isPulledVendorAtom(350000));
    EXPECT_TRUE(isPulledVendorAtom(399999));
}

TEST(PulledAtomRangeTest, InvalidRanges) {
    EXPECT_FALSE(isPulledVendorAtom(149999));
    EXPECT_FALSE(isPulledVendorAtom(200000));
    EXPECT_FALSE(isPulledVendorAtom(349999));
    EXPECT_FALSE(isPulledVendorAtom(400000));
}

TEST(PushedAtomRangeTest, ValidRanges) {
    EXPECT_TRUE(isPushedVendorAtom(100000));
    EXPECT_TRUE(isPushedVendorAtom(149999));
    EXPECT_TRUE(isPushedVendorAtom(300000));
    EXPECT_TRUE(isPushedVendorAtom(349999));
}

TEST(PushedAtomRangeTest, InvalidRanges) {
    EXPECT_FALSE(isPushedVendorAtom(99999));
    EXPECT_FALSE(isPushedVendorAtom(150000));
    EXPECT_FALSE(isPushedVendorAtom(299999));
    EXPECT_FALSE(isPushedVendorAtom(350000));
}

}  // namespace stats
}  // namespace frameworks
}  // namespace android
}  // namespace aidl
