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

#include <gtest/gtest.h>
#include <gui/SurfaceComposerClient.h>
#include <gui/SurfaceControl.h>
#include <gui/ITransactionCompletedListener.h>
#include <algorithm>
#include <ftl/small_map.h>

namespace android {

TEST(TransactionCompletedListenerTest, MultipleReleaseBufferCallbacks) {
    auto listener = TransactionCompletedListener::getInstance();

    ReleaseCallbackId callbackId{123, 456};

    int callback1Called = 0;
    int callback2Called = 0;

    ReleaseBufferCallback callback1 = [&](const ReleaseCallbackId& id, const sp<Fence>&,
                                          std::optional<uint32_t>) {
        EXPECT_EQ(id.bufferId, callbackId.bufferId);
        callback1Called++;
    };

    ReleaseBufferCallback callback2 = [&](const ReleaseCallbackId& id, const sp<Fence>&,
                                          std::optional<uint32_t>) {
        EXPECT_EQ(id.bufferId, callbackId.bufferId);
        callback2Called++;
    };

    // Verify that multiple callbacks can be registered for the same ReleaseCallbackId
    listener->setReleaseBufferCallback(callbackId, callback1);
    listener->setReleaseBufferCallback(callbackId, callback2);

    // Trigger the release buffer event
    listener->onReleaseBuffer(callbackId, Fence::NO_FENCE, UINT_MAX, false);

    // Both callbacks should have been invoked
    EXPECT_EQ(callback1Called, 1);
    EXPECT_EQ(callback2Called, 1);
}

TEST(TransactionCompletedListenerTest, RemoveReleaseBufferCallback) {
    auto listener = TransactionCompletedListener::getInstance();

    ReleaseCallbackId callbackId{124, 457};

    int callbackCalled = 0;

    ReleaseBufferCallback callback = [&](const ReleaseCallbackId&, const sp<Fence>&,
                                         std::optional<uint32_t>) { callbackCalled++; };

    // Register multiple callbacks for the same ReleaseCallbackId
    listener->setReleaseBufferCallback(callbackId, callback);
    listener->setReleaseBufferCallback(callbackId, callback);

    // Remove all callbacks associated with the ReleaseCallbackId
    listener->removeReleaseBufferCallback(callbackId);

    // This should not trigger any callbacks since they were removed
    listener->onReleaseBuffer(callbackId, Fence::NO_FENCE, UINT_MAX, false);

    EXPECT_EQ(callbackCalled, 0);
}

class DummyListener : public BnTransactionCompletedListener {
public:
    void onTransactionCompleted(ListenerStats) override {}
    void onReleaseBuffer(ReleaseCallbackId, sp<Fence>, uint32_t, bool) override {}
    void onTransactionQueueStalled(const String8&) override {}
    void onTrustedPresentationChanged(int, bool) override {}
};

class TestTransaction : public SurfaceComposerClient::Transaction {
public:
    const ftl::SmallMap<sp<ITransactionCompletedListener>,
                        SurfaceComposerClient::CallbackInfo, 2>&
    getListenerCallbacks() const {
        return mListenerCallbacks;
    }

    void addCallback(sp<ITransactionCompletedListener> listener, CallbackId id,
                     sp<SurfaceControl> sc) {
        auto [it, _] = mListenerCallbacks.try_emplace(listener);
        it->second.callbackIds.push_back(id);
        if (sc != nullptr) {
            it->second.surfaceControls.push_back(sc);
        }
    }
};

TEST(TransactionCompletedListenerTest, MergeTransactionCallbacks) {
    sp<SurfaceControl> surface1 =
            sp<SurfaceControl>::make(nullptr, sp<BBinder>::make(), 1, "test1");
    sp<SurfaceControl> surface2 =
            sp<SurfaceControl>::make(nullptr, sp<BBinder>::make(), 2, "test2");
    sp<SurfaceControl> surface3 =
            sp<SurfaceControl>::make(nullptr, sp<BBinder>::make(), 3, "test3");

    TestTransaction t1;
    TestTransaction t2;

    sp<ITransactionCompletedListener> listener1 = sp<DummyListener>::make();
    sp<ITransactionCompletedListener> listener2 = sp<DummyListener>::make();
    sp<ITransactionCompletedListener> defaultListener =
            TransactionCompletedListener::getIInstance();

    CallbackId cb1{1, CallbackId::Type::ON_COMPLETE};
    CallbackId cb2{2, CallbackId::Type::ON_COMPLETE};
    CallbackId cb3{3, CallbackId::Type::ON_COMPLETE};
    CallbackId defaultCb1{10, CallbackId::Type::ON_COMPLETE};
    CallbackId defaultCb2{11, CallbackId::Type::ON_COMPLETE};

    // Add callback to t1 for custom listener1 and default listener
    t1.addCallback(listener1, cb1, surface1);
    t1.addCallback(defaultListener, defaultCb1, surface1);

    // Add callback to t2 for custom listener1 (duplicate), unique custom listener2,
    // and default listener
    t2.addCallback(listener1, cb2, surface3);
    t2.addCallback(listener2, cb3, surface3);
    t2.addCallback(defaultListener, defaultCb2, surface2);

    // Merge t2 into t1
    t1.merge(std::move(t2));

    const auto& callbacks = t1.getListenerCallbacks();

    // Verify listener1 (duplicate)
    auto findListener = [&callbacks](const auto& listener) {
        return std::find_if(callbacks.begin(), callbacks.end(),
                            [&listener](const auto& pair) { return pair.first == listener; });
    };
    auto contains = [](const auto& vec, const auto& val) {
        return std::find(vec.begin(), vec.end(), val) != vec.end();
    };

    // Verify listener1 (duplicate)
    auto it1 = findListener(listener1);
    ASSERT_NE(it1, callbacks.end());
    EXPECT_EQ(it1->second.callbackIds.size(), 2u);
    EXPECT_TRUE(contains(it1->second.callbackIds, cb1));
    EXPECT_TRUE(contains(it1->second.callbackIds, cb2));
    EXPECT_EQ(it1->second.surfaceControls.size(), 2u);
    EXPECT_TRUE(contains(it1->second.surfaceControls, surface1));
    EXPECT_TRUE(contains(it1->second.surfaceControls, surface3));

    // Verify listener2 (unique)
    auto it2 = findListener(listener2);
    ASSERT_NE(it2, callbacks.end());
    EXPECT_EQ(it2->second.callbackIds.size(), 1u);
    EXPECT_TRUE(contains(it2->second.callbackIds, cb3));
    EXPECT_EQ(it2->second.surfaceControls.size(), 1u);
    EXPECT_TRUE(contains(it2->second.surfaceControls, surface3));

    // Verify defaultListener (duplicate default listener + accumulated custom controls from other)
    auto itDefault = findListener(defaultListener);
    ASSERT_NE(itDefault, callbacks.end());
    EXPECT_EQ(itDefault->second.callbackIds.size(), 2u);
    EXPECT_TRUE(contains(itDefault->second.callbackIds, defaultCb1));
    EXPECT_TRUE(contains(itDefault->second.callbackIds, defaultCb2));
    // Should contain:
    // - surface1 (original t1 default)
    // - surface2 (original t2 default)
    // - surface3 (accumulated from t2's custom listeners listener1 and listener2)
    EXPECT_EQ(itDefault->second.surfaceControls.size(), 3u);
    EXPECT_TRUE(contains(itDefault->second.surfaceControls, surface1));
    EXPECT_TRUE(contains(itDefault->second.surfaceControls, surface2));
    EXPECT_TRUE(contains(itDefault->second.surfaceControls, surface3));
}

} // namespace android
