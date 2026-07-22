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

} // namespace android
