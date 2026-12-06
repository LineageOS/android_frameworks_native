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

#pragma once

#include <gmock/gmock.h>

#include <android/gui/BnBLASTBufferQueue.h>
#include <android/gui/IBLASTBufferQueue.h>
#include <gui/SurfaceComposerClient.h>

namespace android {
namespace gui {

class MockIBLASTBufferQueue : public BnBLASTBufferQueue {
public:
    MOCK_METHOD(binder::Status, syncNextTransaction,
                (bool acquireSingleBuffer, const sp<ITransactionReadyCallback>& callback,
                 bool* outSuccess),
                (override));
    MOCK_METHOD(binder::Status, stopContinuousSyncTransaction, (), (override));
    MOCK_METHOD(binder::Status, mergeWithNextTransaction, (SurfaceComposerClient::Transaction* t),
                (override));
    MOCK_METHOD(binder::Status, update,
                (const view::SurfaceControl& surfaceControl, int32_t width, int32_t height,
                 int32_t format),
                (override));
    MOCK_METHOD(binder::Status, setRemote,
                (const sp<IBLASTBufferQueue>& remoteBBQ, BLASTBufferQueueState* outState),
                (override));
    MOCK_METHOD(binder::Status, clearRemote, (const BLASTBufferQueueState& state), (override));
    MOCK_METHOD(binder::Status, getSurfaceForPixelCopy, (view::Surface* outSurface), (override));

    sp<IInterface> queryLocalInterface(const String16& /*descriptor*/) override {
        return mIsLocal ? this : nullptr;
    }
    bool mIsLocal = false;
};

} // namespace gui
} // namespace android
