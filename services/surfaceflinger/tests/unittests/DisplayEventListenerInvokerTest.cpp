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

#include <android/gui/BnDisplayEventListener.h>
#include <gtest/gtest.h>
#include <gui/SurfaceComposerClient.h>
#include <condition_variable>

#include "BackgroundExecutor.h"
#include "DisplayEventListenerInvoker.h"

namespace android {

class DisplayEventListenerInvokerTest : public testing::Test {
protected:
    DisplayEventListenerInvokerTest() : mInvoker(sp<DisplayEventListenerInvoker>::make()) {}

    ~DisplayEventListenerInvokerTest() {
        // Flush the BackgroundExecutor thread to ensure any scheduled tasks are complete.
        // Otherwise, references those tasks hold may go out of scope before they are done
        // executing.
        BackgroundExecutor::getInstance().flushQueue();
    }

    sp<DisplayEventListenerInvoker> mInvoker;
};

using DisplayEventConsumer =
        std::function<void(const sp<IBinder>&, gui::IDisplayEventListener::ModeChangeResult)>;

class TestDisplayEventListener : public gui::BnDisplayEventListener {
public:
    TestDisplayEventListener(DisplayEventConsumer consumer) : mConsumer(std::move(consumer)) {}

    binder::Status onDisplayModeChange(
            const sp<IBinder>& displaySyncToken,
            gui::IDisplayEventListener::ModeChangeResult result) override {
        mConsumer(displaySyncToken, result);
        return binder::Status::ok();
    }

private:
    DisplayEventConsumer mConsumer;
};

// Test that DisplayEventListenerInvoker#onDisplayModeChange calls a single listener.
TEST_F(DisplayEventListenerInvokerTest, callsSingleListener) {
    std::mutex mutex;
    std::condition_variable cv;

    int callCount = 0;

    mInvoker->addDisplayEventListener(sp<TestDisplayEventListener>::make(
            [&](const sp<IBinder>&, gui::IDisplayEventListener::ModeChangeResult) {
                std::scoped_lock lock{mutex};
                callCount++;
                cv.notify_one();
            }));
    auto applyToken1 = sp<BBinder>::make();
    BackgroundExecutor::getInstance().sendCallbacks({[&]() {
        mInvoker->onDisplayModeChange(applyToken1,
                                      gui::IDisplayEventListener::ModeChangeResult::REJECTED);
    }});

    std::unique_lock<std::mutex> lock{mutex};
    cv.wait(lock, [&]() { return callCount == 1; });
    EXPECT_EQ(callCount, 1);
}

// Test that DisplayEventListenerInvoker#onDisplayModeChange calls multiple listeners.
TEST_F(DisplayEventListenerInvokerTest, callsMultipleListeners) {
    std::mutex mutex;
    std::condition_variable cv;

    size_t callCount = 0;
    const size_t expectedCallCount = 3;

    for (size_t i = 0; i < expectedCallCount; i++) {
        mInvoker->addDisplayEventListener(sp<TestDisplayEventListener>::make(
                [&](const sp<IBinder>&, gui::IDisplayEventListener::ModeChangeResult) {
                    std::scoped_lock lock{mutex};
                    callCount++;
                    if (callCount == expectedCallCount) {
                        cv.notify_one();
                    }
                }));
    }

    auto applyToken1 = sp<BBinder>::make();
    BackgroundExecutor::getInstance().sendCallbacks({[&]() {
        mInvoker->onDisplayModeChange(applyToken1,
                                      gui::IDisplayEventListener::ModeChangeResult::REJECTED);
    }});

    std::unique_lock<std::mutex> lock{mutex};
    cv.wait(lock, [&]() { return callCount == expectedCallCount; });
    EXPECT_EQ(callCount, expectedCallCount);
}

// Test that DisplayEventListenerInvoker#removeDisplayEventListener calls a single listener.
TEST_F(DisplayEventListenerInvokerTest, callsListenerOnlyWhenAdded) {
    int callCount = 0;

    auto listener = sp<TestDisplayEventListener>::make(
            [&](const sp<IBinder>&, gui::IDisplayEventListener::ModeChangeResult) { callCount++; });
    auto applyToken1 = sp<BBinder>::make();
    mInvoker->onDisplayModeChange(applyToken1,
                                  gui::IDisplayEventListener::ModeChangeResult::REJECTED);

    mInvoker->addDisplayEventListener(listener);
    mInvoker->onDisplayModeChange(applyToken1,
                                  gui::IDisplayEventListener::ModeChangeResult::REJECTED);

    mInvoker->removeDisplayEventListener(listener);
    mInvoker->onDisplayModeChange(applyToken1,
                                  gui::IDisplayEventListener::ModeChangeResult::REJECTED);
    BackgroundExecutor::getInstance().flushQueue();
    EXPECT_EQ(callCount, 1);
}

// Test that destroying DisplayEventListenerInvoker with pending callbacks
// does not cause a use-after-free crash.
TEST_F(DisplayEventListenerInvokerTest, destructionWithPendingCallbackDoesNotCrash) {
    sp<DisplayEventListenerInvoker> localInvoker = sp<DisplayEventListenerInvoker>::make();

    std::mutex mutex;
    std::condition_variable cv;
    int callCount = 0;

    localInvoker->addDisplayEventListener(sp<TestDisplayEventListener>::make(
            [&](const sp<IBinder>&, gui::IDisplayEventListener::ModeChangeResult) {
                std::scoped_lock lock{mutex};
                callCount++;
                cv.notify_one();
            }));

    auto applyToken = sp<BBinder>::make();
    localInvoker->onDisplayModeChange(applyToken,
                                      gui::IDisplayEventListener::ModeChangeResult::REJECTED);

    // Destroy the invoker immediately on the main thread while the callback is still pending
    // in the BackgroundExecutor queue.
    localInvoker = nullptr;

    // Flush the queue to trigger execution of the pending callback
    // on the background executor thread.
    BackgroundExecutor::getInstance().flushQueue();

    // Succeeded without crashing.
    SUCCEED();
}

} // namespace android
