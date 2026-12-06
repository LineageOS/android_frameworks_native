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
#include <binder/Binder.h>
#include <binder/IInterface.h>
#include <sensor/SensorManager.h>
#include <android/hardware/sensor/BnSensorClientListener.h>
#include <android/hardware/sensor/BpSensorClientListener.h>
#include <android/hardware/sensor/ISensorClientListener.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <cstdio>
#include <string>
#include <optional>
#include <thread>
#include <chrono>

namespace android {

class DummyBinder : public hardware::sensor::BnSensorClientListener {
};

class SensorClientListenerTest : public ::testing::Test {
protected:
    void SetUp() override {
        // We delay SensorManager initialization to specific test cases
        // to avoid Binder FD sharing across fork() in TestClientDeathUnregister.
    }

};

TEST_F(SensorClientListenerTest, TestProxyDeduplication) {
    SensorManager* mgr = &SensorManager::getInstanceForPackage(String16("libsensorservice_test"));

    sp<IBinder> dummyBinder = sp<DummyBinder>::make();

    // Create two distinct proxy objects wrapping the exact same IBinder
    sp<hardware::sensor::ISensorClientListener> proxy1 =
            sp<hardware::sensor::BpSensorClientListener>::make(dummyBinder);
    sp<hardware::sensor::ISensorClientListener> proxy2 =
            sp<hardware::sensor::BpSensorClientListener>::make(dummyBinder);

    // Verify proxy pointers are different memory objects, but share the same underlying IBinder
    ASSERT_NE(proxy1.get(), proxy2.get());
    ASSERT_EQ(IInterface::asBinder(proxy1).get(), IInterface::asBinder(proxy2).get());

    // Step 1: Register proxy1 -> Expected: OK
    status_t status1 = mgr->registerClientListener(proxy1);
    EXPECT_EQ(status1, OK);

    // Step 2: Register proxy2 (same underlying binder) -> Expected: non-OK (deduplicated)
    // SensorService's registerClientListener prevents duplicate ClientStateRecipient allocation
    // and prevents weak reference count (mWeak) leaks on SensorService.
    status_t status2 = mgr->registerClientListener(proxy2);
    EXPECT_NE(status2, OK);
}

} // namespace android
