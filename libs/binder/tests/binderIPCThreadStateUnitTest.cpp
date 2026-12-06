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

#include <binder/Binder.h>
#include <binder/IInterface.h>
#include <binder/IPCThreadState.h>
#include <binder/IServiceManager.h>
#include <binder/ProcessState.h>
#include <fakeservicemanager/FakeServiceManager.h>
#include <gtest/gtest.h>
#include <private/android_filesystem_config.h>

// This test has to be in a separate file because setDefaultServiceManager is global, and we can't
// call setDefaultServiceManager() twice. The tests with the service present are in binderLibTest's
// PccAuditTestLogPccTransaction.

TEST(BinderIPCThreadStateTest, PccAuditTestLogPccTransactionNoService) {
    android::sp<android::ProcessState> ps = android::ProcessState::self();
    uid_t nonPccUid = 10000;
    uid_t pccUid = AID_PCC_COMPONENT_PROCESS_START;
    android::sp<android::BBinder> binder = android::sp<android::BBinder>::make();

    android::sp<android::FakeServiceManager> fakeSM =
            android::sp<android::FakeServiceManager>::make();
    android::setDefaultServiceManager(fakeSM);

    // Case 1: Not auditable, no service -> returns false early
    ps->setIsOutgoingTransactionsAuditable(false);
    EXPECT_FALSE(android::IPCThreadState::logPccTransaction(binder.get(), 0, pccUid));
    EXPECT_FALSE(android::IPCThreadState::logPccTransaction(binder.get(), 0, nonPccUid));

    // Set to true for the remaining "auditable but no service" tests
    ps->setIsOutgoingTransactionsAuditable(true);

    // Case 2: CallingUid is PCC, no service -> returns false
    EXPECT_FALSE(android::IPCThreadState::logPccTransaction(binder.get(), 0, pccUid));

    // Case 3: CallingUid not PCC, no service -> returns false
    EXPECT_FALSE(android::IPCThreadState::logPccTransaction(binder.get(), 0, nonPccUid));
}

TEST(BinderIPCThreadStateTest, ClientStrictModePolicy) {
    android::IPCThreadState* state = android::IPCThreadState::self();

    // Test setting policy
    int32_t policyWithMainThread = android::IPCThreadState::STRICT_MODE_BINDER_HINT_MAIN_THREAD;
    state->setClientStrictModePolicy(policyWithMainThread);
    EXPECT_EQ(state->getClientStrictModePolicy(), policyWithMainThread);

    // Test combination
    int32_t combinedPolicy = policyWithMainThread | 12345;
    state->setClientStrictModePolicy(combinedPolicy);
    EXPECT_EQ(state->getClientStrictModePolicy(), combinedPolicy);
}
