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

#include <android-base/properties.h>
#include <gtest/gtest.h>
#include <log/log.h>
#include "../skia/VulkanInstance.h"
#include "../skia/VulkanInterface.h"

namespace android::renderengine::skia {

class VulkanInterfaceTest : public ::testing::Test {
protected:
    void SetUp() override {
        mVulkanInstance = std::make_unique<VulkanInstance>();
        mVulkanInstance->init();
        EXPECT_TRUE(mVulkanInstance->isInitialized());

        mVulkanInterface = std::make_unique<VulkanInterface>(mVulkanInstance.get());
        mVulkanInterface->init();
        EXPECT_TRUE(mVulkanInterface->isInitialized());
    }

    void TearDown() override {
        if (mVulkanInterface) {
            mVulkanInterface->teardown();
        }
        if (mVulkanInstance) {
            mVulkanInstance->teardown();
        }
    }

    std::unique_ptr<VulkanInstance> mVulkanInstance;
    std::unique_ptr<VulkanInterface> mVulkanInterface;
};

TEST_F(VulkanInterfaceTest, SemaphoresOnlyEmulatedOnVirtualDevice) {
    if (mVulkanInstance->areSemaphoresEmulated()) {
        EXPECT_TRUE(mVulkanInstance->isVirtualDevice());
    }
}

TEST_F(VulkanInterfaceTest, CreateAndExportSemaphore) {
    VkSemaphore sem = mVulkanInterface->createExportableSemaphore();
    EXPECT_NE(sem, VK_NULL_HANDLE);

    // Per Vulkan spec for VkSemaphoreGetFdInfoKHR: "If handleType refers to a handle type with copy
    // payload transference semantics, semaphore must be signaled, or have an associated semaphore
    // signal operation pending execution." Therefore we need to do some hacky shenanigans to test
    // this properly. :) This is only "safe" because nothing else is interacting with this
    // particular VulkanInterface and the objects it owns.
    auto backendContext = mVulkanInterface->createSkiaVulkanBackendContext(/*threadSafeVMA=*/false);
    VkSubmitInfo submitInfo{
            .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
            .signalSemaphoreCount = 1,
            .pSignalSemaphores = &sem,
    };
    vkQueueSubmit(backendContext.fQueue, 1, &submitInfo, VK_NULL_HANDLE);

    int syncFd = mVulkanInterface->exportSemaphoreSyncFd(sem);
    if (mVulkanInstance->areSemaphoresEmulated()) {
        // In emulated mode, export returns -1 indicating an already-signaled CPU fence.
        EXPECT_EQ(syncFd, -1);
    } else {
        // On hardware device with sync_fd support, export returns a valid file descriptor.
        EXPECT_GE(syncFd, 0);
        if (syncFd >= 0) {
            close(syncFd);
        }
    }
    vkQueueWaitIdle(backendContext.fQueue);

    mVulkanInterface->destroySemaphore(sem);
}

} // namespace android::renderengine::skia
