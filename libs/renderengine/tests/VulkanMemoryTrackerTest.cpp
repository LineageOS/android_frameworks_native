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

#include "gtest/gtest.h"
#undef LOG_TAG
#define LOG_TAG "VulkanMemoryTrackerTest"

#include <gtest/gtest.h>
#include <log/log.h>
#include <vulkan/vulkan_core.h>
#include "gmock/gmock.h"

#include "../skia/VulkanMemoryTracker.h"

namespace android::renderengine::skia {

using ::testing::ContainsRegex;
using ::testing::HasSubstr;
using ::testing::IsEmpty;
using ::testing::IsTrue;
using ::testing::Not;

class VulkanMemoryTrackerTest : public ::testing::Test {
protected:
    VulkanMemoryTrackerTest() {
        const ::testing::TestInfo* const testInfo =
                ::testing::UnitTest::GetInstance()->current_test_info();
        ALOGD("**** Setting up for %s.%s\n", testInfo->test_case_name(), testInfo->name());
    }
    ~VulkanMemoryTrackerTest() {
        const ::testing::TestInfo* const testInfo =
                ::testing::UnitTest::GetInstance()->current_test_info();
        ALOGD("**** Tearing down after %s.%s\n", testInfo->test_case_name(), testInfo->name());
    }

    void SetUp() override {
        // Initialize with more complete mock memory properties
        mPhysicalDeviceMemoryProperties =
                {.memoryTypeCount = 2,
                 .memoryTypes = {{.propertyFlags = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT,
                                  .heapIndex = 0},
                                 {.propertyFlags = VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                          VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
                                  .heapIndex = 1}},
                 .memoryHeapCount = 2,
                 .memoryHeaps = {{.size = 1024 * 1024 * 256,
                                  .flags = VK_MEMORY_HEAP_DEVICE_LOCAL_BIT},
                                 {.size = 1024 * 1024 * 128, .flags = 0}}};
        mTracker = std::make_unique<VulkanMemoryTracker>(
                /*isLabelTrackingEnabled=*/true,
                /*isProtectedContext=*/false, &mPhysicalDeviceMemoryProperties);
    }

    // Helper to simulate a memory report callback
    void simulateCallback(VkDeviceMemoryReportEventTypeEXT type, uint64_t memoryObjectId,
                          VkDeviceSize size, VkObjectType objectType, uint64_t objectHandle,
                          uint32_t heapIndex) {
        VkDeviceMemoryReportCallbackDataEXT data = {
                .type = type,
                .memoryObjectId = memoryObjectId,
                .size = size,
                .objectType = objectType,
                .objectHandle = objectHandle,
                .heapIndex = heapIndex,
        };
        mTracker->DeviceMemoryReportCallback(&data, mTracker.get());
    }

    std::unique_ptr<VulkanMemoryTracker> mTracker;
    VkPhysicalDeviceMemoryProperties mPhysicalDeviceMemoryProperties;
};

TEST_F(VulkanMemoryTrackerTest, AddAndRemoveMemory) {
    simulateCallback(VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_ALLOCATE_EXT, 1, 1024,
                     VK_OBJECT_TYPE_DEVICE_MEMORY, 10, 0);
    simulateCallback(VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_ALLOCATE_EXT, 2, 2048,
                     VK_OBJECT_TYPE_BUFFER, 20, 1);

    std::string report;
    mTracker->appendMemoryReportToDump(report, nullptr);
    EXPECT_THAT(report, HasSubstr("Overall GPU memory allocated: 3072"));

    simulateCallback(VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_FREE_EXT, 1, 0,
                     VK_OBJECT_TYPE_DEVICE_MEMORY, 10, 0);
    report.clear();
    mTracker->appendMemoryReportToDump(report, nullptr);
    EXPECT_THAT(report, HasSubstr("Overall GPU memory allocated: 2048"));

    simulateCallback(VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_FREE_EXT, 2, 0, VK_OBJECT_TYPE_BUFFER, 20,
                     1);
    report.clear();
    mTracker->appendMemoryReportToDump(report, nullptr);
    EXPECT_THAT(report, HasSubstr("Overall GPU memory allocated: 0"));
}

TEST_F(VulkanMemoryTrackerTest, ObjectLabels) {
    const uint64_t handles[] = {10, 11, 12, 20, 30};
    // Share label1, collated
    simulateCallback(VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_ALLOCATE_EXT, 1, 1024 * 1024,
                     VK_OBJECT_TYPE_DEVICE_MEMORY, handles[0], 0);
    simulateCallback(VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_ALLOCATE_EXT, 2, 1024 * 1024,
                     VK_OBJECT_TYPE_DEVICE_MEMORY, handles[1], 0);
    // Share label1, distinct entry from different heap
    simulateCallback(VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_ALLOCATE_EXT, 3, 1024 * 1024,
                     VK_OBJECT_TYPE_DEVICE_MEMORY, handles[2], 1);
    // Unique label2
    simulateCallback(VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_ALLOCATE_EXT, 4, 2 * 1024 * 1024,
                     VK_OBJECT_TYPE_BUFFER, handles[3], 0);
    // No label / unnamed
    simulateCallback(VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_ALLOCATE_EXT, 5, 3 * 1024 * 1024,
                     VK_OBJECT_TYPE_PIPELINE, handles[4], 0);

    mTracker->setVkObjectLabel(reinterpret_cast<VkDeviceMemory>(handles[0]), "TestLabel1");
    mTracker->setVkObjectLabel(reinterpret_cast<VkDeviceMemory>(handles[1]), "TestLabel1");
    mTracker->setVkObjectLabel(reinterpret_cast<VkDeviceMemory>(handles[2]), "TestLabel1");
    mTracker->setVkObjectLabel(reinterpret_cast<VkBuffer>(handles[3]), "TestLabel2");

    std::string report;
    mTracker->appendMemoryReportToDump(report, nullptr);
    EXPECT_THAT(report, HasSubstr("2 * 1048576 B = 2097152 B total (~2.00 MiB): TestLabel1"));
    EXPECT_THAT(report, HasSubstr("1 * 1048576 B = 1048576 B total (~1.00 MiB): TestLabel1"));
    EXPECT_THAT(report, HasSubstr("1 * 2097152 B = 2097152 B total (~2.00 MiB): TestLabel2"));
    EXPECT_THAT(report, HasSubstr("1 * 3145728 B = 3145728 B total (~3.00 MiB): unnamed"));
}

TEST_F(VulkanMemoryTrackerTest, DoubleAdd) {
    simulateCallback(VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_ALLOCATE_EXT, 1, 1024,
                     VK_OBJECT_TYPE_DEVICE_MEMORY, 10, 0);
    // This second call with the same objectId and handle should be ignored.
    simulateCallback(VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_ALLOCATE_EXT, 1, 1024,
                     VK_OBJECT_TYPE_DEVICE_MEMORY, 10, 0);

    std::string report;
    mTracker->appendMemoryReportToDump(report, nullptr);
    ASSERT_NE(report.find("Overall GPU memory allocated: 1024"), std::string::npos);
    EXPECT_THAT(report, HasSubstr(""));
}

TEST_F(VulkanMemoryTrackerTest, RemoveNonExistent) {
    // Attempting to remove an object not added should not crash.
    simulateCallback(VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_FREE_EXT, 99, 0,
                     VK_OBJECT_TYPE_DEVICE_MEMORY, 990, 0);
    SUCCEED();
}

TEST_F(VulkanMemoryTrackerTest, ImportUnimportMemory) {
    simulateCallback(VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_IMPORT_EXT, 3, 4096,
                     VK_OBJECT_TYPE_DEVICE_MEMORY, 30, 0);
    std::string report;
    mTracker->appendMemoryReportToDump(report, nullptr);
    EXPECT_THAT(report, ContainsRegex(R"(Imported GPU memory: \[\s*Totals: currentBytes=4096)"));

    simulateCallback(VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_UNIMPORT_EXT, 3, 0,
                     VK_OBJECT_TYPE_DEVICE_MEMORY, 30, 0);
    report.clear();
    mTracker->appendMemoryReportToDump(report, nullptr);
    EXPECT_THAT(report, ContainsRegex(R"(Imported GPU memory: \[\s*Totals: currentBytes=0)"));
}

TEST_F(VulkanMemoryTrackerTest, MixedOperations) {
    simulateCallback(VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_ALLOCATE_EXT, 1, 100, VK_OBJECT_TYPE_IMAGE,
                     10, 0);
    simulateCallback(VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_IMPORT_EXT, 2, 200,
                     VK_OBJECT_TYPE_DEVICE_MEMORY, 20, 0);
    simulateCallback(VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_ALLOCATE_EXT, 3, 300, VK_OBJECT_TYPE_BUFFER,
                     30, 1);

    std::string report;
    mTracker->appendMemoryReportToDump(report, nullptr);
    EXPECT_THAT(report, HasSubstr("Overall GPU memory allocated: 400")); // 100 + 300
    EXPECT_THAT(report, ContainsRegex(R"(Imported GPU memory: \[\s*Totals: currentBytes=200)"));

    simulateCallback(VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_FREE_EXT, 1, 0, VK_OBJECT_TYPE_IMAGE, 10,
                     0);
    simulateCallback(VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_UNIMPORT_EXT, 2, 0,
                     VK_OBJECT_TYPE_DEVICE_MEMORY, 20, 0);

    report.clear();
    mTracker->appendMemoryReportToDump(report, nullptr);
    EXPECT_THAT(report, HasSubstr("Overall GPU memory allocated: 300"));
    EXPECT_THAT(report, ContainsRegex(R"(Imported GPU memory: \[\s*Totals: currentBytes=0)"));
}

TEST_F(VulkanMemoryTrackerTest, BadHeapIndexDisablesTracking) {
    simulateCallback(VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_ALLOCATE_EXT, 1, 1024,
                     VK_OBJECT_TYPE_DEVICE_MEMORY, 10, 0);
    std::string report;
    EXPECT_THAT(mTracker->appendMemoryReportToDump(report, nullptr), IsTrue());
    EXPECT_THAT(report, Not(IsEmpty()));

    // Should disable tracking due to bad heap index
    simulateCallback(VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_ALLOCATE_EXT, 2, 1024,
                     VK_OBJECT_TYPE_DEVICE_MEMORY, 20,
                     mPhysicalDeviceMemoryProperties.memoryHeapCount);
    report.clear();
    EXPECT_THAT(mTracker->appendMemoryReportToDump(report, nullptr), Not(IsTrue()));

    // Subsequent calls should not be tracked (but should not crash)
    simulateCallback(VK_DEVICE_MEMORY_REPORT_EVENT_TYPE_ALLOCATE_EXT, 3, 1024,
                     VK_OBJECT_TYPE_DEVICE_MEMORY, 30, 0);
    report.clear();
    EXPECT_THAT(mTracker->appendMemoryReportToDump(report, nullptr), Not(IsTrue()));
}

} // namespace android::renderengine::skia
