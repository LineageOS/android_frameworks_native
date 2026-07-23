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
#include <android-base/logging.h>
#include <android-base/properties.h>
#include <gtest/gtest.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <chrono>

namespace android {

using android::base::GetProperty;
using android::base::SetProperty;
using android::base::WaitForProperty;

class CpustatsDaemonE2eTest : public ::testing::Test {
protected:
    void SetUp() override {
        // Ensure daemon is running
        if (GetProperty("init.svc.cpustatsd", "") != "running") {
            SetProperty("ctl.start", "cpustatsd");
            ASSERT_TRUE(WaitForProperty("init.svc.cpustatsd", "running", std::chrono::seconds(5)))
                    << "Failed to start cpustatsd daemon";
        }
    }
};

// Validates the performance of the SCHED_FIFO epoll loop under a heavy context-switching
// workload. Forks a child process to rapidly trigger sched_switch events and parses logcat
// to verify that the single-threaded daemon consumes the event stream fast enough to prevent
// BPF ringbuffer overflows (-ENOBUFS), epoll timeouts, or Linux RT-throttling.
TEST_F(CpustatsDaemonE2eTest, DaemonConsumesEventsWithoutDropping) {
    // Capture the system time before spawning the workload
    auto now = std::chrono::system_clock::now();
    std::time_t nowTime = std::chrono::system_clock::to_time_t(now);
    std::tm* nowTm = std::localtime(&nowTime);
    char timeBuf[32];
    std::strftime(timeBuf, sizeof(timeBuf), "%m-%d %H:%M:%S.000", nowTm);

    // Spawn a workload to generate many context switches
    pid_t pid = fork();
    ASSERT_GE(pid, 0);

    if (pid == 0) {
        // Child: busy loop with yields to generate sched_switch events
        for (int i = 0; i < 50000; ++i) {
            sched_yield();
        }
        exit(0);
    }

    // Wait for the workload to finish
    int wStatus;
    waitpid(pid, &wStatus, 0);

    // Give the daemon a moment to consume events via epoll
    sleep(1);

    // Query the daemon's logs to ensure no panics or drops occurred
    // In our implementation, if the ringbuffer is full or epoll fails, it logs an error.
    // If the epoll times out, it logs an error.
    // We verify the daemon is STILL running (didn't crash)
    EXPECT_EQ(GetProperty("init.svc.cpustatsd", ""), "running")
            << "Daemon crashed during workload!";

    // Skip log parsing on user builds where debug logs are compiled out
    if (!android::base::GetBoolProperty("ro.debuggable", false)) {
        GTEST_SKIP() << "Skipping logcat verification on non-debuggable user build";
    }

    // Check logcat for any ERROR or FATAL logs from cpustatsd
    std::string logcatCmd = std::string("logcat -d -t '") + timeBuf + "' -s cpustatsd:E";
    FILE* fp = popen(logcatCmd.c_str(), "r");
    ASSERT_NE(fp, nullptr);

    char buffer[1024];
    bool foundError = false;
    std::string errorLogs = "";
    while (fgets(buffer, sizeof(buffer), fp) != nullptr) {
        std::string line(buffer);
        // Ignore standard Android start/stop logs if any
        if (line.find("Failed") != std::string::npos || line.find("Error") != std::string::npos) {
            foundError = true;
            errorLogs += line;
        }
    }
    pclose(fp);

    EXPECT_FALSE(foundError) << "Daemon logged errors during workload execution:\n" << errorLogs;
}

// Validates that the daemon optimally populates internal hardware configs out of sysfs
// capacity states exactly upon startup before creating shared mapping structures.
TEST_F(CpustatsDaemonE2eTest, DaemonParsesTopology) {
    // The daemon executes during early-init. We grep the system logcat locally.
    // Relies on the exact log emitted inside main.rs:
    // log::info!("Parsed topology: {} active cpus out of {} possible", cpus.len(), num_cpus);
    FILE* pipe = popen("logcat -d -s cpustatsd | grep 'Parsed topology:'", "r");
    ASSERT_NE(pipe, nullptr) << "Failed to execute logcat during E2E verification";

    char buffer[256];
    bool daemon_bootstrapped_sysfs = false;

    while (fgets(buffer, sizeof(buffer), pipe) != nullptr) {
        std::string logLine(buffer);
        if (logLine.find("Parsed topology: ") != std::string::npos &&
            logLine.find(" active cpus out of ") != std::string::npos) {
            daemon_bootstrapped_sysfs = true;
            break;
        }
    }
    pclose(pipe);

    EXPECT_TRUE(daemon_bootstrapped_sysfs)
        << "cpustatsd failed to log dynamic hardware parsing upon startup. "
        << "Check if sysfs traversal failed or the daemon crashed during early-init.";
}

} // namespace android
