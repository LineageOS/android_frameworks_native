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

#pragma once

#include <include/utils/SkLogHandler.h>
#include <mutex>
#include <string>
#include <vector>

namespace android::renderengine::skia {

/**
 * SkiaRELogHandler extends SkLogHandler for RenderEngine.
 * It intercepts Skia log messages (including low-level GPU and AHardwareBuffer errors),
 * caches them in a thread-safe in-memory ring buffer, and provides a dumpLogs() method
 * to dump diagnostic logs when RenderEngine operations fail.
 */
class SkiaRELogHandler : public SkLogHandler {
public:
    SkiaRELogHandler() = default;
    ~SkiaRELogHandler() override = default;

    /**
     * Initializes and registers the process-global SkiaRELogHandler instance with Skia.
     */
    static void init();

    /**
     * Dumps stored Skia log messages from the buffer to logcat (ALOGE).
     * @param reason Optional reason string to print before dumping logs.
     */
    static void dumpLogs(const char* reason = nullptr);

    /**
     * Called by Skia when a log message is generated.
     */
    void onLog(SkLogPriority priority, const char format[], va_list args) override;

private:
    static constexpr size_t kMaxLogEntries = 50;
    std::mutex mLock;
    std::vector<std::string> mLogBuffer;

    SkiaRELogHandler(const SkiaRELogHandler&) = delete;
    SkiaRELogHandler& operator=(const SkiaRELogHandler&) = delete;
};

} // namespace android::renderengine::skia
