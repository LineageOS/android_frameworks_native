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

#include "SkiaRELogHandler.h"

#include <android-base/logging.h>
#include <log/log.h>
#include <atomic>
#include <cstdio>

namespace android::renderengine::skia {

static sk_sp<SkiaRELogHandler> gRELogHandler{nullptr};

void SkiaRELogHandler::init() {
    if (gRELogHandler != nullptr) {
        return;
    }
    gRELogHandler = sk_make_sp<SkiaRELogHandler>();
    if (!SkLogHandler::SetInstance(gRELogHandler)) {
        ALOGW("SkiaRELogHandler: SkLogHandler::SetInstance failed or handler was already set.");
    } else {
        ALOGI("SkiaRELogHandler: Successfully registered Skia log handler for RenderEngine.");
    }
}

void SkiaRELogHandler::dumpLogs(const char* reason) {
    if (gRELogHandler == nullptr) {
        ALOGW("SkiaRELogHandler::dumpLogs called but handler is not initialized.");
        return;
    }

    std::lock_guard<std::mutex> lock(gRELogHandler->mLock);
    if (gRELogHandler->mLogBuffer.empty()) {
        ALOGE("--- SkiaRELogHandler: No cached Skia logs available [%s] ---",
              reason ? reason : "unknown reason");
        return;
    }

    ALOGE("=== SkiaRELogHandler: Dumping %zu recent Skia log(s) [%s] ===",
          gRELogHandler->mLogBuffer.size(), reason ? reason : "unknown reason");
    for (const auto& logMsg : gRELogHandler->mLogBuffer) {
        ALOGE("  [Skia] %s", logMsg.c_str());
    }
    ALOGE("=== SkiaRELogHandler: End of dumped Skia logs ===");
}

void SkiaRELogHandler::onLog(SkLogPriority priority, const char format[], va_list args) {
    char buffer[1024];
    va_list argsCopy;
    va_copy(argsCopy, args);
    vsnprintf(buffer, sizeof(buffer), format, argsCopy);
    va_end(argsCopy);

    // Strip trailing newline if present for clean log formatting
    size_t len = strlen(buffer);
    if (len > 0 && buffer[len - 1] == '\n') {
        buffer[len - 1] = '\0';
    }

    std::string message(buffer);

    std::lock_guard<std::mutex> lock(mLock);
    if (mLogBuffer.size() >= kMaxLogEntries) {
        mLogBuffer.erase(mLogBuffer.begin());
    }
    mLogBuffer.push_back(message);
}

} // namespace android::renderengine::skia
