/*
 * Copyright (C) 2025 The Android Open Source Project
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

#include "include/InputReaderTracer.h"

#include <android-base/logging.h>
#include <gui/WindowInfosUpdate.h>
#include <input/Input.h>
#include <utils/StrongPointer.h>

#include <algorithm>
#include <flat_set>
#include <memory>
#include <mutex>

#include "InputTracingBackendInterface.h"
#include "RawEvent.h"

namespace android {

InputReaderTracer::InputReaderTracer(
        std::shared_ptr<input_trace::InputTracingBackendInterface> backend)
      : mBackend(backend) {}

void InputReaderTracer::traceRawEvent(const RawEvent& event) {
    input_trace::TracedEventMetadata metadata;
    {
        std::scoped_lock lock(mLock);
        metadata.isSecure = mSecureWindowVisible;
        metadata.isImeConnectionActive = mImeConnectionActive;
        metadata.targets = mInputWindowUids;
    }
    metadata.processingTimestamp = event.readTime;
    mBackend->traceRawEvent(event, metadata);
}

void InputReaderTracer::traceDeviceAddition(nsecs_t timestamp,
                                            const input_trace::TracedEvdevDevice& device) {
    input_trace::TracedEventMetadata metadata;
    {
        std::scoped_lock lock(mLock);
        metadata.isSecure = mSecureWindowVisible;
        metadata.isImeConnectionActive = mImeConnectionActive;
        metadata.targets = mInputWindowUids;
    }
    metadata.processingTimestamp = timestamp;
    mBackend->traceEvdevDeviceAddition(device, metadata);
}

void InputReaderTracer::traceDeviceRemoval(nsecs_t timestamp, RawDeviceId deviceId) {
    input_trace::TracedEventMetadata metadata;
    {
        std::scoped_lock lock(mLock);
        metadata.isSecure = mSecureWindowVisible;
        metadata.isImeConnectionActive = mImeConnectionActive;
        metadata.targets = mInputWindowUids;
    }
    metadata.processingTimestamp = timestamp;
    mBackend->traceEvdevDeviceRemoval(deviceId, metadata);
}

void InputReaderTracer::onWindowInfosChanged(const gui::WindowInfosUpdate& update) {
    // Since we trace raw events before we know what window(s) they will result in events being
    // dispatched to, we calculate the trace level for them by assuming that they will go to all
    // visible windows. So, if there is any secure window visible on the screen, we'll set isSecure
    // in the metadata.
    const bool secureWindowVisible =
            std::ranges::any_of(update.windowInfos, [](const gui::WindowInfo& info) {
                return !info.inputConfig.test(gui::WindowInfo::InputConfig::NOT_VISIBLE) &&
                        !info.inputConfig.test(gui::WindowInfo::InputConfig::NO_INPUT_CHANNEL) &&
                        info.inputConfig.test(gui::WindowInfo::InputConfig::SENSITIVE_FOR_PRIVACY);
            });

    std::flat_set<gui::Uid> inputWindowUids;
    for (const gui::WindowInfo& info : update.windowInfos) {
        if (!info.inputConfig.test(gui::WindowInfo::InputConfig::NOT_VISIBLE) &&
            !info.inputConfig.test(gui::WindowInfo::InputConfig::NO_INPUT_CHANNEL)) {
            inputWindowUids.insert(info.ownerUid);
        }
    }

    std::scoped_lock lock(mLock);
    mSecureWindowVisible = secureWindowVisible;
    mInputWindowUids = std::move(inputWindowUids);
}

void InputReaderTracer::setImeConnectionActive(bool active) {
    std::scoped_lock lock(mLock);
    mImeConnectionActive = active;
}

void InputReaderTracer::registerIncrementalStateClearedCallback(
        void* owner, IncrementalStateClearedCallback callback) {
    mBackend->registerIncrementalStateClearedCallback(owner, std::move(callback));
}

void InputReaderTracer::deregisterIncrementalStateClearedCallback(void* owner) {
    mBackend->deregisterIncrementalStateClearedCallback(owner);
}

} // namespace android
