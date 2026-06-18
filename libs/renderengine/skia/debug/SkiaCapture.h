/*
 * Copyright 2020 The Android Open Source Project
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

#include <SkDocument.h>
#include <SkNWayCanvas.h>
#include <SkPictureRecorder.h>
#include <SkRefCnt.h>
#include <SkStream.h>
#include <SkSurface.h>
#include <android-base/parseint.h>
#include <android-base/properties.h>
#include <tools/SkSharingProc.h>

#include <chrono>
#include <cstdint>
#include <mutex>

#include "CaptureTimer.h"
#include "renderengine/RenderEngine.h"

namespace android {
namespace renderengine {
namespace skia {

class SkiaGpuContext;
using namespace std::chrono_literals;

/**
 * Class that captures frames that are sent to Skia in Render Engine. It sets up
 * a multi frame capture and writes it into a file on the device. The capture is
 * done based on a timer.
 */
class SkiaCapture {
    using Interval = std::chrono::milliseconds;

public:
    SkiaCapture() {}
    ~SkiaCapture();
    // Called every frame. Normally returns early with screen canvas.
    // But when capture is enabled, returns an nwaycanvas where commands are also recorded.
    SkCanvas* tryCapture(SkSurface* surface, SkiaGpuContext* context);
    // Called at the end of every frame.
    void endCapture();
    // Returns whether the capture is running.
    bool isCaptureRunning() const { return mCaptureRunning; }

    // Offscreen state member variables are private to SkiaCapture, but the allocation
    // and lifetime is managed by the caller. This enables nested offscreen
    // captures to occur.
    struct OffscreenState {
        std::unique_ptr<SkPictureRecorder> offscreenRecorder;
        std::unique_ptr<SkNWayCanvas> offscreenCanvas;
    };
    SkCanvas* tryOffscreenCapture(SkSurface* surface, OffscreenState* state) const;
    uint64_t endOffscreenCapture(OffscreenState* state) const;

private:
    // Performs the first-frame work of a multi frame SKP capture. Returns true if successful.
    bool setupMultiFrameCapture(SkiaGpuContext* context, const Interval timerInterval);

    // Closes the recording and serializes sequence to a file.
    void writeToFile();

    // Multi frame serialization stream and writer used when serializing more than one frame.
    std::unique_ptr<SkFILEWStream> mOpenMultiPicStream;
    sk_sp<SkDocument> mMultiPic;
    std::unique_ptr<SkSharingSerialContext> mSerialContext;
    std::unique_ptr<SkNWayCanvas> mNwayCanvas;

    SkCanvas* mCurrentPageCanvas = nullptr;

    // Capturing and interval control.
    std::atomic<bool> mCaptureRunning = false;
    CaptureTimer mTimer;

    // Mutex to ensure that a frame in progress when the timer fires is allowed to run to
    // completion before we write the file to disk.
    mutable std::mutex mMutex;

    std::string mCaptureFile;

    // This avoids the expensive process of having to find the sysprop node again, since this
    // sysprop is checked every frame to see if a capture was requested.
    base::CachedParsedProperty<uint32_t (*)(const char*)>
            mCaptureMsCachedProp{PROPERTY_DEBUG_RENDERENGINE_CAPTURE_SKIA_MS,
                                 [](const char* val) -> uint32_t {
                                     uint32_t parsed = 0;
                                     base::ParseUint(val, &parsed);
                                     return parsed;
                                 }};
};

} // namespace skia
} // namespace renderengine
} // namespace android
