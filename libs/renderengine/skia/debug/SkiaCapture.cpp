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

#include "SkiaCapture.h"

#define ATRACE_TAG ATRACE_TAG_GRAPHICS

#include <android-base/properties.h>
#include <android-base/stringprintf.h>
#include <common/trace.h>
#include <log/log.h>

#include <sys/stat.h>
#include "../compat/SkiaGpuContext.h"
#include "CommonPool.h"
#include "SkCanvas.h"
#include "SkRect.h"
#include "SkTypeface.h"
#include "include/docs/SkMultiPictureDocument.h"

namespace android {
namespace renderengine {
namespace skia {

// The root of the filename to write a recorded SKP to. In order for this file to
// be written, user must run 'adb shell setenforce 0' on the device. Note: This
// is handled by record.sh. FIXME(b/296282988): With updated selinux policies,
// 'adb shell setenforce 0' should be unnecessary.
static const std::string CAPTURED_FILE_DIR = "/data/misc/mskps";

SkiaCapture::~SkiaCapture() {
    mTimer.stop();
}

SkCanvas* SkiaCapture::tryCapture(SkSurface* surface,
                                  SkiaGpuContext* context) NO_THREAD_SAFETY_ANALYSIS {
    SFTRACE_CALL();

    // If we are not running yet, set up.
    if (CC_LIKELY(!mCaptureRunning)) {
        bool didCachedCaptureMsChange = false;
        const Interval timerInterval =
                std::chrono::milliseconds(mCaptureMsCachedProp.Get(&didCachedCaptureMsChange));

        // Set up the multi-frame capture. If we fail to set it up, then just return canvas.
        // If interval is 0 (or if it wasn't updated since the last time we checked), return
        // surface. The !didCaptureMsCachedPropChange check is load-bearing, since the sysprop is
        // effectively one of the locks guarding restarting a capture, and there can be delay
        // between SetProperty in the mTimer lambda and getting the updated value back above.
        if (CC_LIKELY(!didCachedCaptureMsChange || timerInterval == 0ms ||
                      !setupMultiFrameCapture(context, timerInterval))) {
            return surface->getCanvas();
        }
        // Start the new timer. When timer expires, write to file.
        mTimer.setTimeout(
                [this] {
                    const std::scoped_lock lock(mMutex);
                    LOG_ALWAYS_FATAL_IF(mCurrentPageCanvas != nullptr);
                    writeToFile();
                    // To avoid going in circles, set the flag to 0. This way the capture can be
                    // restarted just by setting the flag and without restarting the process.
                    base::SetProperty(PROPERTY_DEBUG_RENDERENGINE_CAPTURE_SKIA_MS, "0");
                },
                timerInterval);
    }

    mMutex.lock();
    // mCaptureRunning could've been set back to false by writeToFile from the timer above while
    // this lock was waiting.
    if (!mCaptureRunning) {
        mMutex.unlock();
        return tryCapture(surface, context);
    }

    // Create a canvas pointer, fill it.
    mCurrentPageCanvas = mMultiPic->beginPage(surface->width(), surface->height());

    // Setting up an nway canvas is common to any kind of capture.
    mNwayCanvas = std::make_unique<SkNWayCanvas>(surface->width(), surface->height());
    mNwayCanvas->addCanvas(surface->getCanvas());
    mNwayCanvas->addCanvas(mCurrentPageCanvas);

    return mNwayCanvas.get();
}

void SkiaCapture::endCapture() NO_THREAD_SAFETY_ANALYSIS {
    // Don't end anything if we are not running.
    if (CC_LIKELY(!mCaptureRunning)) {
        return;
    }
    SFTRACE_CALL();
    // Reset the canvas pointer.
    mCurrentPageCanvas = nullptr;
    mNwayCanvas.reset();
    // End page.
    if (mMultiPic) {
        mMultiPic->endPage();
    }
    mMutex.unlock();
}

SkCanvas* SkiaCapture::tryOffscreenCapture(SkSurface* surface, OffscreenState* state) const {
    // Don't start anything if we are not running.
    if (CC_LIKELY(!mCaptureRunning)) {
        return surface->getCanvas();
    }
    SFTRACE_CALL();

    // Create a canvas pointer, fill it.
    state->offscreenRecorder = std::make_unique<SkPictureRecorder>();
    SkCanvas* pictureCanvas =
            state->offscreenRecorder->beginRecording(surface->width(), surface->height());

    // Setting up an nway canvas is common to any kind of capture.
    state->offscreenCanvas = std::make_unique<SkNWayCanvas>(surface->width(), surface->height());
    state->offscreenCanvas->addCanvas(surface->getCanvas());
    state->offscreenCanvas->addCanvas(pictureCanvas);

    return state->offscreenCanvas.get();
}

uint64_t SkiaCapture::endOffscreenCapture(OffscreenState* state) const {
    // Don't end anything if we are not running.
    if (CC_LIKELY(!mCaptureRunning)) {
        return 0;
    }
    SFTRACE_CALL();

    // compute the uniqueID for this capture
    static std::atomic<uint64_t> nextID{1};
    const uint64_t uniqueID = nextID.fetch_add(1, std::memory_order_relaxed);

    // Reset the canvas pointer as we are no longer drawing into it
    state->offscreenCanvas.reset();

    // Record the offscreen as a picture in the currently active page.
    SkRect bounds =
            SkRect::Make(state->offscreenRecorder->getRecordingCanvas()->imageInfo().dimensions());
    mCurrentPageCanvas
            ->drawAnnotation(bounds,
                             String8::format("OffscreenLayerDraw|%" PRId64, uniqueID).c_str(),
                             nullptr);
    mCurrentPageCanvas->drawPicture(state->offscreenRecorder->finishRecordingAsPicture());

    // Reset the offscreen picture recorder
    state->offscreenRecorder.reset();

    return uniqueID;
}

void SkiaCapture::writeToFile() {
    // Defensively take ownership of all resources relevant to serialization to reduce the
    // possibility of race conditions corrupting capture state.
    std::shared_ptr<SkSharingSerialContext> serialContext = std::move(mSerialContext);
    std::shared_ptr<SkFILEWStream> stream = std::move(mOpenMultiPicStream);
    CommonPool::post(
            [serialContext, stream, doc = std::move(mMultiPic), name = std::move(mCaptureFile)] {
                SFTRACE_NAME("SkiaCapture::writeToFile lambda");
                ALOGD("Finalizing multi frame SKP");
                doc->close();
                ALOGD("Multi frame SKP saved to %s.", name.c_str());
                base::SetProperty(PROPERTY_DEBUG_RENDERENGINE_CAPTURE_FILENAME, name);
            });
    mCaptureRunning = false;
}

bool SkiaCapture::setupMultiFrameCapture(SkiaGpuContext* context, const Interval timerInterval) {
    SFTRACE_CALL();
    ALOGD("Set up multi-frame capture, ms = %llu", timerInterval.count());
    base::SetProperty(PROPERTY_DEBUG_RENDERENGINE_CAPTURE_FILENAME, "");

    mkdir(CAPTURED_FILE_DIR.c_str(), 0700);

    const std::scoped_lock lock(mMutex);
    mCaptureFile.clear();
    base::StringAppendF(&mCaptureFile, "%s/re_skiacapture_%lld.mskp", CAPTURED_FILE_DIR.c_str(),
                        std::chrono::steady_clock::now().time_since_epoch().count());
    auto stream = std::make_unique<SkFILEWStream>(mCaptureFile.c_str());
    // We own this stream and need to hold it until close() finishes.
    if (stream->isValid()) {
        mOpenMultiPicStream = std::move(stream);
        mSerialContext.reset(new SkSharingSerialContext());
        if (context) {
            context->setupForCapture(*mSerialContext);
        }
        SkSerialProcs procs;
        procs.fImageProc = SkSharingContext::serializeImage;
        procs.fImageCtx = mSerialContext.get();
        procs.fTypefaceProc = [](SkTypeface* tf, void* ctx) -> SkSerialReturnType {
            return tf->serialize(SkTypeface::SerializeBehavior::kDoIncludeData);
        };
        // SkDocuments don't take ownership of the streams they write.
        // we need to keep it until after mMultiPic.close()
        // procs is passed as a pointer, but just as a method of having an optional default.
        // procs doesn't need to outlive this Make call
        // The last argument is a callback for the endPage behavior.
        // See SkSharingProc.h for more explanation of this callback.
        mMultiPic = SkMultiPictureDocument::Make(
                mOpenMultiPicStream.get(), &procs,
                [sharingCtx = mSerialContext.get()](const SkPicture* pic) {
                    SkSharingSerialContext::collectNonTextureImagesFromPicture(pic, sharingCtx);
                });
        mCaptureRunning = true;
        return true;
    } else {
        ALOGE("Could not open \"%s\" for writing.", mCaptureFile.c_str());
        return false;
    }
}

} // namespace skia
} // namespace renderengine
} // namespace android
