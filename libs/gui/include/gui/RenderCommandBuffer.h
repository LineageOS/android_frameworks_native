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

#pragma once

#include <gui/LocklessStaticQueue.h>
#include <gui/MagicRingBuffer.h>
#include <log/log.h>
#include <atomic>
#include <string>
#include "RPointer.h"

constexpr bool RENDER_COMMAND_BUFFER_VERBOSE = false;

namespace android {

struct IPCRenderBufferOp {
    RPointer<IPCRenderBufferOp> next;
    uint32_t type;
};

template <typename T>
struct RList {
    RPointer<T> mTail;
    RPointer<T> mHead;

    void pushFront(T* item) {
        item->next = mHead;
        mHead = item;
        if (!mTail) {
            mTail = item;
        }
    }

    void pushBack(T* item) {
        if (mTail) {
            mTail->next = item;
        }
        if (!mHead) {
            mHead = item;
        }
        mTail = item;
        item->next = nullptr;
    }

    void clear() {
        mTail = nullptr;
        mHead = nullptr;
    }
};

struct IPCRenderCommandFrame : public MagicRingBufferEntry {
    uint64_t frameId;

    RList<IPCRenderBufferOp> mDrawingOps;
    // Used for uploads and offscreen rendering
    RList<IPCRenderBufferOp> mPreDrawOps;
    // Used for freeing resources
    RList<IPCRenderBufferOp> mPostDrawOps;

    // used when recording
    RPointer<RList<IPCRenderBufferOp>> mRecordingList;

    // These are somewhat awkward, and used to achieve compatibility with the buffer based geometry
    // calculations. Effectively this is the size that the buffer would have been in the normal
    // rendering mode.
    int mWidth = 0;
    int mHeight = 0;
};

class RenderCommandBuffer : public MagicRingBuffer<16 * 1024 * 1024> {};

struct IpcRenderRegion {
    // The frame numbers below don't need
    // to be stored here and are only stored for convenience.

    // This is is only read and written by the producer.
    // This field increments by one for every frame produced.
    uint64_t mProducerFrameId = 0;

    // This is only read and written by the consumer.
    // This field is updated to the frame number of the greatest frame
    // consumed. It may skip multiple frames per SurfaceFlinger frame
    // since SurfaceFlinger may skip app frames.
    uint64_t mConsumerFrameId = 0;

    RenderCommandBuffer mCmds;

    bool init(int shmFd) {
        if (!mCmds.initMagicMapping(shmFd, offsetof(IpcRenderRegion, mCmds))) {
            return false;
        }
        return true;
    }
};

template <typename T>
inline bool SetRSpan(RSpan<T>& span, RenderCommandBuffer& buf, const T* data, size_t count) {
    span.data = buf.append<T>(count);
    if (!span.data) {
        return false;
    }
    span.size = count;
    if (data) {
        memcpy(span.data.get(), data, count * sizeof(T));
    }
    return true;
}

} // namespace android
