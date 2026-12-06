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

#include <log/log.h>
#include <sys/mman.h>
#include <atomic>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <type_traits>

#include <android-base/unique_fd.h>
#include <log/log.h>

#include <binder/Parcel.h>
#include <binder/Parcelable.h>

constexpr bool RENDER_COMMAND_BUFFER_VERBOSE = false;

namespace android {

// RPointer is a relative pointer. It stores a 32-bit offset to the target object,
// relative to its own address. This makes it suitable for use in data
// structures that are allocated in a shared memory buffer, written to a file, or
// otherwise relocated in memory. A raw pointer would be invalidated if the data
// is moved, but an RPointer will remain valid as long as the relative layout of
// the data is preserved.
template <typename T>
struct RPointer {
    T* get() {
        if (offset == 0) return nullptr;
        return (T*)(((uint8_t*)&offset) + offset);
    }
    const T* get() const {
        if (offset == 0) return nullptr;
        return (const T*)(((const uint8_t*)&offset) + offset);
    }

    T* operator->() { return get(); }
    const T* operator->() const { return get(); }

    void set(const T* p) {
        offset = p ? static_cast<int32_t>(((const uint8_t*)p) - ((const uint8_t*)this)) : 0;
    }
    void operator=(const T* p) { set(p); }

    void operator=(const RPointer& other) { set(other.get()); }

    operator T*() { return get(); }
    operator const T*() const { return get(); }

    explicit operator bool() const { return offset != 0; }

private:
    int32_t offset;
};

template <typename T>
struct RSpan {
    RPointer<T> data;
    uint32_t size;

    T& operator[](size_t index) { return data.get()[index]; }
    const T& operator[](size_t index) const { return data.get()[index]; }
};

template <typename T>
struct RList {
    RPointer<T> mTail;
    RPointer<T> mHead;

    void pushBack(T* item) {
        item->next = nullptr;

        if constexpr (requires { item->prev; }) {
            item->prev = mTail;
        }

        if (mTail) {
            mTail->next = item;
        } else {
            mHead = item;
        }

        mTail = item;
    }

    void clear() {
        mTail = nullptr;
        mHead = nullptr;
    }
};

template <typename FrameDataType>
struct OoprQueue {
    // Aligned to typical cache line size to prevent false sharing.
    static constexpr size_t kCacheLineSize = 128;
    // Android's maximum supported page size (PRODUCT_MAX_PAGE_SIZE_SUPPORTED).
    static constexpr size_t kPageSize = 16384;

    static constexpr size_t kQueueSize = 4;
    static constexpr size_t kMemPerFrame = 1024 * 1024 * 256;

    struct Frame {
        FrameDataType data;
        size_t memSize;
    };

    alignas(kCacheLineSize) std::atomic<uint64_t> mHi;
    alignas(kCacheLineSize) std::atomic<uint64_t> mLo;
    alignas(kCacheLineSize) std::atomic<uint64_t> mLastDrainedFrameId;
    Frame mFrames[kQueueSize];
    alignas(kPageSize) uint8_t mMem[kQueueSize][kMemPerFrame];

    static constexpr size_t alignUp(size_t size, size_t n) { return ((size + n - 1) / n) * n; }

    uint64_t getLastDrainedFrameId() const {
        return mLastDrainedFrameId.load(std::memory_order_acquire);
    }
    void setLastDrainedFrameId(uint64_t frameId) {
        mLastDrainedFrameId.store(frameId, std::memory_order_release);
    }

    // Allocates memory in the current frame (mHi)
    template <typename T>
    T* alloc(size_t count = 1) {
        uint64_t hi = mHi.load(std::memory_order_acquire);

        size_t frameIndex = hi % kQueueSize;
        Frame* frame = &mFrames[frameIndex];

        size_t alignedSize = alignUp(count * sizeof(T), 8);
        if (frame->memSize + alignedSize > kMemPerFrame) {
            return nullptr;
        }

        T* ptr = reinterpret_cast<T*>(&mMem[frameIndex][frame->memSize]);
        frame->memSize += alignedSize;

        return ptr;
    }

    bool isFull() const {
        uint64_t lo = mLo.load(std::memory_order_acquire);
        uint64_t hi = mHi.load(std::memory_order_acquire);
        return hi == lo + kQueueSize;
    }
    bool isEmpty() const {
        uint64_t lo = mLo.load(std::memory_order_acquire);
        uint64_t hi = mHi.load(std::memory_order_acquire);
        return hi == lo;
    }

    size_t getFrameMemOffset(uint64_t index) const {
        return reinterpret_cast<const uint8_t*>(&mMem[index % kQueueSize]) -
                reinterpret_cast<const uint8_t*>(this);
    }

    void resetMemory() {
        uint64_t hi = mHi.load(std::memory_order_acquire);
        size_t frameIndex = hi % kQueueSize;
        mFrames[frameIndex].memSize = 0;
    }

    FrameDataType* getWritePtr() {
        assert(!isFull());

        uint64_t lo = mLo.load(std::memory_order_acquire);
        uint64_t hi = mHi.load(std::memory_order_acquire);
        (void)lo;
        size_t frameIndex = hi % kQueueSize;
        Frame* frame = &mFrames[frameIndex];
        return &frame->data;
    }
    void commit() {
        assert(!isFull());

        uint64_t hi = mHi.load(std::memory_order_relaxed);
        mHi.store(hi + 1, std::memory_order_release);
    }

    const FrameDataType* getReadPtr() const {
        assert(!isEmpty());

        uint64_t hi = mHi.load(std::memory_order_acquire);
        uint64_t lo = mLo.load(std::memory_order_relaxed);
        (void)hi;
        size_t frameIndex = lo % kQueueSize;
        const Frame* frame = &mFrames[frameIndex];
        return &frame->data;
    }

    FrameDataType* getReadPtr() {
        assert(!isEmpty());

        uint64_t hi = mHi.load(std::memory_order_acquire);
        uint64_t lo = mLo.load(std::memory_order_relaxed);
        (void)hi;
        size_t frameIndex = lo % kQueueSize;
        Frame* frame = &mFrames[frameIndex];
        return &frame->data;
    }

    void pop() {
        assert(!isEmpty());

        uint64_t lo = mLo.load(std::memory_order_relaxed);

        mLo.store(lo + 1, std::memory_order_release);
    }

    uint64_t getLo() const { return mLo.load(std::memory_order_acquire); }
    uint64_t getHi() const { return mHi.load(std::memory_order_acquire); }
};

struct OoprNodeHandle {
    uint64_t id = 0;

    bool isValid() const { return id != 0; }

    bool operator<(const OoprNodeHandle& other) const { return id < other.id; }
    bool operator==(const OoprNodeHandle& other) const { return id == other.id; }
};

struct OoprBitmapHandle {
    uint64_t id = 0;

    bool isValid() const { return id != 0; }
    bool operator<(const OoprBitmapHandle& other) const { return id < other.id; }
    bool operator==(const OoprBitmapHandle& other) const { return id == other.id; }
};

struct IPCRenderBufferOp {
    RPointer<IPCRenderBufferOp> next;
    uint32_t type;
};

struct OoprOffscreenPass {
    RPointer<OoprOffscreenPass> next;
    OoprNodeHandle handle;
    RList<IPCRenderBufferOp> drawingOps;
};

struct OoprFrame {
    // For creating and updating resources, has side effects
    RList<IPCRenderBufferOp> mSceneOps;

    // For RenderNode offscreen layer rendering passes
    RList<OoprOffscreenPass> mOffscreenPasses;

    // For rendering to main render target, no side effects
    RList<IPCRenderBufferOp> mDrawingOps;

    // Set if any drawing op uses a clear or destructive blend mode requiring layer isolation
    bool mRequiresIsolation = false;

    // For freeing resources, has side effects
    RList<IPCRenderBufferOp> mCleanupOps;

    // used when recording canvas ops
    RPointer<RList<IPCRenderBufferOp>> mCanvasOpRecordingList;

    // These are somewhat awkward, and used to achieve compatibility with the buffer based geometry
    // calculations. Effectively this is the size that the buffer would have been in the normal
    // rendering mode.
    int mWidth;
    int mHeight;
};

using RenderCommandBuffer = OoprQueue<OoprFrame>;

struct IpcRenderRegion {
    RenderCommandBuffer mCmds;
};

template <typename T>
inline bool SetRSpan(RSpan<T>& span, RenderCommandBuffer& buf, const T* data, size_t count) {
    span.data = buf.alloc<T>(count);
    if (!span.data) {
        return false;
    }
    span.size = count;
    if (data) {
        memcpy(span.data.get(), data, count * sizeof(T));
    }
    return true;
}

class RenderCommandBufferConsumer {
public:
    RenderCommandBufferConsumer();
    virtual ~RenderCommandBufferConsumer();

    void adoptFdCommandBuffer(base::unique_fd fd);

    static status_t readFromParcel(const Parcel& parcel, RenderCommandBufferConsumer* consumer);

    // Avoid linking skia to libgui, so awkward void types
    void setContext(void* context, std::function<void(void*)> contextFreeCallback);
    void* getContext() { return mContext; }

    IpcRenderRegion* getRenderRegion() { return mRenderRegion; }
    const IpcRenderRegion* getRenderRegion() const { return mRenderRegion; }

    void getFrameSize(int& width, int& height);

    uint64_t getLastDrainedFrameId() const {
        return mRenderRegion ? mRenderRegion->mCmds.getLastDrainedFrameId() : 0;
    }
    void setLastDrainedFrameId(uint64_t frameId) {
        if (mRenderRegion) {
            mRenderRegion->mCmds.setLastDrainedFrameId(frameId);
        }
    }

private:
    base::unique_fd mAshmemFdRenderRegion;
    IpcRenderRegion* mRenderRegion = nullptr;

    std::function<void(void*)> mContextFreeCallback;
    void* mContext = nullptr;
};

class RenderCommandBufferProducer {
public:
    RenderCommandBufferProducer();
    virtual ~RenderCommandBufferProducer();

    int getFd();

    bool startRecording(int width, int height);
    void endRecording();

    void setDebugName(const std::string& name);

    status_t writeToParcel(Parcel* parcel) const;
    IpcRenderRegion* getRenderRegion() { return mRenderRegion; }

    // Returns the frameId for the last frame that called endRecording
    uint64_t getProducerFrameId() { return mRenderRegion->mCmds.getHi(); }

    uint64_t getLastDrainedFrameId() const { return mRenderRegion->mCmds.getLastDrainedFrameId(); }

private:
    base::unique_fd mAshmemFdRenderRegion;
    IpcRenderRegion* mRenderRegion;

    std::string mDebugName;

    static constexpr int kHistorySize = 120;
    size_t mHistory[kHistorySize] = {0};
    uint64_t mHistoryIdx = 0;
};

} // namespace android
