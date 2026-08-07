/*
 * Copyright (C) 2012 The Android Open Source Project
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

#ifndef ANDROID_GUI_BUFFERITEMCONSUMER_H
#define ANDROID_GUI_BUFFERITEMCONSUMER_H

#include <com_android_graphics_libgui_flags.h>
#include <gui/BufferQueue.h>
#include <gui/ConsumerBase.h>

#include <functional>

#define ANDROID_GRAPHICS_BUFFERITEMCONSUMER_JNI_ID "mBufferItemConsumer"

namespace android {

class GraphicBuffer;
class String8;

/**
 * BufferItemConsumer is a BufferQueue consumer endpoint that allows clients
 * access to the whole BufferItem entry from BufferQueue. Multiple buffers may
 * be acquired at once, to be used concurrently by the client. This consumer can
 * operate either in synchronous or asynchronous mode.
 */
class BufferItemConsumer: public ConsumerBase
{
  public:
    typedef ConsumerBase::FrameAvailableListener FrameAvailableListener;
    typedef BufferFreedCallback BufferFreedCallback;

    struct BufferFreedListener : public virtual RefBase {
        virtual void onBufferFreed(const sp<GraphicBuffer>& graphicBuffer) = 0;
    };

    enum { DEFAULT_MAX_BUFFERS = -1 };
    enum { INVALID_BUFFER_SLOT = BufferQueue::INVALID_BUFFER_SLOT };
    enum { NO_BUFFER_AVAILABLE = BufferQueue::NO_BUFFER_AVAILABLE };

    // Create a new buffer item consumer. The consumerUsage parameter determines
    // the consumer usage flags passed to the graphics allocator. The
    // bufferCount parameter specifies how many buffers can be locked for user
    // access at the same time.
    // controlledByApp tells whether this consumer is controlled by the
    // application.
    static std::tuple<sp<BufferItemConsumer>, sp<Surface>> create(
            uint64_t consumerUsage, int bufferCount = DEFAULT_MAX_BUFFERS,
            bool controlledByApp = false, bool isConsumerSurfaceFlinger = false);

    static sp<BufferItemConsumer> create(const sp<IGraphicBufferConsumer>& consumer,
                                         uint64_t consumerUsage,
                                         int bufferCount = DEFAULT_MAX_BUFFERS,
                                         bool controlledByApp = false)
            __attribute((deprecated("Prefer ctors that create their own surface and consumer.")));

    ~BufferItemConsumer() override;

    // See ConsumerBase::abandon
    virtual void abandon() override;
    void abandon(BufferFreedCallback onBufferFreed);

    // See ConsumerBase::setMaxAcquiredBufferCount
    virtual status_t setMaxAcquiredBufferCount(int maxAcquiredBuffers) override;
    status_t setMaxAcquiredBufferCount(int maxAcquiredBuffers, BufferFreedCallback onBufferFreed);

    // See ConsumerBase::discardFreeBuffers
    virtual status_t discardFreeBuffers() override;
    status_t discardFreeBuffers(BufferFreedCallback onBufferFreed);

    // See ConsumerBase::detachBuffer
    virtual status_t detachBuffer(int slot) override __attribute((
            deprecated("Please use the GraphicBuffer variant--slots are deprecated.")));
    virtual status_t detachBuffer(const sp<GraphicBuffer>& buffer) override;
    status_t detachBuffer(const sp<GraphicBuffer>& buffer, BufferFreedCallback onBufferFreed);

    // setBufferFreedListener sets the listener object that will be notified
    // when an old buffer is being freed.
    void setBufferFreedListener(const wp<BufferFreedListener>& listener);

    // Gets the next graphics buffer from the producer, filling out the
    // passed-in BufferItem structure. Returns NO_BUFFER_AVAILABLE if the queue
    // of buffers is empty, and INVALID_OPERATION if the maximum number of
    // buffers is already acquired.
    //
    // Only a fixed number of buffers can be acquired at a time, determined by
    // the construction-time bufferCount parameter. If INVALID_OPERATION is
    // returned by acquireBuffer, then old buffers must be returned to the
    // queue by calling releaseBuffer before more buffers can be acquired.
    //
    // If waitForFence is true, and the acquired BufferItem has a valid fence object,
    // acquireBuffer will wait on the fence with no timeout before returning.
    status_t acquireBuffer(BufferItem* item, nsecs_t presentWhen, bool waitForFence = true,
                           std::optional<BufferFreedCallback> onBufferFreed = std::nullopt);

    status_t acquireBuffer(BufferItem* item, nsecs_t presentWhen, uint64_t maxFrameNumber,
                           std::optional<BufferFreedCallback> onBufferFreed = std::nullopt);

    // Transfer ownership of a buffer to the BufferQueue. On NO_ERROR, the buffer
    // is considered as if it were acquired. Buffer must not be null.
    //
    // Returns
    //  - BAD_VALUE if buffer is null
    //  - INVALID_OPERATION if too many buffers have already been acquired
    status_t attachBuffer(const sp<GraphicBuffer>& buffer);

    // Returns an acquired buffer to the queue, allowing it to be reused. Since
    // only a fixed number of buffers may be acquired at a time, old buffers
    // must be released by calling releaseBuffer to ensure new buffers can be
    // acquired by acquireBuffer. Once a BufferItem is released, the caller must
    // not access any members of the BufferItem, and should immediately remove
    // all of its references to the BufferItem itself.
    status_t releaseBuffer(const BufferItem& item, const sp<Fence>& releaseFence = Fence::NO_FENCE,
                           std::optional<BufferFreedCallback> onBufferFreed = std::nullopt);

    status_t releaseBuffer(const sp<GraphicBuffer>& buffer,
                           const sp<Fence>& releaseFence = Fence::NO_FENCE,
                           std::optional<BufferFreedCallback> onBufferFreed = std::nullopt);

    // From ConsumerBase's IConsumerListener:
    virtual void onBuffersReleased() override;

    void onFirstRef() override;

protected:
    // This should only be used by BLASTBufferQueue:
    BufferItemConsumer(const sp<IGraphicBufferProducer>& producer,
                       const sp<IGraphicBufferConsumer>& consumer, uint64_t consumerUsage,
                       int bufferCount = DEFAULT_MAX_BUFFERS, bool controlledByApp = false);

    BufferItemConsumer(uint64_t consumerUsage, int bufferCount = DEFAULT_MAX_BUFFERS,
                       bool controlledByApp = false, bool isConsumerSurfaceFlinger = false);
    BufferItemConsumer(const sp<IGraphicBufferConsumer>& consumer, uint64_t consumerUsage,
                       int bufferCount = DEFAULT_MAX_BUFFERS, bool controlledByApp = false)
            __attribute((deprecated("Prefer ctors that create their own surface and consumer.")));

private:
    friend sp<BufferItemConsumer>;

    void initializeConsumer();

    status_t releaseBufferSlotLocked(int slotIndex, const sp<GraphicBuffer>& buffer,
                                     const sp<Fence>& releaseFence,
                                     BufferFreedCallback onBufferFreed);

    wp<BufferFreedListener> getBufferFreedListener();

    uint64_t mConsumerUsage;
    int mRequestedBufferCount;

    // mBufferFreedListener is the listener object that will be called when
    // an old buffer is being freed. If it is not NULL it will be called from
    // freeBufferLocked.
    wp<BufferFreedListener> mBufferFreedListener;
};

} // namespace android

#endif // ANDROID_GUI_CPUCONSUMER_H
