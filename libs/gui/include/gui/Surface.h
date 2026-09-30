/*
 * Copyright (C) 2010 The Android Open Source Project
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

#ifndef ANDROID_GUI_SURFACE_H
#define ANDROID_GUI_SURFACE_H

#include <com_android_graphics_libgui_flags.h>
#include <gui/BufferQueueDefs.h>
#include <gui/HdrMetadata.h>
#include <gui/IGraphicBufferProducer.h>
#include <gui/IProducerListener.h>
#include <system/window.h>
#include <ui/ANativeObjectBase.h>
#include <ui/GraphicTypes.h>
#include <ui/Region.h>
#include <utils/Condition.h>
#include <utils/Mutex.h>
#include <utils/RefBase.h>
#include <utils/String8.h>

#include <optional>
#include <shared_mutex>
#include <unordered_set>

namespace android {

class BLASTBufferQueue;
class GraphicBuffer;
class SurfaceRemoteBBQTest;

#ifndef NO_BINDER
namespace hardware {
namespace graphics {
namespace bufferqueue {
namespace V2_0 {
struct IGraphicBufferProducer;
} // namespace V2_0
} // namespace bufferqueue
} // namespace graphics
} // namespace hardware
#endif

namespace gui {
class FrameTimelineInfo;
class IBLASTBufferQueue;
class ISurfaceComposer;
} // namespace gui

namespace view {
class Surface;
} // namespace view

class ISurfaceComposer;

using gui::FrameTimelineInfo;

class SurfaceListener : public virtual RefBase
{
public:
    SurfaceListener() = default;
    virtual ~SurfaceListener() = default;

    virtual void onBufferReleased() = 0;
    virtual bool needsReleaseNotify() = 0;

    // The size of `bufferIds` could be more than the size of `buffers`.
    // That typically happens when a `dequeueBuffer`/`attachBuffer` reuses a
    // buffer slot after the previous buffer for that slot is freed.
    virtual void onBuffersDiscarded(const std::vector<sp<GraphicBuffer>>& buffers,
                                    const std::vector<uint64_t>& bufferIds) = 0;
    virtual void onBufferDetached(uint64_t bufferId) = 0;
    virtual void onBufferAttached() {}
    virtual bool needsAttachNotify() { return false; }

    // Called if this Surface is connected to a remote implementation and it
    // dies or becomes unavailable.
    virtual void onRemoteDied() {}

    // Clients will overwrite this if they want to receive a notification
    // via onRemoteDied. This should return a constant value.
    virtual bool needsDeathNotify() { return false; }
};

class StubSurfaceListener : public SurfaceListener {
public:
    virtual ~StubSurfaceListener() {}
    virtual void onBufferReleased() override {}
    virtual bool needsReleaseNotify() { return false; }
    virtual void onBuffersDiscarded(const std::vector<sp<GraphicBuffer>>& /*buffers*/,
                                    const std::vector<uint64_t>& /*bufferIds*/) override {}
    virtual void onBufferDetached(uint64_t /*bufferId*/) override {}
};

struct SurfaceQueueBufferInput {
    sp<Fence> fence;

    android_dataspace dataSpace = HAL_DATASPACE_UNKNOWN;
    HdrMetadata hdrMetadata;

    Rect crop;
    int scalingMode = 0;
    uint32_t transform = 0;
    uint32_t stickyTransform = 0;
    Region surfaceDamage;

    int64_t timestamp = 0;
    int isAutoTimestamp = 0;
    bool getFrameTimestamps = false;
    bool isDroppable = false;

    std::optional<PictureProfileHandle> pictureProfileHandle;
};

// Contains additional data from the queueBuffer operation.
struct SurfaceQueueBufferOutput {
    // True if this queueBuffer caused a buffer to be replaced in the queue
    // (and therefore not will not be acquired).
    //
    // This happens when the producer queues a buffer but the consumer has
    // configured the BufferQueue to drop older buffers (e.g. in async mode),
    // and the queue was full or the last buffer was droppable.
    bool bufferReplaced = false;

    // The default width and height of the buffers in the queue, as set by
    // setDefaultBufferSize(). This may be different from the dimensions of the
    // buffer just queued if the producer is scaling or if the default size was
    // changed recently.
    uint32_t width = 0;
    uint32_t height = 0;

    // The transform hint (NATIVE_WINDOW_TRANSFORM_*) that the consumer would like
    // the producer to apply to the buffer content. This usually corresponds to
    // the display rotation.
    uint32_t transformHint = 0;

    // The number of buffers currently in the queue waiting to be acquired by the
    // consumer. This includes the buffer just queued.
    uint32_t numPendingBuffers = 0;

    // The frame number that will be assigned to the next buffer queued.
    // This is useful for the producer to know what frame number it just used
    // (nextFrameNumber - 1).
    uint64_t nextFrameNumber = 0;

    // If requested by the input, this will contain any recent changes to the
    // frame event history (timestamps for previous frames).
    FrameEventHistoryDelta frameTimestamps;
};

/*
 * An implementation of ANativeWindow that feeds graphics buffers into a
 * BufferQueue.
 *
 * This is typically used by programs that want to render frames through
 * some means (maybe OpenGL, a software renderer, or a hardware decoder)
 * and have the frames they create forwarded to SurfaceFlinger for
 * compositing.  For example, a video decoder could render a frame and call
 * eglSwapBuffers(), which invokes ANativeWindow callbacks defined by
 * Surface.  Surface then forwards the buffers through Binder IPC
 * to the BufferQueue's producer interface, providing the new frame to a
 * consumer such as GLConsumer.
 */
class Surface
    : public ANativeObjectBase<ANativeWindow, Surface, RefBase>
{
public:
    /*
     * creates a Surface from the given IGraphicBufferProducer (which concrete
     * implementation is a BufferQueue).
     *
     * Surface is mainly state-less while it's disconnected, it can be
     * viewed as a glorified IGraphicBufferProducer holder. It's therefore
     * safe to create other Surfaces from the same IGraphicBufferProducer.
     *
     * However, once a Surface is connected, it'll prevent other Surfaces
     * referring to the same IGraphicBufferProducer to become connected and
     * therefore prevent them to be used as actual producers of buffers.
     *
     * the controlledByApp flag indicates that this Surface (producer) is
     * controlled by the application. This flag is used at connect time.
     *
     * Pass in the SurfaceControlHandle to store a weak reference to the layer
     * that the Surface was created from. This handle can be used to create a
     * child surface without using the IGBP to identify the layer. This is used
     * for surfaces created by the BlastBufferQueue whose IGBP is created on the
     * client and cannot be verified in SF.
     */
    explicit Surface(
            const sp<IGraphicBufferProducer>& bufferProducer, bool controlledByApp = false,
            const sp<IBinder>& surfaceControlHandle = nullptr,
            std::optional<IGraphicBufferProducer::SurfaceConfig> surfaceConfig = std::nullopt);

    static sp<Surface> create(const sp<IGraphicBufferProducer>& bufferProducer,
                              bool controlledByApp = false,
                              const sp<IBinder>& surfaceControlHandle = nullptr);

    /*
     * Get the underlying Surface from the given ANativeWindow.
     */
    static sp<Surface> from(ANativeWindow* anw);

    /*
     * creates a Surface from a HIDL IGraphicBufferProducer token (v2.0).
     */
#ifndef NO_BINDER
    static sp<Surface> fromHidl(
            const sp<hardware::graphics::bufferqueue::V2_0::IGraphicBufferProducer>& token);
#endif

    /**
     * This function should be avoided at all costs.
     *
     * It creates a new Surface that shares the same underlying IGraphicBufferProducer
     * as this Surface. This can lead to unexpected behavior, as both surfaces will
     * be connected to the same producer.
     */
    sp<Surface> createEvilTwin();

    /*
     * Null-safe check of whether two surfaces represent the same underlying object. Roughly
     * equivalent to ensuring the underlying binder objects are the same.
     */
    static bool areSurfacesEquivalent(const sp<Surface>& a, const sp<Surface>& b);

    /* getIGraphicBufferProducer() returns the IGraphicBufferProducer this
     * Surface was created with. Usually it's an error to use the
     * IGraphicBufferProducer while the Surface is connected.
     */
    sp<IGraphicBufferProducer> getIGraphicBufferProducer() const;

    sp<IBinder> getSurfaceControlHandle() const;

    /* convenience function to check that the given surface is non NULL as
     * well as its IGraphicBufferProducer */
    static bool isValid(const sp<Surface>& surface) {
        return surface != nullptr && surface->getIGraphicBufferProducer() != nullptr;
    }

    static sp<IGraphicBufferProducer> getIGraphicBufferProducer(ANativeWindow* window) {
        int val;
        if (window->query(window, NATIVE_WINDOW_CONCRETE_TYPE, &val) >= 0 &&
            val == NATIVE_WINDOW_SURFACE) {
            return ((Surface*) window)->mGraphicBufferProducer;
        }
        return nullptr;
    }

    static sp<IBinder> getSurfaceControlHandle(ANativeWindow* window) {
        int val;
        if (window->query(window, NATIVE_WINDOW_CONCRETE_TYPE, &val) >= 0 &&
            val == NATIVE_WINDOW_SURFACE) {
            return ((Surface*) window)->mSurfaceControlHandle;
        }
        return nullptr;
    }

    /* Attaches a sideband buffer stream to the Surface's IGraphicBufferProducer.
     *
     * A sideband stream is a device-specific mechanism for passing buffers
     * from the producer to the consumer without using dequeueBuffer/
     * queueBuffer. If a sideband stream is present, the consumer can choose
     * whether to acquire buffers from the sideband stream or from the queued
     * buffers.
     *
     * Passing NULL or a different stream handle will detach the previous
     * handle if any.
     */
    void setSidebandStream(const sp<NativeHandle>& stream);

    /* Allocates buffers based on the current dimensions/format.
     *
     * This function will allocate up to the maximum number of buffers
     * permitted by the current BufferQueue configuration. It will use the
     * default format and dimensions. This is most useful to avoid an allocation
     * delay during dequeueBuffer. If there are already the maximum number of
     * buffers allocated, this function has no effect.
     */
    virtual void allocateBuffers();

    // See IGraphicBufferProducer::allowAllocation
    status_t allowAllocation(bool allowAllocation);

    /* Sets the generation number on the IGraphicBufferProducer and updates the
     * generation number on any buffers attached to the Surface after this call.
     * See IGBP::setGenerationNumber for more information. */
    status_t setGenerationNumber(uint32_t generationNumber);

    /*
     * Set whether the Surface should automatically update the generation number
     * on any buffers attached to it after this call.
     *
     * Default is true.
     */
    void setAutoGenerationUpdate(bool autoGeneration);

    // See IGraphicBufferProducer::getConsumerName
    String8 getConsumerName() const;

    // See IGraphicBufferProducer::getNextFrameNumber
    uint64_t getNextFrameNumber() const;

    // get the frame id of the last frame replaced by bufferQueueProducer::queueBuffer
    std::optional<uint64_t> getLastReplacedFrameId() const;

    /* Set the scaling mode to be used with a Surface.
     * See NATIVE_WINDOW_SET_SCALING_MODE and its parameters
     * in <system/window.h>. */
    int setScalingMode(int mode);

    virtual int setBuffersTimestamp(int64_t timestamp);
    virtual int setBuffersDataSpace(ui::Dataspace dataSpace);
    virtual int setCrop(Rect const* rect);
    virtual int setBuffersTransform(uint32_t transform);
    virtual int setBuffersStickyTransform(uint32_t transform);
    virtual int setBuffersFormat(PixelFormat format);
    virtual int setUsage(uint64_t reqUsage);

    // See IGraphicBufferProducer::setDequeueTimeout
    status_t setDequeueTimeout(nsecs_t timeout);

    /*
     * Wait for frame number to increase past lastFrame for at most
     * timeoutNs. Useful for one thread to wait for another unknown
     * thread to queue a buffer.
     */
    bool waitForNextFrame(uint64_t lastFrame, nsecs_t timeout);

    // See IGraphicBufferProducer::getLastQueuedBuffer
    // See GLConsumer::getTransformMatrix for outTransformMatrix format
    status_t getLastQueuedBuffer(sp<GraphicBuffer>* outBuffer,
            sp<Fence>* outFence, float outTransformMatrix[16]);

    status_t getDisplayRefreshCycleDuration(nsecs_t* outRefreshDuration);

    /* Enables or disables frame timestamp tracking. It is disabled by default
     * to avoid overhead during queue and dequeue for applications that don't
     * need the feature. If disabled, calls to getFrameTimestamps will fail.
     */
    void enableFrameTimestamps(bool enable);

    status_t getCompositorTiming(
            nsecs_t* compositeDeadline, nsecs_t* compositeInterval,
            nsecs_t* compositeToPresentLatency);

    // See IGraphicBufferProducer::getFrameTimestamps
    status_t getFrameTimestamps(uint64_t frameNumber,
            nsecs_t* outRequestedPresentTime, nsecs_t* outAcquireTime,
            nsecs_t* outLatchTime, nsecs_t* outFirstRefreshStartTime,
            nsecs_t* outLastRefreshStartTime, nsecs_t* outGlCompositionDoneTime,
            nsecs_t* outDisplayPresentTime, nsecs_t* outDequeueReadyTime,
            nsecs_t* outReleaseTime);

    // Pass through to IGraphicBufferProducer::getFrameTimestamps, ignoring the cached data.
    // Please avoid using. Do NOT use with getFrameTimestamps.
    status_t getFrameEventHistoryDelta(FrameEventHistoryDelta* delta);

    status_t getWideColorSupport(bool* supported) __attribute__((__deprecated__));
    status_t getHdrSupport(bool* supported) __attribute__((__deprecated__));

    status_t getUniqueId(uint64_t* outId) const;
    status_t getConsumerUsage(uint64_t* outUsage) const;

    virtual status_t setFrameRate(float frameRate, int8_t compatibility,
                                  int8_t changeFrameRateStrategy);
    virtual status_t setFrameTimelineInfo(uint64_t frameNumber, const FrameTimelineInfo& info);
    // Returns whether this surface holds the mouse cursor.
    bool isForCursor() const { return mIsForCursor; }
    // Sets whether this surface holds the mouse cursor.
    void setIsForCursor(bool isForCursor) { mIsForCursor = isForCursor; }

    static bool IsCursorPlaneCompatibilitySupported();

#if COM_ANDROID_GRAPHICS_LIBGUI_FLAGS(BQ_EXTENDEDALLOCATE)
    /**
     * Set additional options to be passed when allocating a buffer. Only valid if IAllocator-V2
     * or newer is available, otherwise will return INVALID_OPERATION. Only allowed to be called
     * after connect and options are cleared when disconnect happens. Returns NO_INIT if not
     * connected
     */
    status_t setAdditionalOptions(const std::vector<gui::AdditionalOptions>& options);
#endif

    status_t setPresentMode(int32_t mode);

    status_t setProducerThrottlingEnabled(bool enabled);
    status_t isProducerThrottlingEnabled(bool* outEnabled) const;

protected:
    virtual ~Surface();

    static void setForceRemoteBBQForTest(bool force);

#ifndef NO_BINDER
    // Virtual for testing.
    virtual sp<ISurfaceComposer> composerService() const;
    virtual sp<gui::ISurfaceComposer> composerServiceAIDL() const;
#endif
    virtual nsecs_t now() const;

private:
    static bool sForceRemoteBBQForTest;

    // can't be copied
    Surface& operator = (const Surface& rhs);
    Surface(const Surface& rhs);

    // ANativeWindow hooks
    static int hook_cancelBuffer(ANativeWindow* window,
            ANativeWindowBuffer* buffer, int fenceFd);
    static int hook_dequeueBuffer(ANativeWindow* window,
            ANativeWindowBuffer** buffer, int* fenceFd);
    static int hook_perform(ANativeWindow* window, int operation, ...);
    static int hook_query(const ANativeWindow* window, int what, int* value);
    static int hook_queueBuffer(ANativeWindow* window,
            ANativeWindowBuffer* buffer, int fenceFd);
    static int hook_setSwapInterval(ANativeWindow* window, int interval);

    static int cancelBufferInternal(ANativeWindow* window, ANativeWindowBuffer* buffer,
                                    int fenceFd);
    static int dequeueBufferInternal(ANativeWindow* window, ANativeWindowBuffer** buffer,
                                     int* fenceFd);
    static int performInternal(ANativeWindow* window, int operation, va_list args);
    static int queueBufferInternal(ANativeWindow* window, ANativeWindowBuffer* buffer, int fenceFd);
    static int queryInternal(const ANativeWindow* window, int what, int* value);

    static int hook_cancelBuffer_DEPRECATED(ANativeWindow* window,
            ANativeWindowBuffer* buffer);
    static int hook_dequeueBuffer_DEPRECATED(ANativeWindow* window,
            ANativeWindowBuffer** buffer);
    static int hook_lockBuffer_DEPRECATED(ANativeWindow* window,
            ANativeWindowBuffer* buffer);
    static int hook_queueBuffer_DEPRECATED(ANativeWindow* window,
            ANativeWindowBuffer* buffer);

    int dispatchConnect(va_list args);
    int dispatchConnectWithListener(va_list args);
    int dispatchDisconnect(va_list args);
    int dispatchSetBufferCount(va_list args);
    int dispatchSetBuffersGeometry(va_list args);
    int dispatchSetBuffersDimensions(va_list args);
    int dispatchSetBuffersUserDimensions(va_list args);
    int dispatchSetBuffersFormat(va_list args);
    int dispatchSetOnDroppedCallback(va_list args);
    int dispatchSetOnAcquiredCallback(va_list args);
    int dispatchSetScalingMode(va_list args);
    int dispatchSetBuffersTransform(va_list args);
    int dispatchSetBuffersStickyTransform(va_list args);
    int dispatchSetBuffersTimestamp(va_list args);
    int dispatchSetCrop(va_list args);
    int dispatchSetUsage(va_list args);
    int dispatchSetUsage64(va_list args);
    int dispatchLock(va_list args);
    int dispatchUnlockAndPost(va_list args);
    int dispatchSetSidebandStream(va_list args);
    int dispatchSetBuffersDataSpace(va_list args);
    int dispatchSetBuffersSmpte2086Metadata(va_list args);
    int dispatchSetBuffersCta8613Metadata(va_list args);
    int dispatchSetBuffersHdr10PlusMetadata(va_list args);
    int dispatchSetSurfaceDamage(va_list args);
    int dispatchSetSharedBufferMode(va_list args);
    int dispatchSetPresentMode(va_list args);
    int dispatchSetAutoRefresh(va_list args);
    int dispatchGetDisplayRefreshCycleDuration(va_list args);
    int dispatchGetLastReplacedFrameId(va_list args);
    int dispatchGetNextFrameId(va_list args);
    int dispatchEnableFrameTimestamps(va_list args);
    int dispatchGetCompositorTiming(va_list args);
    int dispatchGetFrameTimestamps(va_list args);
    int dispatchGetWideColorSupport(va_list args);
    int dispatchGetHdrSupport(va_list args);
    int dispatchGetConsumerUsage64(va_list args);
    int dispatchSetAutoPrerotation(va_list args);
    int dispatchGetLastDequeueStartTime(va_list args);
    int dispatchSetDequeueTimeout(va_list args);
    int dispatchGetLastDequeueDuration(va_list args);
    int dispatchGetLastQueueDuration(va_list args);
    int dispatchSetFrameRate(va_list args);
    int dispatchAddCancelInterceptor(va_list args);
    int dispatchAddDequeueInterceptor(va_list args);
    int dispatchAddPerformInterceptor(va_list args);
    int dispatchAddQueueInterceptor(va_list args);
    int dispatchAddQueryInterceptor(va_list args);
    int dispatchGetLastQueuedBuffer(va_list args);
    int dispatchGetLastQueuedBuffer2(va_list args);
    int dispatchSetFrameTimelineInfo(va_list args);
    int dispatchSetAdditionalOptions(va_list args);
    int dispatchSetProducerThrottlingEnabled(va_list args);
    int dispatchIsProducerThrottlingEnabled(va_list args);

protected:
    // ANativeWindow entry point. The caller only receives a raw pointer, so the Surface keeps the
    // buffer alive (in its slot, or in mLeakedBuffers after a disconnect) until it is queued,
    // cancelled or detached. Callers that want to own the reference use
    // dequeueBuffer(sp<GraphicBuffer>*, sp<Fence>*).
    virtual int dequeueBufferForANativeWindow(GraphicBuffer** outBuffer, int* fenceFd);
    virtual int perform(int operation, va_list args);
    virtual int setSwapInterval(int interval);

    virtual int lockBuffer_DEPRECATED(const sp<GraphicBuffer>& buffer);

    virtual int connect(int api);
    virtual int setBufferCount(int bufferCount);
    virtual int setBuffersUserDimensions(uint32_t width, uint32_t height);
    virtual int setBuffersSmpte2086Metadata(const android_smpte2086_metadata* metadata);
    virtual int setBuffersCta8613Metadata(const android_cta861_3_metadata* metadata);
    virtual int setBuffersHdr10PlusMetadata(const size_t size, const uint8_t* metadata);
    virtual void setSurfaceDamage(android_native_rect_t* rects, size_t numRects);

public:
    virtual int disconnect(int api,
            IGraphicBufferProducer::DisconnectMode mode =
                    IGraphicBufferProducer::DisconnectMode::Api);

    virtual void setProducerControlledByApp(bool controlledByApp);

    virtual int setMaxDequeuedBufferCount(int maxDequeuedBuffers);
    virtual int setAsyncMode(bool async);
    virtual int setSharedBufferMode(bool sharedBufferMode);
    virtual int setAutoRefresh(bool autoRefresh);
    virtual int setAutoPrerotation(bool autoPrerotation);
    virtual int setBuffersDimensions(uint32_t width, uint32_t height);
    virtual int setLegacyBufferDrop(bool legacyBufferDrop);
    virtual void setAllowBufferDropping(bool allow);
    virtual int lock(ANativeWindow_Buffer* outBuffer, ARect* inOutDirtyBounds);
    virtual int unlockAndPost();
    virtual int query(int what, int* value) const;

    // When reportBufferRemoval is true, clients must call getAndFlushRemovedBuffers to fetch
    // GraphicBuffers removed from this surface after a dequeueBuffer, detachNextBuffer or
    // attachBuffer call. This allows clients with their own buffer caches to free up buffers no
    // longer in use by this surface.
    virtual int connect(int api, const sp<SurfaceListener>& listener,
                        bool reportBufferRemoval = false, bool needsAcquiredNotify = false,
                        bool needsDroppedNotify = false);
    virtual int detachNextBuffer(sp<GraphicBuffer>* outBuffer, sp<Fence>* outFence);
    virtual int attachBuffer(ANativeWindowBuffer*);
    virtual int attachBuffer(const sp<GraphicBuffer>& buffer);

    virtual void destroy();

    // When client connects to Surface with reportBufferRemoval set to true, any buffers removed
    // from this Surface will be collected and returned here. Once this method returns, these
    // buffers will no longer be referenced by this Surface unless they are attached to this
    // Surface later. The list of removed buffers will only be stored until the next dequeueBuffer,
    // detachNextBuffer, or attachBuffer call.
    status_t getAndFlushRemovedBuffers(std::vector<sp<GraphicBuffer>>* out);

    ui::Dataspace getBuffersDataSpace();

    static status_t attachAndQueueBufferWithDataspace(Surface* surface,
                                                      const sp<GraphicBuffer>& buffer,
                                                      ui::Dataspace dataspace);

    // Dequeues a buffer and its outFence, which must be signalled before the buffer can be used.
    status_t dequeueBuffer(sp<GraphicBuffer>* buffer, sp<Fence>* outFence);

    // Queues a buffer, with an optional fd fence that captures pending work on the buffer. This
    // buffer must have been returned by dequeueBuffer or associated with this Surface via an
    // attachBuffer operation.
    status_t queueBuffer(const sp<GraphicBuffer>& buffer, const sp<Fence>& fd = Fence::NO_FENCE,
                         SurfaceQueueBufferOutput* output = nullptr);

    status_t queueBuffer(const sp<GraphicBuffer>& buffer, const SurfaceQueueBufferInput& input,
                         SurfaceQueueBufferOutput* output = nullptr);

    // Cancels the buffer, returning it to the BufferQueue without actually queuing it.
    virtual status_t cancelBuffer(const sp<GraphicBuffer>& buffer, const sp<Fence>& fence);

    // Detaches this buffer, dissociating it from this Surface. This buffer must have been returned
    // by queueBuffer or associated with this Surface via an attachBuffer operation.
    status_t detachBuffer(const sp<GraphicBuffer>& buffer);

    // Sets outIsOwned to true if the given buffer is currently known to be owned by this Surface.
    status_t isBufferOwned(const sp<GraphicBuffer>& buffer, bool* outIsOwned) const;

    // Batch version of dequeueBuffer, cancelBuffer and queueBuffer
    // Note that these batched operations are not supported when shared buffer mode is being used.
    struct BatchBuffer {
        ANativeWindowBuffer* buffer = nullptr;
        int fenceFd = -1;
    };
    virtual int dequeueBuffers(std::vector<BatchBuffer>* buffers);
    virtual int cancelBuffers(const std::vector<BatchBuffer>& buffers);

    struct BatchQueuedBuffer {
        ANativeWindowBuffer* buffer = nullptr;
        int fenceFd = -1;
        nsecs_t timestamp = NATIVE_WINDOW_TIMESTAMP_AUTO;
    };
    virtual int queueBuffers(const std::vector<BatchQueuedBuffer>& buffers,
                             std::vector<SurfaceQueueBufferOutput>* queueBufferOutputs = nullptr);

protected:
    enum { NUM_BUFFER_SLOTS = BufferQueueDefs::NUM_BUFFER_SLOTS };
    enum { DEFAULT_FORMAT = PIXEL_FORMAT_RGBA_8888 };

    class ProducerListenerProxy : public BnProducerListener {
    public:
        ProducerListenerProxy(const wp<Surface>& parent, const sp<SurfaceListener>& listener,
                              bool needsAcquiredNotify = false, bool needsDroppedNotify = false)
              : mParent(parent),
                mSurfaceListener(listener),
                mNeedsAcquiredNotify(needsAcquiredNotify),
                mNeedsDroppedNotify(needsDroppedNotify) {}

        virtual ~ProducerListenerProxy() {}

        virtual void onBufferReleased() override { mSurfaceListener->onBufferReleased(); }

        virtual bool needsReleaseNotify() override {
            return mSurfaceListener->needsReleaseNotify();
        }

        virtual void onBufferDetached(int /*slot*/, uint64_t bufferId) override {
            mSurfaceListener->onBufferDetached(bufferId);
        }

        virtual void onBuffersDiscarded(const std::vector<int32_t>& slots,
                                        const std::vector<uint64_t>& bufferIds) override;

        virtual void onBufferAcquired(uint64_t bufferId, uint64_t frameNumber) override;

        virtual void onBufferDropped(uint64_t bufferId, uint64_t frameNumber) override;

        virtual bool needsAcquiredNotify() override { return mNeedsAcquiredNotify; }

        virtual bool needsDroppedNotify() override { return mNeedsDroppedNotify; }

        void setOnDroppedCallback(ANativeWindow_OnDroppedCallback onDroppedCallback, void* data);

        void setOnAcquiredCallback(ANativeWindow_OnAcquiredCallback onAcquiredCallback, void* data);

        virtual void onBufferAttached() override { mSurfaceListener->onBufferAttached(); }

        virtual bool needsAttachNotify() override { return mSurfaceListener->needsAttachNotify(); }

    private:
        wp<Surface> mParent;
        sp<SurfaceListener> mSurfaceListener;

        bool mNeedsAcquiredNotify;
        bool mNeedsDroppedNotify;

        std::mutex mMutex;
        ANativeWindow_OnAcquiredCallback mOnAcquiredCallback GUARDED_BY(mMutex) = nullptr;
        void* mOnAcquiredCallbackData GUARDED_BY(mMutex) = nullptr;
        ANativeWindow_OnDroppedCallback mOnDroppedCallback GUARDED_BY(mMutex) = nullptr;
        void* mOnDroppedCallbackData GUARDED_BY(mMutex) = nullptr;
    };

    class ProducerDeathListenerProxy : public IBinder::DeathRecipient {
    public:
        ProducerDeathListenerProxy(const wp<SurfaceListener>& surfaceListener);
        ProducerDeathListenerProxy(ProducerDeathListenerProxy&) = delete;

        // IBinder::DeathRecipient
        virtual void binderDied(const wp<IBinder>&) override;

    private:
        wp<SurfaceListener> mSurfaceListener;
    };
    friend class ProducerDeathListenerProxy;
    friend class SurfaceRemoteBBQTest;
    friend class view::Surface;

    void querySupportedTimestampsLocked() const;

    void clearBuffersForDisconnectLocked() REQUIRES(mMutex);
    void freeUndequeuedBuffersLocked() REQUIRES(mMutex);

    int getSlotFromBufferLocked(const sp<GraphicBuffer>& buffer) const;

    void getDequeueBufferInputLocked(IGraphicBufferProducer::DequeueBufferInput* dequeueInput);

    void getQueueBufferInputLocked(const sp<GraphicBuffer>& buffer, const sp<Fence>& fence,
                                   nsecs_t timestamp,
                                   IGraphicBufferProducer::QueueBufferInput* out);

    status_t queueBufferImpl(const sp<GraphicBuffer>& buffer, const sp<Fence>& fence,
                             const SurfaceQueueBufferInput* maybeInput,
                             SurfaceQueueBufferOutput* output) EXCLUDES(mMutex);

    // Shared implementation of the ANativeWindow and sp<GraphicBuffer> dequeue entry points.
    // |callerOwnsReference| is recorded on the slot, under mMutex, together with marking the slot
    // dequeued. See BufferSlot::callerOwnsReference.
    int dequeueBufferImpl(sp<GraphicBuffer>* buffer, int* fenceFd, bool callerOwnsReference)
            EXCLUDES(mMutex);

    // Called from the post-disconnect early-out in queue/cancel/detach. Returns true if |buffer|
    // was dequeued through the sp<GraphicBuffer> API and was still outstanding when the Surface
    // disconnected, and forgets it.
    bool takeDisconnectedOwnedBufferLocked(const sp<GraphicBuffer>& buffer) REQUIRES(mMutex);

    // For easing in adoption of gralloc4 metadata by vendor components, as well as for supporting
    // the public ANativeWindow api, allow setting relevant metadata when queueing a buffer through
    // a native window
    void applyGrallocMetadataLocked(
            const sp<GraphicBuffer>& buffer,
            const IGraphicBufferProducer::QueueBufferInput& queueBufferInput);

    void onBufferQueuedLocked(int slot, const sp<Fence>& fence,
                              const IGraphicBufferProducer::QueueBufferOutput& output, bool reused)
            REQUIRES(mMutex);

    struct BufferSlot {
        sp<GraphicBuffer> buffer;
        Region dirtyRegion;
        // This buffer/slot was dequeued when the underlying IGBP sent a RELEASE_ALL_BUFFERS flag,
        // and we must release this buffer on detach/cancel/queue.
        bool requiresFreeOnReturn = false;
        // The buffer was handed out through the sp<GraphicBuffer> API, so the caller owns a strong
        // reference and the Surface does not need to keep one across a disconnect. False for the
        // ANativeWindow hooks, batch dequeue and attach, which give the caller a raw pointer.
        bool callerOwnsReference = false;
    };

    // mSurfaceTexture is the interface to the surface texture server. All
    // operations on the surface texture client ultimately translate into
    // interactions with the server using this interface.
    // TODO: rename to mBufferProducer
    sp<IGraphicBufferProducer> mGraphicBufferProducer;

    // The unique ID of the IGBP, unless we have a local BBQ, in which case this is the unique ID
    // of the host BBQ
    uint64_t mUniqueId = 0;

    // mSurfaceDeathListener gets registered as mGraphicBufferProducer's
    // DeathRecipient when SurfaceListener::needsDeathNotify returns true and
    // gets notified when it dies.
    sp<ProducerDeathListenerProxy> mSurfaceDeathListener;

    // mSlots stores the buffers that have been allocated for each buffer slot.
    // It is initialized to null pointers, and gets filled in with the result of
    // IGraphicBufferProducer::requestBuffer when the client dequeues a buffer from a
    // slot that has not yet been used. The buffer allocated to a slot will also
    // be replaced if the requested buffer usage or geometry differs from that
    // of the buffer allocated to a slot.
    std::vector<BufferSlot> mSlots;

    struct BufferHash {
        std::size_t operator()(const sp<GraphicBuffer>& buffer) const {
            return std::hash<GraphicBuffer*>{}(buffer.get());
        }
    };

    // mLeakedBuffers holds references to buffers that were dequeued at the time of a disconnection.
    // The contract for ANW's dequeue implies that a reference is held onto these until they're
    // given back to the Surface via queue or cancel.
    std::unordered_set<sp<GraphicBuffer>, BufferHash> mLeakedBuffers;

    // IDs of buffers that were dequeued through the sp<GraphicBuffer> API and were still
    // outstanding at the time of a disconnection. The caller owns a reference to these, so the
    // Surface does not keep one (see BufferSlot::callerOwnsReference), but it still needs to
    // recognize them when they are queued/cancelled/detached after the disconnect so that those
    // calls behave the same way as for mLeakedBuffers.
    std::unordered_set<uint64_t> mDisconnectedOwnedBufferIds;

    // mReqWidth is the buffer width that will be requested at the next dequeue
    // operation. It is initialized to 1.
    uint32_t mReqWidth;

    // mReqHeight is the buffer height that will be requested at the next
    // dequeue operation. It is initialized to 1.
    uint32_t mReqHeight;

    // mReqFormat is the buffer pixel format that will be requested at the next
    // dequeue operation. It is initialized to PIXEL_FORMAT_RGBA_8888.
    PixelFormat mReqFormat;

    // mReqUsage is the set of buffer usage flags that will be requested
    // at the next dequeue operation. It is initialized to 0.
    uint64_t mReqUsage;

    // mTimestamp is the timestamp that will be used for the next buffer queue
    // operation. It defaults to NATIVE_WINDOW_TIMESTAMP_AUTO, which means that
    // a timestamp is auto-generated when queueBuffer is called.
    int64_t mTimestamp;

    // mDataSpace is the buffer dataSpace that will be used for the next buffer
    // queue operation. It defaults to Dataspace::UNKNOWN, which
    // means that the buffer contains some type of color data.
    ui::Dataspace mDataSpace;

    // mHdrMetadata is the HDR metadata that will be used for the next buffer
    // queue operation.  There is no HDR metadata by default.
    HdrMetadata mHdrMetadata;

    // mHdrMetadataIsSet is a bitfield to track which HDR metadata has been set.
    // Prevent Surface from resetting HDR metadata that was set on a buffer when
    // HDR metadata is not set on this Surface.
    uint32_t mHdrMetadataIsSet{0};

    // mCrop is the crop rectangle that will be used for the next buffer
    // that gets queued. It is set by calling setCrop.
    Rect mCrop;

    // mScalingMode is the scaling mode that will be used for the next
    // buffers that get queued. It is set by calling setScalingMode.
    int mScalingMode;

    // mTransform is the transform identifier that will be used for the next
    // buffer that gets queued. It is set by calling setTransform.
    uint32_t mTransform;

    // mStickyTransform is a transform that is applied on top of mTransform
    // in each buffer that is queued.  This is typically used to force the
    // compositor to apply a transform, and will prevent the transform hint
    // from being set by the compositor.
    uint32_t mStickyTransform;

    // mDefaultWidth is default width of the buffers, regardless of the
    // native_window_set_buffers_dimensions call.
    uint32_t mDefaultWidth;

    // mDefaultHeight is default height of the buffers, regardless of the
    // native_window_set_buffers_dimensions call.
    uint32_t mDefaultHeight;

    // mUserWidth, if non-zero, is an application-specified override
    // of mDefaultWidth.  This is lower priority than the width set by
    // native_window_set_buffers_dimensions.
    uint32_t mUserWidth;

    // mUserHeight, if non-zero, is an application-specified override
    // of mDefaultHeight.  This is lower priority than the height set
    // by native_window_set_buffers_dimensions.
    uint32_t mUserHeight;

    // mTransformHint is the transform probably applied to buffers of this
    // window. this is only a hint, actual transform may differ.
    uint32_t mTransformHint;
    virtual uint32_t getTransformHint() const { return mTransformHint; }
    bool transformToDisplayInverse() const;

    // mProducerControlledByApp whether this buffer producer is controlled
    // by the application
    bool mProducerControlledByApp;

    // mSwapIntervalZero set if we should drop buffers at queue() time to
    // achieve an asynchronous swap interval
    bool mSwapIntervalZero;

    // mConsumerRunningBehind whether the consumer is running more than
    // one buffer behind the producer.
    mutable bool mConsumerRunningBehind;

    // mMutex is the mutex used to prevent concurrent access to the member
    // variables of Surface objects. It must be locked whenever the
    // member variables are accessed.
    mutable Mutex mMutex;

    // mInterceptorMutex is the mutex guarding interceptors.
    mutable std::shared_mutex mInterceptorMutex;

    ANativeWindow_cancelBufferInterceptor mCancelInterceptor = nullptr;
    void* mCancelInterceptorData = nullptr;
    ANativeWindow_dequeueBufferInterceptor mDequeueInterceptor = nullptr;
    void* mDequeueInterceptorData = nullptr;
    ANativeWindow_performInterceptor mPerformInterceptor = nullptr;
    void* mPerformInterceptorData = nullptr;
    ANativeWindow_queueBufferInterceptor mQueueInterceptor = nullptr;
    void* mQueueInterceptorData = nullptr;
    ANativeWindow_queryInterceptor mQueryInterceptor = nullptr;
    void* mQueryInterceptorData = nullptr;

    // must be used from the lock/unlock thread
    sp<GraphicBuffer>           mLockedBuffer;
    sp<GraphicBuffer>           mPostedBuffer;
    bool                        mIsConnected;
    bool                        mConnectedToCpu;

    // When a CPU producer is attached, this reflects the region that the
    // producer wished to update as well as whether the Surface was able to copy
    // the previous buffer back to allow a partial update.
    //
    // When a non-CPU producer is attached, this reflects the surface damage
    // (the change since the previous frame) passed in by the producer.
    Region mDirtyRegion;

    // mBufferAge tracks the age of the contents of the most recently dequeued
    // buffer as the number of frames that have elapsed since it was last queued
    uint64_t mBufferAge;

    // Stores the current generation number. See setGenerationNumber and
    // IGraphicBufferProducer::setGenerationNumber for more information.
    uint32_t mGenerationNumber;

    // If true, the generation number is automatically updated on any buffers
    // attached to this surface.
    bool mAutoGenerationUpdate = true;

    // Caches the values that have been passed to the producer.
    bool mSharedBufferMode;
    bool mAutoRefresh;
    bool mAutoPrerotation;

    // If in shared buffer mode and auto refresh is enabled, store the shared
    // buffer slot and return it for all calls to queue/dequeue without going
    // over Binder.
    int mSharedBufferSlot;

    // This is true if the shared buffer has already been queued/canceled. It's
    // used to prevent a mismatch between the number of queue/dequeue calls.
    bool mSharedBufferHasBeenQueued;

    // These are used to satisfy the NATIVE_WINDOW_LAST_*_DURATION queries
    nsecs_t mLastDequeueDuration = 0;
    nsecs_t mLastQueueDuration = 0;

    // Stores the time right before we call IGBP::dequeueBuffer
    nsecs_t mLastDequeueStartTime = 0;

    Condition mQueueBufferCondition;

    uint64_t mNextFrameNumber = 1;
    uint64_t mLastFrameNumber = 0;

    // Mutable because ANativeWindow::query needs this class const.
    mutable bool mQueriedSupportedTimestamps;
    mutable bool mFrameTimestampsSupportsPresent;

    // A cached copy of the FrameEventHistory maintained by the consumer.
    bool mEnableFrameTimestamps = false;
    std::unique_ptr<ProducerFrameEventHistory> mFrameEventHistory;

    // Reference to the SurfaceFlinger layer that was used to create this
    // surface. This is only populated when the Surface is created from
    // a BlastBufferQueue.
    sp<IBinder> mSurfaceControlHandle;

    bool mReportRemovedBuffers = false;
    std::vector<sp<GraphicBuffer>> mRemovedBuffers;
    int mMaxBufferCount;

    bool mIsSlotExpansionAllowed;

    sp<ProducerListenerProxy> mListenerProxy;

    // Get and flush the buffers of given slots, if the buffer in the slot
    // is currently dequeued then it won't be flushed and won't be returned
    // in outBuffers.
    status_t getAndFlushBuffersFromSlots(const std::vector<int32_t>& slots,
                                         std::vector<sp<GraphicBuffer>>* outBuffers);

    // Buffers that are successfully dequeued/attached and handed to clients
    std::unordered_set<int> mDequeuedSlots;

    // Buffers that are currently being queued to the producer
    std::unordered_set<int> mQueueInProgressSlots;

    // Indicates whether this surface holds the mouse cursor, and subsequently determines whether
    // the GRALLOC_USAGE_CURSOR usage flag should be set on the buffer created when this surface is
    // locked.
    bool mIsForCursor = false;

#ifndef NO_BINDER
    sp<BLASTBufferQueue> mLocalBLASTBufferQueue = nullptr;
    sp<gui::IBLASTBufferQueue> mHostBLASTBufferQueue = nullptr;

    // Store the IGraphicBufferProducer and SurfaceControl handle initially received when setting
    // up a local BLASTBufferQueue in case we need to forward them when parceling a view::Surface
    sp<IGraphicBufferProducer> mHostIGraphicBufferProducer = nullptr;
    sp<IBinder> mHostSurfaceControlHandle = nullptr;
#endif

    mutable std::mutex mDebugMutex;
    String8 mDebugName GUARDED_BY(mDebugMutex) = String8("not-connected");
    uint64_t mId GUARDED_BY(mDebugMutex) = 0;

    // The frame id of the last frame replaced by bufferQueueProducer::queueBuffer
    std::optional<uint64_t> mLastReplacedFrameId;

    // Indicates whether the Surface should allow buffers to be dropped by the
    // BufferQueue when the queue is full. This is used by getQueueBufferInputLocked
    // to set the isDroppable flag on the QueueBufferInput.
    bool mAllowBufferDropping = false;
};

} // namespace android

#endif // ANDROID_GUI_SURFACE_H
