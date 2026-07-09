/*
 * Copyright (C) 2019 The Android Open Source Project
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

#ifndef ANDROID_GUI_BLAST_BUFFER_QUEUE_H
#define ANDROID_GUI_BLAST_BUFFER_QUEUE_H

#include <optional>
#include <queue>
#include <semaphore>

#include <ftl/small_map.h>
#include <gui/BufferItem.h>
#include <gui/BufferItemConsumer.h>
#include <gui/CornerRadii.h>
#include <gui/IGraphicBufferConsumer.h>
#include <gui/IGraphicBufferProducer.h>
#include <gui/SurfaceComposerClient.h>
#include <gui/view/Surface.h>

#include <android/gui/BLASTBufferQueueState.h>
#include <android/gui/BnBLASTBufferQueue.h>

#include <utils/Condition.h>
#include <utils/Mutex.h>
#include <utils/RefBase.h>

#include <system/window.h>

#include <com_android_graphics_libgui_flags.h>

namespace android {

// Sizes determined empirically to avoid allocations during common activity.
constexpr size_t kSubmittedBuffersMapSizeHint = 8;
constexpr size_t kDequeueTimestampsMapSizeHint = 32;

class BLASTBufferQueue;
class BufferItemConsumer;
class BufferReleaseReader;

namespace gui {
class ITransactionHangCallback;
class ITransactionReadyCallback;
}

class BLASTBufferItemConsumer : public BufferItemConsumer {
public:
    void onDisconnect() override EXCLUDES(mMutex);
    void addAndGetFrameTimestamps(const NewFrameEventsEntry* newTimestamps,
                                  FrameEventHistoryDelta* outDelta) override EXCLUDES(mMutex);
    void updateFrameTimestamps(uint64_t frameNumber, uint64_t previousFrameNumber,
                               nsecs_t refreshStartTime, const sp<Fence>& gpuCompositionDoneFence,
                               const sp<Fence>& presentFence, const sp<Fence>& prevReleaseFence,
                               CompositorTiming compositorTiming, nsecs_t latchTime,
                               nsecs_t dequeueReadyTime) EXCLUDES(mMutex);
    void getConnectionEvents(uint64_t frameNumber, bool* needsDisconnect) EXCLUDES(mMutex);

    void resizeFrameEventHistory(size_t newSize);

protected:
    void onSidebandStreamChanged() override EXCLUDES(mMutex);
    void onSetFrameRate(float frameRate, int8_t compatibility,
                        int8_t changeFrameRateStrategy) override;
    sp<gui::IBLASTBufferQueue> getBLASTBufferQueue() const override;

private:
    BLASTBufferItemConsumer(const sp<IGraphicBufferProducer>& producer,
                            const sp<IGraphicBufferConsumer>& consumer, uint64_t consumerUsage,
                            int bufferCount, bool controlledByApp, const wp<BLASTBufferQueue>& bbq)
          : BufferItemConsumer(producer, consumer, consumerUsage, bufferCount, controlledByApp),
            mBLASTBufferQueue(bbq),
            mCurrentlyConnected(false),
            mPreviouslyConnected(false) {}

    friend class sp<BLASTBufferItemConsumer>;

    void onDisconnectLocked() REQUIRES(mMutex);

    const wp<BLASTBufferQueue> mBLASTBufferQueue;

    uint64_t mCurrentFrameNumber GUARDED_BY(mMutex) = 0;

    Mutex mMutex;
    ConsumerFrameEventHistory mFrameEventHistory GUARDED_BY(mMutex);
    std::queue<uint64_t> mDisconnectEvents GUARDED_BY(mMutex);
    bool mCurrentlyConnected GUARDED_BY(mMutex);
    bool mPreviouslyConnected GUARDED_BY(mMutex);
};

class BLASTBufferQueue : public gui::BnBLASTBufferQueue,
                         public ConsumerBase::FrameAvailableListener {
public:
    sp<IGraphicBufferProducer> getIGraphicBufferProducer() const {
        return mProducer;
    }
    sp<Surface> getSurface(bool includeSurfaceControlHandle,
                           std::optional<IGraphicBufferProducer::SurfaceConfig>&& surfaceConfig =
                                   std::nullopt) EXCLUDES(mMutex);
    bool isSameSurfaceControl(const sp<SurfaceControl>& surfaceControl) const;

    void onFrameReplaced(const BufferItem& item) override;
    void onFrameAvailable(const BufferItem& item) override;
    void onDisconnect() override;
    void onFrameDequeued(const uint64_t) override;
    void onFrameCancelled(const uint64_t) override;

    TransactionCompletedCallbackTakesContext makeTransactionCommittedCallbackThunk();
    void transactionCommittedCallback(nsecs_t latchTime, const sp<Fence>& presentFence,
                                      const std::vector<SurfaceControlStats>& stats);

    TransactionCompletedCallbackTakesContext makeTransactionCallbackThunk();
    virtual void transactionCallback(nsecs_t latchTime, const sp<Fence>& presentFence,
                                     const std::vector<SurfaceControlStats>& stats);

    ReleaseBufferCallback makeReleaseBufferCallbackThunk();
    void releaseBufferCallback(const ReleaseCallbackId& id, const sp<Fence>& releaseFence,
                               std::optional<uint32_t> currentMaxAcquiredBufferCount)
            EXCLUDES(mMutex);
    void releaseBufferCallbackLocked(const ReleaseCallbackId& id, const sp<Fence>& releaseFence,
                                     std::optional<uint32_t> currentMaxAcquiredBufferCount,
                                     bool fakeRelease) REQUIRES(mMutex);

    bool syncNextTransaction(std::function<void(SurfaceComposerClient::Transaction*)> callback,
                             bool acquireSingleBuffer = true);
    bool syncNextTransaction(sp<gui::ITransactionReadyCallback> callback,
                             bool acquireSingleBuffer = true);
    binder::Status stopContinuousSyncTransaction() override;
    void clearSyncTransaction();

    void mergeWithNextTransaction(SurfaceComposerClient::Transaction* t, uint64_t frameNumber);
    void applyPendingTransactions(uint64_t frameNumber);
    SurfaceComposerClient::Transaction* gatherPendingTransactions(uint64_t frameNumber);

    binder::Status update(const view::SurfaceControl& surfaceControl, int32_t width, int32_t height,
                          int32_t format) override;

    status_t setFrameRate(float frameRate, int8_t compatibility, bool shouldBeSeamless);
    status_t setFrameTimelineInfo(uint64_t frameNumber, const FrameTimelineInfo& info);

    void setSidebandStream(const sp<NativeHandle>& stream);

    uint32_t getLastTransformHint() const;
    uint64_t getLastAcquiredFrameNum();

    /**
     * Set a callback to be invoked when we are hung. The string parameter
     * indicates the reason for the hang.
     */
    void setTransactionHangCallback(sp<gui::ITransactionHangCallback> callback);
    void setApplyToken(sp<IBinder>);

    void setCornerRadiiCallback(std::function<void(const gui::CornerRadii)>)
            EXCLUDES(mCornerRadiiCallbackMutex);
    std::function<void(const gui::CornerRadii)> getCornerRadiiCallback() const
            EXCLUDES(mCornerRadiiCallbackMutex);

    void setWaitForBufferReleaseCallback(std::function<void(const nsecs_t)> callback)
            EXCLUDES(mWaitForBufferReleaseMutex);
    std::function<void(const nsecs_t)> getWaitForBufferReleaseCallback() const
            EXCLUDES(mWaitForBufferReleaseMutex);

    // Methods from IBLASTBufferQueue
    binder::Status syncNextTransaction(bool acquireSingleBuffer,
                                       const sp<gui::ITransactionReadyCallback>& callback,
                                       bool* outSuccess) override;
    binder::Status mergeWithNextTransaction(SurfaceComposerClient::Transaction* t) override;
    binder::Status setRemote(const sp<gui::IBLASTBufferQueue>& remoteBBQ,
                             gui::BLASTBufferQueueState* outState) override;
    binder::Status clearRemote(const gui::BLASTBufferQueueState& state) override;
    binder::Status getSurfaceForPixelCopy(android::view::Surface* outSurface) override;

    // Sets this BBQ as the remote BBQ for the given host BBQ. This method is responsible for
    // ensuring that the state handoff is performed correctly.
    status_t setAsRemoteFor(const sp<gui::IBLASTBufferQueue>& host);

    // Performs the given function on the JVM-attached thread (if one exists). Once the function is
    // complete, the function must release the semaphore.
    typedef std::function<void(std::function<void()>, std::binary_semaphore&)>
            PerformOnJVMAttachedThread;

    void setPerformOnJVMAttachedThread(PerformOnJVMAttachedThread performOnJVMAttachedThread) {
        mPerformOnJVMAttachedThread = std::move(performOnJVMAttachedThread);
    }

    void performOnJVMAttachedThread(std::function<void()> func) {
        if (mPerformOnJVMAttachedThread) {
            std::binary_semaphore semaphore(0);
            mPerformOnJVMAttachedThread(std::move(func), semaphore);
            semaphore.acquire();
        } else {
            ALOGE("performOnJVMAttachedThread is not set");
            func();
        }
    }

    virtual ~BLASTBufferQueue();

    void onFirstRef() override final;

private:
    // Not public to ensure construction via sp<>::make().
    BLASTBufferQueue(const std::string& name, bool updateDestinationFrame = true);

    friend class sp<BLASTBufferQueue>;
    friend class BLASTBufferQueueHelper;
    friend class BBQBufferQueueProducer;
    friend class TestBLASTBufferQueue;
    friend class BBQBufferQueueCore;
    friend class BLASTBufferQueueTestHelper;

    // can't be copied
    BLASTBufferQueue& operator = (const BLASTBufferQueue& rhs);
    BLASTBufferQueue(const BLASTBufferQueue& rhs);
    void createBufferQueue(sp<IGraphicBufferProducer>* outProducer,
                           sp<IGraphicBufferConsumer>* outConsumer);

    void initialize();
    void resizeFrameEventHistory(size_t newSize);

    status_t acquireNextBufferLocked(SurfaceComposerClient::Transaction* const transaction)
            REQUIRES(mMutex);
    Rect computeCrop(const BufferItem& item) REQUIRES(mMutex);
    // Return true if we need to reject the buffer based on the scaling mode and the buffer size.
    bool rejectBuffer(const BufferItem& item) REQUIRES(mMutex);
    static PixelFormat convertBufferFormat(PixelFormat& format);
    void mergePendingTransactions(SurfaceComposerClient::Transaction* t, uint64_t frameNumber)
            REQUIRES(mMutex);

    void flushShadowQueue() REQUIRES(mMutex);
    status_t acquireAndReleaseBuffer() REQUIRES(mMutex);
    void releaseBuffer(const ReleaseCallbackId& callbackId, const sp<Fence>& releaseFence)
            REQUIRES(mMutex);

    // Helpers for AIDL methods
    binder::Status updateLocked(const view::SurfaceControl& surfaceControl, int32_t width,
                                int32_t height, int32_t format) REQUIRES(mMutex);
    sp<Surface> getSurfaceLocked(
            bool includeSurfaceControlHandle,
            std::optional<IGraphicBufferProducer::SurfaceConfig>&& surfaceConfig = std::nullopt)
            REQUIRES(mMutex);
    bool syncNextTransactionLocked(sp<gui::ITransactionReadyCallback> callback,
                                   bool acquireSingleBuffer) REQUIRES(mMutex);
    void mergeWithNextTransactionLocked(SurfaceComposerClient::Transaction* t, uint64_t frameNumber)
            REQUIRES(mMutex);
    uint64_t getLastAcquiredFrameNumLocked() REQUIRES(mMutex);

    // Helpers to safely call AIDL callbacks from a JVM-attached thread (if relevant)
    void callTransactionHangCallback(gui::ITransactionHangCallback& callback,
                                     const std::string& reason);
    void callTransactionReadyCallback(gui::ITransactionReadyCallback& callback,
                                      const SurfaceComposerClient::Transaction& t);

    // Helper method to manage the lock ordering between mMutex and the remote BBQ's mutex. It
    // ensures that we have mMutex held while calling the local function if there is no remote
    // set, but that we drop mMutex while forwarding the call to the remote BBQ.
    template <typename RemoteFunc, typename LocalFunc>
    binder::Status forwardOrExecute(RemoteFunc&& remoteFunc, LocalFunc&& localFunc)
            EXCLUDES(mMutex) {
        sp<gui::IBLASTBufferQueue> remote;
        {
            std::lock_guard _lock{mMutex};
            if (mRemoteBBQ != nullptr) {
                remote = mRemoteBBQ;
            } else {
                return localFunc();
            }
        }
        return remoteFunc(remote);
    }

    gui::BLASTBufferQueueState mState GUARDED_BY(mMutex);

    // Duplicated outside of mState for debugging without holding the lock
    std::string mName;

    // Represents the queued buffer count from buffer queue,
    // pre-BLAST. This is mNumFrameAvailable (buffers that queued to blast) +
    // mNumAcquired (buffers that queued to SF)  mPendingRelease.size() (buffers that are held by
    // blast). This counter is read by android studio profiler.
    std::string mQueuedBufferTrace;

    mutable std::mutex mMutex;
    mutable std::mutex mCornerRadiiCallbackMutex;
    mutable std::mutex mWaitForBufferReleaseMutex;
    std::condition_variable mCallbackCV;

    // BufferQueue internally allows 1 more than
    // the max to be acquired
    int32_t mMaxAcquiredBuffers GUARDED_BY(mMutex) = 1;
    int32_t mNumFrameAvailable GUARDED_BY(mMutex) = 0;
    int32_t mNumAcquired GUARDED_BY(mMutex) = 0;

    // A value used to identify if a producer has been changed for the same SurfaceControl.
    // This is needed to know when the frame number has been reset to make sure we don't
    // latch stale buffers and that we don't wait on barriers from an old producer.
    uint32_t mProducerId = 0;

    // Keep a reference to the submitted buffers so we can release when surfaceflinger drops the
    // buffer or the buffer has been presented and a new buffer is ready to be presented.
    ftl::SmallMap<ReleaseCallbackId, BufferItem, kSubmittedBuffersMapSizeHint> mSubmitted
            GUARDED_BY(mMutex);

    // Keep a queue of the released buffers instead of immediately releasing
    // the buffers back to the buffer queue. This would be controlled by SF
    // setting the max acquired buffer count.
    struct ReleasedBuffer {
        ReleaseCallbackId callbackId;
        sp<Fence> releaseFence;
        bool operator==(const ReleasedBuffer& rhs) const {
            // Only compare Id so if we somehow got two callbacks
            // with different fences we don't decrement mNumAcquired
            // too far.
            return rhs.callbackId == callbackId;
        }
    };
    std::deque<ReleasedBuffer> mPendingRelease GUARDED_BY(mMutex);

    // Keep a copy of the current picture profile handle, so it can be moved to a new
    // SurfaceControl when BBQ migrates via ::update.
    std::optional<PictureProfileHandle> mPictureProfileHandle;

    struct BufferInfo {
        bool hasBuffer = false;
        uint32_t width;
        uint32_t height;
        uint32_t transform;
        // This is used to check if we should update the blast layer size immediately or wait until
        // we get the next buffer. This will support scenarios where the layer can change sizes
        // and the buffer will scale to fit the new size.
        uint32_t scalingMode = com::android::graphics::libgui::flags::default_scaling_mode_freeze()
                ? NATIVE_WINDOW_SCALING_MODE_FREEZE
                : NATIVE_WINDOW_SCALING_MODE_SCALE_TO_WINDOW;
        Rect crop;
        void update(bool hasBuffer, uint32_t width, uint32_t height, uint32_t transform,
                    uint32_t scalingMode, const Rect& crop) {
            this->hasBuffer = hasBuffer;
            this->width = width;
            this->height = height;
            this->transform = transform;
            this->scalingMode = scalingMode;
            if (!crop.isEmpty()) {
                this->crop = crop;
            } else {
                this->crop = Rect(width, height);
            }
        }
    };

    // Last acquired buffer's info. This is used to calculate the correct scale when size change is
    // requested. We need to use the old buffer's info to determine what scale we need to apply to
    // ensure the correct size.
    BufferInfo mLastBufferInfo GUARDED_BY(mMutex);
    void setMatrix(SurfaceComposerClient::Transaction* t, const BufferInfo& bufferInfo)
            REQUIRES(mMutex);

    gui::CornerRadii mLastCornerRadii GUARDED_BY(mMutex);

    sp<IGraphicBufferConsumer> mConsumer;
    sp<IGraphicBufferProducer> mProducer;
    sp<BLASTBufferItemConsumer> mBufferItemConsumer;

    std::vector<std::tuple<uint64_t /* framenumber */, SurfaceComposerClient::Transaction>>
            mPendingTransactions GUARDED_BY(mMutex);

    std::queue<std::pair<uint64_t, FrameTimelineInfo>> mPendingFrameTimelines GUARDED_BY(mMutex);

    // Tracks the last acquired buffer id
    uint64_t mLastAcquiredBufferId GUARDED_BY(mMutex) = 0;
    // Tracks the last acquired frame number
    uint64_t mLastAcquiredFrameNumber GUARDED_BY(mMutex) = 0;

    // Guards access to mDequeueTimestamps since we cannot hold to mMutex in onFrameDequeued or
    // we will deadlock.
    std::mutex mTimestampMutex;
    // Tracks buffer dequeue times by the client. This info is sent to SurfaceFlinger which uses
    // it for debugging purposes.
    ftl::SmallMap<uint64_t /* bufferId */, nsecs_t, kDequeueTimestampsMapSizeHint>
            mDequeueTimestamps GUARDED_BY(mTimestampMutex);

    // Keep track of SurfaceControls that have submitted a transaction and BBQ is waiting on a
    // callback for them.
    std::queue<sp<SurfaceControl>> mSurfaceControlsWithPendingCallback GUARDED_BY(mMutex);

    uint32_t mCurrentMaxAcquiredBufferCount GUARDED_BY(mMutex);

    // We send all transactions on our apply token over one-way binder calls to avoid blocking
    // client threads. All of our transactions remain in order, since they are one-way binder calls
    // from a single process, to a single interface. However once we give up a Transaction for sync
    // we can start to have ordering issues. When we return from sync to normal frame production,
    // we wait on the commit callback of sync frames ensuring ordering, however we don't want to
    // wait on the commit callback for every normal frame (since even emitting them has a
    // performance cost) this means we need a method to ensure frames are in order when switching
    // from one-way application on our apply token, to application on some other apply token. We
    // make use of setBufferHasBarrier to declare this ordering.
    uint64_t mLastAppliedFrameNumber GUARDED_BY(mMutex) = 0;

    std::unordered_set<uint64_t> mSyncedFrameNumbers GUARDED_BY(mMutex);

    std::function<void(const gui::CornerRadii)> mCornerRadiiCallback
            GUARDED_BY(mCornerRadiiCallbackMutex);

    std::function<void(const nsecs_t)> mWaitForBufferReleaseCallback
            GUARDED_BY(mWaitForBufferReleaseMutex);

    // BufferReleaseChannel is used to communicate buffer releases from SurfaceFlinger to the
    // client.
    std::shared_ptr<gui::BufferReleaseChannel::ProducerEndpoint> mBufferReleaseProducer;

    void updateBufferReleaseProducer() REQUIRES(mMutex);
    void drainBufferReleaseConsumer() EXCLUDES(mMutex);
    void drainBufferReleaseConsumerLocked() REQUIRES(mMutex);

    std::shared_ptr<BufferReleaseReader> mBufferReleaseReader;

    sp<gui::IBLASTBufferQueue> mRemoteBBQ GUARDED_BY(mMutex);
    sp<gui::IBLASTBufferQueue> mHostBBQ GUARDED_BY(mMutex);

    PerformOnJVMAttachedThread mPerformOnJVMAttachedThread = [](std::function<void()> func,
                                                                std::binary_semaphore& semaphore) {
        func();
        semaphore.release();
    };
};

} // namespace android

#endif  // ANDROID_GUI_SURFACE_H
