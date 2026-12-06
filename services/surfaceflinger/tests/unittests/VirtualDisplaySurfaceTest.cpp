/*
 * Copyright 2025 The Android Open Source Project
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

#undef LOG_TAG
#define LOG_TAG "LibSurfaceFlingerUnittests"

#include <DisplayHardware/HWComposer.h>
#include <compositionengine/DisplaySurface.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <gui/BufferItem.h>
#include <gui/BufferItemConsumer.h>
#include <gui/Surface.h>
#include <hardware/gralloc.h>
#include <log/log_main.h>
#include <nativebase/nativebase.h>
#include <system/window.h>
#include <ui/DisplayId.h>
#include <ui/GraphicBuffer.h>
#include <utils/Errors.h>

#include <sys/types.h>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <variant>

#include "mock/DisplayHardware/MockHWComposer.h"

#include <com_android_graphics_surfaceflinger_flags.h>
#include <common/test/FlagUtils.h>
#include "DisplayHardware/VirtualDisplay/VirtualDisplaySurface.h"

using namespace std::literals::chrono_literals;
using namespace testing;

namespace android {

constexpr uid_t kUid = 123;
constexpr size_t kNumFramesForTest = 100;

class HoldingFrameAvailableListener : public BufferItemConsumer::FrameAvailableListener {
public:
    HoldingFrameAvailableListener(const sp<BufferItemConsumer>& consumer) : mConsumer(consumer) {}

    virtual void onFrameAvailable(const BufferItem&) override {
        std::scoped_lock _l(mMutex);

        BufferItem& item = mItems.emplace_back();
        mConsumer->acquireBuffer(&item, 0);
        mConsumer->releaseBuffer(item.mGraphicBuffer, item.mFence);
        mCondVar.notify_all();
    }

    std::vector<BufferItem> stealFrames() {
        auto lock = std::unique_lock(mMutex);

        if (mItems.empty()) {
            LOG_ALWAYS_FATAL_IF(std::cv_status::timeout == mCondVar.wait_for(lock, 10s),
                                "It took too long to get a frame. This likely means a frame was "
                                "never queued.");
        }

        std::vector<BufferItem> out;
        mItems.swap(out);
        return out;
    }

private:
    std::mutex mMutex;
    std::condition_variable mCondVar;
    sp<BufferItemConsumer> mConsumer;
    std::vector<BufferItem> mItems;
};

class VirtualDisplaySurfaceTest : public Test {
public:
    void SetUp() override {
        std::tie(mSinkConsumer, mSinkSurface) =
                BufferItemConsumer::create(GraphicBuffer::USAGE_SW_READ_OFTEN);
        mSinkConsumer->setName(String8("TestBQ-SINK"));
    }

    void SetUpForGpu() {
        ASSERT_TRUE(std::holds_alternative<GpuVirtualDisplayId>(mDisplayId))
                << "mDisplayId should be member-initialized to GPU";
        mVirtualDisplay = sp<VirtualDisplaySurface>::make(mHwc, mDisplayId, "GpuTestVirtualDisplay",
                                                          kUid, mSinkSurface);

        mRenderSurface = mVirtualDisplay->getCompositionSurface();
        mRenderSurfaceListener = sp<StubSurfaceListener>::make();
        ASSERT_EQ(NO_ERROR, mRenderSurface->connect(NATIVE_WINDOW_API_CPU, mRenderSurfaceListener));
    }

    void SetUpForHwc() {
        mDisplayId = HalVirtualDisplayId(55555);
        mVirtualDisplay = sp<VirtualDisplaySurface>::make(mHwc, mDisplayId, "HwcTestVirtualDisplay",
                                                          kUid, mSinkSurface);
        mRenderSurface = mVirtualDisplay->getCompositionSurface();
        mRenderSurfaceListener = sp<StubSurfaceListener>::make();
        ASSERT_EQ(NO_ERROR, mRenderSurface->connect(NATIVE_WINDOW_API_CPU, mRenderSurfaceListener));
    }

    void DoFakeGpuRender(uint64_t* outBufferId = nullptr) {
        // This should mimic, roughly, what's done in RenderSurface::dequeueBuffer and
        // RenderSurface::queueBuffer.
        ANativeWindowBuffer* buffer;
        int fence;
        ASSERT_EQ(NO_ERROR, dequeueBuffer(&buffer, &fence));
        if (outBufferId != nullptr) {
            *outBufferId = GraphicBuffer::from(buffer)->getId();
        }
        ASSERT_EQ(NO_ERROR, queueBuffer(buffer, fence));
    }

    status_t dequeueBuffer(ANativeWindowBuffer** buffer, int* fence) {
        ANativeWindow* anw = mRenderSurface.get();
        return anw->dequeueBuffer(anw, buffer, fence);
    }

    status_t queueBuffer(ANativeWindowBuffer* buffer, int fence) {
        ANativeWindow* anw = mRenderSurface.get();
        return anw->queueBuffer(anw, buffer, fence);
    }

protected:
    testing::StrictMock<mock::HWComposer> mHwc;

    sp<BufferItemConsumer> mSinkConsumer;
    sp<Surface> mSinkSurface;

    VirtualDisplayIdVariant mDisplayId = GpuVirtualDisplayId(11111);
    sp<VirtualDisplaySurface> mVirtualDisplay;
    sp<Surface> mRenderSurface;
    sp<SurfaceListener> mRenderSurfaceListener;
};

TEST_F(VirtualDisplaySurfaceTest, Gpu_Composition) {
    SetUpForGpu();

    sp<HoldingFrameAvailableListener> sinkListener =
            sp<HoldingFrameAvailableListener>::make(mSinkConsumer);
    mSinkConsumer->setFrameAvailableListener(sinkListener);

    for (size_t i = 0; i < kNumFramesForTest; ++i) {
        EXPECT_EQ(OK, mVirtualDisplay->beginFrame(/*mustRecompose*/ true));
        EXPECT_EQ(OK, mVirtualDisplay->prepareFrame(VirtualDisplaySurface::CompositionType::Gpu));

        DoFakeGpuRender();

        EXPECT_EQ(OK, mVirtualDisplay->advanceFrame(1.0f));
        mVirtualDisplay->onFrameCommitted();

        std::vector<BufferItem> frames = sinkListener->stealFrames();
        EXPECT_EQ(1u, frames.size());
    }
}

TEST_F(VirtualDisplaySurfaceTest, Hwc_Composition) {
    SetUpForHwc();

    HalVirtualDisplayId virtualDisplayId = std::get<HalVirtualDisplayId>(mDisplayId);
    HalDisplayId halDisplayId = virtualDisplayId;

    EXPECT_CALL(mHwc, getPresentFence(halDisplayId))
            .Times(kNumFramesForTest)
            .WillRepeatedly(Return(Fence::NO_FENCE));
    EXPECT_CALL(mHwc, setOutputBuffer(virtualDisplayId, _, _))
            .Times(kNumFramesForTest)
            .WillRepeatedly(Return(OK));

    for (size_t i = 0; i < kNumFramesForTest; ++i) {
        sp<HoldingFrameAvailableListener> sinkListener =
                sp<HoldingFrameAvailableListener>::make(mSinkConsumer);
        mSinkConsumer->setFrameAvailableListener(sinkListener);

        EXPECT_EQ(OK, mVirtualDisplay->beginFrame(/*mustRecompose*/ true));
        EXPECT_EQ(OK, mVirtualDisplay->prepareFrame(VirtualDisplaySurface::CompositionType::Hwc));

        EXPECT_EQ(OK, mVirtualDisplay->advanceFrame(1.0f));
        mVirtualDisplay->onFrameCommitted();

        std::vector<BufferItem> frames = sinkListener->stealFrames();
        EXPECT_EQ(1u, frames.size());
    }
}

TEST_F(VirtualDisplaySurfaceTest, Mixed_Composition) {
    SetUpForHwc();

    HalVirtualDisplayId virtualDisplayId = std::get<HalVirtualDisplayId>(mDisplayId);
    HalDisplayId halDisplayId = virtualDisplayId;

    EXPECT_CALL(mHwc, getPresentFence(halDisplayId))
            .Times(kNumFramesForTest)
            .WillRepeatedly(Return(Fence::NO_FENCE));
    EXPECT_CALL(mHwc, setOutputBuffer(virtualDisplayId, _, _))
            .Times(kNumFramesForTest)
            .WillRepeatedly(Return(OK));
    EXPECT_CALL(mHwc, setClientTarget(halDisplayId, _, _, _, _, _))
            .Times(kNumFramesForTest)
            .WillRepeatedly(Return(OK));

    sp<HoldingFrameAvailableListener> sinkListener =
            sp<HoldingFrameAvailableListener>::make(mSinkConsumer);
    mSinkConsumer->setFrameAvailableListener(sinkListener);

    for (size_t i = 0; i < kNumFramesForTest; ++i) {
        EXPECT_EQ(OK, mVirtualDisplay->beginFrame(/*mustRecompose*/ true));
        EXPECT_EQ(OK, mVirtualDisplay->prepareFrame(VirtualDisplaySurface::CompositionType::Mixed));

        DoFakeGpuRender();

        EXPECT_EQ(OK, mVirtualDisplay->advanceFrame(1.0f));
        mVirtualDisplay->onFrameCommitted();

        std::vector<BufferItem> frames = sinkListener->stealFrames();
        EXPECT_EQ(1u, frames.size());
    }
}

TEST_F(VirtualDisplaySurfaceTest, Hwc_BufferDetails) {
    SetUpForHwc();

    HalVirtualDisplayId virtualDisplayId = std::get<HalVirtualDisplayId>(mDisplayId);
    HalDisplayId halDisplayId = virtualDisplayId;

    EXPECT_CALL(mHwc, getPresentFence(halDisplayId)).WillOnce(Return(Fence::NO_FENCE));
    EXPECT_CALL(mHwc, setOutputBuffer(virtualDisplayId, _, _)).WillOnce(Return(OK));

    sp<HoldingFrameAvailableListener> sinkListener =
            sp<HoldingFrameAvailableListener>::make(mSinkConsumer);
    mSinkConsumer->setFrameAvailableListener(sinkListener);

    EXPECT_EQ(OK, mVirtualDisplay->beginFrame(/*mustRecompose*/ true));
    EXPECT_EQ(OK, mVirtualDisplay->prepareFrame(VirtualDisplaySurface::CompositionType::Hwc));

    DoFakeGpuRender();

    EXPECT_EQ(OK, mVirtualDisplay->advanceFrame(1.0f));
    mVirtualDisplay->onFrameCommitted();

    std::vector<BufferItem> frames = sinkListener->stealFrames();
    EXPECT_EQ(1u, frames.size());

    sp<GraphicBuffer>& buffer = frames[0].mGraphicBuffer;

    EXPECT_TRUE(buffer->usage & (GRALLOC_USAGE_HW_COMPOSER));
}

TEST_F(VirtualDisplaySurfaceTest, Gpu_BufferReuse) {
    SetUpForGpu();

    sp<HoldingFrameAvailableListener> sinkListener =
            sp<HoldingFrameAvailableListener>::make(mSinkConsumer);
    mSinkConsumer->setFrameAvailableListener(sinkListener);

    std::set<uint64_t> sinkBufferIds;
    std::set<uint64_t> renderBufferIds;

    for (size_t i = 0; i < kNumFramesForTest; ++i) {
        EXPECT_EQ(OK, mVirtualDisplay->beginFrame(/*mustRecompose*/ true));
        EXPECT_EQ(OK, mVirtualDisplay->prepareFrame(VirtualDisplaySurface::CompositionType::Gpu));

        uint64_t renderBufferId;
        DoFakeGpuRender(&renderBufferId);
        renderBufferIds.insert(renderBufferId);

        EXPECT_EQ(OK, mVirtualDisplay->advanceFrame(1.0f));
        mVirtualDisplay->onFrameCommitted();

        std::vector<BufferItem> frames = sinkListener->stealFrames();
        ASSERT_EQ(1u, frames.size());
        sinkBufferIds.insert(frames[0].mGraphicBuffer->getId());
    }

    // We can't strictly guarantee a number here since we are dependent on the scheduling of the
    // helper thread to guarantee a buffer will be available.
    EXPECT_LE(sinkBufferIds.size(), 5u);
    EXPECT_LE(renderBufferIds.size(), 5u);

    EXPECT_EQ(sinkBufferIds, renderBufferIds);
}

TEST_F(VirtualDisplaySurfaceTest, Hwc_BufferReuse) {
    SetUpForHwc();

    sp<HoldingFrameAvailableListener> sinkListener =
            sp<HoldingFrameAvailableListener>::make(mSinkConsumer);
    mSinkConsumer->setFrameAvailableListener(sinkListener);

    HalVirtualDisplayId virtualDisplayId = std::get<HalVirtualDisplayId>(mDisplayId);
    HalDisplayId halDisplayId = virtualDisplayId;
    EXPECT_CALL(mHwc, getPresentFence(halDisplayId))
            .Times(kNumFramesForTest)
            .WillRepeatedly(Return(Fence::NO_FENCE));

    std::set<uint64_t> setOutputBuffers;
    EXPECT_CALL(mHwc, setOutputBuffer(virtualDisplayId, _, _))
            .Times(kNumFramesForTest)
            .WillRepeatedly([&setOutputBuffers](auto, auto, auto buffer) {
                setOutputBuffers.insert(buffer->getId());
                return OK;
            });

    std::set<uint64_t> sinkBufferIds;

    for (size_t i = 0; i < kNumFramesForTest; ++i) {
        EXPECT_EQ(OK, mVirtualDisplay->beginFrame(/*mustRecompose*/ true));
        EXPECT_EQ(OK, mVirtualDisplay->prepareFrame(VirtualDisplaySurface::CompositionType::Hwc));

        EXPECT_EQ(OK, mVirtualDisplay->advanceFrame(1.0f));
        mVirtualDisplay->onFrameCommitted();

        std::vector<BufferItem> frames = sinkListener->stealFrames();
        ASSERT_EQ(1u, frames.size());
        sinkBufferIds.insert(frames[0].mGraphicBuffer->getId());
    }

    // We can't strictly guarantee a number here since we are dependent on the scheduling of the
    // helper thread to guarantee a buffer will be available.
    EXPECT_LE(sinkBufferIds.size(), 5u);
    EXPECT_LE(setOutputBuffers.size(), 5u);

    EXPECT_EQ(sinkBufferIds, setOutputBuffers);
}

TEST_F(VirtualDisplaySurfaceTest, Mixed_BufferReuse) {
    SetUpForHwc();

    sp<HoldingFrameAvailableListener> sinkListener =
            sp<HoldingFrameAvailableListener>::make(mSinkConsumer);
    mSinkConsumer->setFrameAvailableListener(sinkListener);

    HalVirtualDisplayId virtualDisplayId = std::get<HalVirtualDisplayId>(mDisplayId);
    HalDisplayId halDisplayId = virtualDisplayId;
    EXPECT_CALL(mHwc, getPresentFence(halDisplayId))
            .Times(kNumFramesForTest)
            .WillRepeatedly(Return(Fence::NO_FENCE));
    EXPECT_CALL(mHwc, setClientTarget(halDisplayId, _, _, _, _, _))
            .Times(kNumFramesForTest)
            .WillRepeatedly(Return(OK));

    std::set<uint64_t> setOutputBuffers;
    EXPECT_CALL(mHwc, setOutputBuffer(virtualDisplayId, _, _))
            .Times(kNumFramesForTest)
            .WillRepeatedly([&setOutputBuffers](auto, auto, auto buffer) {
                setOutputBuffers.insert(buffer->getId());
                return OK;
            });

    std::set<uint64_t> sinkBufferIds;
    std::set<uint64_t> renderBufferIds;

    for (size_t i = 0; i < kNumFramesForTest; ++i) {
        EXPECT_EQ(OK, mVirtualDisplay->beginFrame(/*mustRecompose*/ true));
        EXPECT_EQ(OK, mVirtualDisplay->prepareFrame(VirtualDisplaySurface::CompositionType::Mixed));

        uint64_t renderBufferId;
        DoFakeGpuRender(&renderBufferId);
        renderBufferIds.insert(renderBufferId);

        EXPECT_EQ(OK, mVirtualDisplay->advanceFrame(1.0f));
        mVirtualDisplay->onFrameCommitted();

        std::vector<BufferItem> frames = sinkListener->stealFrames();
        ASSERT_EQ(1u, frames.size());
        sinkBufferIds.insert(frames[0].mGraphicBuffer->getId());
    }

    // We can't strictly guarantee a number here since we are dependent on the scheduling of the
    // helper thread to guarantee a buffer will be available.
    EXPECT_LE(sinkBufferIds.size(), 5u);
    EXPECT_LE(setOutputBuffers.size(), 5u);

    // The render buffer has nothing to do with the helper thread, so there should only be one.
    EXPECT_EQ(1u, renderBufferIds.size());

    EXPECT_EQ(sinkBufferIds, setOutputBuffers);
}

TEST_F(VirtualDisplaySurfaceTest, Mixed_UsageChangeReusesHwcSlot) {
    SetUpForHwc();

    HalVirtualDisplayId virtualDisplayId = std::get<HalVirtualDisplayId>(mDisplayId);
    HalDisplayId halDisplayId = virtualDisplayId;

    uint32_t slot1, slot2;
    sp<GraphicBuffer> hwcBuffer1, hwcBuffer2;

    EXPECT_CALL(mHwc, getPresentFence(halDisplayId)).WillRepeatedly(Return(Fence::NO_FENCE));
    EXPECT_CALL(mHwc, setOutputBuffer(virtualDisplayId, _, _)).WillRepeatedly(Return(OK));

    // Allow two dequeued buffers.
    native_window_set_buffer_count(mRenderSurface.get(), 2);

    ANativeWindowBuffer *buffer1, *buffer2;
    int fence1, fence2;

    // Frame 1: use buffer1
    EXPECT_CALL(mHwc, setClientTarget(halDisplayId, _, _, _, _, _))
            .WillOnce(DoAll(SaveArg<1>(&slot1), SaveArg<3>(&hwcBuffer1), Return(OK)));

    EXPECT_EQ(OK, mVirtualDisplay->beginFrame(true));
    EXPECT_EQ(OK, mVirtualDisplay->prepareFrame(VirtualDisplaySurface::CompositionType::Mixed));
    ASSERT_EQ(OK, dequeueBuffer(&buffer1, &fence1));
    uint64_t bufferId1 = GraphicBuffer::from(buffer1)->getId();
    ASSERT_EQ(OK, queueBuffer(buffer1, fence1));
    EXPECT_EQ(OK, mVirtualDisplay->advanceFrame(1.0));
    mVirtualDisplay->onFrameCommitted();

    // Change usage to trigger reallocation in the next frame
    uint64_t newUsage =
            GRALLOC_USAGE_HW_RENDER | GRALLOC_USAGE_HW_COMPOSER | GRALLOC_USAGE_HW_TEXTURE;
    native_window_set_usage(mRenderSurface.get(), newUsage);

    // Next frame - should trigger reallocation and reuse buffer1's HWC slot.
    EXPECT_CALL(mHwc, setClientTarget(halDisplayId, _, _, _, _, _))
            .WillOnce(DoAll(SaveArg<1>(&slot2), SaveArg<3>(&hwcBuffer2), Return(OK)));

    EXPECT_EQ(OK, mVirtualDisplay->beginFrame(true));
    EXPECT_EQ(OK, mVirtualDisplay->prepareFrame(VirtualDisplaySurface::CompositionType::Mixed));

    ASSERT_EQ(OK, dequeueBuffer(&buffer2, &fence2));
    uint64_t bufferId2 = GraphicBuffer::from(buffer2)->getId();
    ASSERT_NE(bufferId1, bufferId2);

    ASSERT_EQ(OK, queueBuffer(buffer2, fence2));
    EXPECT_EQ(OK, mVirtualDisplay->advanceFrame(1.0));

    // The HWC slot for buffer2 should be the same as slot1 (recently freed).
    EXPECT_EQ(slot1, slot2);

    // And it should be set to a buffer (non-null hwcBuffer)
    EXPECT_NE(nullptr, hwcBuffer2);
    EXPECT_EQ(bufferId2, hwcBuffer2->getId());

    mVirtualDisplay->onFrameCommitted();
}

TEST_F(VirtualDisplaySurfaceTest, Gpu_Composition_ClientTargetAcquireFence) {
    SET_FLAG_FOR_TEST(com::android::graphics::surfaceflinger::flags::vd_aware_scheduler, true);

    SetUpForGpu();

    EXPECT_EQ(OK, mVirtualDisplay->beginFrame(/*mustRecompose*/ true));
    EXPECT_EQ(OK, mVirtualDisplay->prepareFrame(VirtualDisplaySurface::CompositionType::Gpu));

    ANativeWindowBuffer* buffer;
    int fenceFd;
    ASSERT_EQ(NO_ERROR, dequeueBuffer(&buffer, &fenceFd));
    int validFenceFd = dup(0);
    ASSERT_EQ(NO_ERROR, queueBuffer(buffer, validFenceFd));

    const auto& acquireFence = mVirtualDisplay->getClientTargetAcquireFence();
    EXPECT_NE(Fence::NO_FENCE.get(), acquireFence.get());
    EXPECT_TRUE(acquireFence->isValid());

    EXPECT_EQ(OK, mVirtualDisplay->advanceFrame(1.0f));
    mVirtualDisplay->onFrameCommitted();

    EXPECT_EQ(Fence::NO_FENCE.get(), mVirtualDisplay->getClientTargetAcquireFence().get());
}

TEST_F(VirtualDisplaySurfaceTest, Gpu_Composition_ClientTargetAcquireFence_FlagDisabled) {
    SET_FLAG_FOR_TEST(com::android::graphics::surfaceflinger::flags::vd_aware_scheduler, false);

    SetUpForGpu();

    EXPECT_EQ(OK, mVirtualDisplay->beginFrame(/*mustRecompose*/ true));
    EXPECT_EQ(OK, mVirtualDisplay->prepareFrame(VirtualDisplaySurface::CompositionType::Gpu));

    ANativeWindowBuffer* buffer;
    int fenceFd;
    ASSERT_EQ(NO_ERROR, dequeueBuffer(&buffer, &fenceFd));
    int validFenceFd = dup(0);
    ASSERT_EQ(NO_ERROR, queueBuffer(buffer, validFenceFd));

    EXPECT_EQ(Fence::NO_FENCE.get(), mVirtualDisplay->getClientTargetAcquireFence().get());

    EXPECT_EQ(OK, mVirtualDisplay->advanceFrame(1.0f));
    mVirtualDisplay->onFrameCommitted();
}

} // namespace android
