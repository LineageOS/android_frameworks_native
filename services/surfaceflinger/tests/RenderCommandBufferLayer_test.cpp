/*
 * Copyright (C) 2026 The Android Open Source Project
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

// TODO(b/129481165): remove the #pragma below and fix conversion issues
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wconversion"

#include <com_android_graphics_libgui_flags.h>
#include <flag_macros.h>
#include <private/android_filesystem_config.h>

#include <gui/test/CallbackUtils.h>
#include "LayerTransactionTest.h"
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-parameter"
#include <android/ipcrenderbuffer/RenderBufferOps.h>
#pragma clang diagnostic pop

namespace android {

class RenderCommandBufferLayerTest : public LayerTransactionTest {
protected:
    void SetUp() override {
        LayerTransactionTest::SetUp();
    }

    // Helper to fill a BufferStateLayer
    void fillBufferStateLayerColor(const sp<SurfaceControl>& sc, Color color,
                                   uint32_t width, uint32_t height) {
        sp<GraphicBuffer> buffer = sp<GraphicBuffer>::make(width, height, PIXEL_FORMAT_RGBA_8888, 1,
                hardware::graphics::common::V1_1::BufferUsage::CPU_WRITE_OFTEN |
                hardware::graphics::common::V1_1::BufferUsage::GPU_TEXTURE, "test");
        ASSERT_NE(nullptr, buffer);
        ASSERT_NO_FATAL_FAILURE(
                TransactionUtils::fillGraphicBufferColor(buffer, Rect(width, height), color));
        Transaction().setBuffer(sc, buffer).apply();
    }

    sp<SurfaceControl> mBufferStateLayer;
    sp<SurfaceControl> mRenderCommandBufferLayer;
    const int mLayerWidth = 100;
    const int mLayerHeight = 100;
};

TEST_F_WITH_FLAGS(RenderCommandBufferLayerTest, DISABLED_InitialClearIsSkipped,
                  REQUIRES_FLAGS_ENABLED(ACONFIG_FLAG(com::android::graphics::libgui::flags,
                                                      out_of_process_rendering))) {
    // 1. Create layers
    ASSERT_NO_FATAL_FAILURE(mBufferStateLayer = createLayer("BufferStateLayer", mLayerWidth, mLayerHeight,
                                                              ISurfaceComposerClient::eFXSurfaceBufferState));
    ASSERT_NO_FATAL_FAILURE(mRenderCommandBufferLayer = createLayer("RenderCommandBufferLayer", 0, 0,
                                                                    ISurfaceComposerClient::eFXSurfaceBufferState));

    asTransaction([&](Transaction& t) {
        t.setLayer(mBufferStateLayer, INT32_MAX - 2);
        t.setPosition(mBufferStateLayer, 0, 0);
        t.show(mBufferStateLayer);

        t.setLayer(mRenderCommandBufferLayer, INT32_MAX - 1);
        t.setPosition(mRenderCommandBufferLayer, 0, 0);
        t.setCrop(mRenderCommandBufferLayer, Rect(mLayerWidth, mLayerHeight));
        t.show(mRenderCommandBufferLayer);
    });

    // 2. Fill Bottom with Blue
    fillBufferStateLayerColor(mBufferStateLayer, Color::BLUE, mLayerWidth, mLayerHeight);

    // 3. Top Layer: Single drawing op: clear (0,0,0,0)
    OoprClientCache clientCache;
    auto canvas = IPCRecordingCanvas(clientCache);
    canvas.startRecording(mLayerWidth, mLayerHeight);

    SkPaint paint;
    paint.setColor(0x00000000);
    paint.setBlendMode(SkBlendMode::kSrc);
    canvas.drawPaint(paint);
    canvas.endRecording();

    Transaction()
            .setRenderCommandBuffer(mRenderCommandBufferLayer, canvas.getRenderCommandBufferProducer())
            .setRenderCommandBufferFrameId(mRenderCommandBufferLayer, 1)
            .apply();

    // 4. Verify Blue
    {
        SCOPED_TRACE("Verify InitialClearIsSkipped");
        auto sc = screenshot();
        sc->expectColor(Rect(0, 0, mLayerWidth, mLayerHeight), Color::BLUE);
    }
}

TEST_F_WITH_FLAGS(RenderCommandBufferLayerTest,
                  DISABLED_RenderCommandBufferAdvancesOnlyOnFrameIdUpdate,
                  REQUIRES_FLAGS_ENABLED(ACONFIG_FLAG(com::android::graphics::libgui::flags,
                                                      out_of_process_rendering))) {
    // 1. Create layers side by side
    ASSERT_NO_FATAL_FAILURE(mBufferStateLayer = createLayer("BufferStateLayer", mLayerWidth, mLayerHeight,
                                                              ISurfaceComposerClient::eFXSurfaceBufferState));
    ASSERT_NO_FATAL_FAILURE(mRenderCommandBufferLayer = createLayer("RenderCommandBufferLayer", 0, 0,
                                                                    ISurfaceComposerClient::eFXSurfaceBufferState));

    asTransaction([&](Transaction& t) {
        t.setLayer(mBufferStateLayer, INT32_MAX - 2);
        t.setPosition(mBufferStateLayer, 0, 0);
        t.show(mBufferStateLayer);

        t.setLayer(mRenderCommandBufferLayer, INT32_MAX - 1);
        t.setPosition(mRenderCommandBufferLayer, mLayerWidth, 0);
        t.setCrop(mRenderCommandBufferLayer, Rect(mLayerWidth, mLayerHeight));
        t.show(mRenderCommandBufferLayer);
    });

    // Initial state: both black
    {
        SCOPED_TRACE("Initial state");
        auto sc = screenshot();
        sc->expectColor(Rect(0, 0, mLayerWidth, mLayerHeight), Color::BLACK);
        sc->expectColor(Rect(mLayerWidth, 0, 2 * mLayerWidth, mLayerHeight), Color::BLACK);
    }

    // 2. Change BufferStateLayer to red and paint red in RenderCommandBuffer
    fillBufferStateLayerColor(mBufferStateLayer, Color::RED, mLayerWidth, mLayerHeight);

    OoprClientCache clientCache;
    auto canvas = IPCRecordingCanvas(clientCache);
    canvas.startRecording(mLayerWidth, mLayerHeight);

    canvas.drawColor(0xFFFF0000, SkBlendMode::kSrc); // Red
    canvas.endRecording();

    Transaction()
            .setRenderCommandBuffer(mRenderCommandBufferLayer, canvas.getRenderCommandBufferProducer())
            .apply();

    // 3. Verify only BufferStateLayer updated
    {
        SCOPED_TRACE("BufferStateLayer updated, RenderCommandBufferLayer not");
        auto sc = screenshot();
        sc->expectColor(Rect(0, 0, mLayerWidth, mLayerHeight), Color::RED);
        sc->expectColor(Rect(mLayerWidth, 0, 2 * mLayerWidth, mLayerHeight), Color::BLACK);
    }

    // 4. Update frame ID and verify RenderCommandBufferLayer updates
    Transaction().setRenderCommandBufferFrameId(mRenderCommandBufferLayer, 1).apply();

    {
        SCOPED_TRACE("RenderCommandBufferLayer updated");
        auto sc = screenshot();
        sc->expectColor(Rect(0, 0, mLayerWidth, mLayerHeight), Color::RED);
        sc->expectColor(Rect(mLayerWidth, 0, 2 * mLayerWidth, mLayerHeight), Color::RED);
    }
}

TEST_F_WITH_FLAGS(RenderCommandBufferLayerTest, DISABLED_RenderCommandBufferGeneratesSurfaceStats,
                  REQUIRES_FLAGS_ENABLED(ACONFIG_FLAG(com::android::graphics::libgui::flags,
                                                      out_of_process_rendering))) {
    ASSERT_NO_FATAL_FAILURE(mRenderCommandBufferLayer = createLayer("RenderCommandBufferLayer", 0, 0,
                                                                    ISurfaceComposerClient::eFXSurfaceBufferState));

    OoprClientCache clientCache;
    auto canvas = IPCRecordingCanvas(clientCache);
    canvas.startRecording(mLayerWidth, mLayerHeight);

    canvas.drawColor(0xFFFF0000, SkBlendMode::kSrc);
    canvas.endRecording();

    Transaction()
            .setRenderCommandBuffer(mRenderCommandBufferLayer, canvas.getRenderCommandBufferProducer())
            .apply();

    std::mutex mutex;
    std::condition_variable cv;
    bool surfaceStatsReceived = false;

    // Register a surface stats listener
    auto listener = [&](void* /*context*/, nsecs_t /*latchTime*/, const sp<Fence>& /*presentFence*/,
                        const SurfaceStats& /*stats*/) {
        std::lock_guard<std::mutex> lock(mutex);
        surfaceStatsReceived = true;
        cv.notify_one();
    };

    TransactionCompletedListener::getInstance()->addSurfaceStatsListener(
            this, reinterpret_cast<void*>(0x12345678), mRenderCommandBufferLayer, listener);

    // Update frame ID, this should trigger the surface stats callback
    Transaction().setRenderCommandBufferFrameId(mRenderCommandBufferLayer, 1).apply();

    // Wait for the surface stats callback
    std::unique_lock<std::mutex> lock(mutex);
    cv.wait_for(lock, std::chrono::seconds(2), [&] { return surfaceStatsReceived; });

    EXPECT_TRUE(surfaceStatsReceived);

    TransactionCompletedListener::getInstance()->removeSurfaceStatsListener(
            this, reinterpret_cast<void*>(0x12345678));
}

TEST_F_WITH_FLAGS(RenderCommandBufferLayerTest, SecureLayerScreenshotRenderedBlack,
                  REQUIRES_FLAGS_ENABLED(ACONFIG_FLAG(com::android::graphics::libgui::flags,
                                                      out_of_process_rendering))) {
    // Create layer
    ASSERT_NO_FATAL_FAILURE(mRenderCommandBufferLayer =
                                    createLayer("RenderCommandBufferLayer", 0, 0,
                                                ISurfaceComposerClient::eFXSurfaceBufferState |
                                                        ISurfaceComposerClient::eSecure));

    OoprClientCache clientCache;
    auto canvas = IPCRecordingCanvas(clientCache);
    sp<IBinder> resourceToken = sp<BBinder>::make();
    clientCache.setRenderResourceToken(resourceToken);

    asTransaction([&](Transaction& t) {
        t.setLayerStack(mRenderCommandBufferLayer, ui::DEFAULT_LAYER_STACK);
        t.setLayer(mRenderCommandBufferLayer, INT32_MAX);
        t.setPosition(mRenderCommandBufferLayer, 0, 0);
        t.setCrop(mRenderCommandBufferLayer, Rect(mLayerWidth, mLayerHeight));
        t.setRenderCommandBuffer(mRenderCommandBufferLayer,
                                 canvas.getRenderCommandBufferProducer());
        t.setRenderResourceToken(mRenderCommandBufferLayer, resourceToken);
        t.show(mRenderCommandBufferLayer);
    });

    // Draw red
    canvas.startRecording(mLayerWidth, mLayerHeight);
    canvas.drawColor(0xFFFF0000, SkBlendMode::kSrc); // Red
    canvas.endRecording();

    Transaction()
            .setRenderCommandBufferFrameId(mRenderCommandBufferLayer,
                                           canvas.getRenderCommandBufferProducer()
                                                   ->getProducerFrameId())
            .setRenderResourceToken(mRenderCommandBufferLayer, resourceToken)
            .setApplyToken(SurfaceComposerClient::Transaction::getDefaultApplyToken())
            .setCrop(mRenderCommandBufferLayer, Rect(mLayerWidth, mLayerHeight))
            .apply(true);

    // When capturing with SecureLayerMode::Capture, verify secure layer is NOT rendered black
    {
        LayerCaptureArgs captureArgs;
        captureArgs.layerHandle = mRenderCommandBufferLayer->getHandle();
        captureArgs.captureArgs.secureLayerMode = gui::SecureLayerMode::Capture;
        ScreenCaptureResults captureResults;
        ASSERT_EQ(NO_ERROR, ScreenCapture::captureLayers(captureArgs, captureResults));
        ASSERT_TRUE(captureResults.capturedSecureLayers);

        SCOPED_TRACE("Render secure layer");
        ScreenCapture sc(captureResults.buffer, captureResults.capturedHdrLayers);
        sc.expectColor(Rect(0, 0, mLayerWidth, mLayerHeight), Color::RED);
    }

    // With Redact mode, secure layer is blacked out
    {
        LayerCaptureArgs captureArgs;
        captureArgs.layerHandle = mRenderCommandBufferLayer->getHandle();
        captureArgs.captureArgs.secureLayerMode = gui::SecureLayerMode::Redact;
        ScreenCaptureResults captureResults;
        ASSERT_EQ(NO_ERROR, ScreenCapture::captureLayers(captureArgs, captureResults));
        ASSERT_TRUE(captureResults.capturedSecureLayers);

        SCOPED_TRACE("Black out the secure layer");
        ScreenCapture sc(captureResults.buffer, captureResults.capturedHdrLayers);
        sc.expectColor(Rect(0, 0, mLayerWidth, mLayerHeight), Color::BLACK);
    }

    // Let's try this one more time because OOPR may rerender the content every frame, so
    // confirm we can draw the original content
    {
        LayerCaptureArgs captureArgs;
        captureArgs.layerHandle = mRenderCommandBufferLayer->getHandle();
        captureArgs.captureArgs.secureLayerMode = gui::SecureLayerMode::Capture;
        ScreenCaptureResults captureResults;
        ASSERT_EQ(NO_ERROR, ScreenCapture::captureLayers(captureArgs, captureResults));
        ASSERT_TRUE(captureResults.capturedSecureLayers);

        SCOPED_TRACE("For good measure");
        ScreenCapture sc(captureResults.buffer, captureResults.capturedHdrLayers);
        sc.expectColor(Rect(0, 0, mLayerWidth, mLayerHeight), Color::RED);
    }
}

TEST_F_WITH_FLAGS(RenderCommandBufferLayerTest, RenderCommandBufferBackpressure,
                  REQUIRES_FLAGS_ENABLED(ACONFIG_FLAG(com::android::graphics::libgui::flags,
                                                      out_of_process_rendering))) {
    ASSERT_NO_FATAL_FAILURE(mRenderCommandBufferLayer =
                                    createLayer("RenderCommandBufferLayer", 0, 0,
                                                ISurfaceComposerClient::eFXSurfaceBufferState));

    OoprClientCache clientCache;
    auto canvas = IPCRecordingCanvas(clientCache);
    sp<IBinder> resourceToken = sp<BBinder>::make();
    clientCache.setRenderResourceToken(resourceToken);

    asTransaction([&](Transaction& t) {
        t.setLayerStack(mRenderCommandBufferLayer, ui::DEFAULT_LAYER_STACK);
        t.setLayer(mRenderCommandBufferLayer, INT32_MAX);
        t.setPosition(mRenderCommandBufferLayer, 0, 0);
        t.setCrop(mRenderCommandBufferLayer, Rect(mLayerWidth, mLayerHeight));
        t.setRenderCommandBuffer(mRenderCommandBufferLayer,
                                 canvas.getRenderCommandBufferProducer());
        t.setRenderResourceToken(mRenderCommandBufferLayer, resourceToken);
        t.setFlags(mRenderCommandBufferLayer, layer_state_t::eEnableBackpressure,
                   layer_state_t::eEnableBackpressure);
        t.show(mRenderCommandBufferLayer);
    });

    CallbackHelper callback1, callback2;

    // Frame 1: Draw Red
    canvas.startRecording(mLayerWidth, mLayerHeight);
    canvas.drawColor(0xFFFF0000, SkBlendMode::kSrc); // Red
    canvas.endRecording();

    Transaction()
            .setRenderCommandBufferFrameId(mRenderCommandBufferLayer, 1)
            .setRenderResourceToken(mRenderCommandBufferLayer, resourceToken)
            .addTransactionCompletedCallback(callback1.function, callback1.getContext())
            .apply();

    // Frame 2: Draw Green, applied immediately in order to test back pressure is working.
    canvas.startRecording(mLayerWidth, mLayerHeight);
    canvas.drawColor(0xFF00FF00, SkBlendMode::kSrc); // Green
    canvas.endRecording();

    Transaction()
            .setRenderCommandBufferFrameId(mRenderCommandBufferLayer, 2)
            .setRenderResourceToken(mRenderCommandBufferLayer, resourceToken)
            .addTransactionCompletedCallback(callback2.function, callback2.getContext())
            .apply();

    CallbackData data1, data2;
    ASSERT_NO_FATAL_FAILURE(callback1.getCallbackData(&data1));
    ASSERT_NO_FATAL_FAILURE(callback2.getCallbackData(&data2));

    ASSERT_GT(data1.latchTime, 0);
    ASSERT_GT(data2.latchTime, 0);
    EXPECT_GE(data2.latchTime - data1.latchTime, 1'000'000); // latched on separate VSYNCs (>= 1ms)

    {
        SCOPED_TRACE("Verify final presented Frame 2 is Green");
        auto sc = screenshot();
        sc->expectColor(Rect(0, 0, mLayerWidth, mLayerHeight), Color::GREEN);
    }
}

TEST_F_WITH_FLAGS(RenderCommandBufferLayerTest, UnattachedLayerDrainsAndDoesNotStall,
                  REQUIRES_FLAGS_ENABLED(ACONFIG_FLAG(com::android::graphics::libgui::flags,
                                                      out_of_process_rendering))) {
    ASSERT_NO_FATAL_FAILURE(mRenderCommandBufferLayer =
                                    createSurface(mClient, "RenderCommandBufferLayer", 0, 0,
                                                  PIXEL_FORMAT_UNKNOWN,
                                                  ISurfaceComposerClient::eFXSurfaceBufferState));

    OoprClientCache clientCache;
    auto canvas = IPCRecordingCanvas(clientCache);
    sp<IBinder> resourceToken = sp<BBinder>::make();
    clientCache.setRenderResourceToken(resourceToken);
    auto producer = canvas.getRenderCommandBufferProducer();
    Transaction()
            .setRenderCommandBuffer(mRenderCommandBufferLayer, producer)
            .setRenderResourceToken(mRenderCommandBufferLayer, resourceToken)
            .apply();

    CallbackHelper callback1;
    canvas.startRecording(mLayerWidth, mLayerHeight);
    canvas.drawColor(0xFFFF0000, SkBlendMode::kSrc); // Red
    canvas.endRecording();

    Transaction()
            .setRenderCommandBufferFrameId(mRenderCommandBufferLayer, 1)
            .setRenderResourceToken(mRenderCommandBufferLayer, resourceToken)
            .addTransactionCompletedCallback(callback1.function, callback1.getContext())
            .apply();

    CallbackData data1;
    ASSERT_NO_FATAL_FAILURE(callback1.getCallbackData(&data1));
    EXPECT_EQ(producer->getLastDrainedFrameId(), 1u);
}

} // namespace android

// TODO(b/129481165): remove the #pragma below and fix conversion issues
#pragma clang diagnostic pop // ignored "-Wconversion"
