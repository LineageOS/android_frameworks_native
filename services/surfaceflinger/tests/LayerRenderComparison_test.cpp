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

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wconversion"

#include <SkColor.h>
#include <android/ipcrenderbuffer/RenderBufferOps.h>
#include <com_android_graphics_libgui_flags.h>
#include <flag_macros.h>
#include "TransactionTestHarnesses.h"

#include <map>
#include <memory>

namespace android {

class ComparisonHarness {
public:
    ComparisonHarness(uint32_t layerType) : mLayerType(layerType) {}

    void SetUp() {
        mClient = sp<SurfaceComposerClient>::make();
        ASSERT_EQ(NO_ERROR, mClient->initCheck());

        const auto ids = SurfaceComposerClient::getPhysicalDisplayIds();
        ASSERT_FALSE(ids.empty());
        mDisplay = SurfaceComposerClient::getPhysicalDisplayToken(ids.front());
        ASSERT_FALSE(mDisplay == nullptr);

        ui::DisplayMode mode;
        ASSERT_EQ(NO_ERROR, SurfaceComposerClient::getActiveDisplayMode(mDisplay, &mode));

        SurfaceComposerClient::Transaction t;
        t.setDisplayLayerStack(mDisplay, ui::DEFAULT_LAYER_STACK);
        t.apply(true);
    }

    void TearDown() {
        SurfaceComposerClient::Transaction t;
        for (auto& layer : mLayers) {
            t.reparent(layer, nullptr);
        }
        t.apply(true);
        mLayers.clear();

        mClient->dispose();
        mClient.clear();
    }

    sp<SurfaceControl> createLayer(const char* name, uint32_t width, uint32_t height,
                                   uint32_t flags = 0, SurfaceControl* parent = nullptr) {
        sp<IBinder> parentHandle = (parent) ? parent->getHandle() : nullptr;

        uint32_t type = mLayerType;
        uint32_t w = width;
        uint32_t h = height;
        if (mLayerType == LAYER_TYPE_RENDER_COMMAND_BUFFER) {
            type = ISurfaceComposerClient::eFXSurfaceEffect;
            w = 0;
            h = 0;
        }

        auto layer = mClient->createSurface(String8(name), w, h, PIXEL_FORMAT_RGBA_8888,
                                            flags | type, parentHandle);
        EXPECT_NE(nullptr, layer.get());
        mLayers.push_back(layer);

        SurfaceComposerClient::Transaction t;
        t.setLayerStack(layer, ui::DEFAULT_LAYER_STACK)
                .setLayer(layer, std::numeric_limits<int32_t>::max() - 256);

        if (mLayerType == LAYER_TYPE_RENDER_COMMAND_BUFFER) {
            auto cache = std::make_unique<OoprClientCache>();
            auto canvas = std::make_shared<IPCRecordingCanvas>(*cache);
            t.setRenderCommandBuffer(layer, canvas->getRenderCommandBufferProducer());

            RenderLayerState state;
            state.resourceToken = sp<BBinder>::make();
            cache->setRenderResourceToken(state.resourceToken);
            state.cache = std::move(cache);
            state.canvas = canvas;
            mRenderLayers[layer.get()] = std::move(state);
            t.setRenderResourceToken(layer, mRenderLayers[layer.get()].resourceToken);
        }
        t.apply(true);
        return layer;
    }

    void fillLayerColor(const sp<SurfaceControl>& layer, const Color& color, uint32_t bufferWidth,
                        uint32_t bufferHeight) {
        if (mLayerType == LAYER_TYPE_RENDER_COMMAND_BUFFER) {
            auto it = mRenderLayers.find(layer.get());
            ASSERT_NE(it, mRenderLayers.end());
            auto canvas = it->second.canvas;

            canvas->startRecording(bufferWidth, bufferHeight);

            canvas->drawColor(SkColorSetARGB(color.a, color.r, color.g, color.b), SkBlendMode::kSrc);
            canvas->endRecording();

            SurfaceComposerClient::Transaction()
                    .setRenderCommandBufferFrameId(layer,
                                                   canvas->getRenderCommandBufferProducer()
                                                           ->getProducerFrameId())
                    .setRenderResourceToken(layer, it->second.resourceToken)
                    .setApplyToken(SurfaceComposerClient::Transaction::getDefaultApplyToken())
                    .setCrop(layer, Rect(bufferWidth, bufferHeight))
                    .apply(true);
        } else {
            using android::hardware::graphics::common::V1_1::BufferUsage;
            sp<GraphicBuffer> buffer =
                    sp<GraphicBuffer>::make(bufferWidth, bufferHeight, PIXEL_FORMAT_RGBA_8888, 1u,
                                            static_cast<uint64_t>(BufferUsage::CPU_READ_OFTEN |
                                                                  BufferUsage::CPU_WRITE_OFTEN |
                                                                  BufferUsage::COMPOSER_OVERLAY |
                                                                  BufferUsage::GPU_TEXTURE),
                                            "test");
            TransactionUtils::fillGraphicBufferColor(buffer, Rect(0, 0, bufferWidth, bufferHeight),
                                                     color);
            SurfaceComposerClient::Transaction().setBuffer(layer, buffer).apply(true);
        }
    }

    void fillLayerQuadrant(const sp<SurfaceControl>& layer, uint32_t bufferWidth,
                           uint32_t bufferHeight, const Color& topLeft, const Color& topRight,
                           const Color& bottomLeft, const Color& bottomRight) {
        if (mLayerType == LAYER_TYPE_RENDER_COMMAND_BUFFER) {
            auto it = mRenderLayers.find(layer.get());
            ASSERT_NE(it, mRenderLayers.end());
            auto canvas = it->second.canvas;

            canvas->startRecording(bufferWidth, bufferHeight);

            ASSERT_TRUE(bufferWidth % 2 == 0 && bufferHeight % 2 == 0);
            const int32_t halfW = bufferWidth / 2;
            const int32_t halfH = bufferHeight / 2;

            SkPaint paint;
            paint.setAntiAlias(false);

            paint.setColor(SkColorSetARGB(topLeft.a, topLeft.r, topLeft.g, topLeft.b));
            canvas->drawRect(SkRect::MakeLTRB(0, 0, halfW, halfH), paint);

            paint.setColor(SkColorSetARGB(topRight.a, topRight.r, topRight.g, topRight.b));
            canvas->drawRect(SkRect::MakeLTRB(halfW, 0, bufferWidth, halfH), paint);

            paint.setColor(SkColorSetARGB(bottomLeft.a, bottomLeft.r, bottomLeft.g, bottomLeft.b));
            canvas->drawRect(SkRect::MakeLTRB(0, halfH, halfW, bufferHeight), paint);

            paint.setColor(SkColorSetARGB(bottomRight.a, bottomRight.r, bottomRight.g,
                                          bottomRight.b));
            canvas->drawRect(SkRect::MakeLTRB(halfW, halfH, bufferWidth, bufferHeight), paint);

            canvas->endRecording();

            SurfaceComposerClient::Transaction()
                    .setRenderCommandBufferFrameId(layer,
                                                   canvas->getRenderCommandBufferProducer()
                                                           ->getProducerFrameId())
                    .setRenderResourceToken(layer, it->second.resourceToken)
                    .setApplyToken(SurfaceComposerClient::Transaction::getDefaultApplyToken())
                    .setCrop(layer, Rect(bufferWidth, bufferHeight))
                    .apply(true);
        } else {
            using android::hardware::graphics::common::V1_1::BufferUsage;
            sp<GraphicBuffer> buffer =
                    sp<GraphicBuffer>::make(bufferWidth, bufferHeight, PIXEL_FORMAT_RGBA_8888, 1u,
                                            static_cast<uint64_t>(BufferUsage::CPU_READ_OFTEN |
                                                                  BufferUsage::CPU_WRITE_OFTEN |
                                                                  BufferUsage::COMPOSER_OVERLAY |
                                                                  BufferUsage::GPU_TEXTURE),
                                            "test");
            ASSERT_TRUE(bufferWidth % 2 == 0 && bufferHeight % 2 == 0);

            const int32_t halfW = bufferWidth / 2;
            const int32_t halfH = bufferHeight / 2;
            TransactionUtils::fillGraphicBufferColor(buffer, Rect(0, 0, halfW, halfH), topLeft);
            TransactionUtils::fillGraphicBufferColor(buffer, Rect(halfW, 0, bufferWidth, halfH),
                                                     topRight);
            TransactionUtils::fillGraphicBufferColor(buffer, Rect(0, halfH, halfW, bufferHeight),
                                                     bottomLeft);
            TransactionUtils::fillGraphicBufferColor(buffer,
                                                     Rect(halfW, halfH, bufferWidth, bufferHeight),
                                                     bottomRight);
            SurfaceComposerClient::Transaction().setBuffer(layer, buffer).apply(true);
        }
    }

    uint32_t mNextNodeId = 1;

    sk_sp<SkImage> registerIpcBuffer(const sp<SurfaceControl>& layer,
                                     const sp<GraphicBuffer>& buffer) {
        sk_sp<SkImage> image = SkImages::DeferredFromAHardwareBuffer(buffer->toAHardwareBuffer(),
                                                                     kOpaque_SkAlphaType);

        auto cacheIt = mRenderLayers.find(layer.get());
        if (cacheIt != mRenderLayers.end()) {
            auto& clientCache = cacheIt->second.cache;

            OoprBitmapHandle bmp{.id = mNextNodeId++};
            clientCache->createBitmap(bmp);
            clientCache->setBitmapGraphicBuffer(bmp, buffer);
            clientCache->bindSkImage(image, bmp);
        }

        return image;
    }

    OoprNodeHandle registerIpcSurface(const sp<SurfaceControl>& layer, int32_t width,
                                      int32_t height, sk_sp<SkImage>& outImage) {
        OoprNodeHandle handle{.id = mNextNodeId++};

        auto cacheIt = mRenderLayers.find(layer.get());
        if (cacheIt != mRenderLayers.end()) {
            auto& clientCache = cacheIt->second.cache;
            clientCache->createNode(handle);
            sk_sp<SkSurface> surface = clientCache->setNodeSurface(handle, width, height);
            outImage = surface->makeImageSnapshot();
            clientCache->bindSkImage(outImage, {handle, kOoprNodeImageIndex_Raw});
        }

        return handle;
    }

    bool isIpc() const { return mLayerType == LAYER_TYPE_RENDER_COMMAND_BUFFER; }

    IPCRecordingCanvas* beginIpcRecording(const sp<SurfaceControl>& layer, uint32_t bufferWidth,
                                          uint32_t bufferHeight) {
        auto it = mRenderLayers.find(layer.get());
        if (it == mRenderLayers.end()) return nullptr;
        it->second.canvas->startRecording(bufferWidth, bufferHeight);
        it->second.pendingOoprTransaction = gui::OoprTransaction();
        it->second.cache->flushToCanvasAndBuildTransaction(it->second.canvas.get(),
                                                           it->second.pendingOoprTransaction);
        return it->second.canvas.get();
    }

    void endIpcRecording(const sp<SurfaceControl>& layer, uint32_t bufferWidth,
                         uint32_t bufferHeight) {
        auto it = mRenderLayers.find(layer.get());
        if (it == mRenderLayers.end()) return;
        auto canvas = it->second.canvas;

        it->second.cache->flushToCanvasAndBuildTransaction(canvas.get(),
                                                           it->second.pendingOoprTransaction);

        canvas->endRecording();

        auto t = SurfaceComposerClient::Transaction()
                         .setRenderCommandBufferFrameId(layer,
                                                        canvas->getRenderCommandBufferProducer()
                                                                ->getProducerFrameId())
                         .setCrop(layer, Rect(bufferWidth, bufferHeight));
        if (!it->second.pendingOoprTransaction.empty()) {
            t.addOoprTransaction(it->second.pendingOoprTransaction);
        }
        t.setRenderResourceToken(layer, it->second.resourceToken);
        t.setApplyToken(SurfaceComposerClient::Transaction::getDefaultApplyToken());
        t.apply(true);
    }

    sp<GraphicBuffer> allocateBuffer(uint32_t bufferWidth, uint32_t bufferHeight) {
        using android::hardware::graphics::common::V1_1::BufferUsage;
        return sp<GraphicBuffer>::make(bufferWidth, bufferHeight, PIXEL_FORMAT_RGBA_8888, 1u,
                                       static_cast<uint64_t>(BufferUsage::CPU_READ_OFTEN |
                                                             BufferUsage::CPU_WRITE_OFTEN |
                                                             BufferUsage::COMPOSER_OVERLAY |
                                                             BufferUsage::GPU_TEXTURE),
                                       "test");
    }

    SkSurface* beginBufferDrawing(const sp<GraphicBuffer>& buffer, uint32_t bufferWidth,
                                  uint32_t bufferHeight, uint8_t** outPixels) {
        buffer->lock(GraphicBuffer::USAGE_SW_WRITE_OFTEN, reinterpret_cast<void**>(outPixels));
        SkImageInfo info = SkImageInfo::MakeN32Premul(bufferWidth, bufferHeight);
        auto surface = SkSurfaces::WrapPixels(info, *outPixels, buffer->getStride() * 4);
        // We stash the surface pointer in the harness so we can keep it alive until
        // endBufferDrawing
        mCurrentSurface = surface;
        return surface.get();
    }

    void endBufferDrawing(const sp<SurfaceControl>& layer, const sp<GraphicBuffer>& buffer) {
        mCurrentSurface.reset();
        buffer->unlock();
        SurfaceComposerClient::Transaction().setBuffer(layer, buffer).apply(true);
    }

    std::unique_ptr<ScreenCapture> screenshot() {
        std::unique_ptr<ScreenCapture> sc;
        ScreenCapture::captureScreen(&sc);
        return sc;
    }

private:
    struct RenderLayerState {
        std::unique_ptr<OoprClientCache> cache;
        std::shared_ptr<IPCRecordingCanvas> canvas;
        sp<IBinder> resourceToken;
        gui::OoprTransaction pendingOoprTransaction;
    };

    uint32_t mLayerType;
    sp<SurfaceComposerClient> mClient;
    sp<IBinder> mDisplay;
    std::map<SurfaceControl*, RenderLayerState> mRenderLayers;
    sk_sp<SkSurface> mCurrentSurface;
    std::vector<sp<SurfaceControl>> mLayers;
};

class LayerRenderComparisonTest : public LayerTransactionTest {
protected:
    void runComparisonTest(std::function<void(ComparisonHarness&)> testLogic,
                           std::function<bool(Color)> filter = nullptr, bool fuzzyMatch = false,
                           double maxRmse = 5.0) {
        std::unique_ptr<ScreenCapture> scBuffer;
        std::unique_ptr<ScreenCapture> scRender;

        {
            ComparisonHarness harness(ISurfaceComposerClient::eFXSurfaceBufferState);
            harness.SetUp();
            testLogic(harness);
            scBuffer = harness.screenshot();
            harness.TearDown();
        }

        {
            ComparisonHarness harness(LAYER_TYPE_RENDER_COMMAND_BUFFER);
            harness.SetUp();
            testLogic(harness);
            scRender = harness.screenshot();
            harness.TearDown();
        }

        const auto info = ::testing::UnitTest::GetInstance()->current_test_info();
        std::string testName = info->test_suite_name();
        testName += "_";
        testName += info->name();

        if (fuzzyMatch) {
            scBuffer->expectBufferSimilar(*scRender, testName.c_str(), maxRmse);
        } else {
            scBuffer->expectBufferMatches(*scRender, testName.c_str(), filter);
        }
    }
};

TEST_F_WITH_FLAGS(LayerRenderComparisonTest, ChildLayerPositioning,
                  REQUIRES_FLAGS_ENABLED(ACONFIG_FLAG(com::android::graphics::libgui::flags,
                                                      out_of_process_rendering))) {
    runComparisonTest([](ComparisonHarness& harness) {
        sp<SurfaceControl> parent = harness.createLayer("Parent", 64, 64);
        harness.fillLayerColor(parent, Color::RED, 64, 64);

        sp<SurfaceControl> child = harness.createLayer("Child", 32, 32, 0, parent.get());
        harness.fillLayerColor(child, Color::BLUE, 32, 32);

        SurfaceComposerClient::Transaction()
                .show(parent)
                .show(child)
                .setPosition(child, 16, 16)
                .apply(true);
    });
}

TEST_F_WITH_FLAGS(LayerRenderComparisonTest, ChildLayerCropping,
                  REQUIRES_FLAGS_ENABLED(ACONFIG_FLAG(com::android::graphics::libgui::flags,
                                                      out_of_process_rendering))) {
    runComparisonTest([](ComparisonHarness& harness) {
        sp<SurfaceControl> parent = harness.createLayer("Parent", 64, 64);
        harness.fillLayerColor(parent, Color::RED, 64, 64);

        sp<SurfaceControl> child = harness.createLayer("Child", 32, 32, 0, parent.get());
        harness.fillLayerColor(child, Color::BLUE, 32, 32);

        SurfaceComposerClient::Transaction()
                .show(parent)
                .show(child)
                .setPosition(child, 0, 0)
                .setCrop(parent, Rect(0, 0, 16, 16))
                .apply(true);
    });
}

TEST_F_WITH_FLAGS(LayerRenderComparisonTest, ChildLayerScaling,
                  REQUIRES_FLAGS_ENABLED(ACONFIG_FLAG(com::android::graphics::libgui::flags,
                                                      out_of_process_rendering))) {
    runComparisonTest([](ComparisonHarness& harness) {
        sp<SurfaceControl> parent = harness.createLayer("Parent", 64, 64);
        harness.fillLayerColor(parent, Color::RED, 64, 64);

        sp<SurfaceControl> child = harness.createLayer("Child", 32, 32, 0, parent.get());
        harness.fillLayerColor(child, Color::BLUE, 32, 32);

        SurfaceComposerClient::Transaction()
                .show(parent)
                .show(child)
                .setPosition(child, 0, 0)
                .setMatrix(child, 2.0f, 0.0f, 0.0f, 2.0f)
                .apply(true);
    });
}

TEST_F_WITH_FLAGS(LayerRenderComparisonTest, ChildLayerAlpha,
                  REQUIRES_FLAGS_ENABLED(ACONFIG_FLAG(com::android::graphics::libgui::flags,
                                                      out_of_process_rendering))) {
    runComparisonTest([](ComparisonHarness& harness) {
        sp<SurfaceControl> parent = harness.createLayer("Parent", 64, 64);
        harness.fillLayerColor(parent, Color::RED, 64, 64);

        sp<SurfaceControl> child = harness.createLayer("Child", 32, 32, 0, parent.get());
        harness.fillLayerColor(child, Color::BLUE, 32, 32);

        SurfaceComposerClient::Transaction()
                .show(parent)
                .show(child)
                .setPosition(child, 16, 16)
                .setAlpha(child, 0.5f)
                .apply(true);
    });
}

TEST_F_WITH_FLAGS(LayerRenderComparisonTest, ParentScalingChildCrop,
                  REQUIRES_FLAGS_ENABLED(ACONFIG_FLAG(com::android::graphics::libgui::flags,
                                                      out_of_process_rendering))) {
    // Scaling the buffer based quadrant produces some blended regions whereas the
    // RenderCommandBuffer based ones remain perfectly sharp. We only expect matching
    // on pixels that are one of the solid colors we constructed the quadrants with.
    auto quadrantFilter = [](Color c) {
        return c == Color::RED || c == Color::GREEN || c == Color::BLUE || c == Color::WHITE ||
                c == Color::BLACK;
    };
    runComparisonTest([](ComparisonHarness& harness) {
        sp<SurfaceControl> parent = harness.createLayer("Parent", 64, 64);
        harness.fillLayerQuadrant(parent, 64, 64, Color::RED, Color::GREEN, Color::BLUE,
                                  Color::WHITE);

        sp<SurfaceControl> child = harness.createLayer("Child", 32, 32, 0, parent.get());
        harness.fillLayerQuadrant(child, 32, 32, Color::WHITE, Color::RED, Color::BLUE,
                                  Color::BLACK);

        SurfaceComposerClient::Transaction()
                .show(parent)
                .show(child)
                .setMatrix(parent, 2.0f, 0.0f, 0.0f, 2.0f)
                .setCrop(child, Rect(0, 0, 16, 16))
                .apply(true);
    }, quadrantFilter);
}

TEST_F_WITH_FLAGS(LayerRenderComparisonTest, ParentCropChildScaling,
                  REQUIRES_FLAGS_ENABLED(ACONFIG_FLAG(com::android::graphics::libgui::flags,
                                                      out_of_process_rendering))) {
    auto quadrantFilter = [](Color c) {
        return c == Color::RED || c == Color::GREEN || c == Color::BLUE || c == Color::WHITE ||
                c == Color::BLACK;
    };
    runComparisonTest([](ComparisonHarness& harness) {
        sp<SurfaceControl> parent = harness.createLayer("Parent", 64, 64);
        harness.fillLayerQuadrant(parent, 64, 64, Color::RED, Color::GREEN, Color::BLUE,
                                  Color::WHITE);

        sp<SurfaceControl> child = harness.createLayer("Child", 32, 32, 0, parent.get());
        harness.fillLayerQuadrant(child, 32, 32, Color::WHITE, Color::RED, Color::BLUE,
                                  Color::BLACK);

        SurfaceComposerClient::Transaction()
                .show(parent)
                .show(child)
                .setCrop(parent, Rect(0, 0, 32, 32))
                .setMatrix(child, 2.0f, 0.0f, 0.0f, 2.0f)
                .apply(true);
    }, quadrantFilter);
}

TEST_F_WITH_FLAGS(LayerRenderComparisonTest, ParentRotationChildCrop,
                  REQUIRES_FLAGS_ENABLED(ACONFIG_FLAG(com::android::graphics::libgui::flags,
                                                      out_of_process_rendering))) {
    auto quadrantFilter = [](Color c) {
        return c == Color::RED || c == Color::GREEN || c == Color::BLUE || c == Color::WHITE ||
                c == Color::BLACK;
    };
    runComparisonTest([](ComparisonHarness& harness) {
        sp<SurfaceControl> parent = harness.createLayer("Parent", 64, 64);
        harness.fillLayerQuadrant(parent, 64, 64, Color::RED, Color::GREEN, Color::BLUE,
                                  Color::WHITE);

        sp<SurfaceControl> child = harness.createLayer("Child", 32, 32, 0, parent.get());
        harness.fillLayerQuadrant(child, 32, 32, Color::WHITE, Color::RED, Color::BLUE,
                                  Color::BLACK);

        // Rotate parent 90 degrees
        SurfaceComposerClient::Transaction()
                .show(parent)
                .show(child)
                .setMatrix(parent, 0.0f, 1.0f, -1.0f, 0.0f)
                .setPosition(parent, 64, 0)
                .setCrop(child, Rect(0, 0, 16, 16))
                .apply(true);
    }, quadrantFilter);
}

TEST_F_WITH_FLAGS(LayerRenderComparisonTest, ParentCropChildRotation,
                  REQUIRES_FLAGS_ENABLED(ACONFIG_FLAG(com::android::graphics::libgui::flags,
                                                      out_of_process_rendering))) {
    auto quadrantFilter = [](Color c) {
        return c == Color::RED || c == Color::GREEN || c == Color::BLUE || c == Color::WHITE ||
                c == Color::BLACK;
    };
    runComparisonTest([](ComparisonHarness& harness) {
        sp<SurfaceControl> parent = harness.createLayer("Parent", 64, 64);
        harness.fillLayerQuadrant(parent, 64, 64, Color::RED, Color::GREEN, Color::BLUE,
                                  Color::WHITE);

        sp<SurfaceControl> child = harness.createLayer("Child", 32, 32, 0, parent.get());
        harness.fillLayerQuadrant(child, 32, 32, Color::WHITE, Color::RED, Color::BLUE,
                                  Color::BLACK);

        // Rotate child 90 degrees
        SurfaceComposerClient::Transaction()
                .show(parent)
                .show(child)
                .setCrop(parent, Rect(0, 0, 32, 32))
                .setMatrix(child, 0.0f, 1.0f, -1.0f, 0.0f)
                .setPosition(child, 32, 0)
                .apply(true);
    }, quadrantFilter);
}

TEST_F_WITH_FLAGS(LayerRenderComparisonTest, ParentRotationChildScaling,
                  REQUIRES_FLAGS_ENABLED(ACONFIG_FLAG(com::android::graphics::libgui::flags,
                                                      out_of_process_rendering))) {
    auto quadrantFilter = [](Color c) {
        return c == Color::RED || c == Color::GREEN || c == Color::BLUE || c == Color::WHITE ||
                c == Color::BLACK;
    };
    runComparisonTest([](ComparisonHarness& harness) {
        sp<SurfaceControl> parent = harness.createLayer("Parent", 64, 64);
        harness.fillLayerQuadrant(parent, 64, 64, Color::RED, Color::GREEN, Color::BLUE,
                                  Color::WHITE);

        sp<SurfaceControl> child = harness.createLayer("Child", 32, 32, 0, parent.get());
        harness.fillLayerQuadrant(child, 32, 32, Color::WHITE, Color::RED, Color::BLUE,
                                  Color::BLACK);

        // Rotate parent 90 degrees, scale child 2x
        SurfaceComposerClient::Transaction()
                .show(parent)
                .show(child)
                .setMatrix(parent, 0.0f, 1.0f, -1.0f, 0.0f)
                .setPosition(parent, 64, 0)
                .setMatrix(child, 2.0f, 0.0f, 0.0f, 2.0f)
                .apply(true);
    }, quadrantFilter);
}

TEST_F_WITH_FLAGS(LayerRenderComparisonTest, ParentScalingChildRotation,
                  REQUIRES_FLAGS_ENABLED(ACONFIG_FLAG(com::android::graphics::libgui::flags,
                                                      out_of_process_rendering))) {
    auto quadrantFilter = [](Color c) {
        return c == Color::RED || c == Color::GREEN || c == Color::BLUE || c == Color::WHITE ||
                c == Color::BLACK;
    };
    runComparisonTest([](ComparisonHarness& harness) {
        sp<SurfaceControl> parent = harness.createLayer("Parent", 64, 64);
        harness.fillLayerQuadrant(parent, 64, 64, Color::RED, Color::GREEN, Color::BLUE,
                                  Color::WHITE);

        sp<SurfaceControl> child = harness.createLayer("Child", 32, 32, 0, parent.get());
        harness.fillLayerQuadrant(child, 32, 32, Color::WHITE, Color::RED, Color::BLUE,
                                  Color::BLACK);

        // Scale parent 2x, rotate child 90 degrees
        SurfaceComposerClient::Transaction()
                .show(parent)
                .show(child)
                .setMatrix(parent, 2.0f, 0.0f, 0.0f, 2.0f)
                .setMatrix(child, 0.0f, 1.0f, -1.0f, 0.0f)
                .setPosition(child, 32, 0)
                .apply(true);
    }, quadrantFilter);
}

TEST_F_WITH_FLAGS(LayerRenderComparisonTest, DrawBasicShapes,
                  REQUIRES_FLAGS_ENABLED(ACONFIG_FLAG(com::android::graphics::libgui::flags,
                                                      out_of_process_rendering))) {
    runComparisonTest(
            [](ComparisonHarness& harness) {
                const uint32_t layerSize = 256;
                sp<SurfaceControl> layer =
                        harness.createLayer("DrawBasicShapes", layerSize, layerSize);

                auto drawContent = [&](SkCanvas* canvas) {
                    canvas->drawColor(0xFFB0E0E6, SkBlendMode::kSrc);

                    SkPaint paint;
                    paint.setAntiAlias(true);
                    paint.setColor(0xFFE55B13);
                    canvas->drawRect(SkRect::MakeWH(layerSize / 2, layerSize / 2), paint);

                    SkPaint circlePaint;
                    circlePaint.setAntiAlias(true);
                    circlePaint.setColor(0xFF556B2F);
                    canvas->drawCircle(layerSize, layerSize, layerSize / 2, circlePaint);
                };

                if (harness.isIpc()) {
                    auto* canvas = harness.beginIpcRecording(layer, layerSize, layerSize);
                    drawContent(canvas);
                    harness.endIpcRecording(layer, layerSize, layerSize);
                } else {
                    auto buffer = harness.allocateBuffer(layerSize, layerSize);
                    uint8_t* pixels = nullptr;
                    auto* surface =
                            harness.beginBufferDrawing(buffer, layerSize, layerSize, &pixels);
                    drawContent(surface->getCanvas());
                    harness.endBufferDrawing(layer, buffer);
                }

                SurfaceComposerClient::Transaction().show(layer).apply(true);
            },
            nullptr, true, 5.0);
}

TEST_F_WITH_FLAGS(LayerRenderComparisonTest, SkSLShader,
                  REQUIRES_FLAGS_ENABLED(ACONFIG_FLAG(com::android::graphics::libgui::flags,
                                                      out_of_process_rendering))) {
    runComparisonTest(
            [](ComparisonHarness& harness) {
                const uint32_t layerSize = 256;
                sp<SurfaceControl> layer = harness.createLayer("SkSLShader", layerSize, layerSize);

                auto drawContent = [&](SkCanvas* canvas) {
                    canvas->drawColor(SK_ColorBLACK);

                    auto [effect, error] = SkRuntimeEffect::MakeForShader(SkString(R"(
                uniform float2 iResolution;
                vec4 main(vec2 fragCoord) {
                    vec2 uv = fragCoord / iResolution.xy;
                    float v = 0.0;
                    vec2 c = uv * 2.0 - 1.0;
                    v += sin((c.x));
                    v += sin((c.y)/2.0);
                    v += sin((c.x+c.y)/2.0);
                    v += sqrt(c.x*c.x+c.y*c.y+1.0);
                    v = v/2.0;
                    vec3 col = vec3(sin(3.14*v), cos(3.14*v), -sin(3.14*v));
                    return vec4(col * 0.5 + 0.5, 1.0);
                }
            )"));
                    ASSERT_NE(nullptr, effect);

                    SkRuntimeShaderBuilder builder(effect);
                    builder.uniform("iResolution") = SkV2{(float)layerSize, (float)layerSize};

                    SkPaint paint;
                    paint.setShader(builder.makeShader());
                    canvas->drawRect(SkRect::MakeWH(layerSize, layerSize), paint);
                };

                if (harness.isIpc()) {
                    auto* canvas = harness.beginIpcRecording(layer, layerSize, layerSize);
                    drawContent(canvas);
                    harness.endIpcRecording(layer, layerSize, layerSize);
                } else {
                    auto buffer = harness.allocateBuffer(layerSize, layerSize);
                    uint8_t* pixels = nullptr;
                    auto* surface =
                            harness.beginBufferDrawing(buffer, layerSize, layerSize, &pixels);
                    drawContent(surface->getCanvas());
                    harness.endBufferDrawing(layer, buffer);
                }

                SurfaceComposerClient::Transaction().show(layer).apply(true);
            },
            nullptr, true);
}

TEST_F_WITH_FLAGS(LayerRenderComparisonTest, RegisterGraphicBuffer,
                  REQUIRES_FLAGS_ENABLED(ACONFIG_FLAG(com::android::graphics::libgui::flags,
                                                      out_of_process_rendering))) {
    runComparisonTest(
            [](ComparisonHarness& harness) {
                const uint32_t width = 256;
                const uint32_t height = 256;

                sp<SurfaceControl> layer = harness.createLayer("fractalLayer", width, height);

                // Create GraphicBuffer and draw a fractal
                sp<GraphicBuffer> buffer =
                        sp<GraphicBuffer>::make(width, height, PIXEL_FORMAT_RGBA_8888, 1,
                                                GraphicBuffer::USAGE_SW_WRITE_OFTEN |
                                                        GraphicBuffer::USAGE_HW_TEXTURE |
                                                        GraphicBuffer::USAGE_SW_READ_OFTEN,
                                                "fractalBuffer");

                uint32_t* pixels = nullptr;
                buffer->lock(GraphicBuffer::USAGE_SW_WRITE_OFTEN, (void**)&pixels);
                for (uint32_t y = 0; y < height; ++y) {
                    for (uint32_t x = 0; x < width; ++x) {
                        float real = (x - width / 2.0f) * 4.0f / width;
                        float imag = (y - height / 2.0f) * 4.0f / height;
                        float cr = real;
                        float ci = imag;
                        int n;
                        for (n = 0; n < 255; n++) {
                            float nr = real * real - imag * imag + cr;
                            float ni = 2 * real * imag + ci;
                            if (nr * nr + ni * ni > 4.0f) break;
                            real = nr;
                            imag = ni;
                        }
                        uint8_t color = n;
                        pixels[y * width + x] = (0xFF << 24) | (color << 16) | (color << 8) | color;
                    }
                }
                buffer->unlock();

                if (harness.isIpc()) {
                    sk_sp<SkImage> image = harness.registerIpcBuffer(layer, buffer);
                    auto* canvas = harness.beginIpcRecording(layer, width, height);
                    canvas->drawImage(image, 0, 0, SkSamplingOptions());
                    harness.endIpcRecording(layer, width, height);
                } else {
                    SurfaceComposerClient::Transaction().setBuffer(layer, buffer).apply(true);
                }

                SurfaceComposerClient::Transaction().show(layer).apply(true);
            },
            nullptr, true, 5.0);
}

TEST_F_WITH_FLAGS(LayerRenderComparisonTest, RegisterGraphicBufferRenderTarget,
                  REQUIRES_FLAGS_ENABLED(ACONFIG_FLAG(com::android::graphics::libgui::flags,
                                                      out_of_process_rendering))) {
    runComparisonTest(
            [](ComparisonHarness& harness) {
                const uint32_t width = 256;
                const uint32_t height = 256;

                sp<SurfaceControl> layer = harness.createLayer("renderTargetLayer", width, height);

                auto drawContent = [&](SkCanvas* canvas) {
                    canvas->drawColor(0xFFFDF5E6);
                    SkPaint paint;
                    paint.setAntiAlias(true);
                    paint.setColor(0xFFFF7F50);
                    canvas->drawCircle(width / 3.0f, height / 3.0f, 60, paint);
                    paint.setColor(0xFF4682B4);
                    canvas->drawCircle(2 * width / 3.0f, 2 * height / 3.0f, 80, paint);
                    paint.setColor(0xFFFFD700);
                    canvas->drawCircle(width / 2.0f, height / 2.0f, 40, paint);
                };

                if (harness.isIpc()) {
                    sk_sp<SkImage> image;
                    OoprNodeHandle handle = harness.registerIpcSurface(layer, width, height, image);
                    auto* ipcCanvas = harness.beginIpcRecording(layer, width, height);
                    ipcCanvas->beginRenderTarget(handle);
                    drawContent(ipcCanvas);
                    ipcCanvas->endRenderTarget();
                    ipcCanvas->drawImage(image, 0, 0, SkSamplingOptions());
                    harness.endIpcRecording(layer, width, height);
                } else {
                    auto destBuffer = harness.allocateBuffer(width, height);
                    uint8_t* destPixels = nullptr;
                    auto* surface =
                            harness.beginBufferDrawing(destBuffer, width, height, &destPixels);
                    drawContent(surface->getCanvas());
                    harness.endBufferDrawing(layer, destBuffer);
                    SurfaceComposerClient::Transaction().setBuffer(layer, destBuffer).apply(true);
                }

                SurfaceComposerClient::Transaction().show(layer).apply(true);
            },
            nullptr, true);
}

} // namespace android


#pragma clang diagnostic pop
