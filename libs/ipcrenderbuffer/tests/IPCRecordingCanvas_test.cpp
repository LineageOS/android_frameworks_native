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

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-parameter"

#include <android/ipcrenderbuffer/OoprServer.h>
#include <gui/OoprQueue.h>
#include <gui/OoprTransaction.h>

#include <android/ipcrenderbuffer/RenderBufferOps.h>

#include <gtest/gtest.h>

#include <android-base/file.h>
#include <android/bitmap.h>

#include <SkAndroidFrameworkUtils.h>
#include <android/data_space.h>
#include <filesystem>
#include <fstream>
#include "src/core/SkCanvasPriv.h"

#include <SkCanvas.h>
#include <SkDashPathEffect.h>
#include <SkData.h>
#include <SkEncodedImageFormat.h>
#include <SkFont.h>
#include <SkFontScanner.h>
#include <SkFontScanner_FreeType.h>
#include <SkImage.h>
#include <SkImageFilters.h>
#include <SkPath.h>
#include <SkPathBuilder.h>
#include <SkPngEncoder.h>
#include <SkPngRustEncoder.h>
#include <SkRuntimeEffect.h>
#include <SkStream.h>
#include <SkString.h>
#include <SkSurface.h>
#include <SkTextBlob.h>
#include <SkTypeface.h>
#include <com_android_graphics_hwui_flags.h>

#include "src/ports/SkFontMgr_custom.h"

#include <vulkan/vulkan.h>
#include <include/gpu/graphite/Context.h>
#include <include/gpu/graphite/ContextOptions.h>
#include <include/gpu/graphite/Image.h>
#include <include/gpu/graphite/ImageProvider.h>
#include <include/gpu/graphite/Recorder.h>
#include <include/gpu/graphite/Surface.h>
#include <include/gpu/graphite/vk/VulkanGraphiteContext.h>
#include <include/gpu/vk/VulkanBackendContext.h>
#include <include/android/vk/AndroidVulkanMemoryAllocator.h>
#include <src/gpu/graphite/ContextOptionsPriv.h>

namespace android {

class TestImageProvider : public skgpu::graphite::ImageProvider {
public:
    sk_sp<SkImage> findOrCreate(skgpu::graphite::Recorder* recorder, const SkImage* image,
                                SkImage::RequiredProperties requiredProps) override {
        if (image->isTextureBacked()) {
            return sk_ref_sp(image);
        }
        return SkImages::TextureFromImage(recorder, image, requiredProps);
    }
};

#define CANVAS_TEST_SIZE 512

static void writePng(const std::string& filename, const void* pixels, uint32_t width,
                     uint32_t height, uint32_t stride) {
    std::filesystem::path screenshotsDir =
            std::filesystem::temp_directory_path() / "libipcrenderbuffer_test_screenshots";
    std::error_code ec;
    std::filesystem::create_directories(screenshotsDir, ec);

    AndroidBitmapInfo info{
            .width = width,
            .height = height,
            .stride = stride,
            .format = ANDROID_BITMAP_FORMAT_RGBA_8888,
            .flags = ANDROID_BITMAP_FLAGS_ALPHA_OPAQUE,
    };

    std::filesystem::path path = screenshotsDir / filename;

    std::ofstream file(path, std::ios::binary);
    if (!file.is_open()) {
        ALOGE("Failed to open %s", path.c_str());
    }
    ASSERT_TRUE(file.is_open()) << "Failed to open " << path.c_str();

    auto writeFunc = [](void* filePtr, const void* data, size_t size) -> bool {
        auto file = reinterpret_cast<std::ofstream*>(filePtr);
        file->write(reinterpret_cast<const char*>(data), size);
        return file->good();
    };

    int compressResult = AndroidBitmap_compress(&info, ADATASPACE_SRGB, pixels,
                                                ANDROID_BITMAP_COMPRESS_FORMAT_PNG,
                                                /*(ignored) quality=*/100, &file, writeFunc);
    ASSERT_EQ(compressResult, ANDROID_BITMAP_RESULT_SUCCESS);
    file.close();
}

struct VulkanGraphiteTestEnv {
    VkInstance instance = VK_NULL_HANDLE;
    VkDevice device = VK_NULL_HANDLE;
    std::unique_ptr<skgpu::graphite::Context> context;
    std::unique_ptr<skgpu::graphite::Recorder> recorder;
    skgpu::graphite::ContextOptionsPriv contextOptionsPriv;

    void init() {
        VkApplicationInfo appInfo = {
                .sType = VK_STRUCTURE_TYPE_APPLICATION_INFO,
                .pApplicationName = "IPCRecordingCanvasTest",
                .applicationVersion = 1,
                .pEngineName = "SkiaGraphite",
                .engineVersion = 1,
                .apiVersion = VK_API_VERSION_1_1,
        };
        VkInstanceCreateInfo instanceCreateInfo = {
                .sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
                .pApplicationInfo = &appInfo,
        };
        ASSERT_EQ(vkCreateInstance(&instanceCreateInfo, nullptr, &instance), VK_SUCCESS);

        uint32_t gpuCount = 0;
        ASSERT_EQ(vkEnumeratePhysicalDevices(instance, &gpuCount, nullptr), VK_SUCCESS);
        ASSERT_GT(gpuCount, 0u);
        std::vector<VkPhysicalDevice> gpus(gpuCount);
        ASSERT_EQ(vkEnumeratePhysicalDevices(instance, &gpuCount, gpus.data()), VK_SUCCESS);
        VkPhysicalDevice physDevice = gpus[0];

        uint32_t queueFamilyCount = 0;
        vkGetPhysicalDeviceQueueFamilyProperties(physDevice, &queueFamilyCount, nullptr);
        ASSERT_GT(queueFamilyCount, 0u);
        std::vector<VkQueueFamilyProperties> queueFamilies(queueFamilyCount);
        vkGetPhysicalDeviceQueueFamilyProperties(physDevice, &queueFamilyCount,
                                                 queueFamilies.data());
        uint32_t graphicsQueueIndex = 0;
        bool foundGraphicsQueue = false;
        for (uint32_t i = 0; i < queueFamilyCount; ++i) {
            if (queueFamilies[i].queueFlags & VK_QUEUE_GRAPHICS_BIT) {
                graphicsQueueIndex = i;
                foundGraphicsQueue = true;
                break;
            }
        }
        ASSERT_TRUE(foundGraphicsQueue);

        float queuePriority = 0.0f;
        VkDeviceQueueCreateInfo queueCreateInfo = {
                .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
                .queueFamilyIndex = graphicsQueueIndex,
                .queueCount = 1,
                .pQueuePriorities = &queuePriority,
        };
        VkDeviceCreateInfo deviceCreateInfo = {
                .sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
                .queueCreateInfoCount = 1,
                .pQueueCreateInfos = &queueCreateInfo,
        };
        ASSERT_EQ(vkCreateDevice(physDevice, &deviceCreateInfo, nullptr, &device), VK_SUCCESS);

        VkQueue queue = VK_NULL_HANDLE;
        vkGetDeviceQueue(device, graphicsQueueIndex, 0, &queue);
        ASSERT_NE(queue, nullptr);

        skgpu::VulkanBackendContext backendContext;
        backendContext.fInstance = instance;
        backendContext.fPhysicalDevice = physDevice;
        backendContext.fDevice = device;
        backendContext.fQueue = queue;
        backendContext.fGraphicsQueueIndex = graphicsQueueIndex;
        backendContext.fMaxAPIVersion = VK_API_VERSION_1_1;
        backendContext.fGetProc = [](const char* name, VkInstance inst,
                                     VkDevice dev) -> PFN_vkVoidFunction {
            if (dev != VK_NULL_HANDLE) {
                if (auto p = vkGetDeviceProcAddr(dev, name)) return p;
            }
            return vkGetInstanceProcAddr(inst != VK_NULL_HANDLE ? inst : VK_NULL_HANDLE, name);
        };
        backendContext.fMemoryAllocator = SkiaVMA::Make(backendContext, SkiaVMA::Options{});
        ASSERT_NE(backendContext.fMemoryAllocator, nullptr);

        skgpu::graphite::ContextOptions contextOptions;
        contextOptionsPriv.fStoreContextRefInRecorder = true;
        contextOptions.fOptionsPriv = &contextOptionsPriv;

        context = skgpu::graphite::ContextFactory::MakeVulkan(backendContext, contextOptions);
        ASSERT_NE(context, nullptr);

        skgpu::graphite::RecorderOptions recorderOptions;
        recorderOptions.fImageProvider = sk_make_sp<TestImageProvider>();
        recorder = context->makeRecorder(recorderOptions);
        ASSERT_NE(recorder, nullptr);
    }

    void submit(bool syncToCpu = true) {
        std::unique_ptr<skgpu::graphite::Recording> recording = recorder->snap();
        skgpu::graphite::InsertRecordingInfo insertInfo;
        insertInfo.fRecording = recording.get();
        context->insertRecording(insertInfo);
        context->submit(syncToCpu ? skgpu::graphite::SyncToCpu::kYes
                                  : skgpu::graphite::SyncToCpu::kNo);
    }

    sk_sp<SkSurface> createSurface(int width, int height) {
        SkImageInfo info = SkImageInfo::MakeN32Premul(width, height);
        return SkSurfaces::RenderTarget(recorder.get(), info);
    }

    void readPixels(const sk_sp<SkSurface>& surface, SkBitmap& dstBitmap) {
        ASSERT_NE(surface, nullptr);
        std::unique_ptr<skgpu::graphite::Recording> recording = recorder->snap();
        skgpu::graphite::InsertRecordingInfo insertInfo;
        insertInfo.fRecording = recording.get();
        context->insertRecording(insertInfo);

        dstBitmap.allocN32Pixels(surface->width(), surface->height());
        struct ReadResult {
            bool done = false;
            SkBitmap* bmp = nullptr;
        } result{false, &dstBitmap};

        SkImageInfo info = SkImageInfo::MakeN32Premul(surface->width(), surface->height());
        context->asyncRescaleAndReadPixels(
                surface.get(), info, SkIRect::MakeWH(surface->width(), surface->height()),
                SkImage::RescaleGamma::kSrc, SkImage::RescaleMode::kNearest,
                [](SkImage::ReadPixelsContext ctx,
                   std::unique_ptr<const SkImage::AsyncReadResult> readResult) {
                    auto* r = reinterpret_cast<ReadResult*>(ctx);
                    if (readResult && readResult->count() > 0) {
                        const void* row = readResult->data(0);
                        size_t rowBytes = readResult->rowBytes(0);
                        for (int y = 0; y < r->bmp->height(); ++y) {
                            memcpy(r->bmp->getAddr(0, y),
                                   reinterpret_cast<const uint8_t*>(row) + y * rowBytes,
                                   r->bmp->width() * sizeof(SkPMColor));
                        }
                        r->done = true;
                    }
                },
                &result);
        context->submit(skgpu::graphite::SyncToCpu::kYes);
        ASSERT_TRUE(result.done);
    }

    void destroy() {
        submit(true);
        recorder.reset();
        context.reset();
        vkDestroyDevice(device, nullptr);
        device = VK_NULL_HANDLE;
        vkDestroyInstance(instance, nullptr);
        instance = VK_NULL_HANDLE;
    }

    OoprRenderFuncs getRenderFuncs() {
        return OoprRenderFuncs{
                .createHardwareSurface =
                        [this](int32_t width, int32_t height) {
                            return createSurface(width, height);
                        },
        };
    }
};

struct GpuSurfaceAndCanvas {
    GpuSurfaceAndCanvas(int width, int height, const OoprRenderFuncs& funcs) {
        surface = funcs.createHardwareSurface(width, height);
        canvas = surface->getCanvas();
    }
    sk_sp<SkSurface> surface;
    SkCanvas* canvas = nullptr;
};

class IPCRecordingCanvasTest;

void compareSurfaces(const sk_sp<SkSurface>& a, const sk_sp<SkSurface>& b, const char* testName,
                     const OoprRenderFuncs& funcs);

class IPCRecordingCanvasTest : public ::testing::Test {
public:
    static std::unique_ptr<VulkanGraphiteTestEnv> sGpuEnv;

    static void SetUpTestSuite() {
        sGpuEnv = std::make_unique<VulkanGraphiteTestEnv>();
        sGpuEnv->init();
    }

    static void TearDownTestSuite() {
        sGpuEnv->destroy();
        sGpuEnv.reset();
    }

    IPCRecordingCanvasTest()
          : mDirectCanvas(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE, sGpuEnv->getRenderFuncs()),
            mIPCCanvasBackend(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE, sGpuEnv->getRenderFuncs()),
            mIPCRecordingCanvas(mClientCache) {}

protected:
    void SetUp() override {
        ASSERT_NE(sGpuEnv, nullptr);
        ASSERT_NE(sGpuEnv->context, nullptr);
        ASSERT_NE(sGpuEnv->recorder, nullptr);
        ASSERT_NE(mDirectCanvas.surface, nullptr);
        ASSERT_NE(mDirectCanvas.canvas, nullptr);
        ASSERT_NE(mIPCCanvasBackend.surface, nullptr);
        ASSERT_NE(mIPCCanvasBackend.canvas, nullptr);

        mServerCache.funcs = sGpuEnv->getRenderFuncs();
        Parcel p;

        mIPCRecordingCanvas.getRenderCommandBufferProducer()->writeToParcel(&p);
        p.setDataPosition(0);
        RenderCommandBufferConsumer::readFromParcel(p, &mRenderCommandBufferConsumer);
    }
    void TearDown() override {}

public:
    void renderWithIPCCanvas(const std::function<void(SkCanvas*)>& doDraw) {
        auto producer = mIPCRecordingCanvas.getRenderCommandBufferProducer();
        uint64_t frameId = producer->getProducerFrameId() + 1;

        mIPCRecordingCanvas.startRecording(512, 512);
        gui::OoprTransaction oprTransaction;
        mClientCache.flushToCanvasAndBuildTransaction(&mIPCRecordingCanvas, oprTransaction);
        doDraw(&mIPCRecordingCanvas);
        mIPCRecordingCanvas.endRecording();
        drainRenderCommandBuffer(&mServerCache, &mRenderCommandBufferConsumer, frameId,
                                 mServerCache.funcs);
        renderCommandBufferToCanvas(&mServerCache, &mRenderCommandBufferConsumer,
                                    mIPCCanvasBackend.canvas, frameId, mServerCache.funcs);
    }

    void compareRendering(const std::function<void(SkCanvas*)>& doDraw, const char* testName) {
        doDraw(mDirectCanvas.canvas);
        renderWithIPCCanvas(doDraw);
        compareSurfaces(mDirectCanvas.surface, mIPCCanvasBackend.surface, testName,
                        mServerCache.funcs);
    }

    sk_sp<SkSurface> createTestSurface(int width, int height) {
        return mServerCache.funcs.createHardwareSurface(width, height);
    }

    void readPixelsFromBackend(SkBitmap& bitmap) {
        sGpuEnv->readPixels(mIPCCanvasBackend.surface, bitmap);
    }

    GpuSurfaceAndCanvas mDirectCanvas;
    GpuSurfaceAndCanvas mIPCCanvasBackend;
    IPCRecordingCanvas mIPCRecordingCanvas;
    RenderCommandBufferConsumer mRenderCommandBufferConsumer;
    OoprClientCache mClientCache;
    OoprServerCache mServerCache;
};

std::unique_ptr<VulkanGraphiteTestEnv> IPCRecordingCanvasTest::sGpuEnv = nullptr;

void compareSurfaces(const sk_sp<SkSurface>& a, const sk_sp<SkSurface>& b, const char* testName,
                     const OoprRenderFuncs& funcs) {
    (void)funcs;
    ASSERT_NE(IPCRecordingCanvasTest::sGpuEnv, nullptr);
    ASSERT_NE(a, nullptr);
    ASSERT_NE(b, nullptr);
    ASSERT_EQ(a->width(), b->width());
    ASSERT_EQ(a->height(), b->height());

    SkBitmap bm1, bm2;
    IPCRecordingCanvasTest::sGpuEnv->readPixels(a, bm1);
    IPCRecordingCanvasTest::sGpuEnv->readPixels(b, bm2);

    std::string screenshotPrefix(testName);
    writePng(screenshotPrefix + "_direct.png", bm1.getPixels(), a->width(), a->height(),
             bm1.rowBytes());
    writePng(screenshotPrefix + "_ipc.png", bm2.getPixels(), b->width(), b->height(),
             bm2.rowBytes());

    for (int y = 0; y < bm1.height(); ++y) {
        for (int x = 0; x < bm1.width(); ++x) {
            uint32_t c1 = bm1.getColor(x, y);
            uint32_t c2 = bm2.getColor(x, y);
            ASSERT_EQ(c1, c2) << "compareSurfaces [" << testName << "] mismatch at (" << x << ", "
                              << y << ")";
        }
    }
}

TEST_F(IPCRecordingCanvasTest, ClearToRed) {
    auto clearToRed = [&](SkCanvas* c) { c->clear(SK_ColorRED); };
    compareRendering(clearToRed, "ClearToRed");
}

TEST_F(IPCRecordingCanvasTest, DrawRect) {
    auto drawRect = [&](SkCanvas* c) {
        SkPaint paint;
        paint.setColor(SK_ColorBLUE);
        c->drawRect(SkRect::MakeWH(100, 100), paint);
    };
    compareRendering(drawRect, "DrawRect");
}

TEST_F(IPCRecordingCanvasTest, DrawOval) {
    auto drawOval = [&](SkCanvas* c) {
        SkPaint paint;
        paint.setColor(SK_ColorGREEN);
        c->drawOval(SkRect::MakeWH(100, 150), paint);
    };
    compareRendering(drawOval, "DrawOval");
}

TEST_F(IPCRecordingCanvasTest, Translate) {
    auto translateAndDraw = [&](SkCanvas* c) {
        SkPaint paint;
        paint.setColor(SK_ColorYELLOW);
        c->save();
        c->translate(50, 50);
        c->drawRect(SkRect::MakeWH(100, 100), paint);
        c->restore();
    };
    compareRendering(translateAndDraw, "Translate");
}

TEST_F(IPCRecordingCanvasTest, Scale) {
    auto scaleAndDraw = [&](SkCanvas* c) {
        SkPaint paint;
        paint.setColor(SK_ColorMAGENTA);
        c->save();
        c->scale(2.0f, 0.5f);
        c->drawRect(SkRect::MakeWH(100, 100), paint);
        c->restore();
    };
    compareRendering(scaleAndDraw, "Scale");
}

TEST_F(IPCRecordingCanvasTest, ClipRect) {
    auto clipAndDraw = [&](SkCanvas* c) {
        SkPaint paint;
        paint.setColor(SK_ColorCYAN);
        c->save();
        c->clipRect(SkRect::MakeLTRB(20, 20, 80, 80));
        c->drawRect(SkRect::MakeWH(100, 100), paint);
        c->restore();
    };
    compareRendering(clipAndDraw, "ClipRect");
}

TEST_F(IPCRecordingCanvasTest, DrawPaint) {
    auto drawPaint = [&](SkCanvas* c) {
        SkPaint paint;
        paint.setColor(SK_ColorBLACK);
        c->drawPaint(paint);
    };
    compareRendering(drawPaint, "DrawPaint");
}

TEST_F(IPCRecordingCanvasTest, DrawTextBlob) {
    std::string fontPath = android::base::GetExecutableDirectory() + "/testdata/Roboto-Regular.ttf";

    auto fontData = SkStreamAsset::MakeFromFile(fontPath.c_str());

    auto typeface = SkTypeface_FreeType::MakeFromStream(std::move(fontData), SkFontArguments());

    auto drawTextBlob = [&](SkCanvas* c) {
        SkPaint paint;
        paint.setColor(SK_ColorDKGRAY);
        SkFont font;
        font.setSize(64);

        font.setTypeface(typeface);
        auto blob = SkTextBlob::MakeFromString("Skia", font);
        c->drawTextBlob(blob, 50, 100, paint);
    };
    compareRendering(drawTextBlob, "DrawTextBlob");
}

TEST_F(IPCRecordingCanvasTest, TypefaceUpload_CacheTracking) {
    std::string fontPath = android::base::GetExecutableDirectory() + "/testdata/Roboto-Regular.ttf";
    auto fontData = SkStreamAsset::MakeFromFile(fontPath.c_str());
    auto typeface = SkTypeface_FreeType::MakeFromStream(std::move(fontData), SkFontArguments());
    ASSERT_NE(typeface, nullptr);

    uint32_t fontId = typeface->uniqueID();
    {
        std::lock_guard<std::mutex> lock(mClientCache.mLock);
        EXPECT_EQ(mClientCache.typefaces.count(fontId), 0u);
    }

    mIPCRecordingCanvas.startRecording(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE);
    SkPaint paint;
    SkFont font;
    font.setTypeface(typeface);
    auto blob = SkTextBlob::MakeFromString("Hello", font);
    mIPCRecordingCanvas.drawTextBlob(blob, 10, 10, paint);

    // Verify font is tracked in client cache after successful upload
    {
        std::lock_guard<std::mutex> lock(mClientCache.mLock);
        EXPECT_EQ(mClientCache.typefaces.count(fontId), 1u);
    }
}

TEST_F(IPCRecordingCanvasTest, TypefaceUpload_FailsEarlyWhenBufferExhausted) {
    std::string fontPath = android::base::GetExecutableDirectory() + "/testdata/Roboto-Regular.ttf";
    auto fontData = SkStreamAsset::MakeFromFile(fontPath.c_str());
    auto typeface = SkTypeface_FreeType::MakeFromStream(std::move(fontData), SkFontArguments());
    ASSERT_NE(typeface, nullptr);

    EXPECT_DEATH(
            {
                OoprClientCache cache;
                IPCRecordingCanvas canvas(cache);
                canvas.startRecording(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE);

                // Exhaust the 64MB frame command buffer so font allocation cannot succeed
                RenderCommandBuffer& cmdBuf =
                        canvas.getRenderCommandBufferProducer()->getRenderRegion()->mCmds;
                void* bigAlloc = cmdBuf.alloc<uint8_t>(RenderCommandBuffer::kMemPerFrame - 128);
                (void)bigAlloc;

                SkPaint paint;
                SkFont font;
                font.setTypeface(typeface);
                auto blob = SkTextBlob::MakeFromString("WillFail", font);
                canvas.drawTextBlob(blob, 10, 10, paint);
            },
            "Failed to allocate.*command buffer");
}

TEST_F(IPCRecordingCanvasTest, DrawPath) {
    auto drawPath = [&](SkCanvas* c) {
        SkPaint paint;
        paint.setColor(SK_ColorRED);
        paint.setStyle(SkPaint::kStroke_Style);
        paint.setStrokeWidth(10);
        const SkPath path = SkPathBuilder()
            .moveTo(10, 10)
            .lineTo(100, 100)
            .quadTo(150, 10, 200, 100)
            .detach();
        c->drawPath(path, paint);
    };
    compareRendering(drawPath, "DrawPath");
}

TEST_F(IPCRecordingCanvasTest, DrawRegion) {
    auto drawRegion = [&](SkCanvas* c) {
        SkPaint paint;
        paint.setColor(SK_ColorBLUE);
        SkRegion region(SkIRect::MakeLTRB(20, 20, 80, 80));
        region.op(SkIRect::MakeLTRB(50, 50, 120, 120), SkRegion::kXOR_Op);
        c->drawRegion(region, paint);
    };
    compareRendering(drawRegion, "DrawRegion");
}

TEST_F(IPCRecordingCanvasTest, DrawArc) {
    auto drawArc = [&](SkCanvas* c) {
        SkPaint paint;
        paint.setColor(SK_ColorGREEN);
        paint.setStyle(SkPaint::kStroke_Style);
        paint.setStrokeWidth(5);
        c->drawArc(SkRect::MakeLTRB(10, 10, 150, 150), 45, 270, true, paint);
    };
    compareRendering(drawArc, "DrawArc");
}

TEST_F(IPCRecordingCanvasTest, DrawRRect) {
    auto drawRRect = [&](SkCanvas* c) {
        SkPaint paint;
        paint.setColor(SK_ColorMAGENTA);
        SkRRect rrect = SkRRect::MakeRectXY(SkRect::MakeLTRB(20, 20, 180, 120), 20, 20);
        c->drawRRect(rrect, paint);
    };
    compareRendering(drawRRect, "DrawRRect");
}

TEST_F(IPCRecordingCanvasTest, DrawPoints) {
    auto drawPoints = [&](SkCanvas* c) {
        SkPaint paint;
        paint.setColor(SK_ColorCYAN);
        paint.setStrokeWidth(10);
        paint.setStrokeCap(SkPaint::kRound_Cap);
        SkPoint points[] = {{20, 20}, {100, 20}, {100, 100}, {20, 100}};
        c->drawPoints(SkCanvas::kPolygon_PointMode, points, paint);
    };
    compareRendering(drawPoints, "DrawPoints");
}

TEST_F(IPCRecordingCanvasTest, DrawPatch) {
    auto drawPatch = [&](SkCanvas* c) {
        SkPaint paint;
        paint.setColor(SK_ColorYELLOW);
        const SkPoint cubics[12] = {
                {10, 10},  {60, 10},  {110, 10},  {10, 60},  {60, 60},  {110, 60},
                {10, 110}, {60, 110}, {110, 110}, {10, 160}, {60, 160}, {110, 160},
        };
        const SkColor colors[4] = {SK_ColorRED, SK_ColorGREEN, SK_ColorBLUE, SK_ColorBLACK};
        c->drawPatch(cubics, colors, nullptr, SkBlendMode::kModulate, paint);
    };
    compareRendering(drawPatch, "DrawPatch");
}

TEST_F(IPCRecordingCanvasTest, StrokeMiter) {
    auto drawStrokeMiter = [&](SkCanvas* c) {
        SkPaint paint;
        paint.setColor(SK_ColorRED);
        paint.setStyle(SkPaint::kStroke_Style);
        paint.setStrokeWidth(20);
        paint.setStrokeMiter(1.0f);
        const SkPath path = SkPathBuilder()
            .moveTo(50, 200)
            .lineTo(150, 50)
            .lineTo(250, 200)
            .detach();
        c->drawPath(path, paint);
    };
    compareRendering(drawStrokeMiter, "StrokeMiter");
}

TEST_F(IPCRecordingCanvasTest, StrokeCap) {
    auto drawStrokeCap = [&](SkCanvas* c) {
        SkPaint paint;
        paint.setColor(SK_ColorBLUE);
        paint.setStyle(SkPaint::kStroke_Style);
        paint.setStrokeWidth(20);

        paint.setStrokeCap(SkPaint::kButt_Cap);
        c->drawLine(50, 50, 200, 50, paint);

        paint.setStrokeCap(SkPaint::kRound_Cap);
        c->drawLine(50, 100, 200, 100, paint);

        paint.setStrokeCap(SkPaint::kSquare_Cap);
        c->drawLine(50, 150, 200, 150, paint);
    };
    compareRendering(drawStrokeCap, "StrokeCap");
}

TEST_F(IPCRecordingCanvasTest, StrokeJoin) {
    auto drawStrokeJoin = [&](SkCanvas* c) {
        SkPaint paint;
        paint.setColor(SK_ColorGREEN);
        paint.setStyle(SkPaint::kStroke_Style);
        paint.setStrokeWidth(20);
        SkPathBuilder path;
        path.moveTo(50, 250);
        path.lineTo(100, 200);
        path.lineTo(150, 250);

        paint.setStrokeJoin(SkPaint::kMiter_Join);
        c->drawPath(path.snapshot(), paint);

        path.offset(150, 0);
        paint.setStrokeJoin(SkPaint::kRound_Join);
        c->drawPath(path.snapshot(), paint);

        path.offset(150, 0);
        paint.setStrokeJoin(SkPaint::kBevel_Join);
        c->drawPath(path.snapshot(), paint);
    };
    compareRendering(drawStrokeJoin, "StrokeJoin");
}

TEST_F(IPCRecordingCanvasTest, AntiAlias) {
    auto drawAntiAlias = [&](SkCanvas* c) {
        SkPaint paint;
        paint.setColor(SK_ColorMAGENTA);

        paint.setAntiAlias(false);
        c->drawCircle(100, 100, 50, paint);

        paint.setAntiAlias(true);
        c->drawCircle(250, 100, 50, paint);
    };
    compareRendering(drawAntiAlias, "AntiAlias");
}

#if 0
TEST_F(IPCRecordingCanvasTest, DrawVertices) {
    auto drawVertices = [&](SkCanvas* c) {
        SkPaint paint;
        paint.setColor(SK_ColorCYAN);
        const SkPoint positions[] = {{50, 50}, {150, 50}, {150, 150}, {50, 150}, {100, 100}};
        const SkColor colors[] = {SK_ColorRED, SK_ColorGREEN, SK_ColorBLUE, SK_ColorYELLOW,
                                  SK_ColorMAGENTA};
        auto vertices = SkVertices::MakeCopy(SkVertices::kTriangleFan_VertexMode, 5, positions,
                                             nullptr, colors);
        c->drawVertices(vertices, SkBlendMode::kDst, paint);
    };
    compareRendering(drawVertices, "DrawVertices");
}
#endif

TEST_F(IPCRecordingCanvasTest, RenderTarget) NO_THREAD_SAFETY_ANALYSIS {
    const uint32_t width = 100;
    const uint32_t height = 100;

    // Register in Server Cache
    OoprNodeHandle nodeHandle{.id = 123};

    // Register in Client Cache
    mClientCache.createNode(nodeHandle);

    // Record
    mIPCRecordingCanvas.startRecording(0, 0);
    mIPCRecordingCanvas.createNode(nodeHandle);
    mIPCRecordingCanvas.setNodeSurface(nodeHandle, width, height);

    mIPCRecordingCanvas.beginRenderTarget(nodeHandle);
    mIPCRecordingCanvas.drawColor(SK_ColorRED);
    mIPCRecordingCanvas.endRenderTarget();
    mIPCRecordingCanvas.endRecording();

    // Replay
    uint64_t frameId =
            mIPCRecordingCanvas.getRenderCommandBufferProducer()->getProducerFrameId();
    drainRenderCommandBuffer(&mServerCache, &mRenderCommandBufferConsumer, frameId,
                             mServerCache.funcs);
    renderCommandBufferToCanvas(&mServerCache, &mRenderCommandBufferConsumer,
                                mIPCCanvasBackend.canvas, frameId, mServerCache.funcs);

    // Verify
    sk_sp<SkSurface> expectedSurface = createTestSurface(width, height);
    expectedSurface->getCanvas()->clear(SK_ColorRED);

    compareSurfaces(expectedSurface, mServerCache.nodes[nodeHandle].surface,
                    "RenderTarget", mServerCache.funcs);
}

TEST_F(IPCRecordingCanvasTest, DashedLine) {
    auto drawDashedLine = [&](SkCanvas* c) {
        SkPaint paint;
        paint.setColor(SK_ColorRED);
        paint.setStyle(SkPaint::kStroke_Style);
        paint.setStrokeWidth(10);
        float intervals[] = {10.0f, 20.0f};
        paint.setPathEffect(SkDashPathEffect::Make(intervals, 0));
        c->drawLine(50, 50, 450, 450, paint);
    };
    compareRendering(drawDashedLine, "DashedLine");
}

TEST_F(IPCRecordingCanvasTest, SkSLShader) {
    auto drawSkSL = [&](SkCanvas* c) {
        auto [effect, error] = SkRuntimeEffect::MakeForShader(SkString(R"(
            vec4 main(vec2 p) {
                return vec4(1, 0, 0, 1);
            }
        )"));
        ASSERT_TRUE(effect != nullptr);
        SkPaint paint;
        paint.setShader(effect->makeShader(nullptr, nullptr, 0, nullptr));
        c->drawRect(SkRect::MakeWH(100, 100), paint);
    };
    compareRendering(drawSkSL, "SkSLShader");
}

TEST_F(IPCRecordingCanvasTest, ImageShader) NO_THREAD_SAFETY_ANALYSIS {
    const uint32_t width = 100;
    const uint32_t height = 100;
    sk_sp<SkSurface> surface = createTestSurface(width, height);
    surface->getCanvas()->clear(SK_ColorGREEN);
    sk_sp<SkImage> image = surface->makeImageSnapshot();

    // Register in Server Cache
    OoprNodeHandle nodeHandle{999};
    OoprNode node;
    node.images[kOoprNodeImageIndex_Raw] = image;
    mServerCache.nodes[nodeHandle] = node;

    // Register in Client Cache
    mClientCache.createNode(nodeHandle);
    mClientCache.bindSkImage(image, {nodeHandle, kOoprNodeImageIndex_Raw});

    auto drawImageShader = [&](SkCanvas* c) {
        SkPaint paint;
        paint.setShader(
                image->makeShader(SkTileMode::kRepeat, SkTileMode::kRepeat, SkSamplingOptions()));
        c->drawRect(SkRect::MakeWH(200, 200), paint);
    };
    compareRendering(drawImageShader, "ImageShader");
}

TEST_F(IPCRecordingCanvasTest, ShadowLayer) {
    auto drawShadowLayer = [&](SkCanvas* c) {
        SkPath path = SkPathBuilder().addRect(SkRect::MakeXYWH(50, 50, 100, 100)).detach();
        SkDrawShadowRec rec;
        rec.fZPlaneParams = SkPoint3::Make(0, 0, 10);
        rec.fLightPos = SkPoint3::Make(100, 100, 100);
        rec.fLightRadius = 50;
        rec.fAmbientColor = SK_ColorRED;
        rec.fSpotColor = SK_ColorBLUE;
        rec.fFlags = 0;
        c->private_draw_shadow_rec(path, rec);
    };
    compareRendering(drawShadowLayer, "ShadowLayer");
}

TEST_F(IPCRecordingCanvasTest, SaveLayer) {
    auto drawSaveLayer = [&](SkCanvas* c) {
        SkRect bounds = SkRect::MakeXYWH(50, 50, 200, 200);
        SkPaint paint;
        paint.setAlpha(128);
        c->saveLayer(bounds, &paint);
        c->drawColor(SK_ColorRED);
        SkPaint bluePaint;
        bluePaint.setColor(SK_ColorBLUE);
        c->drawRect(SkRect::MakeXYWH(100, 100, 100, 100), bluePaint);
        c->restore();
    };
    compareRendering(drawSaveLayer, "SaveLayer");
}

TEST_F(IPCRecordingCanvasTest, ImageFilter) {
    auto drawImageFilter = [&](SkCanvas* c) {
        SkPaint paint;
        sk_sp<SkImageFilter> filter = SkImageFilters::Blur(5.0f, 5.0f, nullptr);
        paint.setImageFilter(filter);
        c->drawRect(SkRect::MakeXYWH(50, 50, 100, 100), paint);
    };
    compareRendering(drawImageFilter, "ImageFilter");
}

TEST_F(IPCRecordingCanvasTest, CreateAndRenderToSurface) NO_THREAD_SAFETY_ANALYSIS {
    const uint32_t width = 100;
    const uint32_t height = 100;

    // On client, we create a surface of the same size to satisfy
    // IPCRecordingCanvas::beginRenderTarget
    sk_sp<SkSurface> clientSurface = createTestSurface(width, height);
    OoprNodeHandle nodeHandle{.id = 123};

    // Record
    mIPCRecordingCanvas.startRecording(0, 0);
    mIPCRecordingCanvas.createNode(nodeHandle);
    mIPCRecordingCanvas.setNodeSurface(nodeHandle, width, height);
    mIPCRecordingCanvas.beginRenderTarget(nodeHandle);
    mIPCRecordingCanvas.drawColor(SK_ColorBLUE);
    mIPCRecordingCanvas.endRenderTarget();
    mIPCRecordingCanvas.endRecording();

    // Replay
    uint64_t frameId =
            mIPCRecordingCanvas.getRenderCommandBufferProducer()->getProducerFrameId();
    drainRenderCommandBuffer(&mServerCache, &mRenderCommandBufferConsumer, frameId,
                             mServerCache.funcs);
    renderCommandBufferToCanvas(&mServerCache, &mRenderCommandBufferConsumer,
                                mIPCCanvasBackend.canvas, frameId, mServerCache.funcs);

    // Verify
    auto it = mServerCache.nodes.find(nodeHandle);
    ASSERT_NE(it, mServerCache.nodes.end());
    sk_sp<SkSurface> serverSurface = it->second.surface;
    ASSERT_TRUE(serverSurface != nullptr);

    GpuSurfaceAndCanvas expectedSurface(width, height, mServerCache.funcs);
    expectedSurface.canvas->clear(SK_ColorBLUE);

    compareSurfaces(expectedSurface.surface, serverSurface, "CreateAndRenderToSurface",
                    mServerCache.funcs);
}

TEST_F(IPCRecordingCanvasTest, FrameSkippingPreservesOffscreen) NO_THREAD_SAFETY_ANALYSIS {
    auto producer = mIPCRecordingCanvas.getRenderCommandBufferProducer();
    auto region = producer->getRenderRegion();

    mIPCRecordingCanvas.startRecording(512, 512);

    // 2. Create an offscreen buffer and surface
    sk_sp<SkSurface> offscreenSurface = createTestSurface(100, 100);
    OoprNodeHandle nodeHandle{.id = 456};

    // Register in Client Cache (so canvas can serialize it later if needed)
    mClientCache.createNode(nodeHandle);
    mClientCache.bindSkImage(offscreenSurface->makeImageSnapshot(),
                             {nodeHandle, kOoprNodeImageIndex_Raw});

    // Frame 1 offscreen
    {
        mIPCRecordingCanvas.createNode(nodeHandle);
        mIPCRecordingCanvas.setNodeSurface(nodeHandle, 100, 100);
        mIPCRecordingCanvas.beginRenderTarget(nodeHandle);
        SkPaint pOffscreen;
        pOffscreen.setColor(SK_ColorGREEN);
        mIPCRecordingCanvas.drawRect(SkRect::MakeWH(10, 10), pOffscreen);
        mIPCRecordingCanvas.endRenderTarget();
    }

    // Frame 1 main render target drawing (skipped)
    {
        SkPaint p1;
        p1.setColor(SK_ColorRED);
        mIPCRecordingCanvas.drawRect(SkRect::MakeWH(512, 512), p1);
        mIPCRecordingCanvas.endRecording();
    }

    // Frame 2
    {
        mIPCRecordingCanvas.startRecording(512, 512);
        SkPaint p2;
        p2.setColor(SK_ColorBLUE);
        mIPCRecordingCanvas.drawRect(SkRect::MakeWH(512, 512), p2);
        mIPCRecordingCanvas.endRecording();
    }

    // Skip 1st frame and render frame id 2
    drainRenderCommandBuffer(&mServerCache, &mRenderCommandBufferConsumer, 2, mServerCache.funcs);

    renderCommandBufferToCanvas(&mServerCache, &mRenderCommandBufferConsumer,
                                mIPCCanvasBackend.canvas, 2, mServerCache.funcs);

    // If skipping works correctly, the canvas should be entirely BLUE (Frame 2),
    // and Frame 1's main render target should have been dropped.
    // We check the center pixel to ensure it is blue.
    GpuSurfaceAndCanvas expectedCanvas(512, 512, mServerCache.funcs);
    expectedCanvas.canvas->clear(SK_ColorBLUE);

    compareSurfaces(expectedCanvas.surface, mIPCCanvasBackend.surface, "FrameSkipping",
                    mServerCache.funcs);

    auto it = mServerCache.nodes.find(nodeHandle);
    ASSERT_NE(it, mServerCache.nodes.end());
    sk_sp<SkSurface> serverOffscreenSurface = it->second.surface;
    ASSERT_TRUE(serverOffscreenSurface != nullptr);

    GpuSurfaceAndCanvas expectedOffscreenCanvas(100, 100, mServerCache.funcs);
    SkPaint pOffscreenExpected;
    pOffscreenExpected.setColor(SK_ColorGREEN);
    expectedOffscreenCanvas.canvas->drawRect(SkRect::MakeWH(10, 10), pOffscreenExpected);

    compareSurfaces(expectedOffscreenCanvas.surface, serverOffscreenSurface,
                    "FrameSkippingOffscreen", mServerCache.funcs);
}

TEST_F(IPCRecordingCanvasTest, FrameDependenciesResolveCorrectly) NO_THREAD_SAFETY_ANALYSIS {
    auto producer = mIPCRecordingCanvas.getRenderCommandBufferProducer();

    // 1. Create a bitmap to be uploaded
    SkBitmap uploadedBitmap;
    uploadedBitmap.allocN32Pixels(100, 100);
    uploadedBitmap.eraseColor(SK_ColorRED);
    sk_sp<SkImage> uploadedImage = uploadedBitmap.asImage();
    OoprBitmapHandle uploadHandle{.id = 789};
    mClientCache.createBitmap(uploadHandle);
    mClientCache.setBitmapHeapBitmap(uploadHandle, uploadedBitmap);
    mClientCache.bindSkImage(uploadedImage, uploadHandle);

    // 2. Create an offscreen buffer and surface
    sk_sp<SkSurface> offscreenSurface = createTestSurface(100, 100);
    OoprNodeHandle offscreenHandle{.id = 101};

    // Register in Client Cache (so canvas can serialize it)
    sk_sp<SkImage> offscreenSnapshot = offscreenSurface->makeImageSnapshot();
    mClientCache.createNode(offscreenHandle);
    mClientCache.bindSkImage(offscreenSnapshot,
                             {offscreenHandle, kOoprNodeImageIndex_Raw});

    // Record frame
    mIPCRecordingCanvas.startRecording(512, 512);
    gui::OoprTransaction oprTransaction;
    mClientCache.flushToCanvasAndBuildTransaction(&mIPCRecordingCanvas, oprTransaction);

    // Record to offscreen buffer
    mIPCRecordingCanvas.createNode(offscreenHandle);
    mIPCRecordingCanvas.setNodeSurface(offscreenHandle, 100, 100);
    mIPCRecordingCanvas.beginRenderTarget(offscreenHandle);
    mIPCRecordingCanvas.drawColor(SK_ColorGREEN);
    mIPCRecordingCanvas.endRenderTarget();

    // Draw both to main frame
    mIPCRecordingCanvas.drawColor(SK_ColorWHITE);
    mIPCRecordingCanvas.drawImageRect(uploadedImage.get(), SkRect::MakeXYWH(0, 0, 100, 100),
                                      SkRect::MakeXYWH(50, 50, 100, 100), SkSamplingOptions(),
                                      nullptr, SkCanvas::kStrict_SrcRectConstraint);

    mIPCRecordingCanvas.drawImageRect(offscreenSnapshot.get(), SkRect::MakeXYWH(0, 0, 100, 100),
                                      SkRect::MakeXYWH(250, 50, 100, 100), SkSamplingOptions(),
                                      nullptr, SkCanvas::kStrict_SrcRectConstraint);
    mIPCRecordingCanvas.endRecording();

    drainRenderCommandBuffer(&mServerCache, &mRenderCommandBufferConsumer, 1, mServerCache.funcs);
    renderCommandBufferToCanvas(&mServerCache, &mRenderCommandBufferConsumer,
                                mIPCCanvasBackend.canvas, 1, mServerCache.funcs);

    // Verify
    GpuSurfaceAndCanvas expectedCanvas(512, 512, mServerCache.funcs);
    expectedCanvas.canvas->clear(SK_ColorWHITE);

    SkPaint redPaint;
    redPaint.setColor(SK_ColorRED);
    expectedCanvas.canvas->drawRect(SkRect::MakeXYWH(50, 50, 100, 100), redPaint);

    SkPaint greenPaint;
    greenPaint.setColor(SK_ColorGREEN);
    expectedCanvas.canvas->drawRect(SkRect::MakeXYWH(250, 50, 100, 100), greenPaint);

    compareSurfaces(expectedCanvas.surface, mIPCCanvasBackend.surface,
                    "FrameDependenciesResolveCorrectly", mServerCache.funcs);
}

TEST_F(IPCRecordingCanvasTest, DrawBehind) {
    auto drawBehind = [&](SkCanvas* c) {
        SkPaint paint;
        paint.setColor(SK_ColorRED);
        SkCanvasPriv::DrawBehind(c, paint);
    };
    compareRendering(drawBehind, "DrawBehind");
}

TEST_F(IPCRecordingCanvasTest, SaveBehind) {
    auto saveBehind = [&](SkCanvas* c) {
        SkRect subset = SkRect::MakeXYWH(50, 50, 100, 100);
        SkAndroidFrameworkUtils::SaveBehind(c, &subset);
        c->drawColor(SK_ColorGREEN);
        c->restore();
    };
    compareRendering(saveBehind, "SaveBehind");
}

TEST_F(IPCRecordingCanvasTest, SetNodeSurfaceFilter) NO_THREAD_SAFETY_ANALYSIS {
    const uint32_t width = 100;
    const uint32_t height = 100;

    OoprNodeHandle nodeHandle{.id = 456};

    SkPaint paint;
    sk_sp<SkImageFilter> filter = SkImageFilters::Blur(3.0f, 3.0f, nullptr);
    paint.setImageFilter(filter);

    SkIRect subset = SkIRect::MakeXYWH(10, 10, 80, 80);
    SkIRect clipBounds = SkIRect::MakeWH(width, height);

    SkPaint rectPaint;
    rectPaint.setColor(SK_ColorRED);

    // 1. Direct Skia Reference:
    sk_sp<SkSurface> directNodeSurface = createTestSurface(width, height);
    directNodeSurface->getCanvas()->clear(SK_ColorGREEN);
    directNodeSurface->getCanvas()->drawRect(SkRect::MakeXYWH(20, 20, 40, 40), rectPaint);
    sk_sp<SkImage> directRaw = directNodeSurface->makeTemporaryImage();

    SkIRect expectedOutSubset;
    SkIPoint expectedOutOffset;
    sk_sp<SkImage> expectedFiltered =
            SkImages::MakeWithFilter(directNodeSurface->recorder(), directRaw, filter.get(), subset,
                                     clipBounds, &expectedOutSubset, &expectedOutOffset);
    ASSERT_NE(expectedFiltered, nullptr);
    mDirectCanvas.canvas->clear(SK_ColorBLACK);
    mDirectCanvas.canvas->drawImage(expectedFiltered, 0, 0);

    // 2. OOPR Execution:
    mClientCache.createNode(nodeHandle);
    mIPCRecordingCanvas.startRecording(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE);
    mIPCRecordingCanvas.createNode(nodeHandle);
    mIPCRecordingCanvas.setNodeSurface(nodeHandle, width, height);
    mIPCRecordingCanvas.beginRenderTarget(nodeHandle);
    mIPCRecordingCanvas.clear(SK_ColorGREEN);
    mIPCRecordingCanvas.drawRect(SkRect::MakeXYWH(20, 20, 40, 40), rectPaint);
    mIPCRecordingCanvas.endRenderTarget();
    mIPCRecordingCanvas.setNodeSurfaceFilter(nodeHandle, subset, clipBounds, paint);

    // Bind the filtered image and draw it on the canvas
    mClientCache.bindSkImage(expectedFiltered, {nodeHandle, kOoprNodeImageIndex_Filter});
    gui::OoprTransaction oprTransaction;
    mClientCache.flushToCanvasAndBuildTransaction(&mIPCRecordingCanvas, oprTransaction);
    mIPCRecordingCanvas.clear(SK_ColorBLACK);
    mIPCRecordingCanvas.drawImage(expectedFiltered.get(), 0, 0);
    mIPCRecordingCanvas.endRecording();

    uint64_t frameId =
            mIPCRecordingCanvas.getRenderCommandBufferProducer()->getProducerFrameId();
    drainRenderCommandBuffer(&mServerCache, &mRenderCommandBufferConsumer, frameId,
                             mServerCache.funcs);
    renderCommandBufferToCanvas(&mServerCache, &mRenderCommandBufferConsumer,
                                mIPCCanvasBackend.canvas, frameId, mServerCache.funcs);

    // 3. Verify server state:
    auto& serverNode = mServerCache.nodes[nodeHandle];
    ASSERT_TRUE(serverNode.filter.has_value());
    ASSERT_NE(serverNode.images[kOoprNodeImageIndex_Raw].get(), nullptr);
    ASSERT_NE(serverNode.images[kOoprNodeImageIndex_Filter].get(), nullptr);

    // 4. Pixel-by-pixel surface comparison:
    compareSurfaces(mDirectCanvas.surface, mIPCCanvasBackend.surface, "SetNodeSurfaceFilter",
                    mServerCache.funcs);
}

TEST_F(IPCRecordingCanvasTest, TwoBitmapsSameGraphicBuffer) NO_THREAD_SAFETY_ANALYSIS {
    sp<GraphicBuffer> sharedBuffer =
            sp<GraphicBuffer>::make(100u, 100u, PIXEL_FORMAT_RGBA_8888, 1u,
                                    (uint64_t)(GraphicBuffer::USAGE_HW_TEXTURE |
                                               GraphicBuffer::USAGE_SW_READ_OFTEN |
                                               GraphicBuffer::USAGE_SW_WRITE_OFTEN),
                                    std::string("TwoBitmapsSameBufferTest"));
    ASSERT_NE(sharedBuffer, nullptr);

    OoprBitmapHandle bmp1{.id = 1};
    OoprBitmapHandle bmp2{.id = 2};

    mClientCache.createBitmap(bmp1);
    mClientCache.setBitmapGraphicBuffer(bmp1, sharedBuffer);

    mClientCache.createBitmap(bmp2);
    mClientCache.setBitmapGraphicBuffer(bmp2, sharedBuffer);

    struct TestCacheBinder : public BBinder {
        status_t linkToDeath(const sp<DeathRecipient>&, void*, uint32_t) override {
            return OK;
        }
    };
    sp<IBinder> token = sp<TestCacheBinder>::make();
    mClientCache.setRenderResourceToken(token);

    mIPCRecordingCanvas.startRecording(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE);
    gui::OoprTransaction oprTransaction;
    mClientCache.flushToCanvasAndBuildTransaction(&mIPCRecordingCanvas, oprTransaction);
    mIPCRecordingCanvas.endRecording();

    // Verify both bitmap bindings are sent in the transaction with their token
    ASSERT_EQ(oprTransaction.bitmapBindings.size(), 2u);
    ASSERT_EQ(oprTransaction.renderResourceToken, token);
    ASSERT_EQ(oprTransaction.bitmapBindings[0].id, bmp1.id);
    ASSERT_EQ(oprTransaction.bitmapBindings[0].buffer, sharedBuffer);
    ASSERT_EQ(oprTransaction.bitmapBindings[1].id, bmp2.id);
    ASSERT_EQ(oprTransaction.bitmapBindings[1].buffer, sharedBuffer);

    // Register transaction with OoprServer
    sp<OoprServer> ooprServer = sp<OoprServer>::make();
    std::shared_ptr<OoprServerCache> serverCache = ooprServer->getCache(token);
    ooprServer->handleOoprTransaction(oprTransaction);

    // Replay on server
    drainRenderCommandBuffer(serverCache.get(), &mRenderCommandBufferConsumer,
                             std::numeric_limits<uint64_t>::max());

    // Verify both bitmaps on server exist and hold the shared graphic buffer
    auto bitIt1 = serverCache->bitmaps.find(bmp1);
    ASSERT_NE(bitIt1, serverCache->bitmaps.end());
    ASSERT_NE(bitIt1->second.graphicBuffer.get(), nullptr);
    ASSERT_EQ(bitIt1->second.graphicBuffer->getId(), sharedBuffer->getId());

    auto bitIt2 = serverCache->bitmaps.find(bmp2);
    ASSERT_NE(bitIt2, serverCache->bitmaps.end());
    ASSERT_NE(bitIt2->second.graphicBuffer.get(), nullptr);
    ASSERT_EQ(bitIt2->second.graphicBuffer->getId(), sharedBuffer->getId());
}

TEST_F(IPCRecordingCanvasTest, MergedTransactionRoutesBitmapBindingsToDifferentTokens)
        NO_THREAD_SAFETY_ANALYSIS {
    sp<GraphicBuffer> buffer1 =
            sp<GraphicBuffer>::make(50u, 50u, PIXEL_FORMAT_RGBA_8888, 1u,
                                    (uint64_t)(GraphicBuffer::USAGE_HW_TEXTURE |
                                               GraphicBuffer::USAGE_SW_READ_OFTEN),
                                    std::string("Buffer1"));
    sp<GraphicBuffer> buffer2 =
            sp<GraphicBuffer>::make(60u, 60u, PIXEL_FORMAT_RGBA_8888, 1u,
                                    (uint64_t)(GraphicBuffer::USAGE_HW_TEXTURE |
                                               GraphicBuffer::USAGE_SW_READ_OFTEN),
                                    std::string("Buffer2"));

    struct TestCacheBinder : public BBinder {
        status_t linkToDeath(const sp<DeathRecipient>&, void*, uint32_t) override {
            return OK;
        }
    };
    sp<IBinder> token1 = sp<TestCacheBinder>::make();
    sp<IBinder> token2 = sp<TestCacheBinder>::make();

    sp<OoprServer> ooprServer = sp<OoprServer>::make();
    std::shared_ptr<OoprServerCache> cache1 = ooprServer->getCache(token1);
    std::shared_ptr<OoprServerCache> cache2 = ooprServer->getCache(token2);
    ASSERT_NE(cache1, nullptr);
    ASSERT_NE(cache2, nullptr);
    ASSERT_NE(cache1, cache2);

    // Create transactions with bindings belonging to different tokens
    std::vector<gui::OoprTransaction> ooprTransactions;
    gui::OoprTransaction ooprTx1;
    ooprTx1.renderResourceToken = token1;
    ooprTx1.bitmapBindings.push_back(
            gui::OoprTransaction::HardwareBitmapBinding{.id = 101, .buffer = buffer1});
    ooprTransactions.push_back(ooprTx1);

    gui::OoprTransaction ooprTx2;
    ooprTx2.renderResourceToken = token2;
    ooprTx2.bitmapBindings.push_back(
            gui::OoprTransaction::HardwareBitmapBinding{.id = 202, .buffer = buffer2});
    ooprTransactions.push_back(ooprTx2);

    for (const auto& ooprTx : ooprTransactions) {
        ooprServer->handleOoprTransaction(ooprTx);
    }

    // Verify binding 101 was routed to cache1 and 202 was routed to cache2
    EXPECT_EQ(cache1->mPendingBitmapBindings.size(), 1u);
    EXPECT_NE(cache1->mPendingBitmapBindings.find(OoprBitmapHandle{.id = 101}),
              cache1->mPendingBitmapBindings.end());
    EXPECT_EQ(cache1->mPendingBitmapBindings.find(OoprBitmapHandle{.id = 202}),
              cache1->mPendingBitmapBindings.end());

    EXPECT_EQ(cache2->mPendingBitmapBindings.size(), 1u);
    EXPECT_NE(cache2->mPendingBitmapBindings.find(OoprBitmapHandle{.id = 202}),
              cache2->mPendingBitmapBindings.end());
    EXPECT_EQ(cache2->mPendingBitmapBindings.find(OoprBitmapHandle{.id = 101}),
              cache2->mPendingBitmapBindings.end());
}

TEST_F(IPCRecordingCanvasTest, GetCacheRejectsDeadBinder) {
    struct DeadBinder : public BBinder {
        status_t linkToDeath(const sp<DeathRecipient>&, void*, uint32_t) override {
            return DEAD_OBJECT;
        }
    };
    sp<OoprServer> ooprServer = sp<OoprServer>::make();
    sp<IBinder> deadToken = sp<DeadBinder>::make();
    std::shared_ptr<OoprServerCache> serverCache = ooprServer->getCache(deadToken);
    EXPECT_EQ(serverCache, nullptr);
}

static void expectBitmapsMatch(const SkBitmap& expected, const SkBitmap& actual) {
    ASSERT_EQ(expected.width(), actual.width());
    ASSERT_EQ(expected.height(), actual.height());
    for (int y = 0; y < expected.height(); ++y) {
        for (int x = 0; x < expected.width(); ++x) {
            if (expected.getColor(x, y) != actual.getColor(x, y)) {
                ADD_FAILURE() << "Colors mismatch at (" << x << ", " << y
                              << ") Expected: " << std::hex << expected.getColor(x, y)
                              << " Actual: " << actual.getColor(x, y);
                return;
            }
        }
    }
}

TEST_F(IPCRecordingCanvasTest, DestructiveBlendModeSetsIsolationFlag) {
    auto producer = mIPCRecordingCanvas.getRenderCommandBufferProducer();
    mIPCRecordingCanvas.startRecording(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE);

    auto frame = producer->getRenderRegion()->mCmds.getReadPtr();
    EXPECT_FALSE(frame->mRequiresIsolation);

    // Draw something normally
    SkPaint bluePaint;
    bluePaint.setColor(SK_ColorBLUE);
    mIPCRecordingCanvas.drawRect(SkRect::MakeWH(100, 100), bluePaint);
    EXPECT_FALSE(frame->mRequiresIsolation);

    // Draw with clear mode (destructive blend mode)
    SkPaint clearPaint;
    clearPaint.setBlendMode(SkBlendMode::kClear);
    mIPCRecordingCanvas.drawRect(SkRect::MakeLTRB(20, 20, 80, 80), clearPaint);
    EXPECT_TRUE(frame->mRequiresIsolation);

    mIPCRecordingCanvas.endRecording();

    // Verify both operations were recorded in DrawingOps
    int drawOpCount = 0;
    for (const auto* op = frame->mDrawingOps.mHead.get(); op; op = op->next.get()) {
        drawOpCount++;
    }
    EXPECT_EQ(drawOpCount, 2);
}

TEST_F(IPCRecordingCanvasTest, OffscreenLayerClearDoesNotSetIsolationFlag) {
    auto doDraw = [&](SkCanvas* canvas) {
        auto ipcCanvas = static_cast<IPCRecordingCanvas*>(canvas);
        OoprNodeHandle handle = {1};
        ipcCanvas->createNode(handle);
        ipcCanvas->setNodeSurface(handle, 100, 100);

        ipcCanvas->beginRenderTarget(handle);
        // Clear draw in an offscreen layer should NOT set mRequiresIsolation
        // because offscreen layers render to their own isolated SkSurface.
        SkPaint clearPaint;
        clearPaint.setBlendMode(SkBlendMode::kClear);
        ipcCanvas->drawRect(SkRect::MakeWH(50, 50), clearPaint);
        ipcCanvas->endRenderTarget();

        // Main canvas draw
        SkPaint bluePaint;
        bluePaint.setColor(SK_ColorBLUE);
        ipcCanvas->drawRect(SkRect::MakeWH(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE), bluePaint);
    };

    mIPCCanvasBackend.canvas->clear(SK_ColorRED);

    auto producer = mIPCRecordingCanvas.getRenderCommandBufferProducer();
    uint64_t frameId = producer->getProducerFrameId() + 1;
    mIPCRecordingCanvas.startRecording(512, 512);
    doDraw(&mIPCRecordingCanvas);
    mIPCRecordingCanvas.endRecording();

    auto frame = producer->getRenderRegion()->mCmds.getReadPtr();
    EXPECT_FALSE(frame->mRequiresIsolation);

    // Verify mOffscreenPasses has the clear draw rect op
    bool foundLayerDrawRect = false;
    for (const auto* pass = frame->mOffscreenPasses.mHead.get(); pass; pass = pass->next.get()) {
        for (const auto* op = pass->drawingOps.mHead.get(); op; op = op->next.get()) {
            if (op->type == kOoprOpType_DrawRectOp) {
                foundLayerDrawRect = true;
                break;
            }
        }
    }
    EXPECT_TRUE(foundLayerDrawRect);

    drainRenderCommandBuffer(&mServerCache, &mRenderCommandBufferConsumer, frameId,
                             mServerCache.funcs);
    renderCommandBufferToCanvas(&mServerCache, &mRenderCommandBufferConsumer,
                                mIPCCanvasBackend.canvas, frameId, mServerCache.funcs);

    SkBitmap actual;
    actual.allocN32Pixels(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE);
    readPixelsFromBackend(actual);

    SkBitmap expected;
    expected.allocN32Pixels(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE);
    SkCanvas expectedCanvas(expected);
    expectedCanvas.clear(SK_ColorRED);
    SkPaint bluePaint;
    bluePaint.setColor(SK_ColorBLUE);
    expectedCanvas.drawRect(SkRect::MakeWH(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE), bluePaint);

    expectBitmapsMatch(expected, actual);
}

TEST_F(IPCRecordingCanvasTest, ClearOpIsolatesLayerAndPreservesBackground) {
    SkRect hole = SkRect::MakeLTRB(100, 100, 200, 200);

    auto doDraw = [&](SkCanvas* c) {
        SkPaint bluePaint;
        bluePaint.setColor(SK_ColorBLUE);
        c->drawRect(SkRect::MakeWH(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE), bluePaint);

        SkPaint clearPaint;
        clearPaint.setBlendMode(SkBlendMode::kClear);
        c->drawRect(hole, clearPaint);
    };

    mIPCCanvasBackend.canvas->clear(SK_ColorRED);
    renderWithIPCCanvas(doDraw);

    SkBitmap actual;
    actual.allocN32Pixels(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE);
    readPixelsFromBackend(actual);

    // Create expected result: isolated layer composited onto RED background
    SkBitmap expected;
    expected.allocN32Pixels(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE);
    SkCanvas expectedCanvas(expected);
    expectedCanvas.clear(SK_ColorRED);
    expectedCanvas.saveLayer(nullptr, nullptr);
    SkPaint bluePaint;
    bluePaint.setColor(SK_ColorBLUE);
    expectedCanvas.drawRect(SkRect::MakeWH(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE), bluePaint);
    SkPaint clearPaint;
    clearPaint.setBlendMode(SkBlendMode::kClear);
    expectedCanvas.drawRect(hole, clearPaint);
    expectedCanvas.restore();

    expectBitmapsMatch(expected, actual);
}

TEST_F(IPCRecordingCanvasTest, DstOutIsolatesLayerAndPreservesBackground) {
    SkRect hole = SkRect::MakeLTRB(100, 100, 200, 200);

    auto doDraw = [&](SkCanvas* c) {
        SkPaint bluePaint;
        bluePaint.setColor(SK_ColorBLUE);
        c->drawRect(SkRect::MakeWH(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE), bluePaint);

        SkPaint dstOutPaint;
        dstOutPaint.setColor(SK_ColorBLACK);
        dstOutPaint.setBlendMode(SkBlendMode::kDstOut);
        c->drawRect(hole, dstOutPaint);
    };

    mIPCCanvasBackend.canvas->clear(SK_ColorRED);
    renderWithIPCCanvas(doDraw);

    SkBitmap actual;
    actual.allocN32Pixels(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE);
    readPixelsFromBackend(actual);

    // Create expected result: isolated layer composited onto RED background
    SkBitmap expected;
    expected.allocN32Pixels(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE);
    SkCanvas expectedCanvas(expected);
    expectedCanvas.clear(SK_ColorRED);
    expectedCanvas.saveLayer(nullptr, nullptr);
    SkPaint bluePaint;
    bluePaint.setColor(SK_ColorBLUE);
    expectedCanvas.drawRect(SkRect::MakeWH(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE), bluePaint);
    SkPaint dstOutPaint;
    dstOutPaint.setColor(SK_ColorBLACK);
    dstOutPaint.setBlendMode(SkBlendMode::kDstOut);
    expectedCanvas.drawRect(hole, dstOutPaint);
    expectedCanvas.restore();

    expectBitmapsMatch(expected, actual);
}

TEST_F(IPCRecordingCanvasTest, ClearOpRRectIsolatesLayerAndPreservesBackground) {
    SkRRect hole = SkRRect::MakeRectXY(SkRect::MakeLTRB(100, 100, 200, 200), 20, 20);

    auto doDraw = [&](SkCanvas* c) {
        SkPaint bluePaint;
        bluePaint.setColor(SK_ColorBLUE);
        c->drawRect(SkRect::MakeWH(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE), bluePaint);

        SkPaint clearPaint;
        clearPaint.setBlendMode(SkBlendMode::kClear);
        c->drawRRect(hole, clearPaint);
    };

    mIPCCanvasBackend.canvas->clear(SK_ColorRED);
    renderWithIPCCanvas(doDraw);

    // Create expected result
    sk_sp<SkSurface> expectedSurface = createTestSurface(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE);
    expectedSurface->getCanvas()->clear(SK_ColorRED);
    expectedSurface->getCanvas()->saveLayer(nullptr, nullptr);
    SkPaint bluePaint;
    bluePaint.setColor(SK_ColorBLUE);
    expectedSurface->getCanvas()->drawRect(SkRect::MakeWH(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE),
                                           bluePaint);
    SkPaint clearPaint;
    clearPaint.setBlendMode(SkBlendMode::kClear);
    expectedSurface->getCanvas()->drawRRect(hole, clearPaint);
    expectedSurface->getCanvas()->restore();

    compareSurfaces(expectedSurface, mIPCCanvasBackend.surface, "ClearOpRRectIsolation",
                    mServerCache.funcs);
}

TEST_F(IPCRecordingCanvasTest, DestroyedNodesAndBitmapsCleanedUpOnDrain) {
    OoprNodeHandle nodeHandle{.id = 789};
    OoprBitmapHandle bmpHandle{.id = 101112};

    // Frame 1: Create node and bitmap on client
    mClientCache.createNode(nodeHandle);
    mClientCache.createBitmap(bmpHandle);

    SkBitmap heapBmp;
    heapBmp.allocN32Pixels(50, 50);
    heapBmp.eraseColor(SK_ColorGREEN);
    mClientCache.setBitmapHeapBitmap(bmpHandle, heapBmp);

    mIPCRecordingCanvas.startRecording(512, 512);
    gui::OoprTransaction tx1;
    mClientCache.flushToCanvasAndBuildTransaction(&mIPCRecordingCanvas, tx1);
    mIPCRecordingCanvas.drawColor(SK_ColorWHITE);
    mIPCRecordingCanvas.endRecording();

    EXPECT_EQ(mClientCache.getStats().nodeCount, 1u);
    EXPECT_EQ(mClientCache.getStats().bitmapCount, 1u);

    // Server drains and renders frame 1
    drainRenderCommandBuffer(&mServerCache, &mRenderCommandBufferConsumer, 1, mServerCache.funcs);
    renderCommandBufferToCanvas(&mServerCache, &mRenderCommandBufferConsumer,
                                mIPCCanvasBackend.canvas, 1, mServerCache.funcs);

    EXPECT_EQ(mServerCache.getStats().nodeCount, 1u);
    EXPECT_EQ(mServerCache.getStats().bitmapCount, 1u);

    // Frame 2: Client destroys node and bitmap
    mClientCache.destroyNode(nodeHandle);
    mClientCache.destroyBitmap(bmpHandle);

    mIPCRecordingCanvas.startRecording(512, 512);
    gui::OoprTransaction tx2;
    mClientCache.flushToCanvasAndBuildTransaction(&mIPCRecordingCanvas, tx2);
    mIPCRecordingCanvas.drawColor(SK_ColorBLUE);
    mIPCRecordingCanvas.endRecording();

    // Client cache has erased them locally
    EXPECT_EQ(mClientCache.getStats().nodeCount, 0u);
    EXPECT_EQ(mClientCache.getStats().bitmapCount, 0u);

    // Frame 3: Client records another frame so frame 2 will be drained and popped
    mIPCRecordingCanvas.startRecording(512, 512);
    gui::OoprTransaction tx3;
    mClientCache.flushToCanvasAndBuildTransaction(&mIPCRecordingCanvas, tx3);
    mIPCRecordingCanvas.drawColor(SK_ColorRED);
    mIPCRecordingCanvas.endRecording();

    // Drain up to frame 3 -> Frame 2 is popped, running cleanup ops
    drainRenderCommandBuffer(&mServerCache, &mRenderCommandBufferConsumer, 3, mServerCache.funcs);
    renderCommandBufferToCanvas(&mServerCache, &mRenderCommandBufferConsumer,
                                mIPCCanvasBackend.canvas, 3, mServerCache.funcs);

    // Server cache has now cleanly erased the destroyed node and bitmap
    EXPECT_EQ(mServerCache.getStats().nodeCount, 0u);
    EXPECT_EQ(mServerCache.getStats().bitmapCount, 0u);
}

} // namespace android
