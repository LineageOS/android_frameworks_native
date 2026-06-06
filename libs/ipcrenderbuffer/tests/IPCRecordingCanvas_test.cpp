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
#include <gui/GraphicBuffersRegisterInfo.h>
#include <gui/OoprQueue.h>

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
#include <SkRuntimeEffect.h>
#include <SkStream.h>
#include <SkString.h>
#include <SkSurface.h>
#include <SkTextBlob.h>
#include <SkTypeface.h>

#include "src/ports/SkFontMgr_custom.h"

namespace android {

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

struct SoftwareSurfaceAndCanvas {
    SoftwareSurfaceAndCanvas(int width, int height) {
        SkImageInfo info = SkImageInfo::MakeN32Premul(width, height); // Example size
        const size_t minRowBytes = info.minRowBytes();
        const size_t size = info.computeMinByteSize();
        pixels = new SkPMColor[size];

        // Create SkSurface using SkSurfaces::WrapPixels
        surface = SkSurfaces::WrapPixels(info, pixels, minRowBytes);
        if (!surface) {
            ALOGE("Failed to create SkSurface with SkSurfaces::WrapPixels");
            delete[] pixels;
            canvas = nullptr;
            surface = nullptr;
            return;
        }
        canvas = surface->getCanvas(); // Get Canvas from the Surface
    }
    ~SoftwareSurfaceAndCanvas() { delete[] pixels; }
    sk_sp<SkSurface> surface;
    SkCanvas* canvas;
    SkPMColor* pixels;
};

bool compareData(const sk_sp<SkData>& a, const sk_sp<SkData>& b) {
    if (a->size() != b->size()) {
        return false;
    }
    return (memcmp(a->data(), b->data(), a->size()) == 0);
}

sk_sp<SkData> surfaceToPNGData(const sk_sp<SkSurface>& surface) {
    sk_sp<SkImage> image = surface->makeImageSnapshot();
    if (!image) {
        ALOGE("Failed to create image snapshot");
        return nullptr;
    }

    SkPngEncoder::Options options;
    return SkPngEncoder::Encode(nullptr, image.get(), options);
}

bool compareSurfaces(const sk_sp<SkSurface>& a, const sk_sp<SkSurface>& b, const char* testName) {
    auto da = surfaceToPNGData(a);
    auto db = surfaceToPNGData(b);

    std::string screenshotPrefix(testName);

    SkPixmap pixmapA;
    a->peekPixels(&pixmapA);
    writePng(screenshotPrefix + "_direct.png", pixmapA.addr(), a->width(), a->height(),
             pixmapA.rowBytes());

    SkPixmap pixmapB;
    b->peekPixels(&pixmapB);
    writePng(screenshotPrefix + "_ipc.png", pixmapB.addr(), b->width(), b->height(),
             pixmapB.rowBytes());

    return compareData(da, db);
}

class IPCRecordingCanvasTest : public ::testing::Test {
public:
    IPCRecordingCanvasTest()
          : mDirectCanvas(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE),
            mIPCCanvasBackend(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE),
            mIPCRecordingCanvas(mClientCache) {}

protected:
    void SetUp() override {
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
        doDraw(&mIPCRecordingCanvas);
        mIPCRecordingCanvas.endRecording();
        renderCommandBufferToCanvas(&mServerCache, &mRenderCommandBufferConsumer,
                                    mIPCCanvasBackend.canvas, frameId);
    }

    bool compareRendering(const std::function<void(SkCanvas*)>& doDraw, const char* testName) {
        doDraw(mDirectCanvas.canvas);
        renderWithIPCCanvas(doDraw);
        return compareSurfaces(mDirectCanvas.surface, mIPCCanvasBackend.surface, testName);
    }

    SoftwareSurfaceAndCanvas mDirectCanvas;
    SoftwareSurfaceAndCanvas mIPCCanvasBackend;
    IPCRecordingCanvas mIPCRecordingCanvas;
    RenderCommandBufferConsumer mRenderCommandBufferConsumer;
    OoprClientCache mClientCache;
    OoprServerCache mServerCache;
};

TEST_F(IPCRecordingCanvasTest, ClearToRed) {
    auto clearToRed = [&](SkCanvas* c) { c->clear(SK_ColorRED); };
    ASSERT_TRUE(compareRendering(clearToRed, "ClearToRed"));
}

TEST_F(IPCRecordingCanvasTest, DrawRect) {
    auto drawRect = [&](SkCanvas* c) {
        SkPaint paint;
        paint.setColor(SK_ColorBLUE);
        c->drawRect(SkRect::MakeWH(100, 100), paint);
    };
    ASSERT_TRUE(compareRendering(drawRect, "DrawRect"));
}

TEST_F(IPCRecordingCanvasTest, DrawOval) {
    auto drawOval = [&](SkCanvas* c) {
        SkPaint paint;
        paint.setColor(SK_ColorGREEN);
        c->drawOval(SkRect::MakeWH(100, 150), paint);
    };
    ASSERT_TRUE(compareRendering(drawOval, "DrawOval"));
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
    ASSERT_TRUE(compareRendering(translateAndDraw, "Translate"));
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
    ASSERT_TRUE(compareRendering(scaleAndDraw, "Scale"));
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
    ASSERT_TRUE(compareRendering(clipAndDraw, "ClipRect"));
}

TEST_F(IPCRecordingCanvasTest, DrawPaint) {
    auto drawPaint = [&](SkCanvas* c) {
        SkPaint paint;
        paint.setColor(SK_ColorBLACK);
        c->drawPaint(paint);
    };
    ASSERT_TRUE(compareRendering(drawPaint, "DrawPaint"));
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
    ASSERT_TRUE(compareRendering(drawTextBlob, "DrawTextBlob"));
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
    ASSERT_TRUE(compareRendering(drawPath, "DrawPath"));
}

TEST_F(IPCRecordingCanvasTest, DrawRegion) {
    auto drawRegion = [&](SkCanvas* c) {
        SkPaint paint;
        paint.setColor(SK_ColorBLUE);
        SkRegion region(SkIRect::MakeLTRB(20, 20, 80, 80));
        region.op(SkIRect::MakeLTRB(50, 50, 120, 120), SkRegion::kXOR_Op);
        c->drawRegion(region, paint);
    };
    ASSERT_TRUE(compareRendering(drawRegion, "DrawRegion"));
}

TEST_F(IPCRecordingCanvasTest, DrawArc) {
    auto drawArc = [&](SkCanvas* c) {
        SkPaint paint;
        paint.setColor(SK_ColorGREEN);
        paint.setStyle(SkPaint::kStroke_Style);
        paint.setStrokeWidth(5);
        c->drawArc(SkRect::MakeLTRB(10, 10, 150, 150), 45, 270, true, paint);
    };
    ASSERT_TRUE(compareRendering(drawArc, "DrawArc"));
}

TEST_F(IPCRecordingCanvasTest, DrawRRect) {
    auto drawRRect = [&](SkCanvas* c) {
        SkPaint paint;
        paint.setColor(SK_ColorMAGENTA);
        SkRRect rrect = SkRRect::MakeRectXY(SkRect::MakeLTRB(20, 20, 180, 120), 20, 20);
        c->drawRRect(rrect, paint);
    };
    ASSERT_TRUE(compareRendering(drawRRect, "DrawRRect"));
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
    ASSERT_TRUE(compareRendering(drawPoints, "DrawPoints"));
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
    ASSERT_TRUE(compareRendering(drawPatch, "DrawPatch"));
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
    ASSERT_TRUE(compareRendering(drawStrokeMiter, "StrokeMiter"));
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
    ASSERT_TRUE(compareRendering(drawStrokeCap, "StrokeCap"));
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
    ASSERT_TRUE(compareRendering(drawStrokeJoin, "StrokeJoin"));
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
    ASSERT_TRUE(compareRendering(drawAntiAlias, "AntiAlias"));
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
    ASSERT_TRUE(compareRendering(drawVertices, "DrawVertices"));
}
#endif

TEST_F(IPCRecordingCanvasTest, RenderTarget) {
    const uint32_t width = 100;
    const uint32_t height = 100;

    // Register in Server Cache
    OoprNodeHandle nodeHandle{.id = 123, .kind = kOoprNodeKind_RenderNode};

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
    renderCommandBufferToCanvas(&mServerCache, &mRenderCommandBufferConsumer,
                                mIPCCanvasBackend.canvas,
                                mIPCRecordingCanvas.getRenderCommandBufferProducer()
                                        ->getProducerFrameId());

    // Verify
    sk_sp<SkSurface> expectedSurface =
            SkSurfaces::Raster(SkImageInfo::MakeN32Premul(width, height));
    expectedSurface->getCanvas()->clear(SK_ColorRED);

    ASSERT_TRUE(compareSurfaces(expectedSurface, mServerCache.nodes[nodeHandle].surface,
                                "RenderTarget"));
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
    ASSERT_TRUE(compareRendering(drawDashedLine, "DashedLine"));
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
    ASSERT_TRUE(compareRendering(drawSkSL, "SkSLShader"));
}

TEST_F(IPCRecordingCanvasTest, ImageShader) {
    const uint32_t width = 100;
    const uint32_t height = 100;
    sk_sp<SkSurface> surface = SkSurfaces::Raster(SkImageInfo::MakeN32Premul(width, height));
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
    ASSERT_TRUE(compareRendering(drawImageShader, "ImageShader"));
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
    ASSERT_TRUE(compareRendering(drawShadowLayer, "ShadowLayer"));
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
    ASSERT_TRUE(compareRendering(drawSaveLayer, "SaveLayer"));
}

TEST_F(IPCRecordingCanvasTest, ImageFilter) {
    auto drawImageFilter = [&](SkCanvas* c) {
        SkPaint paint;
        sk_sp<SkImageFilter> filter = SkImageFilters::Blur(5.0f, 5.0f, nullptr);
        paint.setImageFilter(filter);
        c->drawRect(SkRect::MakeXYWH(50, 50, 100, 100), paint);
    };
    ASSERT_TRUE(compareRendering(drawImageFilter, "ImageFilter"));
}

TEST_F(IPCRecordingCanvasTest, CreateAndRenderToSurface) {
    const uint32_t width = 100;
    const uint32_t height = 100;

    // On client, we create a surface of the same size to satisfy
    // IPCRecordingCanvas::beginRenderTarget
    sk_sp<SkSurface> clientSurface = SkSurfaces::Raster(SkImageInfo::MakeN32Premul(width, height));
    OoprNodeHandle nodeHandle{.id = 123, .kind = kOoprNodeKind_RenderNode};

    // Record
    mIPCRecordingCanvas.startRecording(0, 0);
    mIPCRecordingCanvas.createNode(nodeHandle);
    mIPCRecordingCanvas.setNodeSurface(nodeHandle, width, height);
    mIPCRecordingCanvas.beginRenderTarget(nodeHandle);
    mIPCRecordingCanvas.drawColor(SK_ColorBLUE);
    mIPCRecordingCanvas.endRenderTarget();
    mIPCRecordingCanvas.endRecording();

    // Replay
    renderCommandBufferToCanvas(&mServerCache, &mRenderCommandBufferConsumer,
                                mIPCCanvasBackend.canvas,
                                mIPCRecordingCanvas.getRenderCommandBufferProducer()
                                        ->getProducerFrameId());

    // Verify
    auto it = mServerCache.nodes.find(nodeHandle);
    ASSERT_NE(it, mServerCache.nodes.end());
    sk_sp<SkSurface> serverSurface = it->second.surface;
    ASSERT_TRUE(serverSurface != nullptr);

    SoftwareSurfaceAndCanvas expectedSurface(width, height);
    expectedSurface.canvas->clear(SK_ColorBLUE);

    ASSERT_TRUE(
            compareSurfaces(expectedSurface.surface, serverSurface, "CreateAndRenderToSurface"));
}

TEST_F(IPCRecordingCanvasTest, FrameSkippingPreservesOffscreen) {
    auto producer = mIPCRecordingCanvas.getRenderCommandBufferProducer();
    auto region = producer->getRenderRegion();

    mIPCRecordingCanvas.startRecording(512, 512);

    // 2. Create an offscreen buffer and surface
    SkImageInfo offscreenInfo = SkImageInfo::MakeN32Premul(100, 100);
    sk_sp<SkSurface> offscreenSurface = SkSurfaces::Raster(offscreenInfo);
    OoprNodeHandle nodeHandle{.id = 456, .kind = kOoprNodeKind_RenderNode};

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
    drainRenderCommandBuffer(&mServerCache, &mRenderCommandBufferConsumer, 2);

    renderCommandBufferToCanvas(&mServerCache, &mRenderCommandBufferConsumer,
                                mIPCCanvasBackend.canvas, 2);

    // If skipping works correctly, the canvas should be entirely BLUE (Frame 2),
    // and Frame 1's main render target should have been dropped.
    // We check the center pixel to ensure it is blue.
    SoftwareSurfaceAndCanvas expectedCanvas(512, 512);
    expectedCanvas.canvas->clear(SK_ColorBLUE);

    EXPECT_TRUE(compareSurfaces(expectedCanvas.surface, mIPCCanvasBackend.surface, "FrameSkipping"))
            << "Canvas did not contain Frame 2's blue color. Frame skipping may have failed.";

    auto it = mServerCache.nodes.find(nodeHandle);
    ASSERT_NE(it, mServerCache.nodes.end());
    sk_sp<SkSurface> serverOffscreenSurface = it->second.surface;
    ASSERT_TRUE(serverOffscreenSurface != nullptr);

    SoftwareSurfaceAndCanvas expectedOffscreenCanvas(100, 100);
    SkPaint pOffscreenExpected;
    pOffscreenExpected.setColor(SK_ColorGREEN);
    expectedOffscreenCanvas.canvas->drawRect(SkRect::MakeWH(10, 10), pOffscreenExpected);

    EXPECT_TRUE(compareSurfaces(expectedOffscreenCanvas.surface, serverOffscreenSurface,
                                "FrameSkippingOffscreen"))
            << "Offscreen surface did not contain green rect. Offscreen drawing may have been "
               "skipped.";
}

TEST_F(IPCRecordingCanvasTest, FrameDependenciesResolveCorrectly) {
    auto producer = mIPCRecordingCanvas.getRenderCommandBufferProducer();

    // 1. Create a bitmap to be uploaded
    SkBitmap uploadedBitmap;
    uploadedBitmap.allocN32Pixels(100, 100);
    uploadedBitmap.eraseColor(SK_ColorRED);
    sk_sp<SkImage> uploadedImage = uploadedBitmap.asImage();
    uint32_t uploadImageId = uploadedImage->uniqueID();
    OoprNodeHandle uploadHandle{.id = 789, .kind = kOoprNodeKind_RenderNode};
    mClientCache.createNode(uploadHandle);
    mClientCache.bindSkImage(uploadedImage, {uploadHandle, kOoprNodeImageIndex_Raw});

    // 2. Create an offscreen buffer and surface
    SkImageInfo offscreenInfo = SkImageInfo::MakeN32Premul(100, 100);
    sk_sp<SkSurface> offscreenSurface = SkSurfaces::Raster(offscreenInfo);
    OoprNodeHandle offscreenHandle{.id = 101, .kind = kOoprNodeKind_RenderNode};

    // Register in Client Cache (so canvas can serialize it)
    mClientCache.createNode(offscreenHandle);
    mClientCache.bindSkImage(offscreenSurface->makeImageSnapshot(),
                             {offscreenHandle, kOoprNodeImageIndex_Raw});

    // Record frame
    mIPCRecordingCanvas.startRecording(512, 512);
    mIPCRecordingCanvas.createNode(uploadHandle);
    mIPCRecordingCanvas.setNodeHeapBitmap(uploadHandle, uploadedBitmap);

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

    sk_sp<SkImage> offscreenSnapshot = offscreenSurface->makeImageSnapshot();
    mIPCRecordingCanvas.drawImageRect(offscreenSnapshot.get(), SkRect::MakeXYWH(0, 0, 100, 100),
                                      SkRect::MakeXYWH(250, 50, 100, 100), SkSamplingOptions(),
                                      nullptr, SkCanvas::kStrict_SrcRectConstraint);
    mIPCRecordingCanvas.endRecording();

    renderCommandBufferToCanvas(&mServerCache, &mRenderCommandBufferConsumer,
                                mIPCCanvasBackend.canvas, 1);

    // Verify
    SoftwareSurfaceAndCanvas expectedCanvas(512, 512);
    expectedCanvas.canvas->clear(SK_ColorWHITE);

    SkPaint redPaint;
    redPaint.setColor(SK_ColorRED);
    expectedCanvas.canvas->drawRect(SkRect::MakeXYWH(50, 50, 100, 100), redPaint);

    SkPaint greenPaint;
    greenPaint.setColor(SK_ColorGREEN);
    expectedCanvas.canvas->drawRect(SkRect::MakeXYWH(250, 50, 100, 100), greenPaint);

    EXPECT_TRUE(compareSurfaces(expectedCanvas.surface, mIPCCanvasBackend.surface,
                                "FrameDependenciesResolveCorrectly"))
            << "Canvas did not correctly resolve offscreen render target and uploaded bitmap.";
}

TEST_F(IPCRecordingCanvasTest, DrawBehind) {
    auto drawBehind = [&](SkCanvas* c) {
        SkPaint paint;
        paint.setColor(SK_ColorRED);
        SkCanvasPriv::DrawBehind(c, paint);
    };
    ASSERT_TRUE(compareRendering(drawBehind, "DrawBehind"));
}

TEST_F(IPCRecordingCanvasTest, SaveBehind) {
    auto saveBehind = [&](SkCanvas* c) {
        SkRect subset = SkRect::MakeXYWH(50, 50, 100, 100);
        SkAndroidFrameworkUtils::SaveBehind(c, &subset);
        c->drawColor(SK_ColorGREEN);
        c->restore();
    };
    ASSERT_TRUE(compareRendering(saveBehind, "SaveBehind"));
}

TEST_F(IPCRecordingCanvasTest, SetNodeSurfaceFilter) {
    const uint32_t width = 100;
    const uint32_t height = 100;

    OoprNodeHandle nodeHandle{.id = 456, .kind = kOoprNodeKind_RenderNode};

    mClientCache.createNode(nodeHandle);

    mIPCRecordingCanvas.startRecording(width, height);

    // Register and populate surface via recording
    mIPCRecordingCanvas.createNode(nodeHandle);
    mIPCRecordingCanvas.setNodeSurface(nodeHandle, width, height);
    mIPCRecordingCanvas.beginRenderTarget(nodeHandle);
    mIPCRecordingCanvas.drawColor(SK_ColorGREEN);
    mIPCRecordingCanvas.endRenderTarget();

    SkPaint paint;
    sk_sp<SkImageFilter> filter = SkImageFilters::Blur(5.0f, 5.0f, nullptr);
    paint.setImageFilter(filter);

    SkIRect subset = SkIRect::MakeWH(50, 50);
    SkIRect clipBounds = SkIRect::MakeWH(100, 100);

    mIPCRecordingCanvas.setNodeSurfaceFilter(nodeHandle, subset, clipBounds, paint);

    mIPCRecordingCanvas.endRecording();

    renderCommandBufferToCanvas(&mServerCache, &mRenderCommandBufferConsumer,
                                mIPCCanvasBackend.canvas,
                                mIPCRecordingCanvas.getRenderCommandBufferProducer()
                                        ->getProducerFrameId());

    // The surface should now have an image updated with the filtered snapshot
    ASSERT_NE(mServerCache.nodes[nodeHandle].images[kOoprNodeImageIndex_Filter].get(), nullptr);
}

TEST_F(IPCRecordingCanvasTest, SharedGraphicBuffer) NO_THREAD_SAFETY_ANALYSIS {
    // Create a shared GraphicBuffer
    sp<GraphicBuffer> sharedBuffer =
            sp<GraphicBuffer>::make(100u, 100u, PIXEL_FORMAT_RGBA_8888, 1u,
                                    (uint64_t)(GraphicBuffer::USAGE_HW_TEXTURE |
                                               GraphicBuffer::USAGE_SW_READ_OFTEN |
                                               GraphicBuffer::USAGE_SW_WRITE_OFTEN),
                                    std::string("SharedGraphicBufferTest"));
    ASSERT_NE(sharedBuffer, nullptr);
    uint64_t bufferId = sharedBuffer->getId();

    // Assign the same buffer to two different nodes in the client cache
    OoprNodeHandle handle1{.id = 1, .kind = kOoprNodeKind_HwuiBitmap};
    OoprNodeHandle handle2{.id = 2, .kind = kOoprNodeKind_HwuiBitmap};

    mClientCache.createNode(handle1);
    mClientCache.createNode(handle2);

    mClientCache.setNodeGraphicBuffer(handle1, sharedBuffer);
    mClientCache.setNodeGraphicBuffer(handle2, sharedBuffer);

    // Verify client-side refcount
    ASSERT_EQ(mClientCache.textures[bufferId].refCount, 2u);
    ASSERT_FALSE(mClientCache.textures[bufferId].sent);

    // Flush to canvas
    mIPCRecordingCanvas.startRecording(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE);
    std::vector<sp<GraphicBuffer>> buffersToRegister =
            mClientCache.flushToCanvas(&mIPCRecordingCanvas);
    mIPCRecordingCanvas.endRecording();

    // Verify only one buffer is in the registration list
    ASSERT_EQ(buffersToRegister.size(), 1u);
    ASSERT_EQ(buffersToRegister[0]->getId(), bufferId);
    ASSERT_TRUE(mClientCache.textures[bufferId].sent);

    // Register buffer with OoprServer
    sp<OoprServer> ooprServer = sp<OoprServer>::make();
    gui::GraphicBuffersRegisterInfo info;
    info.buffers = buffersToRegister;
    info.renderResourceToken = new BBinder();
    ooprServer->queueRegisterGraphicBuffers(info);
    ooprServer->processPendingOperations();

    std::shared_ptr<OoprServerCache> serverCache = ooprServer->getCache(info.renderResourceToken);

    // Replay on server
    uint64_t targetFrameId =
            mIPCRecordingCanvas.getRenderCommandBufferProducer()->getProducerFrameId();
    drainRenderCommandBuffer(serverCache.get(), &mRenderCommandBufferConsumer, targetFrameId + 1);

    // Verify server-side state
    // Both nodes should have the same buffer
    auto it1 = serverCache->nodes.find(handle1);
    auto it2 = serverCache->nodes.find(handle2);
    ASSERT_NE(it1, serverCache->nodes.end()) << "handle1 not found in server cache";
    ASSERT_NE(it2, serverCache->nodes.end()) << "handle2 not found in server cache";
    ASSERT_EQ(it1->second.graphicBufferId, bufferId);
    ASSERT_EQ(it2->second.graphicBufferId, bufferId);

    // Server-side refcount should be 2 (one for each node)
    ASSERT_NE(serverCache->textures.find(bufferId), serverCache->textures.end());
    ASSERT_EQ(serverCache->textures[bufferId].refCount, 2u);

    // Destroy one node and verify refcount
    mClientCache.destroyNode(handle1);
    mIPCRecordingCanvas.startRecording(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE);
    mClientCache.flushToCanvas(&mIPCRecordingCanvas);
    mIPCRecordingCanvas.endRecording();

    drainRenderCommandBuffer(serverCache.get(), &mRenderCommandBufferConsumer,
                             mIPCRecordingCanvas.getRenderCommandBufferProducer()
                                             ->getProducerFrameId() +
                                     1);

    ASSERT_EQ(serverCache->nodes.count(handle1), 0u);
    ASSERT_NE(serverCache->textures.find(bufferId), serverCache->textures.end());
    ASSERT_EQ(serverCache->textures[bufferId].refCount, 1u);

    // Destroy the second node and verify buffer is removed from cache
    mClientCache.destroyNode(handle2);
    mIPCRecordingCanvas.startRecording(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE);
    mClientCache.flushToCanvas(&mIPCRecordingCanvas);
    mIPCRecordingCanvas.endRecording();

    drainRenderCommandBuffer(serverCache.get(), &mRenderCommandBufferConsumer,
                             mIPCRecordingCanvas.getRenderCommandBufferProducer()
                                             ->getProducerFrameId() +
                                     1);

    ASSERT_EQ(serverCache->nodes.count(handle2), 0u);
    ASSERT_EQ(serverCache->textures.count(bufferId), 0u);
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

TEST_F(IPCRecordingCanvasTest, HolePunchRecording) {
    auto producer = mIPCRecordingCanvas.getRenderCommandBufferProducer();
    mIPCRecordingCanvas.startRecording(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE);

    // Draw something normally
    SkPaint bluePaint;
    bluePaint.setColor(SK_ColorBLUE);
    mIPCRecordingCanvas.drawRect(SkRect::MakeWH(100, 100), bluePaint);

    // Punch a hole
    SkPaint clearPaint;
    clearPaint.setBlendMode(SkBlendMode::kClear);
    mIPCRecordingCanvas.drawRect(SkRect::MakeLTRB(20, 20, 80, 80), clearPaint);

    mIPCRecordingCanvas.endRecording();

    auto frame = producer->getRenderRegion()->mCmds.getReadPtr();
    // Verify that a punch was recorded
    int punchCount = 0;
    for (const auto* punch = frame->mPunches.mHead.get(); punch; punch = punch->next.get()) {
        punchCount++;
    }
    EXPECT_EQ(punchCount, 1);

    // Verify that the clear op itself was NOT recorded in DrawingOps
    int drawOpCount = 0;
    for (const auto* op = frame->mDrawingOps.mHead.get(); op; op = op->next.get()) {
        drawOpCount++;
    }
    // Only the blue drawRect should be there
    EXPECT_EQ(drawOpCount, 1);
}

TEST_F(IPCRecordingCanvasTest, HolePunchClipping) {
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
    mIPCCanvasBackend.surface->readPixels(actual, 0, 0);

    // Create expected result
    SkBitmap expected;
    expected.allocN32Pixels(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE);
    SkCanvas expectedCanvas(expected);
    expectedCanvas.clear(SK_ColorRED);
    expectedCanvas.save();
    expectedCanvas.clipRect(hole, SkClipOp::kDifference);
    SkPaint bluePaint;
    bluePaint.setColor(SK_ColorBLUE);
    expectedCanvas.drawRect(SkRect::MakeWH(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE), bluePaint);
    expectedCanvas.restore();

    expectBitmapsMatch(expected, actual);
}

TEST_F(IPCRecordingCanvasTest, HolePunchRRect) {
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

    SkBitmap actual;
    actual.allocN32Pixels(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE);
    mIPCCanvasBackend.surface->readPixels(actual, 0, 0);

    // Create expected result
    SkBitmap expected;
    expected.allocN32Pixels(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE);
    SkCanvas expectedCanvas(expected);
    expectedCanvas.clear(SK_ColorRED);
    expectedCanvas.save();
    expectedCanvas.clipRRect(hole, SkClipOp::kDifference, true);
    SkPaint bluePaint;
    bluePaint.setColor(SK_ColorBLUE);
    expectedCanvas.drawRect(SkRect::MakeWH(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE), bluePaint);
    expectedCanvas.restore();

    expectBitmapsMatch(expected, actual);
}

TEST_F(IPCRecordingCanvasTest, HolePunchDrawAfter) {
    SkRect hole = SkRect::MakeLTRB(100, 100, 200, 200);
    SkRect greenRect = SkRect::MakeLTRB(150, 150, 250, 250);

    auto doDraw = [&](SkCanvas* c) {
        SkPaint bluePaint;
        bluePaint.setColor(SK_ColorBLUE);
        c->drawRect(SkRect::MakeWH(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE), bluePaint);

        SkPaint clearPaint;
        clearPaint.setBlendMode(SkBlendMode::kClear);
        c->drawRect(hole, clearPaint);

        SkPaint greenPaint;
        greenPaint.setColor(SK_ColorGREEN);
        c->drawRect(greenRect, greenPaint);
    };

    mIPCCanvasBackend.canvas->clear(SK_ColorRED);
    renderWithIPCCanvas(doDraw);

    SkBitmap actual;
    actual.allocN32Pixels(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE);
    mIPCCanvasBackend.surface->readPixels(actual, 0, 0);

    // Create expected result
    SkBitmap expected;
    expected.allocN32Pixels(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE);
    SkCanvas expectedCanvas(expected);
    expectedCanvas.clear(SK_ColorRED);

    // Blue rect is clipped by hole
    expectedCanvas.save();
    expectedCanvas.clipRect(hole, SkClipOp::kDifference);
    SkPaint bluePaint;
    bluePaint.setColor(SK_ColorBLUE);
    expectedCanvas.drawRect(SkRect::MakeWH(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE), bluePaint);
    expectedCanvas.restore();

    // Green rect is NOT clipped
    SkPaint greenPaint;
    greenPaint.setColor(SK_ColorGREEN);
    expectedCanvas.drawRect(greenRect, greenPaint);

    expectBitmapsMatch(expected, actual);
}

TEST_F(IPCRecordingCanvasTest, HolePunchOffscreenLayer) {
    auto doDraw = [&](SkCanvas* canvas) {
        // Create an offscreen layer (simulated by RenderNode layer logic)
        // IPCRecordingCanvas redirects commands to mLayerOps when inside beginRenderTarget
        auto ipcCanvas = static_cast<IPCRecordingCanvas*>(canvas);
        OoprNodeHandle handle = {1, kOoprNodeKind_RenderNode};
        ipcCanvas->createNode(handle);
        ipcCanvas->setNodeSurface(handle, 100, 100);

        ipcCanvas->beginRenderTarget(handle);
        // This clear draw in an offscreen layer should NOT be a hole punch.
        // It should be recorded as a regular clear op in mLayerOps.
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

    // Record the commands
    auto producer = mIPCRecordingCanvas.getRenderCommandBufferProducer();
    uint64_t frameId = producer->getProducerFrameId() + 1;
    mIPCRecordingCanvas.startRecording(512, 512);
    doDraw(&mIPCRecordingCanvas);
    mIPCRecordingCanvas.endRecording();

    auto frame = producer->getRenderRegion()->mCmds.getReadPtr();

    // Verify NO punches were recorded (because the only clear was in a layer)
    int punchCount = 0;
    for (const auto* punch = frame->mPunches.mHead.get(); punch; punch = punch->next.get()) {
        punchCount++;
    }
    EXPECT_EQ(punchCount, 0);

    // Verify mLayerOps has a draw rect (which is our clear draw)
    bool foundDrawRect = false;
    for (const auto* op = frame->mLayerOps.mHead.get(); op; op = op->next.get()) {
        if (op->type == kOoprOpType_DrawRectOp) {
            foundDrawRect = true;
            break;
        }
    }
    EXPECT_TRUE(foundDrawRect);

    // Now replay and verify visually (the clear should have worked normally on the offscreen layer,
    // though we don't easily see it on the main canvas here without more setup,
    // but the main point is it didn't punch a hole in the window).
    renderCommandBufferToCanvas(&mServerCache, &mRenderCommandBufferConsumer,
                                mIPCCanvasBackend.canvas, frameId);

    SkBitmap actual;
    actual.allocN32Pixels(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE);
    mIPCCanvasBackend.surface->readPixels(actual, 0, 0);

    // Create expected result
    SkBitmap expected;
    expected.allocN32Pixels(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE);
    SkCanvas expectedCanvas(expected);
    // The main canvas was cleared to RED, but then a full-size BLUE rect was drawn.
    // The offscreen layer clear should have had no effect on this result.
    expectedCanvas.clear(SK_ColorRED);
    SkPaint bluePaint;
    bluePaint.setColor(SK_ColorBLUE);
    expectedCanvas.drawRect(SkRect::MakeWH(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE), bluePaint);

    expectBitmapsMatch(expected, actual);
}

TEST_F(IPCRecordingCanvasTest, HolePunchConcaveClip) {
    // Create a concave clip by combining two rects into a path
    SkPath concaveClip = SkPathBuilder()
                                 .addRect(SkRect::MakeLTRB(50, 50, 450, 150))
                                 .addRect(SkRect::MakeLTRB(50, 50, 150, 450))
                                 .detach();
    // This forms an L-shape (concave)

    SkRect hole = SkRect::MakeLTRB(100, 100, 200, 200);

    auto doDraw = [&](SkCanvas* c) {
        c->save();
        c->clipPath(concaveClip, SkClipOp::kIntersect, true);

        // Draw blue filling the clip
        SkPaint bluePaint;
        bluePaint.setColor(SK_ColorBLUE);
        c->drawRect(SkRect::MakeWH(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE), bluePaint);

        // Punch a hole. Because the current clip is concave,
        // it must resolve to an SkPath.
        SkPaint clearPaint;
        clearPaint.setBlendMode(SkBlendMode::kClear);
        c->drawRect(hole, clearPaint);

        c->restore();
    };

    mIPCCanvasBackend.canvas->clear(SK_ColorRED);
    renderWithIPCCanvas(doDraw);

    // Verify recording kind
    auto producer = mIPCRecordingCanvas.getRenderCommandBufferProducer();
    auto frame = producer->getRenderRegion()->mCmds.getReadPtr();
    ASSERT_NE(frame->mPunches.mHead.get(), nullptr);
    EXPECT_EQ(frame->mPunches.mHead->kind, kOoprHolePunchPath);

    SkBitmap actual;
    actual.allocN32Pixels(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE);
    mIPCCanvasBackend.surface->readPixels(actual, 0, 0);

    // Create expected result
    SkBitmap expected;
    expected.allocN32Pixels(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE);
    SkCanvas expectedCanvas(expected);
    expectedCanvas.clear(SK_ColorRED);

    expectedCanvas.save();
    expectedCanvas.clipPath(concaveClip, SkClipOp::kIntersect, true);
    // The expected effect of the hole punch is to subtract the hole from everything
    // that was drawn within the clip stack.
    expectedCanvas.clipRect(hole, SkClipOp::kDifference);
    SkPaint bluePaint;
    bluePaint.setColor(SK_ColorBLUE);
    expectedCanvas.drawRect(SkRect::MakeWH(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE), bluePaint);
    expectedCanvas.restore();

    expectBitmapsMatch(expected, actual);
}

TEST_F(IPCRecordingCanvasTest, HolePunchDstOut) {
    SkRect hole = SkRect::MakeLTRB(100, 100, 200, 200);

    auto doDraw = [&](SkCanvas* c) {
        SkPaint bluePaint;
        bluePaint.setColor(SK_ColorBLUE);
        c->drawRect(SkRect::MakeWH(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE), bluePaint);

        // Punch a hole using kDstOut + Black
        SkPaint dstOutPaint;
        dstOutPaint.setColor(SK_ColorBLACK);
        dstOutPaint.setBlendMode(SkBlendMode::kDstOut);
        c->drawRect(hole, dstOutPaint);
    };

    mIPCCanvasBackend.canvas->clear(SK_ColorRED);
    renderWithIPCCanvas(doDraw);

    SkBitmap actual;
    actual.allocN32Pixels(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE);
    mIPCCanvasBackend.surface->readPixels(actual, 0, 0);

    // Create expected result
    SkBitmap expected;
    expected.allocN32Pixels(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE);
    SkCanvas expectedCanvas(expected);
    expectedCanvas.clear(SK_ColorRED);
    expectedCanvas.save();
    expectedCanvas.clipRect(hole, SkClipOp::kDifference);
    SkPaint bluePaint;
    bluePaint.setColor(SK_ColorBLUE);
    expectedCanvas.drawRect(SkRect::MakeWH(CANVAS_TEST_SIZE, CANVAS_TEST_SIZE), bluePaint);
    expectedCanvas.restore();

    expectBitmapsMatch(expected, actual);
}

} // namespace android
