/*
 * SPDX-FileCopyrightText: 2026 The LineageOS Project
 * SPDX-License-Identifier: Apache-2.0
 */

#include "UdfpsDimDither.h"

#include <SkBitmap.h>
#include <SkImage.h>
#include <SkRuntimeEffect.h>
#include <SkString.h>
#include <include/gpu/ganesh/SkSurfaceGanesh.h>
#include <log/log.h>

#include <string_view>

namespace android {
namespace renderengine {
namespace skia {

namespace {

constexpr int kDitherTableSize = 8;

constexpr char kDitherShader[] = R"(
    uniform shader content;
    uniform shader table;
    uniform float ditherAlpha;

    half4 main(float2 xy) {
        float4 c = float4(content.eval(xy));
        float dither = (table.eval(xy).a - 0.5) / 256.0;
        return float4(clamp(c.rgb * ditherAlpha + dither, 0.0, 1.0), c.a);
    }
)";

bool isDimLayer([[maybe_unused]] const LayerSettings& layer) {
#ifdef MTK_DIM_LAYER_NAME
    return layer.name.find(std::string_view(MTK_DIM_LAYER_NAME)) != std::string::npos;
#else
    return false;
#endif
}

// Same 8x8 ordered dither matrix Skia uses for SkPaint::setDither.
sk_sp<SkShader> makeDitherTableShader() {
    SkBitmap bitmap;
    bitmap.allocPixels(SkImageInfo::MakeA8(kDitherTableSize, kDitherTableSize));
    for (int y = 0; y < kDitherTableSize; ++y) {
        for (int x = 0; x < kDitherTableSize; ++x) {
            const unsigned int m = (y & 1) << 5 | (x & 1) << 4 | (y & 2) << 2 | (x & 2) << 1 |
                    (y & 4) >> 1 | (x & 4) >> 2;
            const float value = m / 64.0f - 63.0f / 128.0f;
            *bitmap.getAddr8(x, y) = static_cast<uint8_t>((value + 0.5f) * 255.0f + 0.5f);
        }
    }
    bitmap.setImmutable();
    return bitmap.makeShader(SkTileMode::kRepeat, SkTileMode::kRepeat,
                             SkSamplingOptions(SkFilterMode::kNearest, SkMipmapMode::kNone));
}

sk_sp<SkRuntimeEffect> makeDitherEffect() {
    auto [effect, error] = SkRuntimeEffect::MakeForShader(SkString(kDitherShader));
    LOG_ALWAYS_FATAL_IF(!effect, "UdfpsDimDither construction error: %s", error.c_str());
    return effect;
}

sk_sp<SkShader> makeDitherShader(const sk_sp<SkShader>& input, float ditherAlpha) {
    static const sk_sp<SkShader> sTableShader = makeDitherTableShader();
    static const sk_sp<SkRuntimeEffect> sEffect = makeDitherEffect();

    SkRuntimeShaderBuilder builder(sEffect);
    builder.child("content") = input;
    builder.child("table") = sTableShader;
    builder.uniform("ditherAlpha") = ditherAlpha;
    return builder.makeShader();
}

void drawBounds(SkCanvas* canvas, const SkRRect& bounds, SkPaint& paint) {
    if (bounds.isRect()) {
        canvas->drawRect(bounds.rect(), paint);
        return;
    }
    paint.setAntiAlias(true);
    canvas->drawRRect(bounds, paint);
}

} // namespace

UdfpsDimDither::UdfpsDimDither(const std::vector<LayerSettings>& layers) {
    for (const auto& layer : layers) {
        if (isDimLayer(layer)) {
            mRemainingDimLayers++;
            mDitherAlpha *= 1.0f - layer.alpha;
        }
    }
}

bool UdfpsDimDither::consumeLayer(const LayerSettings& layer,
                                  const sk_sp<SkShader>& layerShader, SkPaint& paint,
                                  SkCanvas* canvas, const sk_sp<SkSurface>& surface,
                                  const SkRRect& bounds, bool isProtected) {
    if (mRemainingDimLayers == 0) {
        return false;
    }

    if (!isDimLayer(layer)) {
        // Protected content cannot be read back, so darken each layer below the dim instead.
        if (isProtected) {
            if (auto shader = makeDitherShader(layerShader, mDitherAlpha)) {
                paint = SkPaint();
                paint.setShader(std::move(shader));
            }
        }
        return false;
    }

    mRemainingDimLayers--;
    if (isProtected || mRemainingDimLayers > 0) {
        return true;
    }

    auto shader =
            makeDitherShader(surface->makeImageSnapshot()->makeShader(SkSamplingOptions()),
                             mDitherAlpha);
    if (!shader) {
        ALOGE("Failed to create UDFPS dim dither shader");
        return false;
    }

    SkPaint ditherPaint;
    ditherPaint.setShader(std::move(shader));
    ditherPaint.setBlendMode(SkBlendMode::kSrc);
    drawBounds(canvas, bounds, ditherPaint);
    skgpu::ganesh::Flush(surface);
    return true;
}

} // namespace skia
} // namespace renderengine
} // namespace android
