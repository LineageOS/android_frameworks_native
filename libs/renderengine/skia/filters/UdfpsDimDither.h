/*
 * SPDX-FileCopyrightText: 2026 The LineageOS Project
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <SkCanvas.h>
#include <SkPaint.h>
#include <SkRRect.h>
#include <SkShader.h>
#include <SkSurface.h>
#include <renderengine/LayerSettings.h>

#include <vector>

namespace android {
namespace renderengine {
namespace skia {

class UdfpsDimDither {
public:
    explicit UdfpsDimDither(const std::vector<LayerSettings>& layers);

    bool consumeLayer(const LayerSettings& layer, const sk_sp<SkShader>& layerShader,
                      SkPaint& paint, SkCanvas* canvas, const sk_sp<SkSurface>& surface,
                      const SkRRect& bounds, bool isProtected);

private:
    float mDitherAlpha = 1.0f;
    int mRemainingDimLayers = 0;
};

} // namespace skia
} // namespace renderengine
} // namespace android
