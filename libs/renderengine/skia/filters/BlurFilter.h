/*
 * Copyright 2020 The Android Open Source Project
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

#pragma once

#include <SkCanvas.h>
#include <SkImage.h>
#include <SkRuntimeEffect.h>
#include <SkSurface.h>

#include "../compat/SkiaGpuContext.h"
#include "LayerSwapChain.h"
#include "RuntimeEffectManager.h"

using namespace std;

namespace android {
namespace renderengine {
namespace skia {

class BlurFilter {
public:
    // Downsample FBO to improve performance
    static constexpr float kInputScale = 0.25f;
    // Downsample scale factor used to improve performance
    static constexpr float kInverseInputScale = 1.0f / kInputScale;

    explicit BlurFilter(RuntimeEffectManager& effectManager, float maxCrossFadeRadius = 10.0f);
    virtual ~BlurFilter(){}

    // Execute blur, saving it to a TEMPORARY texture. WARNING: the returned SkImage is only
    // guaranteed to be valid until the next call to generateTemporaryImage on this BlurFilter. This
    // limitation is to avoid unnecessary allocations.
    virtual sk_sp<SkImage> generateTemporaryImage(SkiaGpuContext* context,
                                                  const DisplaySettings& display,
                                                  const uint32_t radius,
                                                  const sk_sp<SkImage> blurInput,
                                                  const SkRect& blurRect,
                                                  LayerSwapChain* swapChain = nullptr) const = 0;

    /**
     * Draw the blurred content (from the generate method) into the canvas.
     * @param canvas is the destination/output for the blur
     * @param effectRegion the RoundRect in canvas coordinates that determines the blur coverage
     * @param blurRadius radius of the blur used to determine the intensity of the crossfade effect
     * @param blurAlpha alpha value applied to the effectRegion when the blur is drawn
     * @param blurRect bounds of the blurredImage translated into canvas coordinates
     * @param blurredImage down-sampled blurred content that was produced by the generate() method
     * @param input original unblurred input that is used to crossfade with the blurredImage
     */
    void drawBlurRegion(SkCanvas* canvas, const SkRRect& effectRegion,
                                const uint32_t blurRadius, const float zoomScale,
                                const float blurAlpha, const SkRect& blurRect,
                                sk_sp<SkImage> blurredImage, sk_sp<SkImage> input);

    void drawBlurRegion(SkCanvas* canvas, const SkPath& effectRegion, const uint32_t blurRadius,
                        const float zoomScale, const float blurAlpha, const SkRect& blurRect,
                        sk_sp<SkImage> blurredImage, sk_sp<SkImage> input);

    float getMaxCrossFadeRadius() const;

    virtual std::vector<std::shared_ptr<AutoBackendTexture::LocalRef>> allocateBuffers(
            SkiaGpuContext* /* context */, ui::Size /* size */, bool /* isProtected */ = false) {
        return {};
    }
    virtual bool areBuffersPreallocated(const SkiaGpuContext* /* context */,
                                        ui::Size /* displaySize */,
                                        LayerSwapChain* /* chain */ = nullptr) const {
        return true;
    }
    virtual void clearPreallocatedBuffers(SkiaGpuContext*) {}
    virtual bool swapChains(LayerSwapChain* /* swapChain */ = nullptr) { return false; }
    virtual void firstFrame(LayerSwapChain* /* swapChain */ = nullptr) {}
    virtual bool supportsPipelining() const { return false; }

private:
    SkPaint setupBlurPaint(SkCanvas* canvas, const uint32_t blurRadius, const float zoomScale,
                           const float blurAlpha, const SkRect& blurRect,
                           sk_sp<SkImage> blurredImage, sk_sp<SkImage> input);

    // To avoid downscaling artifacts, we interpolate the blurred fbo with the full composited
    // image, up to this radius.
    const float mMaxCrossFadeRadius;

    // Optional blend used for crossfade only if mMaxCrossFadeRadius > 0
    const sk_sp<SkRuntimeEffect> mMixEffect;
};

} // namespace skia
} // namespace renderengine
} // namespace android
