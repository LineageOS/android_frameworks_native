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

#define ATRACE_TAG ATRACE_TAG_GRAPHICS

#include "SkiaRenderEngine.h"

#include <string_view>

#include <SkBlendMode.h>
#include <SkBlurTypes.h>
#include <SkCanvas.h>
#include <SkColor.h>
#include <SkColorFilter.h>
#include <SkColorMatrix.h>
#include <SkColorSpace.h>
#include <SkData.h>
#include <SkGraphics.h>
#include <SkImage.h>
#include <SkImageFilters.h>
#include <SkImageInfo.h>
#include <SkM44.h>
#include <SkMaskFilter.h>
#include <SkMatrix.h>
#include <SkPaint.h>
#include <SkPath.h>
#include <SkPoint.h>
#include <SkPoint3.h>
#include <SkRRect.h>
#include <SkRect.h>
#include <SkRefCnt.h>
#include <SkRegion.h>
#include <SkRuntimeEffect.h>
#include <SkSamplingOptions.h>
#include <SkScalar.h>
#include <SkShader.h>
#include <SkShadowUtils.h>
#include <SkString.h>
#include <SkSurface.h>
#include <SkTileMode.h>
#include <android-base/properties.h>
#include <android-base/stringprintf.h>
#include <android/ipcrenderbuffer/RenderBufferOps.h>
#include <com_android_graphics_libgui_flags.h>
#include <common/FlagManager.h>
#include <common/Panopticon.h>
#include <common/ThreadStateCrashLogger.h>
#include <common/trace.h>
#include <ftl/small_map.h>
#include <ftl/small_vector.h>
#include <gui/FenceMonitor.h>
#include <include/gpu/ganesh/GrBackendSemaphore.h>
#include <include/gpu/ganesh/GrContextOptions.h>
#include <include/gpu/ganesh/GrTypes.h>
#include <include/gpu/ganesh/SkSurfaceGanesh.h>
#include <include/private/SkHdrMetadata.h>
#include <pthread.h>
#include <src/core/SkTraceEventCommon.h>
#include <sync/sync.h>
#include <ui/BlurRegion.h>
#include <ui/DebugUtils.h>
#include <ui/GraphicBuffer.h>
#include <ui/HdrRenderTypeUtils.h>

#include <chrono>
#include <cmath>
#include <cstdint>
#include <deque>
#include <memory>
#include <numeric>

#include <renderengine/ColorSpaces.h>
#include "Cache.h"
#include "ShaderCache.h"
#include "compat/SkiaGpuContext.h"
#include "filters/BlurFilter.h"
#include "filters/GainmapFactory.h"
#include "filters/GaussianBlurFilter.h"
#include "filters/KawaseBlurDualFilterV2.h"
#include "filters/KawaseBlurFilter.h"
#include "filters/LutShader.h"
#include "filters/MouriMap.h"
#include "filters/RuntimeEffectManager.h"
#include "log/log_main.h"
#include "skia/compat/SkiaBackendTexture.h"
#include "skia/debug/SkiaCapture.h"
#include "skia/debug/SkiaMemoryReporter.h"
#include "skia/filters/StretchShaderFactory.h"
#include "system/graphics-base-v1.0.h"

namespace {

// Debugging settings
static const bool kPrintLayerSettings = false;
static const bool kGaneshFlushAfterEveryLayer = kPrintLayerSettings;

} // namespace

// Utility functions related to SkRect

namespace android {
namespace renderengine {
namespace skia {

namespace {

using namespace std::chrono_literals;
static constexpr std::chrono::nanoseconds kBlurCacheTimeout = 100ms;
static constexpr std::size_t kMaxBlurCacheSize = 50;

static inline SkRect getSkRect(const android::FloatRect& rect) {
    return SkRect::MakeLTRB(rect.left, rect.top, rect.right, rect.bottom);
}

static inline SkRect getSkRect(const android::Rect& rect) {
    return SkRect::MakeLTRB(rect.left, rect.top, rect.right, rect.bottom);
}

static inline std::array<SkVector, 4> getCornerRadiiAsSkVector(
        const android::gui::CornerRadii& radii) {
    std::array<SkVector, 4> skVector;
    // Note: Skia expects radii in the order: TL, TR, BR, BL. This order is maintained.
    skVector[0].set(radii.topLeft.x, radii.topLeft.y);
    skVector[1].set(radii.topRight.x, radii.topRight.y);
    skVector[2].set(radii.bottomRight.x, radii.bottomRight.y);
    skVector[3].set(radii.bottomLeft.x, radii.bottomLeft.y);
    return skVector;
}

/**
 *  Verifies that common, simple bounds + clip combinations can be converted into
 *  a single RRect draw call returning true if possible. If true the radii parameter
 *  will be filled with the correct radii values that combined with bounds param will
 *  produce the insected roundRect. If false, the returned state of the radii param is undefined.
 */
static bool intersectionIsRoundRect(const SkRect& bounds, const SkRect& crop,
                                    const SkRect& insetCrop,
                                    const android::gui::CornerRadii& cornerRadii,
                                    SkVector radii[4]) {
    const bool leftEqual = bounds.fLeft == crop.fLeft;
    const bool topEqual = bounds.fTop == crop.fTop;
    const bool rightEqual = bounds.fRight == crop.fRight;
    const bool bottomEqual = bounds.fBottom == crop.fBottom;

    // In the event that the corners of the bounds only partially align with the crop we
    // need to ensure that the resulting shape can still be represented as a round rect.
    // In particular the round rect implementation will scale the value of all corner radii
    // if the sum of the radius along any edge is greater than the length of that edge.
    // See https://www.w3.org/TR/css-backgrounds-3/#corner-overlap
    const bool requiredWidth = bounds.width() > (cornerRadii.topLeft.x + cornerRadii.topRight.x) &&
            bounds.width() > (cornerRadii.bottomLeft.x + cornerRadii.bottomRight.x);
    const bool requiredHeight =
            bounds.height() > (cornerRadii.topLeft.y + cornerRadii.bottomLeft.y) &&
            bounds.height() > (cornerRadii.topRight.y + cornerRadii.bottomRight.y);
    if (!requiredWidth || !requiredHeight) {
        return false;
    }

    // Check each cropped corner to ensure that it exactly matches the crop or its corner is
    // contained within the cropped shape and does not need rounded.
    // compute the UpperLeft corner radius
    if (leftEqual && topEqual) {
        radii[0].set(cornerRadii.topLeft.x, cornerRadii.topLeft.y);
    } else if ((leftEqual && bounds.fTop >= insetCrop.fTop) ||
               (topEqual && bounds.fLeft >= insetCrop.fLeft)) {
        radii[0].set(0, 0);

    } else {
        return false;
    }
    // compute the UpperRight corner radius
    if (rightEqual && topEqual) {
        radii[1].set(cornerRadii.topRight.x, cornerRadii.topRight.y);
    } else if ((rightEqual && bounds.fTop >= insetCrop.fTop) ||
               (topEqual && bounds.fRight <= insetCrop.fRight)) {
        radii[1].set(0, 0);
    } else {
        return false;
    }
    // compute the BottomRight corner radius
    if (rightEqual && bottomEqual) {
        radii[2].set(cornerRadii.bottomRight.x, cornerRadii.bottomRight.y);
    } else if ((rightEqual && bounds.fBottom <= insetCrop.fBottom) ||
               (bottomEqual && bounds.fRight <= insetCrop.fRight)) {
        radii[2].set(0, 0);
    } else {
        return false;
    }
    // compute the BottomLeft corner radius
    if (leftEqual && bottomEqual) {
        radii[3].set(cornerRadii.bottomLeft.x, cornerRadii.bottomLeft.y);
    } else if ((leftEqual && bounds.fBottom <= insetCrop.fBottom) ||
               (bottomEqual && bounds.fLeft >= insetCrop.fLeft)) {
        radii[3].set(0, 0);
    } else {
        return false;
    }

    return true;
}

static inline std::pair<SkRRect, SkRRect> getBoundsAndClip(
        const android::FloatRect& boundsRect, const android::FloatRect& cropRect,
        const android::gui::CornerRadii& cornerRadii) {
    const SkRect bounds = getSkRect(boundsRect);
    const SkRect crop = getSkRect(cropRect);

    SkRRect clip;

    std::array<SkVector, 4> radii = getCornerRadiiAsSkVector(cornerRadii);

    if (!cornerRadii.isEmpty()) {
        // it the crop and the bounds are equivalent or there is no crop then we don't need a clip
        if (bounds == crop || crop.isEmpty()) {
            SkRRect rrect;
            rrect.setRectRadii(bounds, radii.data());
            return {rrect, clip};
        }

        // This makes an effort to speed up common, simple bounds + clip combinations by
        // converting them to a single RRect draw. It is possible there are other cases
        // that can be converted.
        if (crop.contains(bounds)) {
            float dx = std::max({cornerRadii.topLeft.x, cornerRadii.topRight.x,
                                 cornerRadii.bottomLeft.x, cornerRadii.bottomRight.x});
            float dy = std::max({cornerRadii.topLeft.y, cornerRadii.topRight.y,
                                 cornerRadii.bottomLeft.y, cornerRadii.bottomRight.y});
            const auto insetCrop = crop.makeInset(dx, dy);
            if (insetCrop.contains(bounds)) {
                return {SkRRect::MakeRect(bounds), clip}; // clip is empty - no rounding required
            }

            SkVector radii[4];
            if (intersectionIsRoundRect(bounds, crop, insetCrop, cornerRadii, radii)) {
                SkRRect intersectionBounds;
                intersectionBounds.setRectRadii(bounds, radii);
                return {intersectionBounds, clip};
            }
        }

        // we didn't hit any of our fast paths so set the clip to the cropRect
        clip.setRectRadii(crop, radii.data());
    }

    // if we hit this point then we either don't have rounded corners or we are going to rely
    // on the clip to round the corners for us
    return {SkRRect::MakeRect(bounds), clip};
}

static inline bool layerSamplesBehind(const android::renderengine::LayerSettings& layer,
                                      bool colorTransformModifiesAlpha) {
    if (layer.backgroundBlurRadius > 0 || layer.blurRegions.size() ||
        layer.postProcessTarget == LayerSettings::SampleTarget::Behind) {
        // return false if the content is opaque and would therefore occlude the blur
        const bool opaqueContent = (!layer.source.buffer.buffer || layer.source.buffer.isOpaque) &&
                !layer.renderCommandBufferFrameId;
        const bool opaqueAlpha = layer.alpha == 1.0f && !colorTransformModifiesAlpha;
        return layer.skipContentDraw || !(opaqueContent && opaqueAlpha);
    }
    return false;
}

static inline SkColor getSkColor(const android::vec4& color) {
    return SkColorSetARGB(color.a * 255, color.r * 255, color.g * 255, color.b * 255);
}

static inline SkM44 getSkM44(const android::mat4& matrix) {
    return SkM44(matrix[0][0], matrix[1][0], matrix[2][0], matrix[3][0],
                 matrix[0][1], matrix[1][1], matrix[2][1], matrix[3][1],
                 matrix[0][2], matrix[1][2], matrix[2][2], matrix[3][2],
                 matrix[0][3], matrix[1][3], matrix[2][3], matrix[3][3]);
}

[[maybe_unused]]
static inline SkPoint3 getSkPoint3(const android::vec3& vector) {
    return SkPoint3::Make(vector.x, vector.y, vector.z);
}

static inline int getSkiaCacheLimit(ui::Size size, PixelFormat format) {
    // This cache multiplier was selected based on review of cache sizes relative
    // to the screen resolution. Looking at the worst case memory needed by blur (~1.5x),
    // shadows (~1x), and general data structures (e.g. vertex buffers) we selected this as a
    // conservative default based on that analysis.

    float surfaceSizeCacheMultiplier = 3.5f;
    if (com::android::graphics::libgui::flags::out_of_process_rendering()) {
        // When Out-of-Process Rendering (OOPR) is enabled, client processes (e.g. Launcher,
        // SystemUI) record and execute offscreen render nodes, saveLayer passes, and image
        // filter blurs in this RenderEngine context. We increase the multiplier to provide
        // headroom for intermediate scratch textures and avoid thrashing the cache.
        surfaceSizeCacheMultiplier = 16.9f;
    }
    surfaceSizeCacheMultiplier *= bytesPerPixel(format);
    return size.width * size.height * surfaceSizeCacheMultiplier;
}

void trace(sp<Fence> fence) {
    static gui::FenceMonitor sMonitor("RE Completion");
    sMonitor.queueFence(std::move(fence),
                        [registration = panopticon::share()](std::function<void()> inner) {
                            auto exclusive = registration->exclusive();
                            auto slice = panopticon::slice(panopticon::SliceType::CG_Re_gpu);
                            inner();
                        });
}
} // namespace

using base::StringAppendF;

std::future<void> SkiaRenderEngine::primeCache(PrimeCacheConfig config) {
    Cache::primeShaderCache(this, config);
    return {};
}

sk_sp<SkData> SkiaRenderEngine::SkSLCacheMonitor::load(const SkData& key) {
    // This "cache" does not actually cache anything. It just allows us to
    // monitor Skia's internal cache. So this method always returns null.
    return nullptr;
}

void SkiaRenderEngine::SkSLCacheMonitor::store(const SkData& key, const SkData& data,
                                               const SkString& description) {
    mShadersCachedSinceLastCall++;
    mTotalShadersCompiled++;
    SFTRACE_FORMAT("SF cache: %i shaders", mTotalShadersCompiled);
}

int SkiaRenderEngine::reportShadersCompiled() {
    return ShaderCache::get(this->backend()).totalShadersCompiled();
}

void SkiaRenderEngine::setEnableTracing(bool tracingEnabled) {
    SkAndroidFrameworkTraceUtil::setEnableTracing(tracingEnabled);
}

SkiaRenderEngine::SkiaRenderEngine(Threaded threaded, PixelFormat pixelFormat,
                                   BlurAlgorithm blurAlgorithm)
      : RenderEngine(threaded),
        mRuntimeEffectManager(RuntimeEffectManager(blurAlgorithm)),
        mBoxShadowUtils(mRuntimeEffectManager),
        mDefaultPixelFormat(pixelFormat) {
    // Note: do not introduce further switching on flags here, or within individual blur filters.
    // BlurAlgorithm should be the only determining factor.
    switch (blurAlgorithm) {
        case BlurAlgorithm::None: {
            ALOGD("Background Blurs Disabled");
            mBlurFilter = nullptr;
            break;
        }
        case BlurAlgorithm::Gaussian: {
            ALOGD("Background Blurs Enabled (Gaussian algorithm)");
            mBlurFilter = std::make_unique<GaussianBlurFilter>(mRuntimeEffectManager);
            break;
        }
        case BlurAlgorithm::Kawase: {
            ALOGD("Background Blurs Enabled (Kawase algorithm)");
            mBlurFilter = std::make_unique<KawaseBlurFilter>(mRuntimeEffectManager);
            break;
        }
        case BlurAlgorithm::KawaseDualFilterV2: {
            ALOGD("Background Blurs Enabled (Kawase dual-filtering V2 algorithm)");
            mBlurFilter = std::make_unique<KawaseBlurDualFilterV2>(mRuntimeEffectManager, mCapture,
                                                                   mTextureCleanupMgr);
            break;
        }
    }

    mProtectedContextRecoveryDuration = std::chrono::milliseconds(
            base::GetUintProperty<uint32_t>("debug.sf.protected_context_recovery_duration_ms",
                                            1000));
}

SkiaRenderEngine::~SkiaRenderEngine() { }

// To be called from backend dtors. Used to clean up Skia objects before GPU API contexts are
// destroyed by subclasses.
void SkiaRenderEngine::finishRenderingAndAbandonContexts() {
    std::lock_guard<std::mutex> lock(mRenderingMutex);

    if (mBlurFilter) {
        mBlurFilter.reset();
    }

    // Release all cached textures and swapchains while the GPU contexts are still alive
    mTextureCache.clear();
    mActiveBlurSwapChains.clear();
    mPersistentBlurCache.clear();

    // Leftover textures may hold refs to backend-specific Skia contexts, which must be released
    // before ~SkiaGpuContext is called.
    mTextureCleanupMgr.setDeferredStatus(false);
    mTextureCleanupMgr.cleanup();

    // ~SkiaGpuContext must be called before GPU API contexts are torn down.
    mContext.reset();
    mProtectedContext.reset();
}

void SkiaRenderEngine::useProtectedContext(bool useProtectedContext) {
    if (useProtectedContext == mInProtectedContext ||
        (useProtectedContext && !supportsProtectedContent())) {
        return; // No context switch is required
    }

    // If the active context's cache management policy is to get rid of purgeable resources upon
    // switching contexts, then handle doing so here.
    if (getActiveContext() &&
        activeContextCachePolicy() == CacheManagementPolicy::kUponContextSwitch) {
        getActiveContext()->purgeUnlockedScratchResources();
    }

    // Backend-specific way to switch to protected context
    if (useProtectedContextImpl(
            useProtectedContext ? GrProtected::kYes : GrProtected::kNo)) {
        mInProtectedContext = useProtectedContext;
        SFTRACE_INT("RE inProtectedContext", mInProtectedContext);
        // given that we are sharing the same thread between two contexts we need to
        // make sure that the thread state is reset when switching between the two.
        if (getActiveContext()) {
            getActiveContext()->resetContextIfApplicable();
        }
    }
}

void SkiaRenderEngine::abandonProtectedContext() {
    for (auto& [_, chainPtr] : mActiveBlurSwapChains) {
        if (chainPtr) {
            for (int i = 0; i < kMaxSurfaces; i++) {
                chainPtr->mProtectedTextures[i].reset();
            }
            chainPtr->mProtectedDisplaySize = ui::Size();
        }
    }
    if (mBlurFilter) {
        mBlurFilter->clearPreallocatedBuffers(mProtectedContext.get());
    }
    mProtectedContext.reset();
}

void SkiaRenderEngine::setRecoveredProtectedContext(
        std::unique_ptr<SkiaGpuContext> protectedContext) {
    // We don't have display info here so we let drawLayersInternal() restore
    // preallocated buffers.
    mProtectedContext = std::move(protectedContext);
}

nsecs_t SkiaRenderEngine::getProtectedContextLostTime() const {
    return mProtectedContextLostTime;
}

SkiaGpuContext* SkiaRenderEngine::getActiveContext() {
    return mInProtectedContext ? mProtectedContext.get() : mContext.get();
}

SkiaRenderEngine::CacheManagementPolicy SkiaRenderEngine::activeContextCachePolicy() const {
    return mInProtectedContext ? mProtectedCachePolicy : mUnprotectedCachePolicy;
}

bool SkiaRenderEngine::isBlurCacheValid(const BlurCacheKey& key, const SkRect& blurRect,
                                        const nsecs_t currentTime,
                                        const nsecs_t targetIntervalNs) const {
    auto itPersistentCache = mPersistentBlurCache.find(key);
    if (itPersistentCache == mPersistentBlurCache.end()) {
        return false;
    }
    if (itPersistentCache->second.blurRect != blurRect) {
        return false;
    }
    if ((currentTime - itPersistentCache->second.lastUpdateTimestamp) >= targetIntervalNs) {
        return false;
    }
    return true;
}

static float toDegrees(uint32_t transform) {
    switch (transform) {
        case ui::Transform::ROT_90:
            return 90.0;
        case ui::Transform::ROT_180:
            return 180.0;
        case ui::Transform::ROT_270:
            return 270.0;
        default:
            return 0.0;
    }
}

static SkColorMatrix toSkColorMatrix(const android::mat4& matrix) {
    // color matrix is applied on unpremultiplied colors, so we can't attenuate the translation
    // component by the alpha channel
    // clang-format off

    if (FlagManager::getInstance().color_transform_translation()) {
        return SkColorMatrix(matrix[0][0], matrix[1][0], matrix[2][0], 0, matrix[3][0],
                             matrix[0][1], matrix[1][1], matrix[2][1], 0, matrix[3][1],
                             matrix[0][2], matrix[1][2], matrix[2][2], 0, matrix[3][2],
                             matrix[0][3], matrix[1][3], matrix[2][3], 1, 0);
    } else {
        return SkColorMatrix(matrix[0][0], matrix[1][0], matrix[2][0], matrix[3][0], 0, matrix[0][1],
                             matrix[1][1], matrix[2][1], matrix[3][1], 0, matrix[0][2], matrix[1][2],
                             matrix[2][2], matrix[3][2], 0, matrix[0][3], matrix[1][3], matrix[2][3],
                             matrix[3][3], 0);
    }
    // clang-format on
}

static bool needsToneMapping(ui::Dataspace sourceDataspace, ui::Dataspace destinationDataspace) {
    int64_t sourceTransfer = sourceDataspace & HAL_DATASPACE_TRANSFER_MASK;
    int64_t destTransfer = destinationDataspace & HAL_DATASPACE_TRANSFER_MASK;

    // Treat unsupported dataspaces as srgb
    if (destTransfer != HAL_DATASPACE_TRANSFER_LINEAR &&
        destTransfer != HAL_DATASPACE_TRANSFER_HLG &&
        destTransfer != HAL_DATASPACE_TRANSFER_ST2084) {
        destTransfer = HAL_DATASPACE_TRANSFER_SRGB;
    }

    if (sourceTransfer != HAL_DATASPACE_TRANSFER_LINEAR &&
        sourceTransfer != HAL_DATASPACE_TRANSFER_HLG &&
        sourceTransfer != HAL_DATASPACE_TRANSFER_ST2084) {
        sourceTransfer = HAL_DATASPACE_TRANSFER_SRGB;
    }

    const bool isSourceLinear = sourceTransfer == HAL_DATASPACE_TRANSFER_LINEAR;
    const bool isSourceSRGB = sourceTransfer == HAL_DATASPACE_TRANSFER_SRGB;
    const bool isDestLinear = destTransfer == HAL_DATASPACE_TRANSFER_LINEAR;
    const bool isDestSRGB = destTransfer == HAL_DATASPACE_TRANSFER_SRGB;

    return !(isSourceLinear && isDestSRGB) && !(isSourceSRGB && isDestLinear) &&
            sourceTransfer != destTransfer;
}

GrContextOptions::PersistentCache& SkiaRenderEngine::ganeshPersistentCache(const void* identity,
                                                                           ssize_t size) {
    auto& cache = ShaderCache::get(renderengine::RenderEngine::SkiaBackend::Ganesh);
    if (!mInitializedGaneshDiskCache) {
        cache.initShaderDiskCache(identity, size);
        mInitializedGaneshDiskCache = true;
    }
    return cache;
}

void SkiaRenderEngine::ensureContextsCreated() {
    if (mContext) {
        return;
    }

    std::tie(mContext, mProtectedContext) = createContexts();

    mOoprFuncs =
            OoprRenderFuncs{.createHardwareSurface = [&](int32_t width,
                                                         int32_t height) -> sk_sp<SkSurface> {
                                return getActiveContext()
                                        ->createRenderTarget(SkImageInfo::MakeN32Premul(width,
                                                                                        height),
                                                             "OOPR");
                            },

                            .getOrCreateBackendTexture =
                                    [&](sp<GraphicBuffer> buffer)
                                            NO_THREAD_SAFETY_ANALYSIS -> sk_sp<SkImage> {
                                std::shared_ptr<AutoBackendTexture::LocalRef> ref =
                                        getOrCreateBackendTexture(buffer, /*isRenderTarget=*/false);
                                if (!ref) {
                                    return nullptr;
                                }
                                return ref->makeImage(ui::Dataspace::SRGB, kPremul_SkAlphaType);
                            },

                            .unmapExternalTexture =
                                    [&](sp<GraphicBuffer> buffer) NO_THREAD_SAFETY_ANALYSIS {
                                        unmapExternalTextureBufferLocked(std::move(buffer));
                                    }};
}

void SkiaRenderEngine::mapExternalTextureBuffer(const sp<GraphicBuffer>& buffer,
                                                bool isRenderable) {
    // Only run this if RE is running on its own thread. This
    // way the access to GL/VK operations is guaranteed to be happening on the
    // same thread.
    if (!isThreaded() || !isBufferCacheable(*buffer, isRenderable)) {
        return;
    }
    SFTRACE_CALL();

    // If we were to support caching protected buffers then we will need to switch the
    // currently bound context if we are not already using the protected context (and subsequently
    // switch back after the buffer is cached).
    auto context = getActiveContext();
    auto& cache = mTextureCache;

    std::lock_guard<std::mutex> lock(mRenderingMutex);
    mGraphicBufferExternalRefs[buffer->getId()]++;

    if (const auto& iter = cache.find(buffer->getId()); iter == cache.end()) {
        if (FlagManager::getInstance().renderable_buffer_usage()) {
            isRenderable = buffer->getUsage() & GRALLOC_USAGE_HW_RENDER;
        }
        std::unique_ptr<SkiaBackendTexture> backendTexture =
                context->makeBackendTexture(buffer->toAHardwareBuffer(), isRenderable);
        auto imageTextureRef =
                std::make_shared<AutoBackendTexture::LocalRef>(std::move(backendTexture),
                                                               mTextureCleanupMgr);
        cache.insert({buffer->getId(), imageTextureRef});
        SFTRACE_INT("RE NumCachedImportedAHBs", cache.size());
    }
}

void SkiaRenderEngine::unmapExternalTextureBufferLocked(sp<GraphicBuffer>&& buffer) {
    if (const auto& iter = mGraphicBufferExternalRefs.find(buffer->getId());
        iter != mGraphicBufferExternalRefs.end()) {
        if (iter->second == 0) {
            ALOGW("Attempted to unmap GraphicBuffer <id: %" PRId64
                  "> from RenderEngine texture, but the "
                  "ref count was already zero!",
                  buffer->getId());
            mGraphicBufferExternalRefs.erase(buffer->getId());
            return;
        }

        iter->second--;

        // Swap contexts if needed prior to deleting this buffer
        // See Issue 1 of
        // https://www.khronos.org/registry/EGL/extensions/EXT/EGL_EXT_protected_content.txt: even
        // when a protected context and an unprotected context are part of the same share group,
        // protected surfaces may not be accessed by an unprotected context, implying that protected
        // surfaces may only be freed when a protected context is active.
        const bool inProtected = mInProtectedContext;
        useProtectedContext(buffer->getUsage() & GRALLOC_USAGE_PROTECTED);

        if (iter->second == 0) {
            mTextureCache.erase(buffer->getId());
            mGraphicBufferExternalRefs.erase(buffer->getId());
            SFTRACE_INT("RE NumCachedImportedAHBs", mTextureCache.size());
        }

        // Swap back to the previous context so that cached values of isProtected in SurfaceFlinger
        // are up-to-date.
        if (inProtected != mInProtectedContext) {
            useProtectedContext(inProtected);
        }
    }
}

void SkiaRenderEngine::unmapExternalTextureBuffer(sp<GraphicBuffer>&& buffer) {
    SFTRACE_CALL();
    std::lock_guard<std::mutex> lock(mRenderingMutex);
    unmapExternalTextureBufferLocked(std::move(buffer));
}

std::shared_ptr<AutoBackendTexture::LocalRef> SkiaRenderEngine::getOrCreateBackendTexture(
        const sp<GraphicBuffer>& buffer, bool isOutputBuffer) {
    if (isBufferCacheable(*buffer, isOutputBuffer)) {
        if (const auto& it = mTextureCache.find(buffer->getId()); it != mTextureCache.end()) {
            return it->second;
        }
    }
    std::unique_ptr<SkiaBackendTexture> backendTexture =
            getActiveContext()->makeBackendTexture(buffer->toAHardwareBuffer(), isOutputBuffer);
    return std::make_shared<AutoBackendTexture::LocalRef>(std::move(backendTexture),
                                                          mTextureCleanupMgr);
}

bool SkiaRenderEngine::isBufferCacheable(const GraphicBuffer& buffer, bool isOutputBuffer) {
    // Don't attempt to cache buffers if we're not gpu sampleable. Callers shouldn't send a buffer
    // over to RenderEngine.
    const bool isGpuSampleable = buffer.getUsage() & GRALLOC_USAGE_HW_TEXTURE;
    // We don't attempt to cache a buffer if the buffer contains protected content. In GL this is
    // important because GPU resources for protected buffers are much more limited. In Vk we
    // simply match the existing behavior for protected buffers.
    const bool isProtectedBuffer = buffer.getUsage() & GRALLOC_USAGE_PROTECTED;
    // We don't cache unprotected output buffers in protected contexts since rendering to an
    // unprotected buffer within a protected context is not allowed.
    const bool passesProtectedContextRestrictions
            = !isProtected() || (!isOutputBuffer && this->supportsProtectedContextCaching());
    return !isProtectedBuffer && isGpuSampleable && passesProtectedContextRestrictions;
}


bool SkiaRenderEngine::canSkipPostRenderCleanup() const {
    std::lock_guard<std::mutex> lock(mRenderingMutex);
    if (isProtectedContextInTeardown()) {
        return false;
    }
    return mTextureCleanupMgr.isEmpty();
}

void SkiaRenderEngine::cleanupPostRender() {
    SFTRACE_CALL();
    std::lock_guard<std::mutex> lock(mRenderingMutex);
    mTextureCleanupMgr.cleanup();

    if (FlagManager::getInstance().lower_blur_fps()) {
        nsecs_t currentTime = systemTime(CLOCK_MONOTONIC);
        // Remove stale entries that have exceeded the timeout threshold.
        std::erase_if(mPersistentBlurCache, [&](const auto& entry) {
            return currentTime - entry.second.lastUpdateTimestamp > kBlurCacheTimeout.count();
        });
    }

    // Check each context's cache management policy, cleaning up any cached resources that have not
    // been used after a certain amount of time. The duration is chosen based upon how long we
    // generally expect resources to remain useful for.
    if (mUnprotectedCachePolicy == CacheManagementPolicy::kClearStaleResourcesPostRender) {
        static constexpr std::chrono::milliseconds kUnusedDuration =
                std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::seconds(90));
        mContext->purgeResourcesNotUsedIn(kUnusedDuration);
    }
    if (mProtectedContext &&
        mProtectedCachePolicy == CacheManagementPolicy::kClearStaleResourcesPostRender) {
        static constexpr std::chrono::milliseconds kProtectedUnusedDuration =
                std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::seconds(30));
        mProtectedContext->purgeResourcesNotUsedIn(kProtectedUnusedDuration);
    }

    if (mSupportsProtectedContextRecovery && isProtectedContextInTeardown()) {
        // The protected context was torn down, waiting for the GPU to be ready for to
        // create new protected context and apps to stop displaying old invalid layers.
        // During this time, any protected layers will be displayed as black including
        // layers backed by new valid protected buffers until recovery completes.
        // TODO: b/497913871 Alternative to waiting on time to recover.
        if (getProtectedContextLostTime()) {
            if (systemTime() - getProtectedContextLostTime() >
                    milliseconds_to_nanoseconds(mProtectedContextRecoveryDuration.count())) {
                ALOGI("Recover protected context");
                recoverProtectedContext();
            }
        } else  {
            // This is after the first failed submission; teardown and start recovery.
            ALOGI("Teardown protected context");
            teardownProtectedContext();
        }
    }
}

sk_sp<SkShader> SkiaRenderEngine::createRuntimeEffectShader(
        const RuntimeEffectShaderParameters& parameters) {
    SFTRACE_CALL();

    // The given surface will be stretched by HWUI via matrix transformation
    // which gets similar results for most surfaces
    // Determine later on if we need to leverage the stretch shader within
    // surface flinger
    const auto& stretchEffect = parameters.layer.stretchEffect;
    const auto& targetBuffer = parameters.layer.source.buffer.buffer;
    const auto graphicBuffer = targetBuffer ? targetBuffer->getBuffer() : nullptr;

    auto shader = parameters.shader;
    if (graphicBuffer && parameters.shader) {
        if (stretchEffect.hasEffect()) {
            shader = mStretchShaderFactory.createSkShader(shader, stretchEffect);
        }
        // The given surface requires to be filled outside of its buffer bounds if the edge
        // extension is required
        const auto& edgeExtensionEffect = parameters.layer.edgeExtensionEffect;
        if (edgeExtensionEffect.hasEffect()) {
            shader = mEdgeExtensionShaderFactory.createSkShader(shader, parameters.layer,
                                                                parameters.imageBounds);
        }
    }

    bool usedAgtm = false;
    if (graphicBuffer) {
        if (parameters.layer.luts) {
            shader = mLutShader.lutShader(shader, parameters.layer.luts,
                                          parameters.layer.sourceDataspace);
        } else if (parameters.agtm) {
            SFTRACE_NAME("AGTM");
            skhdr::Metadata metadata = skhdr::Metadata::MakeEmpty();
            metadata.setAdaptiveGlobalToneMap(*parameters.agtm);
            auto inputCS =
                    toSkColorSpace(parameters.layer.sourceDataspace, parameters.colorSpaceOptions);
            shader = shader->makeWithColorFilter(
                    metadata.makeToneMapColorFilter(std::log2(parameters.display.targetHdrSdrRatio),
                                                    inputCS.get()));
            usedAgtm = true;
        }
    }

    if (parameters.requiresLinearEffect) {
        const auto format = targetBuffer != nullptr
                ? std::optional<ui::PixelFormat>(
                          static_cast<ui::PixelFormat>(targetBuffer->getPixelFormat()))
                : std::nullopt;

        ftl::Flags<HdrMetadataOptions> hdrOptions;
        if (parameters.agtm.has_value()) {
            hdrOptions |= HdrMetadataOptions::HasSmpte2094_50;
        }

        const auto hdrType = getHdrRenderType(parameters.layer.sourceDataspace, format,
                                              parameters.layerDimmingRatio, hdrOptions);

        const auto usingLocalTonemap =
                parameters.display.tonemapStrategy == DisplaySettings::TonemapStrategy::Local &&
                hdrType != HdrRenderType::SDR &&
                shader->isAImage((SkMatrix*)nullptr, (SkTileMode*)nullptr) &&
                (hdrType != HdrRenderType::DISPLAY_HDR ||
                 parameters.display.targetHdrSdrRatio < parameters.layerDimmingRatio);
        if (usingLocalTonemap) {
            const float inputRatio =
                    hdrType == HdrRenderType::GENERIC_HDR ? 1.0f : parameters.layerDimmingRatio;
            shader = localTonemap(shader, inputRatio, parameters.display.targetHdrSdrRatio);
        }

        // disable tonemapping if we already locally tonemapped
        // skip tonemapping if the luts is in use
        // or if we used AGTM
        auto inputDataspace =
                usingLocalTonemap || (graphicBuffer && parameters.layer.luts) || usedAgtm
                ? parameters.outputDataSpace
                : parameters.layer.sourceDataspace;
        auto effect =
                shaders::LinearEffect{.inputDataspace = inputDataspace,
                                      .outputDataspace = parameters.outputDataSpace,
                                      .undoPremultipliedAlpha = parameters.undoPremultipliedAlpha,
                                      .fakeOutputDataspace = parameters.fakeOutputDataspace};

        sk_sp<SkRuntimeEffect> runtimeEffect =
                mRuntimeEffectManager.getOrCreateLinearRuntimeEffect(effect);

        mat4 colorTransform = parameters.layer.colorTransform;

        if (!usingLocalTonemap) {
            colorTransform *=
                    mat4::scale(vec4(parameters.layerDimmingRatio, parameters.layerDimmingRatio,
                                     parameters.layerDimmingRatio, 1.f));
        }

        if (usedAgtm) {
            // Output range of the agtm shader is expected to be between 0 and targetHdrSdrRatio
            // ...but we need to normalize to a range of [0, 1]
            const float scale = 1.f / parameters.display.targetHdrSdrRatio;
            colorTransform *= mat4::scale(vec4(scale, scale, scale, 1.f));
        }

        const auto hardwareBuffer = graphicBuffer ? graphicBuffer->toAHardwareBuffer() : nullptr;
        shader = RuntimeEffectManager::createLinearEffectShader(shader, effect, runtimeEffect,
                                                                std::move(colorTransform),
                                                                parameters.display.maxLuminance,
                                                                parameters.display
                                                                        .currentLuminanceNits,
                                                                parameters.layer.source.buffer
                                                                        .maxLuminanceNits,
                                                                hardwareBuffer,
                                                                parameters.display.renderIntent,
                                                                parameters.colorSpaceOptions);
    }
    if (parameters.layer.postProcessEffect &&
        parameters.layer.postProcessTarget == LayerSettings::SampleTarget::Self) {
        const auto& effect = parameters.layer.postProcessEffect;
        sk_sp<SkData> uniforms = nullptr;
        if (parameters.layer.postProcessUniforms) {
            uniforms = SkData::MakeWithCopy(parameters.layer.postProcessUniforms->data(),
                                            parameters.layer.postProcessUniforms->size());
        }

        auto childrenList = effect->children();
        if (childrenList.size() == 1 && childrenList[0].name == "inLayer") {
            auto oldShader = shader;
            shader = effect->makeShader(uniforms, &shader, 1);
            if (!shader) {
                ALOGE("SkiaRenderEngine: makeShader failed! Uniforms size: %zu, Expected: %zu",
                      uniforms ? uniforms->size() : 0, effect->uniformSize());
                for (const auto& child : childrenList) {
                    ALOGE("SkiaRenderEngine: Child: %s", std::string(child.name).c_str());
                }
                shader = oldShader; // Fallback to avoid complete blackness if failure
            }
        } else {
            ALOGE("SkiaRenderEngine: Shader children mismatch. Count: %zu", childrenList.size());
            if (childrenList.size() > 0) {
                ALOGE("SkiaRenderEngine: First child: %s",
                      std::string(childrenList[0].name).c_str());
            }
        }
    }
    return shader;
}

sk_sp<SkShader> SkiaRenderEngine::localTonemap(sk_sp<SkShader> shader, float inputMultiplier,
                                               float targetHdrSdrRatio) {
    return mLocalTonemapper.mouriMap(getActiveContext(), shader, inputMultiplier,
                                     targetHdrSdrRatio);
}

void SkiaRenderEngine::initCanvas(SkCanvas* canvas, const DisplaySettings& display) {
    if (CC_UNLIKELY(mCapture.isCaptureRunning())) {
        // Record display settings when capture is running.
        std::stringstream displaySettings;
        PrintTo(display, &displaySettings);
        // Store the DisplaySettings in additional information.
        canvas->drawAnnotation(SkRect::MakeEmpty(), "DisplaySettings",
                               SkData::MakeWithCString(displaySettings.str().c_str()));
    }

    // Before doing any drawing, let's make sure that we'll start at the origin of the display.
    // Some displays don't start at 0,0 for example when we're mirroring the screen. Also, virtual
    // displays might have different scaling when compared to the physical screen.

    canvas->clipRect(getSkRect(display.physicalDisplay));
    canvas->translate(display.physicalDisplay.left, display.physicalDisplay.top);

    const auto clipWidth = display.clip.width();
    const auto clipHeight = display.clip.height();
    auto rotatedClipWidth = clipWidth;
    auto rotatedClipHeight = clipHeight;
    // Scale is contingent on the rotation result.
    if (display.orientation & ui::Transform::ROT_90) {
        std::swap(rotatedClipWidth, rotatedClipHeight);
    }
    const auto scaleX = static_cast<SkScalar>(display.physicalDisplay.width()) /
            static_cast<SkScalar>(rotatedClipWidth);
    const auto scaleY = static_cast<SkScalar>(display.physicalDisplay.height()) /
            static_cast<SkScalar>(rotatedClipHeight);
    canvas->scale(scaleX, scaleY);

    // Canvas rotation is done by centering the clip window at the origin, rotating, translating
    // back so that the top left corner of the clip is at (0, 0).
    canvas->translate(rotatedClipWidth / 2, rotatedClipHeight / 2);
    canvas->rotate(toDegrees(display.orientation));
    canvas->translate(-clipWidth / 2, -clipHeight / 2);
    canvas->translate(-display.clip.left, -display.clip.top);
}

class AutoSaveRestore {
public:
    AutoSaveRestore(SkCanvas* canvas) : mCanvas(canvas) { mSaveCount = canvas->save(); }
    ~AutoSaveRestore() { restore(); }
    void replace(SkCanvas* canvas) {
        mCanvas = canvas;
        mSaveCount = canvas->save();
    }
    void restore() {
        if (mCanvas) {
            mCanvas->restoreToCount(mSaveCount);
            mCanvas = nullptr;
        }
    }

private:
    SkCanvas* mCanvas;
    int mSaveCount;
};

static SkRRect getBlurRRect(const BlurRegion& region) {
    const auto rect = SkRect::MakeLTRB(region.left, region.top, region.right, region.bottom);
    const SkVector radii[4] = {SkVector::Make(region.cornerRadiusTLX, region.cornerRadiusTLY),
                               SkVector::Make(region.cornerRadiusTRX, region.cornerRadiusTRY),
                               SkVector::Make(region.cornerRadiusBRX, region.cornerRadiusBRY),
                               SkVector::Make(region.cornerRadiusBLX, region.cornerRadiusBLY)};
    SkRRect roundedRect;
    roundedRect.setRectRadii(rect, radii);
    return roundedRect;
}

// Arbitrary default margin which should be close enough to zero.
constexpr float kDefaultMargin = 0.0001f;
static bool equalsWithinMargin(float expected, float value, float margin = kDefaultMargin) {
    LOG_THREAD_STATE_AND_CRASH_IF(margin < 0.f, "Margin is negative!");
    return std::abs(expected - value) < margin;
}

namespace {
// Perfetto ignores \n, so this splits strings into separate ALOGD statements.
void logEachLineOfString(const std::string& str) {
    size_t pos = 0;
    const size_t size = str.size();
    while (pos < size) {
        const size_t end = std::min(str.find("\n", pos), size);
        ALOGD("%s", str.substr(pos, end - pos).c_str());
        pos = end + 1;
    }
}

template <typename T>
void logSettings(const T& t) {
    std::stringstream stream;
    PrintTo(t, &stream);
    logEachLineOfString(stream.str());
}
} // namespace

// Helper class intended to be used on the stack to ensure that texture cleanup
// is deferred until after this class goes out of scope.
class DeferTextureCleanup final {
public:
    DeferTextureCleanup(AutoBackendTexture::CleanupManager& mgr) : mMgr(mgr) {
        mMgr.setDeferredStatus(true);
    }
    ~DeferTextureCleanup() { mMgr.setDeferredStatus(false); }

private:
    DISALLOW_COPY_AND_ASSIGN(DeferTextureCleanup);
    AutoBackendTexture::CleanupManager& mMgr;
};

void SkiaRenderEngine::waitFence(SkiaGpuContext* context, base::borrowed_fd fenceFd,
                                 const ftl::Flags<DrawingOptions> options) {
    // If the fence is already signaled, we can skip waiting on it.
    if (fenceFd.get() >= 0) {
        if (sync_wait(fenceFd.get(), 0) >= 0) {
            return;
        }
    }
    waitFenceImpl(context, fenceFd, options);
}

void SkiaRenderEngine::drawLayersInternal(
        const std::shared_ptr<std::promise<FenceResult>>&& resultPromise,
        const DisplaySettings& display, const std::vector<LayerSettings>& layers,
        const std::shared_ptr<ExternalTexture>& buffer, base::unique_fd&& bufferFence,
        const ftl::Flags<DrawingOptions> options) {
    std::string displayIdForTrace = display.namePlusId.empty() ? "<unknown>" : display.namePlusId;
    SFTRACE_FORMAT("%s%s for %s", __func__, mInProtectedContext ? " (PROTECTED)" : "",
                   displayIdForTrace.c_str());

    auto slice = panopticon::slice(panopticon::SliceType::CG_Re_drawLayers);

    std::lock_guard<std::mutex> lock(mRenderingMutex);
    const uint64_t currentDisplayFrame = ++mDisplayFrameNumbers[display.namePlusId];

    if (buffer == nullptr) {
        ALOGE("No output buffer provided. Aborting GPU composition.");
        resultPromise->set_value(base::unexpected(BAD_VALUE));
        return;
    }

    validateOutputBufferUsage(buffer->getBuffer());

    auto context = getActiveContext();
    if (context->isAbandonedOrDeviceLost()) {
        if (mInProtectedContext && isProtectedContextInTeardown()) {
            resultPromise->set_value(base::unexpected(NO_INIT));
            return;
        } else {
            LOG_ALWAYS_FATAL("Context is abandoned/device lost at start of %s", __func__);
        }
    }

    // Only dump settings on crashes that occur after the more specific validations above, which
    // aren't affected by the settings logged here.
    ThreadStateCrashLogger settingsLogger(
            [inProtectedContext = this->mInProtectedContext, &buffer, &display, &layers] {
                ALOGD(" --- drawLayersInternal debugging context --- ");
                ALOGD("Context: %s", inProtectedContext ? "protected" : "unprotected");
                ALOGD("Output buffer: %s", toString(*buffer).c_str());
                logSettings(display);
                ALOGD("%zu layers:", layers.size());
                for (auto layer : layers) {
                    logSettings(layer);
                }
            });

    // any AutoBackendTexture deletions will now be deferred until cleanupPostRender is called
    DeferTextureCleanup dtc(mTextureCleanupMgr);

    auto surfaceTextureRef = getOrCreateBackendTexture(buffer->getBuffer(), true);

    // wait on the buffer to be ready to use prior to using it
    waitFence(context, bufferFence, options);

    sk_sp<SkSurface> dstSurface = surfaceTextureRef->getOrCreateSurface(display.outputDataspace);

    SkCanvas* dstCanvas = mCapture.tryCapture(dstSurface.get(), context);
    if (dstCanvas == nullptr) {
        ALOGE("Cannot acquire canvas from Skia.");
        resultPromise->set_value(base::unexpected(BAD_VALUE));
        return;
    }

    static const auto kDisplayColorTransformClamp =
            FlagManager::getInstance().color_transform_translation() ? SkColorFilters::Clamp::kNo
                                                                     : SkColorFilters::Clamp::kYes;

    // setup color filter if necessary
    sk_sp<SkColorFilter> displayColorTransform;
    if (display.colorTransform != mat4() && !display.deviceHandlesColorTransform) {
        displayColorTransform = SkColorFilters::Matrix(toSkColorMatrix(display.colorTransform),
                                                       kDisplayColorTransformClamp);
    }
    const bool ctModifiesAlpha =
            displayColorTransform && !displayColorTransform->isAlphaUnchanged();

    sk_sp<SkColorFilter> shadowBoxBorderColorTransform;
    if (FlagManager::getInstance().color_transform_box_shadows_and_border()) {
        shadowBoxBorderColorTransform = displayColorTransform;
    }

    // Find the max layer white point to determine the max luminance of the scene...
    const float maxLayerWhitePoint = std::transform_reduce(
            layers.cbegin(), layers.cend(), 0.f,
            [](float left, float right) { return std::max(left, right); },
            [&](const auto& l) { return l.whitePointNits; });

    // ...and compute the dimming ratio if dimming is requested
    const float displayDimmingRatio = display.targetLuminanceNits > 0.f && maxLayerWhitePoint > 0.f
            ? maxLayerWhitePoint / display.targetLuminanceNits
            : 1.f;

    // Find if any layers have requested blur, we'll use that info to decide when to render to an
    // offscreen buffer and when to render to the native buffer.
    sk_sp<SkSurface> activeSurface(dstSurface);
    SkCanvas* canvas = dstCanvas;
    SkiaCapture::OffscreenState offscreenCaptureState;
    const LayerSettings* blurCompositionLayer = nullptr;
    if (mBlurFilter) {
        bool requiresCompositionLayer = false;
        bool hasBlur = false;
        for (const auto& layer : layers) {
            // if the layer doesn't have blur or it is not visible then continue
            if (!layerSamplesBehind(layer, ctModifiesAlpha)) {
                continue;
            }
            hasBlur = true;
            if (layer.postProcessEffect &&
                layer.postProcessTarget == LayerSettings::SampleTarget::Behind) {
                requiresCompositionLayer = true;
            }
            if (layer.backgroundBlurRadius > 0 &&
                layer.backgroundBlurRadius < mBlurFilter->getMaxCrossFadeRadius()) {
                requiresCompositionLayer = true;
            }
            for (auto region : layer.blurRegions) {
                if (region.blurRadius < mBlurFilter->getMaxCrossFadeRadius()) {
                    requiresCompositionLayer = true;
                }
            }
            if (requiresCompositionLayer) {
                activeSurface =
                        context->createRenderTarget(dstSurface->imageInfo(), &dstSurface->props(),
                                                    "CompositionLayer");
                canvas = mCapture.tryOffscreenCapture(activeSurface.get(), &offscreenCaptureState);
                blurCompositionLayer = &layer;
                break;
            }
        }
        // Offscreen passes (e.g. screenshots, layer caching, region sampling) set
        // skipBlurTracking = true. Do not allocate or steal pipelined LayerSwapChains
        // for offscreen passes, as they run synchronously and would leak unused textures.
        if (mBlurFilter && mBlurFilter->supportsPipelining() && !display.skipBlurTracking) {
            bool shouldPreallocate = false;
            const bool isProtectedContext = mInProtectedContext;

            // Check if preallocation is required
            const BlurSwapChainKey displayKey = {.displayId = display.namePlusId,
                                                 .uniqueLayerId = std::nullopt,
                                                 .regionIndex = -1};
            auto& chainPtr = mActiveBlurSwapChains[displayKey];
            if (!chainPtr) {
                chainPtr = std::make_shared<LayerSwapChain>();
            }
            chainPtr->mCurrentIsProtected = isProtectedContext;
            chainPtr->mLastActiveTime = systemTime(CLOCK_MONOTONIC);

            const bool isCorrectlyAllocated =
                    mBlurFilter->areBuffersPreallocated(getActiveContext(),
                                                        display.physicalDisplay.getSize(),
                                                        chainPtr.get());
            if (hasBlur && !display.physicalDisplay.isEmpty() && !isCorrectlyAllocated) {
                // Try to steal from the wildcard preallocation ("") if available
                const BlurSwapChainKey wildcardKey = {.displayId = "",
                                                      .uniqueLayerId = std::nullopt,
                                                      .regionIndex = -1};
                auto it = mActiveBlurSwapChains.find(wildcardKey);
                if (it != mActiveBlurSwapChains.end() && it->second &&
                    mBlurFilter->areBuffersPreallocated(getActiveContext(),
                                                        display.physicalDisplay.getSize(),
                                                        it->second.get())) {
                    // Trivial steal: just move the shared_ptr!
                    chainPtr = std::move(it->second);
                    chainPtr->mCurrentIsProtected = isProtectedContext;
                    mActiveBlurSwapChains.erase(it);
                    ALOGD("KDV2 Pipelined: Stole preallocated blur buffers from wildcard for "
                          "display %s",
                          display.namePlusId.c_str());
                } else {
                    shouldPreallocate = true;
                }
            }

            if (shouldPreallocate) {
                ALOGE("Allocating %s blur surfaces during draw! Preallocation failed, or "
                      "destination "
                      "size (%dx%d) is bigger than the preallocated size from the last active "
                      "display "
                      "size change or the protected context was recovered",
                      isProtectedContext ? "protected" : "unprotected",
                      display.physicalDisplay.getSize().width,
                      display.physicalDisplay.getSize().height);
                if (mSupportsProtectedContextRecovery) {
                    getActiveContext()->setResourceCacheLimit(
                            getSkiaCacheLimit(display.physicalDisplay.getSize(),
                                              mDefaultPixelFormat));
                }

                auto newTextures = mBlurFilter->allocateBuffers(getActiveContext(),
                                                                display.physicalDisplay.getSize(),
                                                                isProtectedContext);

                // Swap
                if (!newTextures.empty()) {
                    const BlurSwapChainKey displayKey = {.displayId = display.namePlusId,
                                                         .uniqueLayerId = std::nullopt,
                                                         .regionIndex = -1};
                    auto& chainPtr = mActiveBlurSwapChains[displayKey];
                    if (!chainPtr) {
                        chainPtr = std::make_shared<LayerSwapChain>();
                    }
                    auto& chain = *chainPtr;
                    const int32_t side = std::max(display.physicalDisplay.getSize().width,
                                                  display.physicalDisplay.getSize().height);
                    auto& texturesRef = isProtectedContext ? chain.mProtectedTextures
                                                           : chain.mUnprotectedTextures;
                    auto& displaySizeRef = isProtectedContext ? chain.mProtectedDisplaySize
                                                              : chain.mUnprotectedDisplaySize;

                    displaySizeRef = ui::Size(side, side);
                    for (int i = 0; i < kMaxSurfaces; i++) {
                        texturesRef[i] = std::move(newTextures[i]);
                    }
                    mBlurFilter->firstFrame(&chain);
                }
            }
        }
    }

    AutoSaveRestore surfaceAutoSaveRestore(canvas);

    if (mRenderDocCaptureNextFrame) {
        mRenderDoc.startFrameCapture();
    }

    // Clear the entire canvas with a transparent black to prevent ghost images.
    canvas->clear(SK_ColorTRANSPARENT);
    initCanvas(canvas, display);

    if (kPrintLayerSettings) {
        logSettings(display);
    }

    nsecs_t currentTime = systemTime(CLOCK_MONOTONIC);
    size_t activePipelinedBlurCount = 0;
    std::optional<uint32_t> primaryBlurLayerId = std::nullopt;
    float maxBlurArea = 0.0f;

    if (mBlurFilter && mBlurFilter->supportsPipelining()) {
        if (!display.skipBlurTracking) {
            std::unordered_set<BlurSwapChainKey, BlurSwapChainKey::Hash> currentFrameBlurKeys;
            for (const auto& checkLayer : layers) {
                if (checkLayer.backgroundBlurRadius > 0 || checkLayer.blurRegions.size() > 0) {
                    // Skip pipelined swap chains for low-fps/throttled blurs to let them use static
                    // cache instead
                    if (checkLayer.blurThrottlingTargetFps > 0 &&
                        FlagManager::getInstance().lower_blur_fps()) {
                        continue;
                    }
                    const float area = checkLayer.geometry.boundaries.getWidth() *
                            checkLayer.geometry.boundaries.getHeight();
                    if (!primaryBlurLayerId || area > maxBlurArea) {
                        maxBlurArea = area;
                        primaryBlurLayerId = checkLayer.uniqueLayerId;
                    }
                    if (checkLayer.backgroundBlurRadius > 0) {
                        BlurSwapChainKey swapChainKey(display.namePlusId, checkLayer.uniqueLayerId,
                                                      -1);
                        currentFrameBlurKeys.insert(swapChainKey);
                        auto& chainPtr = mActiveBlurSwapChains[swapChainKey];
                        if (!chainPtr) {
                            chainPtr = std::make_shared<LayerSwapChain>();
                        }
                        auto& chain = *chainPtr;
                        chain.mCurrentIsProtected = mInProtectedContext;
                        if (chain.mLastActiveFrameNumber + 1 != currentDisplayFrame) {
                            ALOGV("KDV2 Track FirstFrame background: layerId=%u, swapChain=%p",
                                  checkLayer.uniqueLayerId, &chain);
                            mBlurFilter->firstFrame(&chain);
                        }
                        chain.mLastActiveFrameNumber = currentDisplayFrame;
                    }
                    for (size_t k = 0; k < checkLayer.blurRegions.size(); ++k) {
                        if (checkLayer.blurRegions[k].blurRadius > 0) {
                            BlurSwapChainKey swapChainKey(display.namePlusId,
                                                          checkLayer.uniqueLayerId,
                                                          static_cast<int32_t>(k));
                            currentFrameBlurKeys.insert(swapChainKey);
                            auto& chainPtr = mActiveBlurSwapChains[swapChainKey];
                            if (!chainPtr) {
                                chainPtr = std::make_shared<LayerSwapChain>();
                            }
                            auto& chain = *chainPtr;
                            chain.mCurrentIsProtected = mInProtectedContext;
                            if (chain.mLastActiveFrameNumber + 1 != currentDisplayFrame) {
                                ALOGV("KDV2 Track FirstFrame sub-region: layerId=%u, "
                                      "regionIndex=%d, "
                                      "swapChain=%p",
                                      checkLayer.uniqueLayerId, static_cast<int32_t>(k), &chain);
                                mBlurFilter->firstFrame(&chain);
                            }
                            chain.mLastActiveFrameNumber = currentDisplayFrame;
                        }
                    }
                }
            }
            activePipelinedBlurCount = currentFrameBlurKeys.size();
            const bool canPipeline = activePipelinedBlurCount >= 1 && !display.skipBlurTracking;
            if (!canPipeline) {
                // If we bypass pipelining (e.g., during multi-blur or screenshot),
                // the display-wide lag buffers will not be updated and will become stale.
                // We must force re-priming when pipelining resumes to avoid displaying
                // stale content (stale frame jump).
                const BlurSwapChainKey displayKey = {.displayId = display.namePlusId,
                                                     .uniqueLayerId = std::nullopt,
                                                     .regionIndex = -1};
                auto it = mActiveBlurSwapChains.find(displayKey);
                if (it != mActiveBlurSwapChains.end() && it->second) {
                    it->second->mInitialChainAcquired = false;
                }
            }
            // Update last active time for all swap chains that are active in this frame
            for (const auto& key : currentFrameBlurKeys) {
                auto it = mActiveBlurSwapChains.find(key);
                if (it != mActiveBlurSwapChains.end() && it->second) {
                    it->second->mLastActiveTime = currentTime;
                }
            }

            // Update the display-wide swap chain's active time to prevent it from being evicted
            if (canPipeline) {
                const BlurSwapChainKey displayKey = {.displayId = display.namePlusId,
                                                     .uniqueLayerId = std::nullopt,
                                                     .regionIndex = -1};
                auto it = mActiveBlurSwapChains.find(displayKey);
                if (it != mActiveBlurSwapChains.end() && it->second) {
                    it->second->mLastActiveTime = currentTime;
                }
            }

            // Evict swap chains that are no longer active in the current frame, have completed
            // active pipelines, and have exceeded the inactivity timeout (90 seconds)
            std::erase_if(mActiveBlurSwapChains, [&](const auto& entry) {
                const auto& key = entry.first;
                const auto& chainPtr = entry.second;
                if (!chainPtr) {
                    return true; // Evict nulls
                }
                const auto& chain = *chainPtr;
                const int64_t inactivityDuration = currentTime - chain.mLastActiveTime;

                // We use a dual-timeout policy:
                // Inactive layer-specific metadata is evicted quickly (90s) to keep the map clean.
                // Display-wide swapchains (which hold the actual VRAM textures) are kept alive
                // longer (5m) to avoid reallocation jank on active displays, while acting as a
                // safety net to reclaim VRAM if a display is disconnected.
                const int64_t timeoutSeconds = key.uniqueLayerId.has_value() ? 90 : 300;
                const int64_t timeoutThreshold =
                        std::chrono::duration_cast<std::chrono::nanoseconds>(
                                std::chrono::seconds(timeoutSeconds))
                                .count();
                const bool timedOut = inactivityDuration > timeoutThreshold;
                // If a frame composition pass was interrupted or aborted after setting
                // mNeedsPropagation = true, reset it on timeout to prevent permanent VRAM leaks.
                if (timedOut && chainPtr->mNeedsPropagation) {
                    chainPtr->mNeedsPropagation = false;
                }
                return currentFrameBlurKeys.find(key) == currentFrameBlurKeys.end() && timedOut;
            });
        } else {
            // Keep only the default preallocated swap chain for the current display if
            // skipBlurTracking is true
            std::erase_if(mActiveBlurSwapChains, [&](const auto& entry) {
                return entry.first.uniqueLayerId.has_value() &&
                        entry.first.displayId == display.namePlusId;
            });
        }
    }

    for (const auto& layer : layers) {
        SFTRACE_FORMAT("DrawLayer: %s", layer.name.c_str());

        if (kPrintLayerSettings) {
            logSettings(layer);
        }

        sk_sp<SkImage> blurInput;
        if (blurCompositionLayer == &layer) {
            LOG_THREAD_STATE_AND_CRASH_IF(activeSurface == dstSurface);
            LOG_THREAD_STATE_AND_CRASH_IF(canvas == dstCanvas);

            blurInput = activeSurface->makeTemporaryImage();

            // blit the offscreen framebuffer into the destination AHB. This ensures that
            // even if the blurred image does not cover the screen (for example, during
            // a rotation animation, or if blur regions are used), the entire screen is
            // initialized.
            SkPaint paint;
            paint.setBlendMode(SkBlendMode::kSrc);
            if (CC_UNLIKELY(mCapture.isCaptureRunning())) {
                uint64_t id = mCapture.endOffscreenCapture(&offscreenCaptureState);
                dstCanvas->drawAnnotation(SkRect::Make(dstCanvas->imageInfo().dimensions()),
                                          String8::format("SurfaceID|%" PRId64, id).c_str(),
                                          nullptr);
            }
            dstCanvas->drawImage(blurInput, 0, 0, SkSamplingOptions(), &paint);
            // assign dstCanvas to canvas and ensure that the canvas state is up to date
            canvas = dstCanvas;
            surfaceAutoSaveRestore.replace(canvas);
            initCanvas(canvas, display);

            LOG_THREAD_STATE_AND_CRASH_IF(activeSurface->getCanvas()->getSaveCount() !=
                                          dstSurface->getCanvas()->getSaveCount());
            LOG_THREAD_STATE_AND_CRASH_IF(activeSurface->getCanvas()->getTotalMatrix() !=
                                          dstSurface->getCanvas()->getTotalMatrix());

            // assign dstSurface to activeSurface
            activeSurface = dstSurface;
        }

        SkAutoCanvasRestore layerAutoSaveRestore(canvas, true);
        if (CC_UNLIKELY(mCapture.isCaptureRunning())) {
            // Record the name of the layer if the capture is running.
            std::stringstream layerSettings;
            PrintTo(layer, &layerSettings);
            // Store the LayerSettings in additional information.
            canvas->drawAnnotation(SkRect::MakeEmpty(), layer.name.c_str(),
                                   SkData::MakeWithCString(layerSettings.str().c_str()));
        }
        // Layers have a local transform that should be applied to them
        SkMatrix positionTransform = getSkM44(layer.geometry.positionTransform).asM33();
        canvas->concat(positionTransform);

        const auto [bounds, roundRectClip] =
                getBoundsAndClip(layer.geometry.boundaries, layer.geometry.roundedCornersCrop,
                                 layer.isOpaqueWithClientRoundedCorners
                                         ? layer.geometry.clientDrawnCornersRadii
                                         : layer.geometry.roundedCornersRadii);
        if (mBlurFilter && layerSamplesBehind(layer, ctModifiesAlpha)) {
            // rect to be blurred in the coordinate space of blurInput
            SkRect blurRect = canvas->getTotalMatrix().mapRect(bounds.rect());

            // Some layers may be much bigger than the screen. If we used
            // `blurRect` directly, this would allocate a large buffer with no
            // benefit. Apply the clip, which already takes the display size
            // into account. The clipped size will then be used to calculate the
            // size of the buffer we will create for blurring.
            if (!blurRect.intersect(SkRect::Make(canvas->getDeviceClipBounds()))) {
                // This should not happen, but if it did, we would use the full
                // sized layer, which should still be fine.
                ALOGW("blur bounds does not intersect display clip!");
            }

            // if the clip needs to be applied then apply it now and make sure
            // it is restored before we attempt to draw any shadows.
            SkAutoCanvasRestore acr(canvas, true);
            if (!roundRectClip.isEmpty()) {
                canvas->clipRRect(roundRectClip, true);
            } else {
                // We need to clip bounds here since otherwise a client sending a bigger blur region
                // enables the blur to "escape" the layer bounds which is very bad for security
                canvas->clipRRect(bounds, true);
            }

            // TODO(b/182216890): Filter out empty layers earlier
            if (blurRect.width() > 0 && blurRect.height() > 0) {
                // if multiple layers have blur, then we need to take a snapshot now because
                // only the lowest layer will have blurImage populated earlier
                if (!blurInput) {
                    bool requiresCrossFadeWithBlurInput = false;
                    if (!mBlurFilter->supportsPipelining()) {
                        if (layer.backgroundBlurRadius > 0 &&
                            layer.backgroundBlurRadius < mBlurFilter->getMaxCrossFadeRadius()) {
                            requiresCrossFadeWithBlurInput = true;
                        }
                        for (auto region : layer.blurRegions) {
                            if (region.blurRadius < mBlurFilter->getMaxCrossFadeRadius()) {
                                requiresCrossFadeWithBlurInput = true;
                            }
                        }
                    }
                    if (requiresCrossFadeWithBlurInput) {
                        // If we require cross fading with the blur input, we need to make sure we
                        // make a copy of the surface to the image since we will be writing to the
                        // surface while sampling the blurInput.
                        blurInput = activeSurface->makeImageSnapshot();
                    } else {
                        blurInput = activeSurface->makeTemporaryImage();
                    }
                }

                sk_sp<SkImage> temporaryBlurredImage = nullptr; // Might be reused by blur regions.
                nsecs_t targetIntervalNs = (layer.blurThrottlingTargetFps > 0)
                        ? static_cast<nsecs_t>(1e9f / layer.blurThrottlingTargetFps)
                        : 0;

                const auto generateBlurredImage = [&](uint32_t radius) -> sk_sp<SkImage> {
                    // Reuse the cached blur result if the layer has blur throttling enabled and the
                    // cache is still valid.
                    BlurCacheKey key(display.namePlusId, layer.uniqueLayerId, radius);
                    if (layer.blurThrottlingTargetFps > 0 &&
                        isBlurCacheValid(key, blurRect, currentTime, targetIntervalNs) &&
                        FlagManager::getInstance().lower_blur_fps()) {
                        SFTRACE_FORMAT("BlurCache Hit, uniqueLayerId: %u, BlurRadius: %u",
                                       layer.uniqueLayerId, radius);
                        return mPersistentBlurCache[key].image;
                    }

                    SFTRACE_FORMAT("BlurCache Miss, uniqueLayerId: %u, BlurRadius: %u",
                                   layer.uniqueLayerId, radius);
                    LayerSwapChain* swapChainPtr = nullptr;
                    std::shared_ptr<LayerSwapChain> swapChainSp;
                    if (mBlurFilter->supportsPipelining()) {
                        if (!display.skipBlurTracking) {
                            // activePipelinedBlurCount >= 1 implies that the
                            // kawase2_off_critical_path flag is true
                            if (activePipelinedBlurCount >= 1) {
                                const BlurSwapChainKey preallocKey = {.displayId =
                                                                              display.namePlusId,
                                                                      .uniqueLayerId = std::nullopt,
                                                                      .regionIndex = -1};
                                auto it = mActiveBlurSwapChains.find(preallocKey);
                                if (it != mActiveBlurSwapChains.end()) {
                                    swapChainSp = it->second;
                                }
                                if (swapChainSp) {
                                    swapChainPtr = swapChainSp.get();
                                    if (layer.uniqueLayerId == primaryBlurLayerId) {
                                        swapChainPtr->mScratchModeOnly = false;
                                        const bool protTransition =
                                                swapChainPtr->mCurrentIsProtected !=
                                                mInProtectedContext;
                                        swapChainPtr->mCurrentIsProtected = mInProtectedContext;
                                        ALOGV("KDV2 Pipelined Primary Blur: Resolving layerId=%u "
                                              "to preallocated display swapchain %p",
                                              layer.uniqueLayerId, swapChainPtr);
                                        // Reset if the layer changed, if the protection state
                                        // transitioned, or if there was a significant gap in usage
                                        // (tolerance of 3 frames)
                                        constexpr uint64_t kFrameTolerance = 3;
                                        const bool isNewSession = protTransition ||
                                                (swapChainPtr->mCurrentLayerId !=
                                                 layer.uniqueLayerId) ||
                                                (currentDisplayFrame <
                                                 swapChainPtr->mLastActiveFrameNumber) ||
                                                (currentDisplayFrame -
                                                         swapChainPtr->mLastActiveFrameNumber >
                                                 kFrameTolerance);
                                        if (isNewSession) {
                                            swapChainPtr->mCurrentLayerId = layer.uniqueLayerId;
                                            mBlurFilter->firstFrame(swapChainPtr);
                                        }
                                        swapChainPtr->mLastActiveFrameNumber = currentDisplayFrame;
                                    } else {
                                        swapChainPtr->mScratchModeOnly = true;
                                        swapChainPtr->mCurrentIsProtected = mInProtectedContext;
                                        ALOGV("KDV2 Multi-Blur Secondary: Borrowing preallocated "
                                              "display swapchain %p in scratch mode for layerId=%u",
                                              swapChainPtr, layer.uniqueLayerId);
                                    }
                                } else {
                                    ALOGW("KDV2 Preallocated display swapchain not found!");
                                }
                            }
                        }
                    }
                    // Result is only valid until the next call to generateTemporaryImage (for a
                    // given BlurFilter). Safe to invalidate after all desired drawBlurRegion
                    // invocations have been made for a particular blurred SkImage.
                    sk_sp<SkImage> blurredImage =
                            mBlurFilter->generateTemporaryImage(context, display, radius, blurInput,
                                                                blurRect, swapChainPtr);

                    if (layer.blurThrottlingTargetFps > 0 &&
                        FlagManager::getInstance().lower_blur_fps() &&
                        (mPersistentBlurCache.find(key) != mPersistentBlurCache.end() ||
                         mPersistentBlurCache.size() < kMaxBlurCacheSize)) {
                        // Must create a new render target and copy the blurred image into it
                        // before caching.
                        if (sk_sp<SkSurface> cacheSurface =
                                    context->createRenderTarget(blurredImage->imageInfo(),
                                                                "PersistentBlurCacheSnapshot")) {
                            cacheSurface->getCanvas()->drawImage(blurredImage, 0, 0);
                            sk_sp<SkImage> cachedImage = cacheSurface->makeImageSnapshot();
                            mPersistentBlurCache[key] = {currentTime, cachedImage, blurRect};
                        }
                    }
                    return blurredImage;
                };

                if (layer.backgroundBlurRadius > 0) {
                    SFTRACE_NAME("BackgroundBlur");
                    temporaryBlurredImage = generateBlurredImage(layer.backgroundBlurRadius);

                    mBlurFilter->drawBlurRegion(canvas, bounds, layer.backgroundBlurRadius,
                                                layer.backgroundBlurScale, 1.0f, blurRect,
                                                temporaryBlurredImage, blurInput);
                }

                if (layer.blurRegions.size()) {
                    SkAutoCanvasRestore acr(canvas, true);
                    canvas->concat(getSkM44(layer.blurRegionTransform).asM33());

                    // Clustering regions by blur radius allows regions with a shared blur radius to
                    // reuse the same result from generateTemporaryImage(...). The exact order does
                    // not matter. Initial sizes for ftl stack-first collections were chosen
                    // semi-arbitrarily.
                    using BlurRegionList = ftl::SmallVector<BlurRegion, 4>;
                    ftl::SmallMap<uint32_t, BlurRegionList, 2> regionsPerRadius;
                    for (const BlurRegion& region : layer.blurRegions) {
                        if (region.blurRadius > 0) {
                            const auto& [entry, _] = regionsPerRadius.try_emplace(region.blurRadius,
                                                                                  BlurRegionList());
                            entry->second.push_back(region);
                        }
                    }

                    const auto drawRegion =
                            [this, canvas, &blurRect,
                             &blurInput](const sk_sp<SkImage>& temporaryBlurredImage,
                                         const BlurRegion& region) {
                                if (FlagManager::getInstance().blur_outline_regions() &&
                                    !region.pathData.empty()) {
                                    auto optPath = SkPath::ReadFromMemory(region.pathData.data(),
                                                                          region.pathData.size());
                                    if (optPath.has_value() && optPath->isValid() &&
                                        !optPath->isEmpty() && optPath->isFinite()) {
                                        mBlurFilter->drawBlurRegion(canvas, optPath.value(),
                                                                    region.blurRadius, 1.0f,
                                                                    region.alpha, blurRect,
                                                                    temporaryBlurredImage,
                                                                    blurInput);
                                    }
                                } else {
                                    mBlurFilter->drawBlurRegion(canvas, getBlurRRect(region),
                                                                region.blurRadius, 1.0f,
                                                                region.alpha, blurRect,
                                                                temporaryBlurredImage, blurInput);
                                }
                            };

                    // Reuse existing temporaryBlurredImage from background blur for any regions
                    // with the same blur radius.
                    if (temporaryBlurredImage != nullptr &&
                        regionsPerRadius.contains(layer.backgroundBlurRadius)) {
                        for (const BlurRegion& region :
                             regionsPerRadius.get(layer.backgroundBlurRadius)->get()) {
                            drawRegion(temporaryBlurredImage, region);
                        }
                        regionsPerRadius.erase(layer.backgroundBlurRadius);
                    }

                    // Draw remaining regions for each blur radius.
                    for (const auto& [radius, regions] : regionsPerRadius) {
                        {
                            SFTRACE_NAME("BlurRegion");
                            temporaryBlurredImage = generateBlurredImage(radius);
                        }
                        for (const BlurRegion& region : regions) {
                            drawRegion(temporaryBlurredImage, region);
                        }
                    }
                }

                if (layer.postProcessTarget == renderengine::LayerSettings::SampleTarget::Behind &&
                    layer.postProcessEffect) {
                    const auto drawInverse =
                            canvas->getTotalMatrix().invert().value_or(SkMatrix::I());
                    auto inputShader =
                            blurInput->makeShader(SkSamplingOptions(SkFilterMode::kLinear),
                                                  drawInverse);
                    if (inputShader) {
                        sk_sp<SkData> uniforms = nullptr;
                        if (layer.postProcessUniforms) {
                            uniforms = SkData::MakeWithCopy(layer.postProcessUniforms->data(),
                                                            layer.postProcessUniforms->size());
                        }
                        auto shader =
                                layer.postProcessEffect->makeShader(uniforms, &inputShader, 1);
                        if (shader) {
                            SkPaint paint;
                            paint.setShader(shader);
                            paint.setAlphaf(layer.alpha);
                            // We need to overwrite the background with the distorted version
                            paint.setBlendMode(SkBlendMode::kSrc);
                            if (!bounds.isRect()) {
                                paint.setAntiAlias(true);
                                canvas->drawRRect(bounds, paint);
                            } else {
                                canvas->drawRect(bounds.rect(), paint);
                            }
                        }
                    }
                }
            }
        }

        bool enableAntiAlias =
                supportsFastRotatedClipRRectAA() || positionTransform.rectStaysRect();

        {
            SFTRACE_NAME("OutsetRendering");
            SkRRect otherCrop;
            std::array<SkVector, 4> radii =
                    getCornerRadiiAsSkVector(layer.geometry.otherRoundedCornersRadii);
            otherCrop.setRectRadii(getSkRect(layer.geometry.otherCrop), radii.data());
            // Outset rendering needs to be clipped by parent.
            SkAutoCanvasRestore acr(canvas, true);
            if (!otherCrop.isEmpty()) {
                canvas->clipRRect(otherCrop, enableAntiAlias);
            }

            if (layer.shadow.length > 0) {
                // This would require a new parameter/flag to SkShadowUtils::DrawShadow
                LOG_THREAD_STATE_AND_CRASH_IF(layer.disableBlending,
                                              "Cannot disableBlending with a shadow");

                SkRRect shadowBounds, shadowClip;
                if (layer.geometry.boundaries == layer.shadow.boundaries) {
                    shadowBounds = bounds;
                    shadowClip = roundRectClip;
                } else {
                    std::tie(shadowBounds, shadowClip) =
                            getBoundsAndClip(layer.shadow.boundaries,
                                             layer.geometry.roundedCornersCrop,
                                             layer.geometry.roundedCornersRadii);
                }

                // Technically, if bounds is a rect and roundRectClip is not empty,
                // it means that the bounds and roundedCornersCrop were different
                // enough that we should intersect them to find the proper shadow.
                // In practice, this often happens when the two rectangles appear to
                // not match due to rounding errors. Draw the rounded version, which
                // looks more like the intent.
                const auto& rrect =
                        shadowBounds.isRect() && !shadowClip.isEmpty() ? shadowClip : shadowBounds;
                drawShadow(canvas, rrect, layer.shadow);
            }

            // TODO(b/367464660): Move this code above and
            // update elevation shadow rendering to use these bounds since they should be
            // identical.
            SkRRect originalBounds, originalClip;
            std::tie(originalBounds, originalClip) =
                    getBoundsAndClip(layer.geometry.originalBounds,
                                     layer.geometry.roundedCornersCrop,
                                     layer.geometry.roundedCornersRadii);
            const SkRRect& preferredOriginalBounds =
                    originalBounds.isRect() && !originalClip.isEmpty() ? originalClip
                                                                       : originalBounds;

            if (!layer.boxShadowSettings.boxShadows.empty()) {
                LOG_THREAD_STATE_AND_CRASH_IF(layer.disableBlending,
                                              "Cannot disableBlending with a box shadow");

                float cornerRadius =
                        roundf(preferredOriginalBounds.radii(SkRRect::kUpperLeft_Corner).fX);
                const bool opaqueContent =
                        ((layer.source.buffer.buffer && layer.source.buffer.isOpaque) ||
                         (!layer.source.buffer.buffer && !layer.renderCommandBufferFrameId)) &&
                        layer.alpha == 1.0f;
                mBoxShadowUtils.drawBoxShadows(canvas, preferredOriginalBounds.rect(), cornerRadius,
                                               layer.boxShadowSettings, supportsForwardPixelKill(),
                                               opaqueContent, shadowBoxBorderColorTransform);
            }

            // Similar to shadows, do the rendering before the clip is applied because even when the
            // layer is occluded it should have an outline.
            if (layer.borderSettings.strokeWidth > 0) {
                SFTRACE_NAME("LayerBorder");
                LOG_THREAD_STATE_AND_CRASH_IF(layer.disableBlending,
                                              "Cannot disableBlending with an outline");
                SkRRect outlineRect = preferredOriginalBounds;
                outlineRect.outset(layer.borderSettings.strokeWidth,
                                   layer.borderSettings.strokeWidth);

                float cornerRadius = roundf(outlineRect.radii(SkRRect::kUpperLeft_Corner).fX);

                mBoxShadowUtils.drawBorder(canvas, outlineRect.rect(), cornerRadius,
                                           SkColor4f::FromColor(layer.borderSettings.color),
                                           layer.borderSettings.strokeWidth,
                                           shadowBoxBorderColorTransform);
            }
        }

        const float layerDimmingRatio = layer.whitePointNits <= 0.f
                ? displayDimmingRatio
                : (layer.whitePointNits / maxLayerWhitePoint) * displayDimmingRatio;

        const bool dimInLinearSpace = display.dimmingStage !=
                aidl::android::hardware::graphics::composer3::DimmingStage::GAMMA_OETF;

        const bool isExtendedHdr = (layer.sourceDataspace & ui::Dataspace::RANGE_MASK) ==
                        static_cast<int32_t>(ui::Dataspace::RANGE_EXTENDED) &&
                (display.outputDataspace & ui::Dataspace::TRANSFER_MASK) ==
                        static_cast<int32_t>(ui::Dataspace::TRANSFER_SRGB);

        const bool useFakeOutputDataspaceForRuntimeEffect =
                !dimInLinearSpace && (isExtendedHdr || layer.luts);

        const ui::Dataspace fakeDataspace = useFakeOutputDataspaceForRuntimeEffect
                ? static_cast<ui::Dataspace>(
                          (display.outputDataspace & ui::Dataspace::STANDARD_MASK) |
                          ui::Dataspace::TRANSFER_GAMMA2_2 |
                          (display.outputDataspace & ui::Dataspace::RANGE_MASK))
                : ui::Dataspace::UNKNOWN;

        // If the input dataspace is range extended, the output dataspace transfer is sRGB
        // and dimmingStage is GAMMA_OETF, dim in linear space instead, and
        // set the output dataspace's transfer to be GAMMA2_2.
        // This allows DPU side to use oetf_gamma_2p2 for extended HDR layer
        // to avoid tone shift.
        // The reason of tone shift here is because HDR layers manage white point
        // luminance in linear space, which color pipelines request GAMMA_OETF break
        // without a gamma 2.2 fixup.
        const bool requiresLinearEffect = layer.colorTransform != mat4() ||
                (needsToneMapping(layer.sourceDataspace, display.outputDataspace)) ||
                (dimInLinearSpace && !equalsWithinMargin(1.f, layerDimmingRatio)) ||
                useFakeOutputDataspaceForRuntimeEffect;

        // quick abort from drawing the remaining portion of the layer
        if (layer.skipContentDraw ||
            (!layer.renderCommandBufferFrameId && layer.alpha == 0 && !requiresLinearEffect &&
             !layer.disableBlending &&
             (!displayColorTransform || displayColorTransform->isAlphaUnchanged()))) {
            continue;
        }

        const ui::Dataspace layerDataspace = layer.sourceDataspace;

        std::optional<skhdr::AdaptiveGlobalToneMap> agtm;
        if (layer.source.buffer.buffer) {
            std::optional<std::vector<uint8_t>> smpte2094_50;
            if (layer.source.buffer.buffer->getBuffer()->getSmpte2094_50(&smpte2094_50) == OK &&
                smpte2094_50) {
                auto smpte2094_50Data =
                        SkData::MakeWithoutCopy(smpte2094_50->data(), smpte2094_50->size());
                skhdr::AdaptiveGlobalToneMap parsedAgtm;
                if (parsedAgtm.parse(smpte2094_50Data.get())) {
                    agtm = parsedAgtm;
                }
            }
        }

        const ftl::Flags<ColorSpaceOptions> colorSpaceOptions = (agtm.has_value() && !layer.luts)
                ? ColorSpaceOptions::USE_HLG_OOTF
                : ColorSpaceOptions::None;

        SkPaint paint;
        if (layer.source.buffer.buffer) {
            SFTRACE_NAME("DrawImage");
            validateInputBufferUsage(layer.source.buffer.buffer->getBuffer());
            const auto& item = layer.source.buffer;
            auto imageTextureRef = getOrCreateBackendTexture(item.buffer->getBuffer(), false);

            // if the layer's buffer has a fence, then we must respect the fence prior to using
            // the buffer.
            if (layer.source.buffer.fence != nullptr) {
                waitFence(context, layer.source.buffer.fence->get(), options);
            }

            // isOpaque means we need to ignore the alpha in the image,
            // replacing it with the alpha specified by the LayerSettings. See
            // https://developer.android.com/reference/android/view/SurfaceControl.Builder#setOpaque(boolean)
            // Signal this with kUnknown_SkAlphaType, since kOpaque_SkAlphaType is a promise that
            // the image's contents are already opaque.
            SkAlphaType alphaType;
            if (layer.isOpaqueWithClientRoundedCorners) {
                alphaType = kUnknown_SkAlphaType;
            } else {
                alphaType = item.isOpaque            ? kUnknown_SkAlphaType
                        : item.usePremultipliedAlpha ? kPremul_SkAlphaType
                                                     : kUnpremul_SkAlphaType;
            }
            sk_sp<SkImage> image =
                    imageTextureRef->makeImage(layerDataspace, alphaType, colorSpaceOptions);
            // If the image could not be created in such a way to respect item.isOpaque, then we
            // need to use a workaround where we treat the image as premultiplied and apply
            // SkBlendMode::kPlus with opaque black.
            bool useIsOpaqueWorkaround;
            if (layer.isOpaqueWithClientRoundedCorners) {
                useIsOpaqueWorkaround = image->alphaType() != kOpaque_SkAlphaType;
            } else {
                useIsOpaqueWorkaround = item.isOpaque && image->alphaType() != kOpaque_SkAlphaType;
            }

            auto texMatrix = getSkM44(item.textureTransform).asM33();
            // textureTansform was intended to be passed directly into a shader, so when
            // building the total matrix with the textureTransform we need to first
            // normalize it, then apply the textureTransform, then scale back up.
            texMatrix.preScale(1.0f / bounds.width(), 1.0f / bounds.height());
            texMatrix.postScale(image->width(), image->height());

            SkMatrix matrix;
            if (!texMatrix.invert(&matrix)) {
                matrix = texMatrix;
            }
            // The shader does not respect the translation, so we add it to the texture
            // transform for the SkImage. This will make sure that the correct layer contents
            // are drawn in the correct part of the screen.
            matrix.postTranslate(bounds.rect().fLeft, bounds.rect().fTop);

            sk_sp<SkShader> shader;

            if (layer.source.buffer.useTextureFiltering) {
                shader = image->makeShader(SkTileMode::kClamp, SkTileMode::kClamp,
                                           SkSamplingOptions(
                                                   {SkFilterMode::kLinear, SkMipmapMode::kNone}),
                                           &matrix);
            } else {
                shader = image->makeShader(SkSamplingOptions(), matrix);
            }

            if (useIsOpaqueWorkaround) {
                shader = SkShaders::Blend(SkBlendMode::kPlus, shader,
                                          SkShaders::Color(SkColors::kBlack,
                                                           toSkColorSpace(layerDataspace,
                                                                          colorSpaceOptions)));
            }

            SkRect imageBounds;
            matrix.mapRect(&imageBounds, SkRect::Make(image->bounds()));

            paint.setShader(createRuntimeEffectShader(RuntimeEffectShaderParameters{
                    .shader = shader,
                    .layer = layer,
                    .display = display,
                    .undoPremultipliedAlpha = !item.isOpaque && item.usePremultipliedAlpha,
                    .requiresLinearEffect = requiresLinearEffect,
                    .layerDimmingRatio = dimInLinearSpace ? layerDimmingRatio : 1.f,
                    .outputDataSpace = display.outputDataspace,
                    .fakeOutputDataspace = fakeDataspace,
                    .imageBounds = imageBounds,
                    .agtm = agtm,
                    .colorSpaceOptions = colorSpaceOptions,
            }));

            // Turn on dithering when dimming beyond this (arbitrary) threshold...
            static constexpr float kDimmingThreshold = 0.9f;
            // ...or we're rendering an HDR layer down to an 8-bit target
            // Most HDR standards require at least 10-bits of color depth for source content, so we
            // can just extract the transfer function rather than dig into precise gralloc layout.
            // Furthermore, we can assume that the only 8-bit target we support is RGBA8888.
            ftl::Flags<HdrMetadataOptions> hdrOptions;
            if (agtm.has_value()) {
                hdrOptions |= HdrMetadataOptions::HasSmpte2094_50;
            }

            const bool requiresDownsample =
                    getHdrRenderType(layer.sourceDataspace,
                                     std::optional<ui::PixelFormat>(static_cast<ui::PixelFormat>(
                                             buffer->getPixelFormat())),
                                     1.f, hdrOptions) != HdrRenderType::SDR &&
                    buffer->getPixelFormat() == PIXEL_FORMAT_RGBA_8888;
            if (layerDimmingRatio <= kDimmingThreshold || requiresDownsample) {
                paint.setDither(true);
            }
            paint.setAlphaf(layer.alpha);

            if (image->colorType() == kAlpha_8_SkColorType) {
                LOG_THREAD_STATE_AND_CRASH_IF(layer.disableBlending,
                                              "Cannot disableBlending with A8");
                // SysUI creates the alpha layer as a coverage layer, which is
                // appropriate for the DPU. Use a color matrix to convert it to
                // a mask.
                // TODO (b/219525258): Handle input as a mask.
                //
                // The color matrix will convert A8 pixels with no alpha to
                // black, as described by this vector. If the display handles
                // the color transform, we need to invert it to find the color
                // that will result in black after the DPU applies the transform.
                SkV4 black{0.0f, 0.0f, 0.0f, 1.0f}; // r, g, b, a
                if (display.colorTransform != mat4() && display.deviceHandlesColorTransform) {
                    SkM44 colorSpaceMatrix = getSkM44(display.colorTransform);
                    if (colorSpaceMatrix.invert(&colorSpaceMatrix)) {
                        black = colorSpaceMatrix * black;
                    } else {
                        // We'll just have to use 0,0,0 as black, which should
                        // be close to correct.
                        ALOGI("Could not invert colorTransform!");
                    }
                }
                SkColorMatrix colorMatrix(0, 0, 0, 0, black[0],
                                          0, 0, 0, 0, black[1],
                                          0, 0, 0, 0, black[2],
                                          0, 0, 0, -1, 1);
                if (display.colorTransform != mat4() && !display.deviceHandlesColorTransform) {
                    // On the other hand, if the device doesn't handle it, we
                    // have to apply it ourselves.
                    colorMatrix.postConcat(toSkColorMatrix(display.colorTransform));
                }
                paint.setColorFilter(
                        SkColorFilters::Matrix(colorMatrix, kDisplayColorTransformClamp));
            }
        } else {
            SFTRACE_NAME("DrawColor");
            const auto color = layer.source.solidColor;
            sk_sp<SkShader> shader =
                    SkShaders::Color(SkColor4f{.fR = color.r,
                                               .fG = color.g,
                                               .fB = color.b,
                                               .fA = layer.alpha},
                                     toSkColorSpace(layerDataspace, colorSpaceOptions));
            paint.setShader(createRuntimeEffectShader(
                    RuntimeEffectShaderParameters{.shader = shader,
                                                  .layer = layer,
                                                  .display = display,
                                                  .undoPremultipliedAlpha = false,
                                                  .requiresLinearEffect = requiresLinearEffect,
                                                  .layerDimmingRatio = layerDimmingRatio,
                                                  .outputDataSpace = display.outputDataspace,
                                                  .fakeOutputDataspace = fakeDataspace,
                                                  .imageBounds = SkRect::MakeEmpty(),
                                                  .agtm = agtm,
                                                  .colorSpaceOptions = colorSpaceOptions}));
        }

        if (layer.disableBlending) {
            paint.setBlendMode(SkBlendMode::kSrc);
        }

        // An A8 buffer will already have the proper color filter attached to
        // its paint, including the displayColorTransform as needed.
        if (!paint.getColorFilter()) {
            if (!dimInLinearSpace && !equalsWithinMargin(1.0, layerDimmingRatio)) {
                // If we don't dim in linear space, then when we gamma correct the dimming ratio we
                // can assume a gamma 2.2 transfer function.
                static constexpr float kInverseGamma22 = 1.f / 2.2f;
                const auto gammaCorrectedDimmingRatio =
                        std::pow(layerDimmingRatio, kInverseGamma22);
                auto dimmingMatrix =
                        mat4::scale(vec4(gammaCorrectedDimmingRatio, gammaCorrectedDimmingRatio,
                                         gammaCorrectedDimmingRatio, 1.f));

                const auto colorFilter =
                        SkColorFilters::Matrix(toSkColorMatrix(std::move(dimmingMatrix)),
                                               kDisplayColorTransformClamp);
                paint.setColorFilter(displayColorTransform
                                             ? displayColorTransform->makeComposed(colorFilter)
                                             : colorFilter);
            } else {
                paint.setColorFilter(displayColorTransform);
            }
        }

        if (!roundRectClip.isEmpty()) {
            canvas->clipRRect(roundRectClip, enableAntiAlias);
        }

        if (layer.renderCommandBufferFrameId && layer.ooprCache &&
            layer.renderCommandBufferConsumer) {
            SFTRACE_NAME("RenderCommandBuffer");

            if (!bounds.isEmpty()) {
                // Clip rect could be converted to bounds by getBoundsAndClip.
                canvas->clipRRect(bounds);
            }

            renderCommandBufferToCanvas(layer.ooprCache.get(),
                                        layer.renderCommandBufferConsumer.get(), canvas,
                                        layer.renderCommandBufferFrameId, mOoprFuncs, layer.alpha);
        } else if (!bounds.isRect()) {
            paint.setAntiAlias(true);
            canvas->drawRRect(bounds, paint);
        } else {
            canvas->drawRect(bounds.rect(), paint);
        }
        if (kGaneshFlushAfterEveryLayer) {
            SFTRACE_NAME("flush surface");
            // No-op in Graphite. If "flushing" Skia's drawing commands after each layer is desired
            // in Graphite, then a graphite::Recording would need to be snapped and tracked for each
            // layer, which is likely possible but adds non-trivial complexity (in both bookkeeping
            // and refactoring).
            skgpu::ganesh::Flush(activeSurface);
        }
    }

    surfaceAutoSaveRestore.restore();
    mCapture.endCapture();

    LOG_THREAD_STATE_AND_CRASH_IF(activeSurface != dstSurface);

    sp<Fence> drawFenceCopy = Fence::NO_FENCE;
    auto res = flushAndSubmit(context, displayIdForTrace, options);
    if (res.has_value()) {
        auto drawFence = sp<Fence>::make(std::move(res.value()));
        trace(drawFence);
        FenceTimePtr fenceTime = FenceTime::makeValid(drawFence);
        for (const auto& layer : layers) {
            if (FlagManager::getInstance().monitor_buffer_fences()) {
                if (layer.source.buffer.buffer) {
                    layer.source.buffer.buffer->getBuffer()
                            ->getDependencyMonitor()
                            .addAccessCompletion(fenceTime, "RE");
                }
            }
        }
        drawFenceCopy = drawFence;
        resultPromise->set_value(std::move(drawFence));
    } else {
        resultPromise->set_value(base::unexpected(res.error()));
    }

    // Trigger the asynchronous GPU work for the pipelined blurs.
    //
    // After the main composition commands are flushed and submitted, we record
    // and submit the actual blur filtering passes (downsampling/upsampling)
    // for the next frame.
    //
    // mBlurFilter->swapChains(&chain) rotates the double-buffered textures
    // and records the blur draw commands into the current Skia GPU context.
    //
    // We inject a GPU wait (waitFence) on the main composition fence (drawFenceCopy).
    // This ensures the GPU does not start the blur passes until the rendering of
    // the source content (the layers behind the blur) is fully complete.
    //
    // flushAndSubmit sends the blur commands to the GPU.
    // Because this work is queued after the main frame submission and we do not block the CPU
    // on its completion, the GPU can execute these intensive blur passes asynchronously
    // in the background, off the critical path of the next frame's CPU composition.
    if (mBlurFilter && mBlurFilter->supportsPipelining()) {
        std::vector<std::shared_ptr<LayerSwapChain>> chainsToPropagate;
        for (auto& [_, chainPtr] : mActiveBlurSwapChains) {
            if (chainPtr && chainPtr->mNeedsPropagation) {
                chainsToPropagate.push_back(chainPtr);
            }
        }

        for (const auto& chainPtr : chainsToPropagate) {
            if (mBlurFilter->swapChains(chainPtr.get())) {
                if (drawFenceCopy->isValid()) {
                    waitFence(context, base::borrowed_fd(drawFenceCopy->get()), options);
                }
                flushAndSubmit(context, "KawaseBlurAsync", options);
            }
        }
    }

    if (mRenderDocCaptureNextFrame) {
        mRenderDoc.endFrameCapture();
        mRenderDocCaptureNextFrame = false;
    }
}

void SkiaRenderEngine::tonemapAndDrawGainmapInternal(
        const std::shared_ptr<std::promise<FenceResult>>&& resultPromise,
        const std::shared_ptr<ExternalTexture>& hdr, base::borrowed_fd&& hdrFence,
        float hdrSdrRatio, ui::Dataspace dataspace, const std::shared_ptr<ExternalTexture>& sdr,
        const std::shared_ptr<ExternalTexture>& gainmap, const ftl::Flags<DrawingOptions> options) {
    std::lock_guard<std::mutex> lock(mRenderingMutex);

    auto dumpInputParameters = [inProtectedContext = this->mInProtectedContext, &hdr, hdrSdrRatio,
                                dataspace, &sdr, &gainmap](std::string& result) {
        StringAppendF(&result, " --- tonemapAndDrawGainmapInternal debugging context --- ");
        StringAppendF(&result, "\nContext: %s", inProtectedContext ? "protected" : "unprotected");
        StringAppendF(&result, "\nInput HDR buffer: %s", toString(*hdr).c_str());
        StringAppendF(&result, "\nhdrSdrRatio: %f", hdrSdrRatio);
        StringAppendF(&result, "\ndataspace: %s (%s)", toString(dataspace).c_str(),
                      dataspaceDetails(static_cast<android_dataspace>(dataspace)).c_str());
        StringAppendF(&result, "\nOutput SDR buffer: %s", toString(*sdr).c_str());
        StringAppendF(&result, "\nOutput gainmap buffer: %s", toString(*gainmap).c_str());
    };

    ThreadStateCrashLogger parametersLogger([dumpInputParameters] {
        std::string debugInfo;
        dumpInputParameters(debugInfo);
        logEachLineOfString(debugInfo);
    });

    auto context = getActiveContext();
    sk_sp<SkSurface> fakeSurfaceForCapture = SkSurfaces::Null(hdr->getWidth(), hdr->getHeight());
    // Must occur before offscreen capture is initiated, but the resulting canvas is irrelevant.
    SkCanvas* fakeCanvasForCapture = mCapture.tryCapture(fakeSurfaceForCapture.get(), context);
    if (CC_UNLIKELY(mCapture.isCaptureRunning())) {
        std::string debugInfo;
        dumpInputParameters(debugInfo);
        fakeCanvasForCapture->drawAnnotation(SkRect::MakeEmpty(), "tonemapAndDrawGainmapInternal",
                                             SkData::MakeWithCString(debugInfo.c_str()));
    }

    auto gainmapTextureRef = getOrCreateBackendTexture(gainmap->getBuffer(), true);
    // The Dataspace used to create the SkSurface must be a linear colorspace in order to meet the
    // requirements for the gainmap shader. Since this is done via the dst colorspace and the shader
    // is painted into the surface directly, there is no need to wrap the gainmap shader with
    // `SkShader::makeWithWorkingColorSpace`. `hdrShader` and `sdrShader` will both output
    // values in the dst colorspace, which meets the linear gamma requirement.
    sk_sp<SkSurface> gainmapSurface =
            gainmapTextureRef->getOrCreateSurface(ui::Dataspace::V0_SRGB_LINEAR);

    auto sdrTextureRef = getOrCreateBackendTexture(sdr->getBuffer(), true);
    sk_sp<SkSurface> sdrSurface = sdrTextureRef->getOrCreateSurface(dataspace);

    waitFence(context, hdrFence, options);
    const auto hdrTextureRef = getOrCreateBackendTexture(hdr->getBuffer(), false);
    const auto hdrImage = hdrTextureRef->makeImage(dataspace, kPremul_SkAlphaType);
    const auto hdrShader =
            hdrImage->makeShader(SkTileMode::kClamp, SkTileMode::kClamp,
                                 SkSamplingOptions({SkFilterMode::kNearest, SkMipmapMode::kNone}),
                                 nullptr);

    const auto tonemappedShader = localTonemap(hdrShader, 1.0f, 1.0f);

    const auto gainmapShader =
            mGainmapFactory.createSkShader(tonemappedShader, hdrShader, hdrSdrRatio);

    {
        SkiaCapture::OffscreenState captureState;
        SkCanvas* canvas = mCapture.tryOffscreenCapture(sdrSurface.get(), &captureState);
        if (CC_UNLIKELY(mCapture.isCaptureRunning())) {
            canvas->drawAnnotation(SkRect::MakeEmpty(), "SDR", nullptr);
        }

        SkPaint paint;
        paint.setShader(tonemappedShader);
        paint.setBlendMode(SkBlendMode::kSrc);
        canvas->drawPaint(paint);

        mCapture.endOffscreenCapture(&captureState);
    }

    {
        SkiaCapture::OffscreenState captureState;
        SkCanvas* canvas = mCapture.tryOffscreenCapture(gainmapSurface.get(), &captureState);
        if (CC_UNLIKELY(mCapture.isCaptureRunning())) {
            canvas->drawAnnotation(SkRect::MakeEmpty(), "Gainmap", nullptr);
        }

        SkPaint paint;
        paint.setShader(gainmapShader);
        paint.setBlendMode(SkBlendMode::kSrc);
        canvas->drawPaint(paint);

        mCapture.endOffscreenCapture(&captureState);
    }

    auto res = flushAndSubmit(context, "<tonemapAndDrawGainmap>", options);
    if (res.has_value()) {
        auto sharedFence = sp<Fence>::make(std::move(res.value()));
        trace(sharedFence);
        resultPromise->set_value(std::move(sharedFence));
    } else {
        resultPromise->set_value(base::unexpected(res.error()));
    }

    mCapture.endCapture();
}

size_t SkiaRenderEngine::getMaxTextureSize() const {
    return mContext->getMaxTextureSize();
}

size_t SkiaRenderEngine::getMaxViewportDims() const {
    return mContext->getMaxRenderTargetSize();
}

void SkiaRenderEngine::drawShadow(SkCanvas* canvas,
                                  const SkRRect& casterRRect,
                                  const ShadowSettings& settings) {
    SFTRACE_CALL();
    const float casterZ = settings.length / 2.0f;
    const auto flags =
            settings.casterIsTranslucent ? kTransparentOccluder_ShadowFlag : kNone_ShadowFlag;

    // DrawShadow expects the light pos in device space.
    // Shadow settings is in layer space (which is our current canvas transform).
    SkMatrix deviceFromLayer = canvas->getTotalMatrix();
    SkPoint lightPos = deviceFromLayer.mapPoint({settings.lightPos.x, settings.lightPos.y});

    SkShadowUtils::DrawShadow(canvas, SkPath::RRect(casterRRect), SkPoint3::Make(0, 0, casterZ),
                              SkPoint3{lightPos.fX, lightPos.fY, settings.lightPos.z},
                              settings.lightRadius, getSkColor(settings.ambientColor),
                              getSkColor(settings.spotColor), flags);
}

void SkiaRenderEngine::onActiveDisplaySizeChanged(ui::Size size) {
    std::lock_guard<std::mutex> lock(mRenderingMutex);
    DeferTextureCleanup deferCleanup(mTextureCleanupMgr);
    const int skiaCacheLimit = getSkiaCacheLimit(size, mDefaultPixelFormat);
    if (FlagManager::getInstance().re_powered_off_displays_inform_cache_budgets()) {
        LOG_ALWAYS_FATAL_IF(skiaCacheLimit <= 0,
                            "Invalid skiaCacheLimit (size: %dx%d, bytesPerPixel(%d): %" PRIu32
                            ")%s",
                            size.getWidth(), size.getHeight(),
                            static_cast<int>(mDefaultPixelFormat),
                            bytesPerPixel(mDefaultPixelFormat),
                            size.isEmpty()
                                    ? ". Did SurfaceFlinger fail to find the largest display?"
                                    : "");
    }

    // Start by resizing the current context's cache
    getActiveContext()->setResourceCacheLimit(skiaCacheLimit);

    if (mBlurFilter && mBlurFilter->supportsPipelining()) {
        bool shouldPreallocate = false;
        const bool originalProtectedState = mInProtectedContext;

        // Check if preallocation is required
        const BlurSwapChainKey preallocKey = {.displayId = "",
                                              .uniqueLayerId = std::nullopt,
                                              .regionIndex = -1};
        auto& chainPtr = mActiveBlurSwapChains[preallocKey];
        if (!chainPtr) {
            chainPtr = std::make_shared<LayerSwapChain>();
        }
        chainPtr->mCurrentIsProtected = originalProtectedState;
        chainPtr->mLastActiveTime = systemTime(CLOCK_MONOTONIC);
        shouldPreallocate =
                !mBlurFilter->areBuffersPreallocated(getActiveContext(), size, chainPtr.get());

        if (shouldPreallocate) {
            // 1. Allocate unprotected buffers
            useProtectedContext(false);
            getActiveContext()->setResourceCacheLimit(skiaCacheLimit);
            auto unprotectedTextures =
                    mBlurFilter->allocateBuffers(getActiveContext(), size, false);

            // 2. Allocate protected buffers if supported
            std::vector<std::shared_ptr<AutoBackendTexture::LocalRef>> protectedTextures;
            useProtectedContext(true);
            if (mInProtectedContext) {
                getActiveContext()->setResourceCacheLimit(skiaCacheLimit);
                protectedTextures = mBlurFilter->allocateBuffers(getActiveContext(), size, true);
            }

            // Restore original state
            useProtectedContext(originalProtectedState);

            // 3. Swap
            if (!unprotectedTextures.empty()) {
                const BlurSwapChainKey preallocKey = {.displayId = "",
                                                      .uniqueLayerId = std::nullopt,
                                                      .regionIndex = -1};
                auto& chainPtr = mActiveBlurSwapChains[preallocKey];
                if (!chainPtr) {
                    chainPtr = std::make_shared<LayerSwapChain>();
                }
                auto& chain = *chainPtr;

                const int32_t side = std::max(size.width, size.height);

                // Swap unprotected
                chain.mUnprotectedDisplaySize = ui::Size(side, side);
                for (int i = 0; i < kMaxSurfaces; i++) {
                    chain.mUnprotectedTextures[i] = std::move(unprotectedTextures[i]);
                }

                // Swap protected
                if (!protectedTextures.empty()) {
                    chain.mProtectedDisplaySize = ui::Size(side, side);
                    for (int i = 0; i < kMaxSurfaces; i++) {
                        chain.mProtectedTextures[i] = std::move(protectedTextures[i]);
                    }
                }
                mBlurFilter->firstFrame(&chain);
            }
        }
    }
}

namespace {
static void dumpGpuCaches(std::string& result, const SkiaGpuContext* context,
                          const bool onlyTotals = false) {
    const std::vector<ResourcePair> resourceMap = {
            {"texture_renderbuffer", "Texture/RenderBuffer"},
            {"texture", "Texture"},
            {"gr_text_blob_cache", "Text"},
            {"skia", "Other"},
    };
    const bool isProtected = context->supportsProtectedContent();
    const auto dumpSkiaMemoryReporter = [&result, isProtected,
                                         onlyTotals](SkiaMemoryReporter& reporter,
                                                     const char* label, const size_t cacheLimit) {
        StringAppendF(&result,
                      "Skia's%s GPU caches (%s, %.2f MiB limit): ", isProtected ? " protected" : "",
                      label, cacheLimit / (1024.0f * 1024.0f));
        reporter.logTotals(result);
        if (!onlyTotals) {
            reporter.logOutput(result);
            StringAppendF(&result, "Skia's%s wrapped objects (%s):\n",
                          isProtected ? " protected" : "", label);
            reporter.logOutput(result, true);
        }
    };

    context->reportStatsForEachCache(resourceMap, dumpSkiaMemoryReporter);
}
} // namespace

void SkiaRenderEngine::logStateForCrash() {
    std::string dumpStr;
    StringAppendF(&dumpStr, " --- RenderEngine state dump --- \n");
    StringAppendF(&dumpStr, "Context: %s\n", mInProtectedContext ? "protected" : "unprotected");

    dumpGpuCaches(dumpStr, mContext.get(), /*onlyTotals=*/true);
    if (supportsProtectedContent()) {
        dumpGpuCaches(dumpStr, mProtectedContext.get(), /*onlyTotals=*/true);
    }

    // May be a significant amount of data, so dump this after smaller critical state.
    appendBackendSpecificInfoToDump(dumpStr, DumpOptions::Succinct);

    logEachLineOfString(dumpStr);
}

void SkiaRenderEngine::dump(std::string& result) {
    // Dump for the specific backend (GLES or Vk)
    appendBackendSpecificInfoToDump(result, DumpOptions());

    // Info about protected content
    StringAppendF(&result, "RenderEngine supports protected context: %d\n",
                  supportsProtectedContent());
    StringAppendF(&result, "RenderEngine is in protected context: %d\n", mInProtectedContext);
    int shadersCachedSinceLastCall = ShaderCache::get(this->backend()).shadersCachedSinceLastCall();
    StringAppendF(&result, "RenderEngine shaders cached since last dump/primeCache: %d\n",
                  shadersCachedSinceLastCall);

    std::vector<ResourcePair> cpuResourceMap = {
            {"skia/sk_resource_cache/bitmap_", "Bitmaps"},
            {"skia/sk_resource_cache/rrect-blur_", "Masks"},
            {"skia/sk_resource_cache/rects-blur_", "Masks"},
            {"skia/sk_resource_cache/tessellated", "Shadows"},
            {"skia", "Other"},
    };
    SkiaMemoryReporter cpuReporter(cpuResourceMap, false);
    SkGraphics::DumpMemoryStatistics(&cpuReporter);
    StringAppendF(&result, "Skia's CPU caches: ");
    cpuReporter.logTotals(result);
    cpuReporter.logOutput(result);

    {
        std::lock_guard<std::mutex> lock(mRenderingMutex);

        dumpGpuCaches(result, mContext.get());
        if (mProtectedContext) {
            dumpGpuCaches(result, mProtectedContext.get());
        }

        StringAppendF(&result, "\n");
        mRuntimeEffectManager.dump(result);

        StringAppendF(&result, "\nRenderEngine tracked buffers: %zu\n",
                      mGraphicBufferExternalRefs.size());
        StringAppendF(&result, "Dumping buffer ids...\n");
        for (const auto& [id, refCounts] : mGraphicBufferExternalRefs) {
            StringAppendF(&result, "- 0x%" PRIx64 " - %d refs \n", id, refCounts);
        }
        StringAppendF(&result, "RenderEngine AHB/BackendTexture cache size: %zu\n",
                      mTextureCache.size());
        StringAppendF(&result, "Dumping buffer ids...\n");
        // TODO(178539829): It would be nice to know which layer these are coming from and what
        // the texture sizes are.
        for (const auto& [id, abt] : mTextureCache) {
            StringAppendF(&result, "- 0x%" PRIx64 " (%s)\n", id, abt->toString().c_str());
        }
    }
    StringAppendF(&result, "\n");
}

std::future<void> SkiaRenderEngine::drainOOPRBuffers(const std::vector<OoprLayer>& layers) {
    std::lock_guard<std::mutex> lock(mRenderingMutex);
    drainOoprLayers(layers, mOoprFuncs);
    std::promise<void> promise;
    promise.set_value();
    return promise.get_future();
}

} // namespace skia
} // namespace renderengine
} // namespace android
