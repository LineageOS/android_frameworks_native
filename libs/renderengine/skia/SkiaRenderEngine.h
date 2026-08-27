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

#ifndef SF_SKIARENDERENGINE_H_
#define SF_SKIARENDERENGINE_H_

#include <renderengine/RenderEngine.h>
#include <ui/HdrRenderTypeUtils.h>

#include <android-base/expected.h>
#include <android-base/thread_annotations.h>
#include <android/ipcrenderbuffer/RenderBufferOps.h>
#include <gui/OoprQueue.h>
#include <include/core/SkImageInfo.h>
#include <include/core/SkSurface.h>
#include <include/gpu/ganesh/GrBackendSemaphore.h>
#include <include/gpu/ganesh/GrContextOptions.h>
#include <include/private/SkHdrMetadata.h>
#include <math/HashCombine.h>
#include <renderengine/ExternalTexture.h>
#include <renderengine/RenderEngine.h>
#include <sys/types.h>
#include <utils/Errors.h>
#include "AutoBackendTexture.h"

#include <memory>
#include <mutex>
#include <optional>
#include <unordered_map>
#include <unordered_set>

#include "AutoBackendTexture.h"
#include "BoxShadowUtils.h"
#include "RenderDocUtils.h"
#include "android-base/macros.h"
#include "compat/SkiaGpuContext.h"
#include "debug/SkiaCapture.h"
#include "filters/BlurFilter.h"
#include "filters/EdgeExtensionShaderFactory.h"
#include "filters/GainmapFactory.h"
#include "filters/LayerSwapChain.h"
#include "filters/LutShader.h"
#include "filters/MouriMap.h"
#include "filters/RuntimeEffectManager.h"
#include "filters/StretchShaderFactory.h"
#include "ui/BlurRegion.h"

class SkData;

struct SkPoint3;

namespace android {

namespace renderengine {

class SkiaRenderEngineBlurTest;
class Mesh;
class Texture;

namespace skia {

class BlurFilter;

struct BlurCacheKey {
    std::string displayId;
    uint32_t uniqueLayerId;
    uint32_t blurRadius;

    bool operator==(const BlurCacheKey&) const = default;

    struct Hash {
        std::size_t operator()(const BlurCacheKey& key) const {
            return android::hashCombine(key.displayId, key.uniqueLayerId, key.blurRadius);
        }
    };
};

// BlurSwapChainKey uniquely identifies an active blur session.
//
// Since blurs can be rendered on multiple displays, by multiple layers,
// and potentially within multiple sub-regions of a single layer, this key combines:
// - displayId: The target display.
// - uniqueLayerId: The SurfaceFlinger layer ID.
// - regionIndex: The specific blur region (-1 for main background, 0+ for sub-regions).
//
// This ensures that each independent blur session maps to its own
// isolated LayerSwapChain, preventing rendering artifacts and state corruption
// during multi-threaded composition.
struct BlurSwapChainKey {
    std::string displayId;
    std::optional<uint32_t> uniqueLayerId;
    int32_t regionIndex; // -1 for main background, 0+ for sub-regions

    bool operator==(const BlurSwapChainKey&) const = default;

    struct Hash {
        std::size_t operator()(const BlurSwapChainKey& key) const {
            size_t optHash = std::hash<std::optional<uint32_t>>{}(key.uniqueLayerId);
            return android::hashCombine(key.displayId, optHash, key.regionIndex);
        }
    };
};

struct CachedBlurData {
    nsecs_t lastUpdateTimestamp;
    sk_sp<SkImage> image;
    SkRect blurRect;
};

class SkiaRenderEngine : public RenderEngine {
    friend class ::android::renderengine::SkiaRenderEngineBlurTest;

private:
    // This must be declared first so it is destroyed last, outliving the GPU contexts
    // and blur swapchains which register cleanup callbacks with mTextureCleanupMgr during
    // destruction.
    AutoBackendTexture::CleanupManager mTextureCleanupMgr;

public:
    static std::unique_ptr<SkiaRenderEngine> create(const RenderEngineCreationArgs& args);
    SkiaRenderEngine(Threaded, PixelFormat pixelFormat, BlurAlgorithm);
    ~SkiaRenderEngine() override;

    std::future<void> primeCache(PrimeCacheConfig config) override;
    void cleanupPostRender() override final;
    bool supportsBackgroundBlur() override final {
        return mBlurFilter != nullptr;
    }
    void onActiveDisplaySizeChanged(ui::Size size) override final;
    int reportShadersCompiled();

    virtual void setEnableTracing(bool tracingEnabled) override final;

    void useProtectedContext(bool useProtectedContext) override;
    bool supportsProtectedContent() const override {
        return supportsProtectedContentImpl();
    }
    bool isProtectedContextInTeardown() const override {
        return isProtectedContextInTeardownImpl();
    }
    void ensureContextsCreated();

protected:
    enum class DumpOptions : uint32_t {
        // If no options are provided, then all information that would be expected in dumpsys should
        // be dumped.
        None = 0,

        // High-level request that overly verbose info (e.g. available pipelines) should be omitted.
        // If more specific options are enabled in addition to Succinct, then those more specific
        // options should generally win (e.g. if detailed memory dumps are requested).
        Succinct = 1 << 1,

        ftl_last = Succinct
    };

    // This is so backends can stop the generic rendering state first before cleaning up
    // backend-specific state. SkiaGpuContexts are invalid after invocation.
    void finishRenderingAndAbandonContexts();
    void abandonProtectedContext();
    void setRecoveredProtectedContext(std::unique_ptr<SkiaGpuContext> protectedContext);

    // Functions that a given backend (GLES, Vulkan) must implement
    using Contexts = std::pair<unique_ptr<SkiaGpuContext>, unique_ptr<SkiaGpuContext>>;
    virtual Contexts createContexts() = 0;
    virtual bool supportsProtectedContentImpl() const = 0;
    virtual bool supportsProtectedContextCaching() const { return false; }
    virtual bool supportsForwardPixelKill() const { return false; }
    virtual bool supportsFastRotatedClipRRectAA() const { return true; }
    virtual bool useProtectedContextImpl(GrProtected isProtected) = 0;
    virtual void waitFenceImpl(SkiaGpuContext* context, base::borrowed_fd fenceFd,
                               const ftl::Flags<DrawingOptions> options) = 0;
    virtual base::expected<base::unique_fd, status_t> flushAndSubmit(
            SkiaGpuContext* context, const std::string& outputName,
            const ftl::Flags<DrawingOptions> options) = 0;
    virtual void appendBackendSpecificInfoToDump(std::string& result,
                                                 ftl::Flags<DumpOptions> options) = 0;

    size_t getMaxTextureSize() const override final;
    size_t getMaxViewportDims() const override final;
    void logStateForCrash() override;
    // TODO: b/293371537 - Return reference instead of pointer? (Cleanup)
    SkiaGpuContext* getActiveContext();

    bool isProtected() const { return mInProtectedContext; }
    bool supportsProtectedContextRecovery() const override {
        return mSupportsProtectedContextRecovery;
    }
    virtual bool isProtectedContextInTeardownImpl() const { return false; }
    virtual void teardownProtectedContext() {};
    virtual void recoverProtectedContext() {};
    nsecs_t getProtectedContextLostTime() const;

    void rdocCaptureNextFrame() override { mRenderDocCaptureNextFrame = true; }

    // Implements PersistentCache as a way to monitor what SkSL shaders Skia has
    // cached.
    class SkSLCacheMonitor : public GrContextOptions::PersistentCache {
    public:
        SkSLCacheMonitor() = default;
        ~SkSLCacheMonitor() override = default;

        sk_sp<SkData> load(const SkData& key) override;

        void store(const SkData& key, const SkData& data, const SkString& description) override;

        int shadersCachedSinceLastCall() {
            const int shadersCachedSinceLastCall = mShadersCachedSinceLastCall;
            mShadersCachedSinceLastCall = 0;
            return shadersCachedSinceLastCall;
        }

        int totalShadersCompiled() const { return mTotalShadersCompiled; }

    private:
        int mShadersCachedSinceLastCall = 0;
        int mTotalShadersCompiled = 0;
    };

    RuntimeEffectManager mRuntimeEffectManager;

    // Graphics contexts used for creating surfaces and submitting commands.
    // These are both protected, rather than private, because they
    // occasionally needs to be referenced by subclasses (e.g. for Graphite's
    // precompilation).
    unique_ptr<SkiaGpuContext> mContext;
    unique_ptr<SkiaGpuContext> mProtectedContext;

    BoxShadowUtils mBoxShadowUtils;

    GrContextOptions::PersistentCache& ganeshPersistentCache(const void* identity, ssize_t size);

    // Define the options each context type has for managing its resource cache. By default, this
    // is assigned to be the original behavior (kUponContextSwitch).
    //
    // Originally, purging at that point helped keep cache size in check. However, since then,
    // RenderEngine has updated to alternate between contexts much more frequently (e.g. between
    // frames). This means resources are often purged prematurely when they are still likely to be
    // reused and that these resources must be recreated, which can be quite costly to performance.
    //
    // TODO(b/471228757): Eventually, have all backends agree on the cache management policy for
    // both the protected and unprotected context. Remove any relevant intermediary structures that
    // were necessary to initially enable GraphiteVkRenderEngine to define its own policies.
    enum CacheManagementPolicy : uint8_t {
        kUponContextSwitch = 0,
        kClearStaleResourcesPostRender,
        kOnlyWhenOverBudget // No RenderEngine action needed; handled by Skia
    };
    CacheManagementPolicy mUnprotectedCachePolicy = CacheManagementPolicy::kUponContextSwitch;
    CacheManagementPolicy mProtectedCachePolicy = CacheManagementPolicy::kUponContextSwitch;

    bool mSupportsProtectedContextRecovery = false;
    std::atomic<nsecs_t> mProtectedContextLostTime = 0;

private:
    virtual SkiaBackend backend() const = 0;

    void mapExternalTextureBuffer(const sp<GraphicBuffer>& buffer,
                                  bool isRenderable) override final;
    void unmapExternalTextureBufferLocked(sp<GraphicBuffer>&& buffer) REQUIRES(mRenderingMutex);
    void unmapExternalTextureBuffer(sp<GraphicBuffer>&& buffer) override final;
    bool isBufferCacheable(const GraphicBuffer& buffer, bool isOutputBuffer);
    bool canSkipPostRenderCleanup() const override final;

    std::shared_ptr<AutoBackendTexture::LocalRef> getOrCreateBackendTexture(
            const sp<GraphicBuffer>& buffer, bool isOutputBuffer) REQUIRES(mRenderingMutex);
    void initCanvas(SkCanvas* canvas, const DisplaySettings& display);
    void drawShadow(SkCanvas* canvas, const SkRRect& casterRRect,
                    const ShadowSettings& shadowSettings);
    std::future<void> drainOOPRBuffers(const std::vector<OoprLayer>& layers) override;
    void drawLayersInternal(const std::shared_ptr<std::promise<FenceResult>>&& resultPromise,
                            const DisplaySettings& display,
                            const std::vector<LayerSettings>& layers,
                            const std::shared_ptr<ExternalTexture>& buffer,
                            base::unique_fd&& bufferFence,
                            const ftl::Flags<DrawingOptions> options) override final;
    void tonemapAndDrawGainmapInternal(
            const std::shared_ptr<std::promise<FenceResult>>&& resultPromise,
            const std::shared_ptr<ExternalTexture>& hdr, base::borrowed_fd&& hdrFence,
            float hdrSdrRatio, ui::Dataspace dataspace, const std::shared_ptr<ExternalTexture>& sdr,
            const std::shared_ptr<ExternalTexture>& gainmap,
            const ftl::Flags<DrawingOptions> options) override final;

    void waitFence(SkiaGpuContext* context, base::borrowed_fd fenceFd,
                   const ftl::Flags<DrawingOptions> options);

    void dump(std::string& result) override final;

    CacheManagementPolicy activeContextCachePolicy() const;

    bool isBlurCacheValid(const BlurCacheKey& key, const SkRect& blurRect,
                          const nsecs_t currentTime, const nsecs_t targetIntervalNs) const;
    // If requiresLinearEffect is true or the layer has a stretchEffect a new shader is returned.
    // Otherwise it returns the input shader.
    struct RuntimeEffectShaderParameters {
        sk_sp<SkShader> shader;
        const LayerSettings& layer;
        const DisplaySettings& display;
        bool undoPremultipliedAlpha;
        bool requiresLinearEffect;
        float layerDimmingRatio;
        const ui::Dataspace outputDataSpace;
        const ui::Dataspace fakeOutputDataspace;
        const SkRect& imageBounds;
        std::optional<skhdr::AdaptiveGlobalToneMap> agtm;
        ftl::Flags<ColorSpaceOptions> colorSpaceOptions;
    };
    sk_sp<SkShader> createRuntimeEffectShader(const RuntimeEffectShaderParameters&);

    sk_sp<SkShader> localTonemap(sk_sp<SkShader>, float inputMultiplier, float targetHdrSdrRatio);

    const PixelFormat mDefaultPixelFormat;

    // Identifier used for various mappings of layers to various textures or shaders
    using GraphicBufferId = uint64_t;

    // Number of external holders of ExternalTexture references, per GraphicBuffer ID.
    std::unordered_map<GraphicBufferId, int32_t> mGraphicBufferExternalRefs
            GUARDED_BY(mRenderingMutex);
    std::unordered_map<GraphicBufferId, std::shared_ptr<AutoBackendTexture::LocalRef>> mTextureCache
            GUARDED_BY(mRenderingMutex);

    // Object to capture commands sent to Skia.
    SkiaCapture mCapture;

    // Alphabetical by type name
    // TODO(b/380159947): move these into RuntimeEffectManager
    EdgeExtensionShaderFactory mEdgeExtensionShaderFactory =
            EdgeExtensionShaderFactory(mRuntimeEffectManager);
    GainmapFactory mGainmapFactory = GainmapFactory(mRuntimeEffectManager);
    LutShader mLutShader = LutShader(mRuntimeEffectManager);
    MouriMap mLocalTonemapper = MouriMap(mRuntimeEffectManager, mCapture);
    StretchShaderFactory mStretchShaderFactory = StretchShaderFactory(mRuntimeEffectManager);

    sp<Fence> mLastDrawFence;
    std::unique_ptr<BlurFilter> mBlurFilter = nullptr;

    // Mutex guarding rendering operations, so that internal state related to
    // rendering that is potentially modified by multiple threads is guaranteed thread-safe.
    mutable std::mutex mRenderingMutex;

    bool mInProtectedContext = false;
    std::chrono::milliseconds mProtectedContextRecoveryDuration = 0ms;

    bool mInitializedGaneshDiskCache = false;
    SkSLCacheMonitor mSkSLCacheMonitor;

    std::atomic<bool> mRenderDocCaptureNextFrame;
    RenderDocUtils mRenderDoc;

    // Persistent blur cache, which can be used to avoid generating blurs on every frame.
    std::unordered_map<BlurCacheKey, CachedBlurData, BlurCacheKey::Hash> mPersistentBlurCache;

    std::unordered_map<BlurSwapChainKey, std::shared_ptr<LayerSwapChain>, BlurSwapChainKey::Hash>
            mActiveBlurSwapChains;
    std::unordered_map<std::string, uint64_t> mDisplayFrameNumbers;
    OoprRenderFuncs mOoprFuncs;
};

} // namespace skia
} // namespace renderengine
} // namespace android

#endif /* SF_GLESRENDERENGINE_H_ */
