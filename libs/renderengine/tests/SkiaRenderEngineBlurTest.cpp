/*
 * Copyright 2026 The Android Open Source Project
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

#include <android-base/properties.h>
#include <common/FlagManager.h>
#include <gtest/gtest.h>
#include <renderengine/ExternalTexture.h>
#include <renderengine/impl/ExternalTexture.h>
#include <ui/GraphicBuffer.h>
#include <utils/Timers.h>
#include <memory>
#include "../skia/SkiaRenderEngine.h"
#include "../skia/filters/KawaseBlurDualFilterV2.h"
#include "../threaded/RenderEngineThreaded.h"
#include "RenderEngineTestUtils.h"

using namespace android::renderengine::skia;

namespace android::renderengine {

class SkiaRenderEngineBlurTest
      : public ::testing::TestWithParam<std::shared_ptr<RenderEngineFactory>> {
protected:
    static void SetUpTestSuite() { FlagManager::getMutableInstance().setUnitTestMode(); }

    static void TearDownTestSuite() {
        // Clean up EGL/Vulkan global cache threads to prevent crashes during exit()
        RenderEngine::teardown(RenderEngine::GraphicsApi::GL);
        RenderEngine::teardown(RenderEngine::GraphicsApi::Vk);
    }

    void SetUp() override {
        const auto& factory = GetParam();
        if (!factory->apiSupported()) {
            GTEST_SKIP() << "API not supported for factory: " << factory->name();
        }

        // Verify that the flag is indeed enabled, otherwise skip stateful tests
        if (!FlagManager::getInstance().kawase2_off_critical_path()) {
            GTEST_SKIP()
                    << "kawase2_off_critical_path flag is not enabled, skipping stateful tests";
        }

        mRE = factory->createRenderEngine(RenderEngine::BlurAlgorithm::KawaseDualFilterV2);
        ASSERT_NE(mRE, nullptr);

        threaded::RenderEngineThreaded* reThreaded =
                static_cast<threaded::RenderEngineThreaded*>(mRE.get());
        mSkiaRE = static_cast<SkiaRenderEngine*>(reThreaded->getWrappedRE());

        mBuffer = std::make_shared<
                impl::ExternalTexture>(sp<GraphicBuffer>::
                                               make(128u, 256u, HAL_PIXEL_FORMAT_RGBA_8888, 1u,
                                                    static_cast<uint64_t>(
                                                            GRALLOC_USAGE_SW_READ_OFTEN |
                                                            GRALLOC_USAGE_SW_WRITE_OFTEN |
                                                            GRALLOC_USAGE_HW_RENDER |
                                                            GRALLOC_USAGE_HW_TEXTURE),
                                                    "output"),
                                       *mRE,
                                       impl::ExternalTexture::Usage::READABLE |
                                               impl::ExternalTexture::Usage::WRITEABLE);
    }

    void TearDown() override {
        if (mSkiaRE) {
            getMutableActiveBlurSwapChains().clear();
        }
        mBuffer = nullptr;
        mSkiaRE = nullptr;
        mRE = nullptr;
    }

    const std::unordered_map<BlurSwapChainKey, std::shared_ptr<LayerSwapChain>,
                             BlurSwapChainKey::Hash>&
    getActiveBlurSwapChains() const NO_THREAD_SAFETY_ANALYSIS {
        return mSkiaRE->mActiveBlurSwapChains;
    }

    std::unordered_map<BlurSwapChainKey, std::shared_ptr<LayerSwapChain>, BlurSwapChainKey::Hash>&
    getMutableActiveBlurSwapChains() NO_THREAD_SAFETY_ANALYSIS {
        return mSkiaRE->mActiveBlurSwapChains;
    }

    bool isProtected() const { return mSkiaRE->isProtected(); }

    std::unique_ptr<RenderEngine> mRE;
    SkiaRenderEngine* mSkiaRE;
    std::shared_ptr<ExternalTexture> mBuffer;
};

TEST_P(SkiaRenderEngineBlurTest, CascadeBoundingMathTest) {
    // Assert that passes are capped at 3 (kMaxDownscaleSurfaces - 1) across various blur radii
    // Boundary 1: Small radius (0 passes/depth/step)
    auto params = KawaseBlurDualFilterV2::calculateFilterParams(0);
    EXPECT_EQ(params.passes, 0);
    EXPECT_EQ(params.depth, 0.0f);
    EXPECT_EQ(params.step, 0.0f);

    // Boundary 2: Radius mapping to 1 pass
    params = KawaseBlurDualFilterV2::calculateFilterParams(10);
    EXPECT_GE(params.passes, 1);
    EXPECT_LE(params.passes, 3);

    // Boundary 3: Large radius, must be capped at 3 passes
    params = KawaseBlurDualFilterV2::calculateFilterParams(1000);
    EXPECT_EQ(params.passes, 3);
    EXPECT_LE(params.depth, 3.0f);
}

TEST_P(SkiaRenderEngineBlurTest, TimeBasedEvictionTest) {
    if (!FlagManager::getInstance().kawase2_off_critical_path()) {
        GTEST_SKIP() << "kawase2_off_critical_path optimization disabled; skipping test.";
    }

    // Draw a frame with blur to populate the swap chain map
    DisplaySettings display;
    display.namePlusId = "display_main";
    display.skipBlurTracking = false;
    display.physicalDisplay = Rect(0, 0, 128, 256);

    std::vector<LayerSettings> layers;
    LayerSettings layer;
    layer.geometry.boundaries = FloatRect(0, 0, 128, 256);
    layer.backgroundBlurRadius = 50;
    layer.uniqueLayerId = 42;
    layers.push_back(layer);

    auto future = mRE->drawLayers(display, layers, mBuffer, base::unique_fd());
    auto result = future.get();
    ASSERT_TRUE(result.ok());

    // Verify swap chain is in the map
    const auto& swapChains = getActiveBlurSwapChains();
    BlurSwapChainKey swapChainKey("display_main", 42, -1);
    auto it = swapChains.find(swapChainKey);
    ASSERT_NE(it, swapChains.end());

    // Verify mLastActiveTime was updated
    int64_t initialActiveTime = it->second->mLastActiveTime;
    EXPECT_GT(initialActiveTime, 0);

    // Mutate mLastActiveTime back by 95 seconds to simulate inactivity (TTL is 90s)
    auto& mutableSwapChains = getMutableActiveBlurSwapChains();
    mutableSwapChains[swapChainKey]->mLastActiveTime -= 95000000000LL; // 95 seconds in ns

    // Draw a frame WITHOUT blur to trigger the idle eviction check
    layers.clear();
    layer.backgroundBlurRadius = 0;
    layers.push_back(layer);

    future = mRE->drawLayers(display, layers, mBuffer, base::unique_fd());
    result = future.get();
    ASSERT_TRUE(result.ok());

    // Verify the swap chain has been evicted!
    const auto& postSwapChains = getActiveBlurSwapChains();
    EXPECT_EQ(postSwapChains.find(swapChainKey), postSwapChains.end());
}

TEST_P(SkiaRenderEngineBlurTest, MultiDisplayIsolationTest) {
    if (!FlagManager::getInstance().kawase2_off_critical_path()) {
        GTEST_SKIP() << "kawase2_off_critical_path optimization disabled; skipping test.";
    }

    // 1. Draw a frame on main display with blur to create a swap chain
    DisplaySettings displayMain;
    displayMain.namePlusId = "display_main";
    displayMain.skipBlurTracking = false;
    displayMain.physicalDisplay = Rect(0, 0, 128, 256);

    std::vector<LayerSettings> layers;
    LayerSettings layer;
    layer.geometry.boundaries = FloatRect(0, 0, 128, 256);
    layer.backgroundBlurRadius = 50;
    layer.uniqueLayerId = 42;
    layers.push_back(layer);

    auto future = mRE->drawLayers(displayMain, layers, mBuffer, base::unique_fd());
    auto result = future.get();
    ASSERT_TRUE(result.ok());

    // Verify swap chain for main display is active
    const auto& swapChains = getActiveBlurSwapChains();
    BlurSwapChainKey mainKey("display_main", 42, -1);
    ASSERT_NE(swapChains.find(mainKey), swapChains.end());

    // 2. Draw a frame on virtual display with skipBlurTracking = true
    DisplaySettings displayVirtual;
    displayVirtual.namePlusId = "display_virtual";
    displayVirtual.skipBlurTracking = true;
    displayVirtual.physicalDisplay = Rect(0, 0, 128, 256);

    // Draw a non-blur frame on virtual display
    layers.clear();
    layer.backgroundBlurRadius = 0;
    layers.push_back(layer);

    future = mRE->drawLayers(displayVirtual, layers, mBuffer, base::unique_fd());
    result = future.get();
    ASSERT_TRUE(result.ok());

    // Verify swap chain for main display is STILL active (not evicted by virtual display's
    // skipBlurTracking pass!)
    const auto& postSwapChains = getActiveBlurSwapChains();
    EXPECT_NE(postSwapChains.find(mainKey), postSwapChains.end());
}

TEST_P(SkiaRenderEngineBlurTest, HappyPathV2DrawingTest) {
    if (!FlagManager::getInstance().kawase2_off_critical_path()) {
        GTEST_SKIP() << "kawase2_off_critical_path optimization disabled; skipping test.";
    }

    // Let's draw a couple of layers with and without blurs to exercise the main drawing loops and
    // get high coverage
    DisplaySettings display;
    display.namePlusId = "display_main";
    display.skipBlurTracking = false;
    display.physicalDisplay = Rect(0, 0, 128, 256);

    std::vector<LayerSettings> layers;

    // Layer 1: background solid color
    LayerSettings backgroundLayer;
    backgroundLayer.geometry.boundaries = FloatRect(0, 0, 128, 256);
    backgroundLayer.source.solidColor = half3(0.2f, 0.2f, 0.2f);
    backgroundLayer.alpha = 1.0f;
    layers.push_back(backgroundLayer);

    // Layer 2: A layer requesting blur
    LayerSettings blurLayer;
    blurLayer.geometry.boundaries = FloatRect(10, 10, 110, 240);
    blurLayer.backgroundBlurRadius = 30;
    blurLayer.uniqueLayerId = 101;
    blurLayer.alpha = 0.5f;
    layers.push_back(blurLayer);

    // Frame 1: First frame (primes swap chains, sets mInitialChainAcquired = true,
    // mNeedsPropagation = false)
    auto future1 = mRE->drawLayers(display, layers, mBuffer, base::unique_fd());
    auto result1 = future1.get();
    ASSERT_TRUE(result1.ok());

    // Frame 2: Second frame (triggers subsequent lag-buffer reuse, sets mNeedsPropagation = true,
    // triggers swapChains() and waitFence())
    auto future2 = mRE->drawLayers(display, layers, mBuffer, base::unique_fd());
    auto result2 = future2.get();
    ASSERT_TRUE(result2.ok());

    // Let's check that we have a swap chain for this layer
    const auto& swapChains = getActiveBlurSwapChains();
    BlurSwapChainKey blurKey("display_main", 101, -1);
    EXPECT_NE(swapChains.find(blurKey), swapChains.end());
}

TEST_P(SkiaRenderEngineBlurTest, SubRegionsBlurTrackingTest) {
    if (!FlagManager::getInstance().kawase2_off_critical_path()) {
        GTEST_SKIP() << "kawase2_off_critical_path optimization disabled; skipping test.";
    }

    DisplaySettings display;
    display.namePlusId = "display_main";
    display.skipBlurTracking = false;
    display.physicalDisplay = Rect(0, 0, 128, 256);

    std::vector<LayerSettings> layers;
    LayerSettings layer;
    layer.geometry.boundaries = FloatRect(0, 0, 128, 256);
    layer.uniqueLayerId = 77;

    // Populate sub-regions with blurs
    BlurRegion region1 = {.blurRadius = 20,
                          .cornerRadiusTLX = 0.0f,
                          .cornerRadiusTLY = 0.0f,
                          .cornerRadiusTRX = 0.0f,
                          .cornerRadiusTRY = 0.0f,
                          .cornerRadiusBLX = 0.0f,
                          .cornerRadiusBLY = 0.0f,
                          .cornerRadiusBRX = 0.0f,
                          .cornerRadiusBRY = 0.0f,
                          .alpha = 1.0f,
                          .left = 0,
                          .top = 0,
                          .right = 128,
                          .bottom = 256};
    layer.blurRegions.push_back(region1);

    BlurRegion region2 = {.blurRadius = 40,
                          .cornerRadiusTLX = 0.0f,
                          .cornerRadiusTLY = 0.0f,
                          .cornerRadiusTRX = 0.0f,
                          .cornerRadiusTRY = 0.0f,
                          .cornerRadiusBLX = 0.0f,
                          .cornerRadiusBLY = 0.0f,
                          .cornerRadiusBRX = 0.0f,
                          .cornerRadiusBRY = 0.0f,
                          .alpha = 1.0f,
                          .left = 10,
                          .top = 10,
                          .right = 118,
                          .bottom = 246};
    layer.blurRegions.push_back(region2);

    layers.push_back(layer);

    auto future = mRE->drawLayers(display, layers, mBuffer, base::unique_fd());
    auto result = future.get();
    ASSERT_TRUE(result.ok());

    // Verify swap chains for both sub-regions are registered
    const auto& swapChains = getActiveBlurSwapChains();
    BlurSwapChainKey regionKey1("display_main", 77, 0);
    BlurSwapChainKey regionKey2("display_main", 77, 1);

    EXPECT_NE(swapChains.find(regionKey1), swapChains.end());
    EXPECT_NE(swapChains.find(regionKey2), swapChains.end());
}

TEST_P(SkiaRenderEngineBlurTest, DisplaySizeChangePreallocationTest) {
    if (GetParam()->skiaBackend() != RenderEngine::SkiaBackend::Graphite) {
        GTEST_SKIP() << "Preallocation is Graphite only; skipping test on Ganesh.";
    }
    if (!FlagManager::getInstance().kawase2_off_critical_path()) {
        GTEST_SKIP() << "kawase2_off_critical_path optimization disabled; skipping test.";
    }

    // Call 1: Trigger initial preallocation
    mRE->onActiveDisplaySizeChanged(ui::Size(256, 512));
    // Note: getRenderEngineTid() is a synchronous call that blocks on a future internally.
    // Invoking it here acts as a flush barrier, forcing the test thread to wait until
    // the RenderEngine threaded FIFO queue has fully processed the preceding asynchronous
    // size change command.
    mRE->getRenderEngineTid();

    // Call 2: Trigger with a smaller size (hits 'areBuffersPreallocated == true' path, skips
    // reallocation)
    mRE->onActiveDisplaySizeChanged(ui::Size(128, 256));
    // Sync flush barrier
    mRE->getRenderEngineTid();

    // Call 3: Trigger with a larger size (hits 'areBuffersPreallocated == false' path, triggers
    // reallocation resize)
    mRE->onActiveDisplaySizeChanged(ui::Size(512, 1024));
    // Sync flush barrier
    mRE->getRenderEngineTid();

    // Verify the preallocated swap chain is registered inside the map
    const auto& swapChains = getActiveBlurSwapChains();
    const BlurSwapChainKey preallocKey = {.displayId = "",
                                          .uniqueLayerId = std::nullopt,
                                          .regionIndex = -1};
    auto it = swapChains.find(preallocKey);
    ASSERT_NE(it, swapChains.end());

    // Verify sizes match the largest requested size
    if (GetParam()->skiaBackend() == RenderEngine::SkiaBackend::Graphite) {
        EXPECT_GE(it->second->mUnprotectedDisplaySize.width, 1024);
        EXPECT_GE(it->second->mUnprotectedDisplaySize.height, 1024);
    }
}

TEST_P(SkiaRenderEngineBlurTest, ProtectedContextRestorationTest) {
    if (!mSkiaRE->supportsProtectedContent()) {
        GTEST_SKIP() << "Protected context not supported; skipping test.";
    }

    // Ensure we start in unprotected
    mSkiaRE->useProtectedContext(false);
    mRE->getRenderEngineTid();
    EXPECT_FALSE(isProtected());

    // Trigger onActiveDisplaySizeChanged (should preallocate both and restore to unprotected)
    mRE->onActiveDisplaySizeChanged(ui::Size(256, 512));
    mRE->getRenderEngineTid();
    EXPECT_FALSE(isProtected());

    // Manually switch to protected
    mSkiaRE->useProtectedContext(true);
    mRE->getRenderEngineTid();
    EXPECT_TRUE(isProtected());

    // Trigger onActiveDisplaySizeChanged (should restore to protected)
    mRE->onActiveDisplaySizeChanged(ui::Size(128, 256));
    mRE->getRenderEngineTid();
    EXPECT_TRUE(isProtected());

    // Restore to unprotected
    mSkiaRE->useProtectedContext(false);
    mRE->getRenderEngineTid();
}

INSTANTIATE_TEST_SUITE_P(
        BlurTests, SkiaRenderEngineBlurTest,
        ::testing::Values(
                std::make_shared<RenderEngineFactory>("SkiaGLGanesh", RenderEngine::GraphicsApi::GL,
                                                      RenderEngine::SkiaBackend::Ganesh),
                std::make_shared<RenderEngineFactory>("SkiaVkGraphite",
                                                      RenderEngine::GraphicsApi::Vk,
                                                      RenderEngine::SkiaBackend::Graphite)),
        [](const ::testing::TestParamInfo<std::shared_ptr<RenderEngineFactory>>& info) {
            return info.param->name();
        });

} // namespace android::renderengine
