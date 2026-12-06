/*
 * Copyright 2021 The Android Open Source Project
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

#include <RenderEngineBench.h>
#include <android-base/file.h>
#include <benchmark/benchmark.h>
#include <com_android_graphics_libgui_flags.h>
#include <com_android_graphics_surfaceflinger_flags.h>
#include <common/trace.h>
#include <ftl/enum.h>
#include <gui/SurfaceComposerClient.h>
#include <hardware/gralloc.h>
#include <log/log.h>
#include <renderengine/ExternalTexture.h>
#include <renderengine/LayerSettings.h>
#include <renderengine/RenderEngine.h>
#include <renderengine/impl/ExternalTexture.h>
#include <utils/Timers.h>

#include <mutex>
#include <sstream>

using namespace android;
using namespace android::renderengine;

// To run tests:
/**
 * mmm frameworks/native/libs/renderengine/benchmark;\
 * adb push $OUT/data/benchmarktest/librenderengine_bench/librenderengine_bench
 *      /data/benchmarktest/librenderengine_bench/librenderengine_bench;\
 * adb shell /data/benchmarktest/librenderengine_bench/librenderengine_bench
 *
 * (64-bit devices: out directory contains benchmarktest64 instead of benchmarktest)
 */

// To reduce timing variance, consider playing with these options (SLOW):
/**
 * time adb shell /data/benchmarktest64/librenderengine_bench/librenderengine_bench \
 * --benchmark_enable_random_interleaving=true --benchmark_repetitions=10 --benchmark_min_time=5s \
 * --benchmark_report_aggregates_only=true
 */

///////////////////////////////////////////////////////////////////////////////
//  Helpers for calling drawLayers
///////////////////////////////////////////////////////////////////////////////

struct BenchmarkArgs {
    bool useProtectedOutputSurface = false;
};

std::pair<uint32_t, uint32_t> getDisplaySize() {
    // These will be retrieved from a ui::Size, which stores int32_t, but they will be passed
    // to GraphicBuffer, which wants uint32_t.
    static uint32_t width, height;
    std::once_flag once;
    std::call_once(once, []() {
        auto surfaceComposerClient = SurfaceComposerClient::getDefault();
        auto ids = SurfaceComposerClient::getPhysicalDisplayIds();
        LOG_ALWAYS_FATAL_IF(ids.empty(), "Failed to get any display!");
        ui::Size resolution = ui::kEmptySize;
        // find the largest display resolution
        for (auto id : ids) {
            auto displayToken = surfaceComposerClient->getPhysicalDisplayToken(id);
            ui::DisplayMode displayMode;
            if (surfaceComposerClient->getActiveDisplayMode(displayToken, &displayMode) < 0) {
                LOG_ALWAYS_FATAL("Failed to get active display mode!");
            }
            auto tw = displayMode.resolution.width;
            auto th = displayMode.resolution.height;
            LOG_ALWAYS_FATAL_IF(tw <= 0 || th <= 0, "Invalid display size!");
            if (resolution.width * resolution.height <
                displayMode.resolution.width * displayMode.resolution.height) {
                resolution = displayMode.resolution;
            }
        }
        width = static_cast<uint32_t>(resolution.width);
        height = static_cast<uint32_t>(resolution.height);
    });
    return std::pair<uint32_t, uint32_t>(width, height);
}

static std::shared_ptr<ExternalTexture> allocateBuffer(RenderEngine& re, uint32_t width,
                                                       uint32_t height,
                                                       uint64_t extraUsageFlags = 0,
                                                       std::string name = "output") {
    return std::make_shared<
            impl::ExternalTexture>(sp<GraphicBuffer>::make(width, height,
                                                           HAL_PIXEL_FORMAT_RGBA_8888, 1u,
                                                           GRALLOC_USAGE_HW_RENDER |
                                                                   GRALLOC_USAGE_HW_TEXTURE |
                                                                   extraUsageFlags,
                                                           std::move(name)),
                                   re,
                                   impl::ExternalTexture::Usage::READABLE |
                                           impl::ExternalTexture::Usage::WRITEABLE);
}

static std::shared_ptr<ExternalTexture> copyBuffer(RenderEngine& re,
                                                   std::shared_ptr<ExternalTexture> original,
                                                   uint64_t extraUsageFlags, std::string name) {
    const uint32_t width = original->getBuffer()->getWidth();
    const uint32_t height = original->getBuffer()->getHeight();
    auto texture = allocateBuffer(re, width, height, extraUsageFlags, name);

    const Rect displayRect(0, 0, static_cast<int32_t>(width), static_cast<int32_t>(height));
    DisplaySettings display{
            .physicalDisplay = displayRect,
            .clip = displayRect,
            .maxLuminance = 500,
    };

    const FloatRect layerRect(0, 0, width, height);
    LayerSettings layer{
            .geometry =
                    Geometry{
                            .boundaries = layerRect,
                    },
            .source =
                    PixelSource{
                            .buffer =
                                    Buffer{
                                            .buffer = original,
                                    },
                    },
            .alpha = half(1.0f),
    };
    auto layers = std::vector<LayerSettings>{layer};

    sp<Fence> waitFence = re.drawLayers(display, layers, texture, base::unique_fd()).get().value();
    waitFence->waitForever(LOG_TAG);
    return texture;
}

/**
 * Helper for timing calls to drawLayers.
 *
 * Caller needs to create RenderEngine and the LayerSettings, and this takes
 * care of setting up the display, starting and stopping the timer, calling
 * drawLayers, and saving (if --save is used).
 *
 * This times both the CPU and GPU work initiated by drawLayers. All work done
 * outside of the for loop is excluded from the timing measurements.
 */
static void benchDrawLayers(RenderEngine& re, const std::vector<LayerSettings>& layers,
                            benchmark::State& benchState, BenchmarkArgs bmArgs) {
    auto [width, height] = getDisplaySize();
    const uint64_t extraUsageFlags = bmArgs.useProtectedOutputSurface ? GRALLOC_USAGE_PROTECTED : 0;
    auto outputBuffer =
            allocateBuffer(re, width, height, extraUsageFlags, "output_" + benchState.name());

    const Rect displayRect(0, 0, static_cast<int32_t>(width), static_cast<int32_t>(height));
    DisplaySettings display{
            .physicalDisplay = displayRect,
            .clip = displayRect,
            .maxLuminance = 500,
    };

    {
        SFTRACE_FORMAT("Warming up %s", benchState.name().c_str());
        // Sets Skia's cache limits
        re.onActiveDisplaySizeChanged(display.physicalDisplay.getSize());
        // Ensures shaders / pipelines are compiled
        re.drawLayers(display, layers, outputBuffer, base::unique_fd())
                .get()
                .value()
                ->waitForever(LOG_TAG);
    }

    size_t iterations = 0;
    nsecs_t cpuDurationSum = 0;
    nsecs_t gpuDurationSum = 0;
    {
        SFTRACE_FORMAT("Timing %s", benchState.name().c_str());
        // This loop starts and stops the timer.
        for (auto _ : benchState) {
            nsecs_t start = systemTime(SYSTEM_TIME_MONOTONIC);

            sp<Fence> waitFence =
                    re.drawLayers(display, layers, outputBuffer, base::unique_fd()).get().value();
            nsecs_t cpuWorkDone = systemTime(SYSTEM_TIME_MONOTONIC);

            waitFence->waitForever(LOG_TAG);
            nsecs_t gpuWorkDone = waitFence->isValid() ? waitFence->getSignalTime()
                                                       : systemTime(SYSTEM_TIME_MONOTONIC);

            nsecs_t cpuDuration = cpuWorkDone - start;
            nsecs_t gpuDuration = (gpuWorkDone > cpuWorkDone) ? (gpuWorkDone - cpuWorkDone) : 0;
            constexpr double kNsPerSec = 1000000000.0;
            benchState.SetIterationTime((cpuDuration + gpuDuration) / kNsPerSec);

            iterations++;
            cpuDurationSum += cpuDuration;
            gpuDurationSum += gpuDuration;
        }
    }

    // Note: changing the names of these counter metrics may impact dashboards, etc.
    constexpr double kNsPerMicrosec = 1000.0;
    const benchmark::Counter cpuDurationMean = (cpuDurationSum / kNsPerMicrosec) / iterations;
    const benchmark::Counter gpuDurationMean = (gpuDurationSum / kNsPerMicrosec) / iterations;
    benchState.counters["cpuDurationMean"] = cpuDurationMean;
    benchState.counters["gpuDurationMean"] = gpuDurationMean;
    // Although this summation is trivial, having librenderengine_bench calculate it simplifies
    // downstream consumers like dashboards, etc.
    benchState.counters["combinedDurationMean"] = cpuDurationMean + gpuDurationMean;

    if (renderenginebench::save()) {
        // Copy to a CPU-accessible buffer so we can encode it.
        outputBuffer = copyBuffer(re, outputBuffer, GRALLOC_USAGE_SW_READ_OFTEN, "to_encode");

        std::string name = benchState.name();
        std::replace(name.begin(), name.end(), '/', '-');
        std::string outFile = base::GetExecutableDirectory();
        outFile.append("/");
        outFile.append(name);
        outFile.append(".jpg");
        renderenginebench::encodeToJpeg(outFile.c_str(), outputBuffer->getBuffer());
    }
}

/**
 * Return a buffer with the image in the provided path, relative to the executable directory
 */
static std::shared_ptr<ExternalTexture> createTexture(RenderEngine& re, const char* relPathImg) {
    // Initially use cpu access so we can decode into it with AImageDecoder.
    auto [width, height] = getDisplaySize();
    auto srcBuffer =
            allocateBuffer(re, width, height, GRALLOC_USAGE_SW_WRITE_OFTEN, "decoded_source");
    std::string fileName = base::GetExecutableDirectory().append(relPathImg);
    renderenginebench::decode(fileName.c_str(), srcBuffer->getBuffer());
    // Now copy into GPU-only buffer for more realistic timing.
    srcBuffer = copyBuffer(re, srcBuffer, 0, "source");
    return srcBuffer;
}

///////////////////////////////////////////////////////////////////////////////
//  Benchmarks
///////////////////////////////////////////////////////////////////////////////

constexpr char kHomescreenPath[] = "/resources/homescreen.png";

#define SKIP_IF_FALSY(STATE, VALUE)                                 \
    if (!(VALUE)) {                                                 \
        STATE.SkipWithError("!(" #VALUE ") -> failed requirement"); \
        return;                                                     \
    }

/**
 * Draw a layer with texture and no additional shaders as a baseline to evaluate a shader's impact
 * on performance
 */
void BM_homescreen(benchmark::State& benchState, const RenderEngineCreationArgs& creationArgs,
                   BenchmarkArgs bmArgs) {
    auto re = RenderEngine::create(creationArgs);
    SKIP_IF_FALSY(benchState, re);

    auto [width, height] = getDisplaySize();
    auto srcBuffer = createTexture(*re, kHomescreenPath);

    const FloatRect layerRect(0, 0, width, height);
    LayerSettings layer{
            .geometry =
                    Geometry{
                            .boundaries = layerRect,
                    },
            .source =
                    PixelSource{
                            .buffer =
                                    Buffer{
                                            .buffer = srcBuffer,
                                    },
                    },
            .alpha = half(1.0f),
    };
    auto layers = std::vector<LayerSettings>{layer};
    benchDrawLayers(*re, layers, benchState, bmArgs);
}

void BM_homescreen_blur(benchmark::State& benchState, const RenderEngineCreationArgs& creationArgs,
                        BenchmarkArgs bmArgs) {
    auto re = RenderEngine::create(creationArgs);
    SKIP_IF_FALSY(benchState, re);

    auto [width, height] = getDisplaySize();
    auto srcBuffer = createTexture(*re, kHomescreenPath);

    const FloatRect layerRect(0, 0, width, height);
    LayerSettings layer{
            .geometry =
                    Geometry{
                            .boundaries = layerRect,
                    },
            .source =
                    PixelSource{
                            .buffer =
                                    Buffer{
                                            .buffer = srcBuffer,
                                    },
                    },
            .alpha = half(1.0f),
    };
    LayerSettings blurLayer{
            .geometry =
                    Geometry{
                            .boundaries = layerRect,
                    },
            .alpha = half(1.0f),
            .skipContentDraw = true,
            .backgroundBlurRadius = 60,
    };

    auto layers = std::vector<LayerSettings>{layer, blurLayer};
    benchDrawLayers(*re, layers, benchState, bmArgs);
}

void BM_region_blur(benchmark::State& benchState, const RenderEngineCreationArgs& creationArgs,
                    BenchmarkArgs bmArgs) {
    auto re = RenderEngine::create(creationArgs);
    SKIP_IF_FALSY(benchState, re);

    auto [width, height] = getDisplaySize();
    auto srcBuffer = createTexture(*re, kHomescreenPath);

    const FloatRect layerRect(0, 0, width, height);
    LayerSettings layer{
            .geometry =
                    Geometry{
                            .boundaries = layerRect,
                    },
            .source =
                    PixelSource{
                            .buffer =
                                    Buffer{
                                            .buffer = srcBuffer,
                                    },
                    },
            .alpha = half(1.0f),
    };

    int blurSize = 300;
    int blurOffset = 200;
    LayerSettings blurRegion{
            .geometry =
                    Geometry{
                            .boundaries = layerRect,
                    },
            .alpha = 1.0f,
            .skipContentDraw = true,
            .blurRegions = std::vector<BlurRegion>({BlurRegion{
                    .blurRadius = 30,
                    .cornerRadiusTLX = 1.0f,
                    .cornerRadiusTLY = 1.0f,
                    .cornerRadiusTRX = 2.0f,
                    .cornerRadiusTRY = 2.0f,
                    .cornerRadiusBLX = 3.0f,
                    .cornerRadiusBLY = 3.0f,
                    .cornerRadiusBRX = 4.0f,
                    .cornerRadiusBRY = 4.0f,
                    .alpha = 1.0f,
                    .left = blurOffset,
                    .top = blurOffset,
                    .right = blurOffset + blurSize,
                    .bottom = blurOffset + blurSize,
            }}),
    };

    auto layers = std::vector<LayerSettings>{layer, blurRegion};
    benchDrawLayers(*re, layers, benchState, bmArgs);
}

void BM_region_blur_8_radii(benchmark::State& benchState,
                            const RenderEngineCreationArgs& creationArgs, BenchmarkArgs bmArgs) {
    auto re = RenderEngine::create(creationArgs);
    SKIP_IF_FALSY(benchState, re);

    auto [width, height] = getDisplaySize();
    auto srcBuffer = createTexture(*re, kHomescreenPath);

    const FloatRect layerRect(0, 0, width, height);
    LayerSettings layer{
            .geometry =
                    Geometry{
                            .boundaries = layerRect,
                    },
            .source =
                    PixelSource{
                            .buffer =
                                    Buffer{
                                            .buffer = srcBuffer,
                                    },
                    },
            .alpha = half(1.0f),
    };

    int blurSize = 300;
    int blurOffset = 200;
    LayerSettings blurRegion{
            .geometry =
                    Geometry{
                            .boundaries = layerRect,
                    },
            .alpha = 1.0f,
            .skipContentDraw = true,
            .blurRegions = std::vector<BlurRegion>({BlurRegion{
                    .blurRadius = 30,
                    .cornerRadiusTLX = 1.0f,
                    .cornerRadiusTLY = 2.0f,
                    .cornerRadiusTRX = 3.0f,
                    .cornerRadiusTRY = 4.0f,
                    .cornerRadiusBLX = 5.0f,
                    .cornerRadiusBLY = 6.0f,
                    .cornerRadiusBRX = 7.0f,
                    .cornerRadiusBRY = 8.0f,
                    .alpha = 1.0f,
                    .left = blurOffset,
                    .top = blurOffset,
                    .right = blurOffset + blurSize,
                    .bottom = blurOffset + blurSize,
            }}),
    };

    auto layers = std::vector<LayerSettings>{layer, blurRegion};
    benchDrawLayers(*re, layers, benchState, bmArgs);
}

void BM_homescreen_edgeExtension(benchmark::State& benchState,
                                 const RenderEngineCreationArgs& creationArgs,
                                 BenchmarkArgs bmArgs) {
    auto re = RenderEngine::create(creationArgs);
    SKIP_IF_FALSY(benchState, re);

    auto [width, height] = getDisplaySize();
    auto srcBuffer = createTexture(*re, kHomescreenPath);

    LayerSettings layer{
            .geometry =
                    Geometry{
                            .boundaries = FloatRect(0, 0, width, height),
                    },
            .source =
                    PixelSource{
                            .buffer =
                                    Buffer{
                                            .buffer = srcBuffer,
                                            // Part of the screen is not covered by the texture but
                                            // will be filled in by the shader
                                            .textureTransform =
                                                    mat4(mat3(),
                                                         vec3(width * 0.3f, height * 0.3f, 0.0f)),
                                    },
                    },
            .alpha = half(1.0f),
            .edgeExtensionEffect =
                    EdgeExtensionEffect(/* left */ true,
                                        /* right  */ false, /* top */ true, /* bottom */ false),
    };
    auto layers = std::vector<LayerSettings>{layer};
    benchDrawLayers(*re, layers, benchState, bmArgs);
}

// Ex: GraphiteVk__BM_my_benchmark_case__argVariant2
std::string GenerateBenchmarkVariantName(const char* benchmarkName,
                                         const RenderEngineCreationArgs& reArgs,
                                         BenchmarkArgs bmArgs) {
    std::string genBmName;
    genBmName += ftl::enum_string(reArgs.skiaBackend);
    genBmName += ftl::enum_string(reArgs.graphicsApi);

    genBmName += "__" + std::string(benchmarkName);

    std::vector<std::string> variantArgNames;
    if (reArgs.blurAlgorithm != RenderEngine::BlurAlgorithm::None) {
        variantArgNames.push_back(ftl::enum_string(reArgs.blurAlgorithm));
    }
    if (bmArgs.useProtectedOutputSurface) {
        variantArgNames.push_back("protDest");
    }

    if (!variantArgNames.empty()) {
        genBmName += "__";
        for (const std::string& name : variantArgNames) {
            genBmName += name + "_";
        }
        genBmName.pop_back(); // Remove trailing underscore
    }

    return genBmName;
}

template <class Lambda, class... Args>
void RegisterBenchmarkIfValid(Lambda&& benchmarkFn, const char* benchmarkName,
                              const RenderEngineCreationArgs& reCreationArgs,
                              BenchmarkArgs genericBmArgs, Args&&... extraBmSpecificArgs) {
    // Graphite only supports (native) Vulkan in RenderEngine.
    if (reCreationArgs.skiaBackend == RenderEngine::SkiaBackend::Graphite &&
        reCreationArgs.graphicsApi != RenderEngine::GraphicsApi::Vk) {
        return;
    }

    auto bm =
            benchmark::RegisterBenchmark(GenerateBenchmarkVariantName(benchmarkName, reCreationArgs,
                                                                      genericBmArgs),
                                         benchmarkFn, reCreationArgs, genericBmArgs,
                                         extraBmSpecificArgs...);
    // CPU time of the main thread is used by default to determine the number of iterations to run a
    // benchmark case. This is invalid for RenderEngine for two reasons: we always use the threaded
    // wrapping class to move RE's CPU work to a dedicated thread, and we want to measure GPU work
    // as well.
    bm->UseManualTime();
    bm->Unit(benchmark::kMicrosecond);
}

#define REGISTER_BM_IF_VALID(benchmarkFn, reCreationArgs, ...) \
    RegisterBenchmarkIfValid(benchmarkFn, #benchmarkFn, reCreationArgs, ##__VA_ARGS__)

namespace renderenginebench {

void registerBenchmarks() {
    RenderEngineCreationArgs::Builder creationArgBuilder =
            RenderEngineCreationArgs::Builder()
                    .setPixelFormat(static_cast<int>(ui::PixelFormat::RGBA_8888))
                    .setImageCacheSize(1)
                    .setEnableProtectedContext(true)
                    .setPrecacheToneMapperShaderOnly(false)
                    .setContextPriority(RenderEngine::ContextPriority::Realtime)
                    .setThreaded(RenderEngine::Threaded::Yes);

    BenchmarkArgs genericBmArgs;

    for (Protection protectionMode : {Protection::Unprotected, Protection::Protected}) {
        genericBmArgs.useProtectedOutputSurface = (protectionMode == Protection::Protected);

        for (RenderEngine::GraphicsApi graphicsApi :
             {RenderEngine::GraphicsApi::GL, RenderEngine::GraphicsApi::Vk}) {
            creationArgBuilder.setGraphicsApi(graphicsApi);

            for (RenderEngine::SkiaBackend skiaBackend :
                 {RenderEngine::SkiaBackend::Ganesh, RenderEngine::SkiaBackend::Graphite}) {
                creationArgBuilder.setSkiaBackend(skiaBackend);

                // BM_homescreen_blur
                // BM_region_blur
                // BM_region_blur_8_radii
                for (RenderEngine::BlurAlgorithm blurAlgorithm :
                     ftl::enum_range<RenderEngine::BlurAlgorithm>()) {
                    if (blurAlgorithm == RenderEngine::BlurAlgorithm::None) continue;
                    creationArgBuilder.setBlurAlgorithm(blurAlgorithm);
                    REGISTER_BM_IF_VALID(BM_homescreen_blur, creationArgBuilder.build(),
                                         genericBmArgs);
                    REGISTER_BM_IF_VALID(BM_region_blur, creationArgBuilder.build(), genericBmArgs);
                    REGISTER_BM_IF_VALID(BM_region_blur_8_radii, creationArgBuilder.build(),
                                         genericBmArgs);
                }
                creationArgBuilder.setBlurAlgorithm(RenderEngine::BlurAlgorithm::None);

                // BM_homescreen
                REGISTER_BM_IF_VALID(BM_homescreen, creationArgBuilder.build(), genericBmArgs);

                // BM_homescreen_edgeExtension
                REGISTER_BM_IF_VALID(BM_homescreen_edgeExtension, creationArgBuilder.build(),
                                     genericBmArgs);
            }
        }
    }
}

} // namespace renderenginebench
