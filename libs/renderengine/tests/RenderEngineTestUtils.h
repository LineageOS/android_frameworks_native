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

#pragma once

#include <renderengine/RenderEngine.h>
#include <ui/PixelFormat.h>
#include <memory>
#include <string>

namespace android::renderengine {

class RenderEngineFactory {
public:
    RenderEngineFactory(std::string name, RenderEngine::GraphicsApi api,
                        RenderEngine::SkiaBackend backend)
          : mName(name), mGraphicsApi(api), mSkiaBackend(backend) {}
    virtual ~RenderEngineFactory() = default;

    std::string name() { return mName; }
    RenderEngine::GraphicsApi graphicsApi() { return mGraphicsApi; }
    RenderEngine::SkiaBackend skiaBackend() { return mSkiaBackend; }

    bool apiSupported() { return RenderEngine::canSupport(graphicsApi()); }

    std::unique_ptr<RenderEngine> createRenderEngine(
            RenderEngine::BlurAlgorithm blurAlgorithm = RenderEngine::BlurAlgorithm::Kawase) {
        RenderEngineCreationArgs reCreationArgs =
                RenderEngineCreationArgs::Builder()
                        .setPixelFormat(static_cast<int>(ui::PixelFormat::RGBA_8888))
                        .setImageCacheSize(1)
                        .setEnableProtectedContext(false)
                        .setPrecacheToneMapperShaderOnly(false)
                        .setBlurAlgorithm(blurAlgorithm)
                        .setContextPriority(RenderEngine::ContextPriority::Medium)
                        .setThreaded(RenderEngine::Threaded::No)
                        .setGraphicsApi(graphicsApi())
                        .setSkiaBackend(skiaBackend())
                        .build();
        return RenderEngine::create(reCreationArgs);
    }

private:
    std::string mName;
    RenderEngine::GraphicsApi mGraphicsApi;
    RenderEngine::SkiaBackend mSkiaBackend;
};

} // namespace android::renderengine

namespace android::renderengine::testutils {

// When allocated on the stack, this helper will attempt to delete a temporary file
// from the test directory on destruction. 'cleanUpTestDir' should also be called
// manually at the start of a test to proactively remove left over files and to
// avoid other failure modes (e.g., the EXTERNAL_STORAGE folder not existing).
class AutoTestCleaner {
public:
    AutoTestCleaner(const std::string& fileName);
    ~AutoTestCleaner();

    const std::string& getFullName() const { return mFullName; }
    bool cleanUpTestDir() const;

    bool fileExists() const;
    bool fileDoesNotExist() const;

private:
    // The 'fileName' from the constructor appended to the EXTERNAL_STORAGE folder path.
    // Empty if either is missing or the folder doesn't exist.
    std::string mFullName;
};

} // namespace android::renderengine::testutils