/*
 * Copyright 2024 The Android Open Source Project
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

#include "skia/SkiaVkRenderEngine.h"

namespace android::renderengine::skia {

class GaneshVkRenderEngine : public SkiaVkRenderEngine {
public:
    static std::unique_ptr<GaneshVkRenderEngine> create(const RenderEngineCreationArgs& args);

protected:
    std::unique_ptr<SkiaGpuContext> createContext(VulkanDevice& vulkanDevice,
                                                  bool makeProtected) override;
    void waitFenceImpl(SkiaGpuContext* context, base::borrowed_fd fenceFd,
                       const ftl::Flags<DrawingOptions> /*options*/) override;
    base::expected<base::unique_fd, status_t> flushAndSubmit(
            SkiaGpuContext* context, const std::string& outputName,
            const ftl::Flags<DrawingOptions> /*options*/) override;
    void appendBackendSpecificInfoToDump(std::string& result,
                                         ftl::Flags<DumpOptions> options) override;

private:
    GaneshVkRenderEngine(const RenderEngineCreationArgs& args) : SkiaVkRenderEngine(args) {}

    SkiaBackend backend() const override { return SkiaBackend::Ganesh; }
};

} // namespace android::renderengine::skia
