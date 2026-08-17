/*
 * Copyright 2022 The Android Open Source Project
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

#ifndef SF_SKIAVKRENDERENGINE_H_
#define SF_SKIAVKRENDERENGINE_H_

#include "SkiaRenderEngine.h"
#include "VulkanInterface.h"
#include "compat/SkiaGpuContext.h"

#include <android-base/unique_fd.h>
#include <vulkan/vulkan_core.h>

namespace android {
namespace renderengine {
namespace skia {

class SkiaVkRenderEngine : public SkiaRenderEngine {
public:
    ~SkiaVkRenderEngine() override;

    int getContextPriority() override;

    bool bufferDataspaceChangesRequireRemap() const override;

    class DestroySemaphoreInfo {
    public:
        DestroySemaphoreInfo() = delete;
        DestroySemaphoreInfo(const DestroySemaphoreInfo&) = delete;
        DestroySemaphoreInfo& operator=(const DestroySemaphoreInfo&) = delete;
        DestroySemaphoreInfo& operator=(DestroySemaphoreInfo&&) = delete;

        DestroySemaphoreInfo(VulkanInterface& vulkanInterface, std::vector<VkSemaphore> semaphores,
                             const std::string& outputName)
              : mVulkanInterface(vulkanInterface),
                mSemaphores(std::move(semaphores)),
                mOutputName(outputName) {}
        DestroySemaphoreInfo(VulkanInterface& vulkanInterface, VkSemaphore semaphore,
                             const std::string& outputName)
              : DestroySemaphoreInfo(vulkanInterface, std::vector<VkSemaphore>(1, semaphore),
                                     outputName) {}

        const std::string& getOutputName() const { return mOutputName; }

        void unref() {
            --mRefs;
            if (!mRefs) {
                for (VkSemaphore semaphore : mSemaphores) {
                    mVulkanInterface.destroySemaphore(semaphore);
                }
                delete this;
            }
        }

    private:
        ~DestroySemaphoreInfo() = default;

        VulkanInterface& mVulkanInterface;
        std::vector<VkSemaphore> mSemaphores;
        std::string mOutputName;
        // We need to make sure we don't delete the VkSemaphore until it is done being used by both
        // Skia (including by the GPU) and inside SkiaVkRenderEngine. So we always start with two
        // refs, one owned by Skia and one owned by the SkiaVkRenderEngine. The refs are decremented
        // each time unref() is called on this object. Skia will call unref() once it is done with
        // the semaphore and the GPU has finished work on the semaphore. SkiaVkRenderEngine calls
        // unref() after sending the semaphore to Skia and exporting it if need be.
        int mRefs = 2;
    };

protected:
    virtual std::unique_ptr<SkiaGpuContext> createContext(VulkanInterface& vulkanInterface) = 0;
    // Redeclare parent functions that Ganesh vs. Graphite subclasses must implement.
    virtual void waitFenceImpl(SkiaGpuContext* context, base::borrowed_fd fenceFd,
                               const ftl::Flags<DrawingOptions> options) override = 0;
    virtual base::expected<base::unique_fd, status_t> flushAndSubmit(
            SkiaGpuContext* context, const std::string& outputName,
            const ftl::Flags<DrawingOptions> options) override = 0;

    SkiaVkRenderEngine(const RenderEngineCreationArgs& args);

    // Implementations of abstract SkiaRenderEngine functions specific to
    // Vulkan, but shareable between Ganesh and Graphite.
    SkiaRenderEngine::Contexts createContexts() override;
    bool supportsProtectedContentImpl() const override;
    bool useProtectedContextImpl(GrProtected isProtected) override;
    bool isProtectedContextInTeardownImpl() const override;
    void teardownProtectedContext() override;
    void recoverProtectedContext() override;
    virtual void appendBackendSpecificInfoToDump(std::string& result,
                                                 ftl::Flags<DumpOptions> /*options*/) override;

    // TODO: b/300533018 - refactor this to be non-static
    static VulkanInterface& getVulkanInterface(bool protectedContext);
    static VulkanInterface& getVulkanInterface(const SkiaGpuContext* context) {
        return getVulkanInterface(context->supportsProtectedContent());
    }

    // Attempts to to import a fence fd into a VkSemaphore. Synchronously waits if semaphores are
    // emulated. Returns VK_NULL_HANDLE on failure or if fell back to sync wait.
    static VkSemaphore importSemaphoreOrSyncWait(VulkanInterface& interface,
                                                 base::borrowed_fd fenceFd);

private:
    void setupVulkanInstanceAndInterfaces();

    uint32_t mVulkanInitRetries = 0;
};

} // namespace skia
} // namespace renderengine
} // namespace android

#endif
