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

#pragma once

#include <include/core/SkImageInfo.h>
#include <ui/GraphicTypes.h>
#include <ui/Size.h>
#include <memory>
#include <optional>
#include "../AutoBackendTexture.h"

namespace android {
namespace renderengine {
namespace skia {

// The maximum number of surfaces allocated per swap chain.
// - 4 surfaces (indices 0-3) are used for the downscaling/upscaling Kawase cascade.
// - 2 surfaces (indices 4-5) are used to double-buffer the final blurred output,
//   introducing a 1-frame lag to allow asynchronous rendering off the critical path.
static constexpr int kMaxSurfaces = 6;

// LayerSwapChain holds the preallocated textures and tracking state for a single blur session.
//
// When pipelined rendering is enabled (moving the blur off the critical path),
// the GPU-intensive downscale/upscale cascade is executed asynchronously.
// To prevent the compositor from blocking on the current frame's blur execution,
// LayerSwapChain double-buffers the final blurred output using two "trailing lag" textures.
struct LayerSwapChain {
    // If true, this swap chain is borrowed as a temporary scratch buffer for
    // secondary blurs in multi-blur scenarios. In this mode, pipelined double
    // buffering is disabled, and we only use the idle intermediate surfaces to
    // avoid interfering with the primary blur's active pipeline state.
    bool mScratchModeOnly = false;
    uint8_t mIdx = 0;
    int mFilterPasses = 0;
    float mFilterDepth = 0.0f;
    float mStep = 0.0f;
    bool mNeedsPropagation = false;
    bool mInitialChainAcquired = false;
    SkImageInfo mCurrentImageInfos[kMaxSurfaces];
    std::shared_ptr<AutoBackendTexture::LocalRef> mUnprotectedTextures[kMaxSurfaces];
    std::shared_ptr<AutoBackendTexture::LocalRef> mProtectedTextures[kMaxSurfaces];
    ui::Size mUnprotectedDisplaySize;
    ui::Size mProtectedDisplaySize;
    bool mCurrentIsProtected = false;
    ui::Dataspace mCurrentOutputDataspace = ui::Dataspace::UNKNOWN;

    int64_t mLastActiveTime = 0;
    uint64_t mLastActiveFrameNumber = 0;
    std::optional<uint32_t> mCurrentLayerId = std::nullopt;
};

} // namespace skia
} // namespace renderengine
} // namespace android
