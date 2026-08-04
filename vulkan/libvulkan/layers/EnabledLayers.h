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

#ifndef ANDROID_VULKAN_LAYERS_ENABLED_LAYERS_H
#define ANDROID_VULKAN_LAYERS_ENABLED_LAYERS_H

#include <vulkan/vulkan.h>
#include <memory>
#include <string_view>
#include <vector>
#include "IdentifiedLayer.h"
#include "LayerEnvironment.h"

namespace vulkan {
namespace layers {

class LayerEnvironment;
class IdentifiedLayers;

// Represents a layer that is active (loaded and about to be chained).  This
// class is short-lived, as the code in NextGenLayerChain::ActivateLayers()
// copies the relevant parts of this class into another class.
//
// TODO: When the trunk-stable flags is ready to be removed, try to coalesce
// this ActiveLayer class into the ActiveLayer-like class used by the
// NextGenLayerChain class.
class ActiveLayer {
   public:
    ActiveLayer(const IdentifiedLayer& layer,
                std::shared_ptr<DynamicLibrary> lib)
        : layer_(layer), library_(std::move(lib)) {}

    const IdentifiedLayer& GetLayer() const { return layer_; }
    const DynamicLibrary& GetLibrary() const { return *library_; }
    std::shared_ptr<DynamicLibrary> GetLibraryShared() const {
        return library_;
    }

   private:
    const IdentifiedLayer& layer_;
    std::shared_ptr<DynamicLibrary> library_;  // Keeps the library loaded
};

// Builds the ordered list of ActiveLayer's to load and chain
class EnabledLayers {
   public:
    EnabledLayers() = default;

    // Build the ordered list of enabled layers based on request and environment
    VkResult Build(const IdentifiedLayers& identified,
                   const char* const* requested_layers,
                   uint32_t requested_count,
                   const LayerEnvironment& env);

    // Get the ordered active layers
    const std::vector<std::unique_ptr<ActiveLayer>>& GetActiveLayers() const {
        return active_layers_;
    }

   private:
    bool AddActiveLayer(const IdentifiedLayer& layer,
                        const LayerEnvironment& env);

    std::vector<std::unique_ptr<ActiveLayer>> active_layers_;
};

}  // namespace layers
}  // namespace vulkan

#endif  // ANDROID_VULKAN_LAYERS_ENABLED_LAYERS_H
