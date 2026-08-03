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

#ifndef ANDROID_VULKAN_LAYERS_IDENTIFIED_LAYERS_H
#define ANDROID_VULKAN_LAYERS_IDENTIFIED_LAYERS_H

#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>
#include "IdentifiedLayer.h"

namespace vulkan {
namespace layers {

class LayerEnvironment;
class DiscoveredLayerLibraries;
class DiscoveredLayerLibrary;
class DynamicLibrary;
class VulkanLayersTest;

// Encapsulation of all Vulkan layers that have been identified for definitely
// and possible use by the Vulkan application.  This identification is done once
// per process, when one of the first Vulkan functions is called, by its
// DoOneTimeSetup() method.  Whenever vkEnumerateInstanceLayerProperties() is
// called, the layers identified during DoOneTimeSetup() are returned.  Whenever
// vkCreateInstance() is called, EnabledLayers::Build() interacts with this
// class to build an ordered list of layers to load and chain.
class IdentifiedLayers {
   public:
    friend class VulkanLayersTest;
    static IdentifiedLayers& GetInstance();

    IdentifiedLayers(const IdentifiedLayers&) = delete;
    IdentifiedLayers& operator=(const IdentifiedLayers&) = delete;
    IdentifiedLayers(IdentifiedLayers&&) = delete;
    IdentifiedLayers& operator=(IdentifiedLayers&&) = delete;

    // This method is called once per Vulkan process, by EnsureInitialized().
    // It allocates a local LayerEnvironment variable passes that to the
    // "testable" version of DoOneTimeSetup(env).  Unit tests create a mocked
    // LayerEnvironment object to pass to the testable version; which mock
    // allows the test to exercise many code paths without the need of an actual
    // Android device.
    void DoOneTimeSetup();
    void DoOneTimeSetup(const LayerEnvironment& env);

    std::vector<const IdentifiedLayer*> GetLayersForEnumeration() const;
    std::vector<const IdentifiedLayer*> GetImplicitlyEnabledLayers() const;
    std::vector<const IdentifiedLayer*> GetSystemLayers() const;

    const IdentifiedLayer* FindLayer(const std::string& name) const;

   private:
    IdentifiedLayers() = default;
    ~IdentifiedLayers() = default;

    const IdentifiedLayer* FindLayerLocked(const std::string& name) const;

    void IdentifyLayers(const LayerEnvironment& env);
    void IdentifyLayersInLibrary(
        std::shared_ptr<const DiscoveredLayerLibrary> library,
        std::shared_ptr<DynamicLibrary> lib,
        std::vector<std::unique_ptr<IdentifiedLayer>>& target_list,
        const std::multimap<int, std::string>& layer_names = {});
    void FilterLayers(const LayerEnvironment& env);

    void FilterDuplicateLayers(
        std::vector<std::unique_ptr<IdentifiedLayer>>& layers);
    void ResolveVisibilityAndImplicitEnablement(const LayerEnvironment& env);

    bool initialized_ = false;
    mutable std::mutex mutex_;

    // Want the use DiscoveredLayerLibraries for lifetime of this process
    std::unique_ptr<DiscoveredLayerLibraries> libraries_;

    std::vector<std::unique_ptr<IdentifiedLayer>> explicit_layers_;
    std::vector<std::unique_ptr<IdentifiedLayer>> implicit_layers_;
    std::vector<std::unique_ptr<IdentifiedLayer>> system_layers_;
    std::vector<std::string> ordered_implicit_names_;
};

}  // namespace layers
}  // namespace vulkan

#endif  // ANDROID_VULKAN_LAYERS_IDENTIFIED_LAYERS_H
