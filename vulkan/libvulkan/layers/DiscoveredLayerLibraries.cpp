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

#include "DiscoveredLayerLibraries.h"
#include <android-base/strings.h>
#include <log/log.h>
#include "LayerEnvironment.h"

namespace vulkan {
namespace layers {

void DiscoveredLayerLibraries::DiscoverLibraries() {
    // Temporarily workaround an issue by clearing any pre-populated knowledge
    // of system layers, done by Zygote (b/512640763).
    //
    // TODO: longer term, modify the code to reuse the SL that Zygote
    // pre-populated, and inherit them into this process.
    system_libs_.clear();

    DiscoverImplicitLibraries();
    DiscoverExplicitLibraries();
    DiscoverSystemLibraries();
}

void DiscoveredLayerLibraries::DiscoverImplicitLibraries() {
    // Implicit layers are only discoverable if one of the following is true:
    // 1) Android is built debuggable (i.e. "userdebug" or "eng" build)
    // 2) The application APK is built debuggable
    // 3) The application APK's manifest indicates that it is "injectable"
    if (env_.IsDebuggable()) {
        // Scan the old kSystemDebugLayerLibraryDir directory:
        ALOGD("Scanning implicit debug directory: %s",
              kSystemDebugLayerLibraryDir);
        std::vector<std::string> files =
            env_.ListDirectory(kSystemDebugLayerLibraryDir);
        for (const auto& file : files) {
            AddLibraryIfValid(kSystemDebugLayerLibraryDir, file, implicit_libs_,
                              LayerType::Implicit);
        }

        // Scan the graphics mainline module's opt-in directory unless it's
        // empty; in which case, scan the opt-out directory:
        files.clear();
        files = env_.ListDirectory(kGraphicsMainlineModuleOptInDir);
        if (!files.empty()) {
            for (const auto& file : files) {
                AddLibraryIfValid(kGraphicsMainlineModuleOptInDir, file,
                                  implicit_libs_, LayerType::Implicit);
            }
        } else {
            files = env_.ListDirectory(kGraphicsMainlineModuleOptOutDir);
            for (const auto& file : files) {
                AddLibraryIfValid(kGraphicsMainlineModuleOptOutDir, file,
                                  implicit_libs_, LayerType::Implicit);
            }
        }

        // Scan the implicit layer paths from settings:
        DiscoverLibrariesInPathList(env_.GetImplicitLayerPaths(),
                                    implicit_libs_, LayerType::Implicit);
    }
}

void DiscoveredLayerLibraries::DiscoverExplicitLibraries() {
    DiscoverLibrariesInPathList(env_.GetExplicitLayerPaths(), explicit_libs_,
                                LayerType::Explicit);
}

void DiscoveredLayerLibraries::DiscoverLibrariesInPathList(
    const std::string& paths_str,
    std::vector<std::shared_ptr<DiscoveredLayerLibrary>>& list,
    LayerType type) {
    if (paths_str.empty()) {
        return;
    }

    std::vector<std::string> paths = android::base::Split(paths_str, ":");

    for (size_t i = 0; i < paths.size(); ++i) {
        const auto& path = paths[i];
        if (path.empty())
            continue;

        size_t zip_pos = path.find("!/");
        if (zip_pos == std::string::npos) {
            // Regular directory
            ALOGD("Scanning directory: %s (classified as %s)", path.c_str(),
                  type == LayerType::Explicit ? "Explicit" : "Implicit");
            std::vector<std::string> files = env_.ListDirectory(path);
            for (const auto& file : files) {
                AddLibraryIfValid(path, file, list, type);
            }
        } else {
            // Inside ZIP/APK
            std::string zip_path = path.substr(0, zip_pos);
            std::string dir_in_zip = path.substr(zip_pos + 2);
            ALOGD("Scanning ZIP directory: %s!/%s (classified as %s)",
                  zip_path.c_str(), dir_in_zip.c_str(),
                  type == LayerType::Explicit ? "Explicit" : "Implicit");
            std::vector<std::string> files =
                env_.ListZipDirectory(zip_path, dir_in_zip);
            for (const auto& file : files) {
                AddLibraryIfValid(path, file, list, type);
            }
        }
    }
}

void DiscoveredLayerLibraries::DiscoverSystemLibraries() {
    // Platform layers
    std::string platform_prop = env_.GetProperty("ro.vulkan.layers.platform");
    if (!platform_prop.empty()) {
        std::vector<std::string> files =
            android::base::Split(platform_prop, ":");
        for (const auto& file : files) {
            std::string full_path =
                std::string(kSystemPlatformLayerLibraryDir) + "/" + file;
            if (env_.FileExists(full_path)) {
                AddLibraryIfValid(kSystemPlatformLayerLibraryDir, file,
                                  system_libs_, LayerType::System);
            } else {
                ALOGW(
                    "System platform layer library listed in prop but not "
                    "found: %s",
                    full_path.c_str());
            }
        }
    }

    // OEM layers
    std::string oem_prop = env_.GetProperty("ro.vulkan.layers.oem");
    if (!oem_prop.empty()) {
        std::vector<std::string> files = android::base::Split(oem_prop, ":");
        for (const auto& file : files) {
            std::string full_path =
                std::string(kSystemOEMLayerLibraryDir) + "/" + file;
            if (env_.FileExists(full_path)) {
                AddLibraryIfValid(kSystemOEMLayerLibraryDir, file, system_libs_,
                                  LayerType::System);
            } else {
                ALOGW(
                    "System OEM layer library listed in prop but not found: %s",
                    full_path.c_str());
            }
        }
    }
}

void DiscoveredLayerLibraries::AddLibraryIfValid(
    const std::string& directory,
    const std::string& filename,
    std::vector<std::shared_ptr<DiscoveredLayerLibrary>>& list,
    LayerType type) {
    if (android::base::StartsWith(filename, "libVkLayer") &&
        android::base::EndsWith(filename, ".so")) {
        std::string full_path = directory + "/" + filename;

        for (const auto& lib : list) {
            if (lib->GetFilename() == filename && lib->GetPath() == directory) {
                return;  // Duplicate path/filename, skip
            }
        }

        ALOGD("Discovered layer library: %s (Type: %s)", full_path.c_str(),
              type == LayerType::Explicit   ? "Explicit"
              : type == LayerType::Implicit ? "Implicit"
                                            : "System");

        list.push_back(std::make_shared<DiscoveredLayerLibrary>(
            full_path, filename, type));
    }
}

}  // namespace layers
}  // namespace vulkan
