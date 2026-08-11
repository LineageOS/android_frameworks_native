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

#include "LayerEnvironment.h"
#include <android-base/properties.h>
#include <android/dlext.h>
#include <dirent.h>
#include <dlfcn.h>
#include <graphicsenv/GraphicsEnv.h>

extern "C" android_namespace_t* android_get_exported_namespace(const char*);
#include <log/log.h>
#include <nativebridge/native_bridge.h>
#include <nativeloader/native_loader.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <ziparchive/zip_archive.h>
#include <fstream>

namespace vulkan {
namespace layers {

namespace {

class AndroidDynamicLibrary : public DynamicLibrary {
   public:
    AndroidDynamicLibrary(void* handle,
                          bool opened_with_namespace,
                          bool native_bridge)
        : handle_(handle),
          opened_with_namespace_(opened_with_namespace),
          native_bridge_(native_bridge) {}

    ~AndroidDynamicLibrary() override {
        if (handle_) {
            if (opened_with_namespace_) {
                char* error_msg = nullptr;
                if (!android::CloseNativeLibrary(handle_, native_bridge_,
                                                 &error_msg)) {
                    ALOGE("failed to close native library: %s", error_msg);
                    android::NativeLoaderFreeErrorMessage(error_msg);
                }
            } else {
                dlclose(handle_);
            }
        }
    }

    void* GetSymbol(const std::string& name) const override {
        if (native_bridge_) {
            return android::NativeBridgeGetTrampoline(handle_, name.c_str(),
                                                      nullptr, 0);
        }
        return dlsym(handle_, name.c_str());
    }

   private:
    void* handle_;
    bool opened_with_namespace_;
    bool native_bridge_;
};

}  // namespace

bool LayerEnvironment::IsDebuggable() const {
    return android::GraphicsEnv::getInstance().isDebuggable();
}

bool LayerEnvironment::IsOSDebuggable() const {
#ifdef ANDROID_DEBUGGABLE
    return true;
#else
    return false;
#endif
}

bool LayerEnvironment::IsAppDebuggable() const {
    return prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) > 0;
}

bool LayerEnvironment::IsAppInjectable() const {
    // In Phase 1 we don't need to distinguish this from IsAppDebuggable.  We
    // may not need this in Phase 2, as this knowledge comes from the Java
    // GraphicsEnvironment class.
    return false;
}

std::string LayerEnvironment::GetProcessName() const {
    return getprogname();
}

bool LayerEnvironment::IsZygoteProcess() const {
    std::string name = GetProcessName();
    return name == "zygote" || name == "zygote64";
}

std::string LayerEnvironment::GetPackageName() const {
    return android::GraphicsEnv::getInstance().getPackageName();
}

android::NativeLoaderNamespace* LayerEnvironment::GetAppNamespace() const {
    return android::GraphicsEnv::getInstance().getAppNamespace();
}

std::string LayerEnvironment::GetProperty(const std::string& key) const {
    return android::base::GetProperty(key, "");
}

std::string LayerEnvironment::GetDebugLayers() const {
    return android::GraphicsEnv::getInstance().getDebugLayers();
}

std::string LayerEnvironment::GetLayerPaths() const {
    return android::GraphicsEnv::getInstance().getLayerPaths();
}

std::string LayerEnvironment::GetExplicitLayerPaths() const {
    return android::GraphicsEnv::getInstance().getExplicitLayerPaths();
}

std::string LayerEnvironment::GetImplicitLayerPaths() const {
    return android::GraphicsEnv::getInstance().getImplicitLayerPaths();
}

bool LayerEnvironment::FileExists(const std::string& path) const {
    struct stat s;
    return stat(path.c_str(), &s) == 0;
}

std::vector<std::string> LayerEnvironment::ListDirectory(
    const std::string& path) const {
    std::vector<std::string> files;
    DIR* dir = opendir(path.c_str());
    if (dir) {
        struct dirent* entry;
        while ((entry = readdir(dir)) != nullptr) {
            if (strcmp(entry->d_name, ".") != 0 &&
                strcmp(entry->d_name, "..") != 0) {
                files.push_back(entry->d_name);
            }
        }
        closedir(dir);
    }
    return files;
}

std::vector<std::string> LayerEnvironment::ReadFileLines(
    const std::string& path) const {
    std::vector<std::string> lines;
    std::ifstream file(path);
    if (file.is_open()) {
        std::string line;
        while (std::getline(file, line)) {
            lines.push_back(line);
        }
    }
    return lines;
}

std::vector<std::string> LayerEnvironment::ListZipDirectory(
    const std::string& zipPath,
    const std::string& dirInZip) const {
    std::vector<std::string> files;
    static const size_t kPageSize = getpagesize();
    int32_t err;
    ZipArchiveHandle zip = nullptr;
    if ((err = OpenArchive(zipPath.c_str(), &zip)) != 0) {
        ALOGE("failed to open apk '%s': %d", zipPath.c_str(), err);
        return files;
    }
    std::string prefix(dirInZip + "/");
    void* iter_cookie = nullptr;
    if ((err = StartIteration(zip, &iter_cookie, prefix, "")) != 0) {
        ALOGE("failed to iterate entries in apk '%s': %d", zipPath.c_str(),
              err);
        CloseArchive(zip);
        return files;
    }
    ZipEntry entry;
    std::string name;
    while (Next(iter_cookie, &entry, &name) == 0) {
        std::string filename(name.substr(prefix.length()));
        if (filename.find('/') != std::string::npos)
            continue;
        if (entry.method != kCompressStored || entry.offset % kPageSize != 0)
            continue;
        files.push_back(filename);
    }
    EndIteration(iter_cookie);
    CloseArchive(zip);
    return files;
}

std::unique_ptr<DynamicLibrary> LayerEnvironment::LoadLibrary(
    const std::string& path) const {
    void* handle = dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        ALOGE("failed to load layer library '%s': %s", path.c_str(), dlerror());
        return nullptr;
    }
    return std::make_unique<AndroidDynamicLibrary>(handle, false, false);
}

std::unique_ptr<DynamicLibrary> LayerEnvironment::LoadLibraryInNamespace(
    const std::string& path,
    android::NativeLoaderNamespace* ns) const {
    char* error_msg = nullptr;
    bool native_bridge = false;
    void* handle = android::OpenNativeLibraryInNamespace(
        ns, path.c_str(), &native_bridge, &error_msg);
    if (!handle) {
        ALOGE("failed to load layer library '%s': %s", path.c_str(), error_msg);
        android::NativeLoaderFreeErrorMessage(error_msg);
        return nullptr;
    }
    return std::make_unique<AndroidDynamicLibrary>(handle, true, native_bridge);
}

std::unique_ptr<DynamicLibrary>
LayerEnvironment::LoadLibraryInExportedNamespace(
    const std::string& path,
    const std::string& ns_name) const {
    android_namespace_t* ns = android_get_exported_namespace(ns_name.c_str());
    if (!ns) {
        ALOGE("failed to load library '%s': could not find namespace '%s'",
              path.c_str(), ns_name.c_str());
        return nullptr;
    }
    const android_dlextinfo dlextinfo = {
        .flags = ANDROID_DLEXT_USE_NAMESPACE,
        .library_namespace = ns,
    };
    void* handle =
        android_dlopen_ext(path.c_str(), RTLD_NOW | RTLD_LOCAL, &dlextinfo);
    if (!handle) {
        ALOGE("failed to load library '%s' in namespace '%s': %s", path.c_str(),
              ns_name.c_str(), dlerror());
        return nullptr;
    }
    return std::make_unique<AndroidDynamicLibrary>(handle, false, false);
}

}  // namespace layers
}  // namespace vulkan
