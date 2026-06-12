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

// Copyright (c) 2017-2025 The Khronos Group Inc.
// Copyright (c) 2017-2019 Valve Corporation
// Copyright (c) 2017-2019 LunarG, Inc.
//
// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// Initial Author: Mark Young <marky@lunarg.com>
//

#pragma once

#include <android/asset_manager_jni.h>
#include <android/native_window.h>
#include <android/native_window_jni.h>
#include <android/window.h>
#include <json/value.h>
#include <openxr/openxr_platform.h>

/*!
 * Stores a copy of the data passed to the xrInitializeLoaderKHR function in a singleton.
 */
class LoaderInitData {
public:
    /*!
     * Singleton accessor.
     */
    static LoaderInitData& instance() {
        static LoaderInitData obj;
        return obj;
    }

    /*!
     * Type alias for the platform-specific structure type.
     */
    using PlatformStructType = XrLoaderInitInfoAndroidKHR;

    /*!
     * Native library path.
     */
    std::string _android_native_library_path;
    /*!
     * Android asset manager.
     */
    AAssetManager* _android_asset_manager;

    /*!
     * Get our copy of the data, casted to pass to the runtime's matching method.
     * Only some platforms have platform-specific loader init info.
     */
    // NOLINTNEXTLINE(readability-convert-member-functions-to-static)
    const XrLoaderInitInfoBaseHeaderKHR* getPlatformParam() {
        return reinterpret_cast<const XrLoaderInitInfoBaseHeaderKHR*>(&_platform_info);
    }

    /*!
     * Get the data via its real structure type.
     */
    const PlatformStructType& getPlatformData() const { return _platform_info; }

    /*!
     * Has this been correctly initialized?
     */
    bool initialized() const noexcept { return _initialized; }

    /*!
     * Initialize loader data - called by InitializeLoaderInitData() and thus ultimately by the
     * loader's xrInitializeLoaderKHR implementation.
     */
    XrResult initialize(const XrLoaderInitInfoBaseHeaderKHR* info);

private:
    //! Private constructor, forces use of singleton accessor.
    LoaderInitData() = default;

    /*!
     * Initialize non-platform-specific loader data.
     */
    // NOLINTNEXTLINE(readability-convert-member-functions-to-static)
    XrResult initializeProperties(const XrLoaderInitInfoBaseHeaderKHR* info);

    /*!
     * Initialize platform-specific loader data - called ultimately by the loader's
     * xrInitializeLoaderKHR implementation. Each platform that needs this extension will provide an
     * implementation of this.
     */
    XrResult initializePlatform(const XrLoaderInitInfoBaseHeaderKHR* info);

    /*!
     * Only some platforms have platform-specific loader init info.
     */
    PlatformStructType _platform_info;

    //! Flag for indicating whether _platform_info is valid.
    bool _initialized = false;
};

//! Initialize loader init data, where required.
XrResult InitializeLoaderInitData(const XrLoaderInitInfoBaseHeaderKHR* loaderInitInfo);

XrResult GetPlatformRuntimeVirtualManifest(Json::Value& out_manifest);
std::string GetAndroidNativeLibraryDir();
void* GetAndroidAssetManager();
