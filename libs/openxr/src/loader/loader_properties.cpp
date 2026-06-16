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
//
// SPDX-License-Identifier: Apache-2.0 OR MIT
//

#include "loader_properties.hpp"

#include <mutex>
#include <string>
#include <unordered_map>

namespace {

std::mutex& GetOverridePropertiesMutex() {
    static std::mutex override_properties_mutex;
    return override_properties_mutex;
}

std::unordered_map<std::string, std::string>& GetOverrideProperties() {
    static std::unordered_map<std::string, std::string> override_properties;
    return override_properties;
}

const std::string* TryGetPropertyOverride(const std::string& name) {
    const auto& overrideProperties = GetOverrideProperties();
    const auto& overrideProperty = overrideProperties.find(name);
    if (overrideProperty != overrideProperties.end()) {
        return &overrideProperty->second;
    }
    return nullptr;
}

} // namespace

// Loader property overrides take precedence over system environment variables because environment
// variables are not always safe to use (and thus would be ignored). For example, override
// properties may be the only way to redirect XR_RUNTIME_JSON from an elevated process on Windows.

namespace LoaderProperty {

bool IsSet(const std::string& name) {
    std::lock_guard<std::mutex> lock(GetOverridePropertiesMutex());
    const std::string* propertyOverride = TryGetPropertyOverride(name);
    return propertyOverride != nullptr;
}

void SetOverride(std::string name, std::string value) {
    std::lock_guard<std::mutex> lock(GetOverridePropertiesMutex());
    auto& overrideProperties = GetOverrideProperties();
    overrideProperties.insert(std::make_pair(std::move(name), std::move(value)));
}

void ClearOverrides() {
    std::lock_guard<std::mutex> lock(GetOverridePropertiesMutex());
    auto& overrideProperties = GetOverrideProperties();
    overrideProperties.clear();
}

} // namespace LoaderProperty
