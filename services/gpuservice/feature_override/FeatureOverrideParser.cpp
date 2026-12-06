/*
 * Copyright 2025 The Android Open Source Project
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

#include <feature_override/FeatureOverrideParser.h>

#include <sys/stat.h>
#include <chrono>
#include <fstream>
#include <optional>
#include <sstream>
#include <string>
#include <unordered_set>
#include <vector>

#include <android-base/macros.h>
#include <com_android_graphicsenv_flags.h>
#include <graphicsenv/FeatureOverrides.h>
#include <log/log.h>
#include <vkjson.h>

#include "feature_config.pb.h"

namespace {

void resetFeatureOverrides(android::FeatureOverrides &featureOverrides) {
    featureOverrides.mGlobalFeatures.clear();
    featureOverrides.mPackageFeatures.clear();
}

bool
gpuVendorIdMatches(const VkJsonInstance &vkJsonInstance,
               const uint32_t &configVendorId) {
    if (vkJsonInstance.devices.empty()) {
        return false;
    }

    // Always match the TEST Vendor ID
    if (configVendorId == feature_override::GpuVendorID::VENDOR_ID_TEST) {
        return true;
    }

    // Always assume one GPU device.
    uint32_t vendorID = vkJsonInstance.devices.front().properties.vendorID;

    return vendorID == configVendorId;
}

bool conditionsMet(std::optional<VkJsonInstance>& vkJsonInstance,
                   const android::FeatureConfig& featureConfig) {
    bool gpuVendorIdMatch = false;

    if (featureConfig.mGpuVendorIDs.empty()) {
        gpuVendorIdMatch = true;
    } else {
        if (!vkJsonInstance) {
            vkJsonInstance = VkJsonGetInstance();
        }
        for (const auto &gpuVendorID: featureConfig.mGpuVendorIDs) {
            if (gpuVendorIdMatches(*vkJsonInstance, gpuVendorID)) {
                gpuVendorIdMatch = true;
                break;
            }
        }
    }

    return gpuVendorIdMatch;
}

void initFeatureConfig(android::FeatureConfig &featureConfig,
                       const feature_override::FeatureConfig &featureConfigProto) {
    featureConfig.mFeatureName = featureConfigProto.feature_name();
    featureConfig.mEnabled = featureConfigProto.enabled();
    for (const auto &gpuVendorIdProto: featureConfigProto.gpu_vendor_ids()) {
        featureConfig.mGpuVendorIDs.emplace_back(static_cast<uint32_t>(gpuVendorIdProto));
    }
}

feature_override::FeatureOverrideProtos readFeatureConfigProtos(const std::string &configFilePath) {
    feature_override::FeatureOverrideProtos overridesProtos;

    if (configFilePath.empty()) {
        return overridesProtos;
    }

    std::ifstream protobufBinaryFile(configFilePath.c_str());
    if (protobufBinaryFile.fail()) {
        ALOGI("Failed to open feature config file: `%s`.", configFilePath.c_str());
        return overridesProtos;
    }

    std::stringstream buffer;
    buffer << protobufBinaryFile.rdbuf();
    std::string serializedConfig = buffer.str();
    std::vector<uint8_t> serialized(
            reinterpret_cast<const uint8_t *>(serializedConfig.data()),
            reinterpret_cast<const uint8_t *>(serializedConfig.data()) +
            serializedConfig.size());

    if (!overridesProtos.ParseFromArray(serialized.data(),
                                        static_cast<int>(serialized.size()))) {
        ALOGE("Failed to parse GpuConfig protobuf data.");
    }

    return overridesProtos;
}

void parseConfigFile(const std::string& configFilePath,
                     std::optional<VkJsonInstance>& vkJsonInstance,
                     android::FeatureOverrides& outOverrides) {
    resetFeatureOverrides(outOverrides);

    const feature_override::FeatureOverrideProtos overridesProtos = readFeatureConfigProtos(
            configFilePath);

    if (overridesProtos.global_features().empty() &&
        overridesProtos.package_features().empty()) {
        // No overrides to parse.
        return;
    }

    // Global feature overrides.
    for (const auto &featureConfigProto: overridesProtos.global_features()) {
        android::FeatureConfig featureConfig;
        initFeatureConfig(featureConfig, featureConfigProto);

        if (conditionsMet(vkJsonInstance, featureConfig)) {
            outOverrides.mGlobalFeatures.emplace_back(featureConfig);
        }
    }

    // App-specific feature overrides.
    for (auto const &pkgConfigProto: overridesProtos.package_features()) {
        const std::string &packageName = pkgConfigProto.package_name();

        if (outOverrides.mPackageFeatures.count(packageName)) {
            ALOGE("Package already has feature overrides! Skipping.");
            continue;
        }

        std::vector<android::FeatureConfig> featureConfigs;
        for (const auto &featureConfigProto: pkgConfigProto.feature_configs()) {
            android::FeatureConfig featureConfig;
            initFeatureConfig(featureConfig, featureConfigProto);

            if (conditionsMet(vkJsonInstance, featureConfig)) {
                featureConfigs.emplace_back(featureConfig);
            }
        }

        outOverrides.mPackageFeatures[packageName] = featureConfigs;
    }
}

void combineFeatureConfigs(const std::vector<android::FeatureConfig>& sysConfigs,
                           const std::vector<android::FeatureConfig>& venConfigs,
                           std::vector<android::FeatureConfig>& outConfigs) {
    std::unordered_set<std::string> venFeatureNames;
    for (const auto& cfg : venConfigs) {
        venFeatureNames.insert(cfg.mFeatureName);
    }

    for (const auto& sysCfg : sysConfigs) {
        if (venFeatureNames.count(sysCfg.mFeatureName)) {
            ALOGW("Merge conflict for global feature override: `%s`. Vendor config overrides "
                  "system config.",
                  sysCfg.mFeatureName.c_str());
        } else {
            outConfigs.emplace_back(sysCfg);
        }
    }

    for (const auto& venCfg : venConfigs) {
        outConfigs.emplace_back(venCfg);
    }
}

} // namespace

namespace graphicsenv_flags = com::android::graphicsenv::flags;

namespace android {

FeatureOverrideParser::FeatureOverrideParser(const std::string& systemConfigFilePath,
                                             const std::string& vendorConfigFilePath) {
    // Parse the feature override values from the protobuf file in the ctor, before any gpuservice
    // threads are forked in main() for Binder. Otherwise, a lock would be required to prevent
    // multiple threads from updating mFeatureOverrides simultaneously.
    // Note that this prevents reading the file after the device boots if it's ever updated on the
    // device. That feature may require a lock in the future.
    parseFeatureOverrides(systemConfigFilePath, vendorConfigFilePath);
}

void FeatureOverrideParser::parseFeatureOverrides(const std::string& systemConfigFilePath,
                                                  const std::string& vendorConfigFilePath) {
    resetFeatureOverrides(mFeatureOverrides);

    if (systemConfigFilePath.empty() && vendorConfigFilePath.empty()) {
        return;
    }

    std::optional<VkJsonInstance> vkJsonInstance;

    FeatureOverrides systemOverrides;
    if (!systemConfigFilePath.empty()) {
        parseConfigFile(systemConfigFilePath, vkJsonInstance, systemOverrides);
    }

    FeatureOverrides vendorOverrides;
    if (graphicsenv_flags::vendor_angle_feature_overrides() && !vendorConfigFilePath.empty()) {
        parseConfigFile(vendorConfigFilePath, vkJsonInstance, vendorOverrides);
    }

    combineFeatureConfigs(systemOverrides.mGlobalFeatures, vendorOverrides.mGlobalFeatures,
                          mFeatureOverrides.mGlobalFeatures);

    mFeatureOverrides.mPackageFeatures = std::move(systemOverrides.mPackageFeatures);
    for (auto& entry : vendorOverrides.mPackageFeatures) {
        mFeatureOverrides.mPackageFeatures[entry.first] = std::move(entry.second);
    }
}

const FeatureOverrides &FeatureOverrideParser::getCachedFeatureOverrides() {
    return mFeatureOverrides;
}

} // namespace android
