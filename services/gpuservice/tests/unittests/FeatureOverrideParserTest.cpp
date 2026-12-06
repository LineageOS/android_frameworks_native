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

#undef LOG_TAG
#define LOG_TAG "gpuservice_unittest"

#include <android-base/file.h>
#include <log/log.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <com_android_graphicsenv_flags.h>
#include <feature_override/FeatureOverrideParser.h>

using ::testing::AtLeast;
using ::testing::Return;

namespace graphicsenv_flags = com::android::graphicsenv::flags;

namespace android {
namespace {

std::string getTestBinarypbPath(const std::string &filename) {
    std::string path = android::base::GetExecutableDirectory();
    path.append("/");
    path.append(filename);

    return path;
}

class FeatureOverrideParserTest : public testing::Test {
public:
    const std::string kFilename = "gpuservice_unittest_feature_config_vk.binarypb";

    FeatureOverrideParserTest() {
        const ::testing::TestInfo *const test_info =
                ::testing::UnitTest::GetInstance()->current_test_info();
        ALOGD("**** Setting up for %s.%s\n", test_info->test_case_name(), test_info->name());
    }

    ~FeatureOverrideParserTest() override {
        const ::testing::TestInfo *const test_info =
                ::testing::UnitTest::GetInstance()->current_test_info();
        ALOGD("**** Tearing down after %s.%s\n", test_info->test_case_name(),
              test_info->name());
    }
};

testing::AssertionResult validateFeatureConfigTestTxtpbSizes(const FeatureOverrides &overrides) {
    size_t expectedGlobalFeaturesSize = 3;
    if (overrides.mGlobalFeatures.size() != expectedGlobalFeaturesSize) {
        return testing::AssertionFailure()
                << "overrides.mGlobalFeatures.size(): " << overrides.mGlobalFeatures.size()
                << ", expected: " << expectedGlobalFeaturesSize;
    }

    size_t expectedPackageFeaturesSize = 3;
    if (overrides.mPackageFeatures.size() != expectedPackageFeaturesSize) {
        return testing::AssertionFailure()
                << "overrides.mPackageFeatures.size(): " << overrides.mPackageFeatures.size()
                << ", expected: " << expectedPackageFeaturesSize;
    }

    return testing::AssertionSuccess();
}

testing::AssertionResult validateGlobalOverrides1(const FeatureOverrides &overrides) {
    const int kTestFeatureIndex = 0;
    const std::string expectedFeatureName = "globalOverrides1";
    const FeatureConfig &cfg = overrides.mGlobalFeatures[kTestFeatureIndex];

    if (cfg.mFeatureName != expectedFeatureName) {
        return testing::AssertionFailure()
                << "cfg.mFeatureName: " << cfg.mFeatureName
                << ", expected: " << expectedFeatureName;
    }

    bool expectedEnabled = false;
    if (cfg.mEnabled != expectedEnabled) {
        return testing::AssertionFailure()
                << "cfg.mEnabled: " << cfg.mEnabled
                << ", expected: " << expectedEnabled;
    }

    return testing::AssertionSuccess();
}

TEST_F(FeatureOverrideParserTest, globalOverrides1) {
    FeatureOverrideParser featureOverrideParser(getTestBinarypbPath(kFilename));
    const FeatureOverrides &overrides = featureOverrideParser.getCachedFeatureOverrides();

    EXPECT_TRUE(validateFeatureConfigTestTxtpbSizes(overrides));
    EXPECT_TRUE(validateGlobalOverrides1(overrides));
}

testing::AssertionResult validateGlobalOverrides2(const FeatureOverrides &overrides) {
    const int kTestFeatureIndex = 1;
    const std::string expectedFeatureName = "globalOverrides2";
    const FeatureConfig &cfg = overrides.mGlobalFeatures[kTestFeatureIndex];

    if (cfg.mFeatureName != expectedFeatureName) {
        return testing::AssertionFailure()
                << "cfg.mFeatureName: " << cfg.mFeatureName
                << ", expected: " << expectedFeatureName;
    }

    bool expectedEnabled = true;
    if (cfg.mEnabled != expectedEnabled) {
        return testing::AssertionFailure()
                << "cfg.mEnabled: " << cfg.mEnabled
                << ", expected: " << expectedEnabled;
    }

    std::vector<uint32_t> expectedGpuVendorIDs = {
        0,      // GpuVendorID::VENDOR_ID_TEST
        0x13B5, // GpuVendorID::VENDOR_ID_ARM
    };
    if (cfg.mGpuVendorIDs.size() != expectedGpuVendorIDs.size()) {
        return testing::AssertionFailure()
                << "cfg.mGpuVendorIDs.size(): " << cfg.mGpuVendorIDs.size()
                << ", expected: " << expectedGpuVendorIDs.size();
    }
    for (int i = 0; i < expectedGpuVendorIDs.size(); i++) {
        if (cfg.mGpuVendorIDs[i] != expectedGpuVendorIDs[i]) {
            std::stringstream msg;
            msg << "cfg.mGpuVendorIDs[" << i << "]: 0x" << std::hex << cfg.mGpuVendorIDs[i]
                << ", expected: 0x" << std::hex << expectedGpuVendorIDs[i];
            return testing::AssertionFailure() << msg.str();
        }
    }

    return testing::AssertionSuccess();
}

TEST_F(FeatureOverrideParserTest, globalOverrides2) {
    FeatureOverrideParser featureOverrideParser(getTestBinarypbPath(kFilename));
    const FeatureOverrides &overrides = featureOverrideParser.getCachedFeatureOverrides();

    EXPECT_TRUE(validateGlobalOverrides2(overrides));
}

testing::AssertionResult validateGlobalOverrides3(const FeatureOverrides &overrides) {
    const int kTestFeatureIndex = 2;
    const std::string expectedFeatureName = "globalOverrides3";
    const FeatureConfig &cfg = overrides.mGlobalFeatures[kTestFeatureIndex];

    if (cfg.mFeatureName != expectedFeatureName) {
        return testing::AssertionFailure()
                << "cfg.mFeatureName: " << cfg.mFeatureName
                << ", expected: " << expectedFeatureName;
    }

    bool expectedEnabled = true;
    if (cfg.mEnabled != expectedEnabled) {
        return testing::AssertionFailure()
                << "cfg.mEnabled: " << cfg.mEnabled
                << ", expected: " << expectedEnabled;
    }

    std::vector<uint32_t> expectedGpuVendorIDs = {
            0,      // GpuVendorID::VENDOR_ID_TEST
            0x8086, // GpuVendorID::VENDOR_ID_INTEL
    };
    if (cfg.mGpuVendorIDs.size() != expectedGpuVendorIDs.size()) {
        return testing::AssertionFailure()
                << "cfg.mGpuVendorIDs.size(): " << cfg.mGpuVendorIDs.size()
                << ", expected: " << expectedGpuVendorIDs.size();
    }
    for (int i = 0; i < expectedGpuVendorIDs.size(); i++) {
        if (cfg.mGpuVendorIDs[i] != expectedGpuVendorIDs[i]) {
            std::stringstream msg;
            msg << "cfg.mGpuVendorIDs[" << i << "]: 0x" << std::hex << cfg.mGpuVendorIDs[i]
                << ", expected: 0x" << std::hex << expectedGpuVendorIDs[i];
            return testing::AssertionFailure() << msg.str();
        }
    }

    return testing::AssertionSuccess();
}

TEST_F(FeatureOverrideParserTest, globalOverrides3) {
    FeatureOverrideParser featureOverrideParser(getTestBinarypbPath(kFilename));
    const FeatureOverrides &overrides = featureOverrideParser.getCachedFeatureOverrides();

    EXPECT_TRUE(validateGlobalOverrides3(overrides));
}

testing::AssertionResult validatePackageOverrides1(const FeatureOverrides &overrides) {
    const std::string expectedTestPackageName = "com.gpuservice_unittest.packageOverrides1";

    if (!overrides.mPackageFeatures.count(expectedTestPackageName)) {
        return testing::AssertionFailure()
                << "overrides.mPackageFeatures missing expected package: "
                << expectedTestPackageName;
    }

    const std::vector<FeatureConfig>& features =
            overrides.mPackageFeatures.at(expectedTestPackageName);

    size_t expectedFeaturesSize = 1;
    if (features.size() != expectedFeaturesSize) {
        return testing::AssertionFailure()
                << "features.size(): " << features.size()
                << ", expectedFeaturesSize: " << expectedFeaturesSize;
    }

    const std::string expectedFeatureName = "packageOverrides1";
    const FeatureConfig &cfg = features[0];

    if (cfg.mFeatureName != expectedFeatureName) {
        return testing::AssertionFailure()
                << "cfg.mFeatureName: " << cfg.mFeatureName
                << ", expected: " << expectedFeatureName;
    }

    bool expectedEnabled = true;
    if (cfg.mEnabled != expectedEnabled) {
        return testing::AssertionFailure()
                << "cfg.mEnabled: " << cfg.mEnabled
                << ", expected: " << expectedEnabled;
    }

    return testing::AssertionSuccess();
}

TEST_F(FeatureOverrideParserTest, packageOverrides1) {
    FeatureOverrideParser featureOverrideParser(getTestBinarypbPath(kFilename));
    const FeatureOverrides &overrides = featureOverrideParser.getCachedFeatureOverrides();

    EXPECT_TRUE(validateFeatureConfigTestTxtpbSizes(overrides));
    EXPECT_TRUE(validatePackageOverrides1(overrides));
}

testing::AssertionResult validatePackageOverrides2(const FeatureOverrides &overrides) {
    const std::string expectedPackageName = "com.gpuservice_unittest.packageOverrides2";

    if (!overrides.mPackageFeatures.count(expectedPackageName)) {
        return testing::AssertionFailure()
                << "overrides.mPackageFeatures missing expected package: " << expectedPackageName;
    }

    const std::vector<FeatureConfig>& features = overrides.mPackageFeatures.at(expectedPackageName);

    size_t expectedFeaturesSize = 1;
    if (features.size() != expectedFeaturesSize) {
        return testing::AssertionFailure()
                << "features.size(): " << features.size()
                << ", expectedFeaturesSize: " << expectedFeaturesSize;
    }

    const std::string expectedFeatureName = "packageOverrides2";
    const FeatureConfig &cfg = features[0];

    if (cfg.mFeatureName != expectedFeatureName) {
        return testing::AssertionFailure()
                << "cfg.mFeatureName: " << cfg.mFeatureName
                << ", expected: " << expectedFeatureName;
    }

    bool expectedEnabled = false;
    if (cfg.mEnabled != expectedEnabled) {
        return testing::AssertionFailure()
                << "cfg.mEnabled: " << cfg.mEnabled
                << ", expected: " << expectedEnabled;
    }

    std::vector<uint32_t> expectedGpuVendorIDs = {
            0,      // GpuVendorID::VENDOR_ID_TEST
            0x8086, // GpuVendorID::VENDOR_ID_INTEL
    };
    if (cfg.mGpuVendorIDs.size() != expectedGpuVendorIDs.size()) {
        return testing::AssertionFailure()
                << "cfg.mGpuVendorIDs.size(): " << cfg.mGpuVendorIDs.size()
                << ", expected: " << expectedGpuVendorIDs.size();
    }
    for (int i = 0; i < expectedGpuVendorIDs.size(); i++) {
        if (cfg.mGpuVendorIDs[i] != expectedGpuVendorIDs[i]) {
            std::stringstream msg;
            msg << "cfg.mGpuVendorIDs[" << i << "]: 0x" << std::hex << cfg.mGpuVendorIDs[i]
                << ", expected: 0x" << std::hex << expectedGpuVendorIDs[i];
            return testing::AssertionFailure() << msg.str();
        }
    }

    return testing::AssertionSuccess();
}

TEST_F(FeatureOverrideParserTest, packageOverrides2) {
    FeatureOverrideParser featureOverrideParser(getTestBinarypbPath(kFilename));
        const FeatureOverrides &overrides = featureOverrideParser.getCachedFeatureOverrides();

    EXPECT_TRUE(validatePackageOverrides2(overrides));
}

testing::AssertionResult validatePackageOverrides3(const FeatureOverrides &overrides) {
    const std::string expectedPackageName = "com.gpuservice_unittest.packageOverrides3";

    if (!overrides.mPackageFeatures.count(expectedPackageName)) {
        return testing::AssertionFailure()
                << "overrides.mPackageFeatures missing expected package: " << expectedPackageName;
    }

    const std::vector<FeatureConfig>& features = overrides.mPackageFeatures.at(expectedPackageName);

    size_t expectedFeaturesSize = 2;
    if (features.size() != expectedFeaturesSize) {
        return testing::AssertionFailure()
                << "features.size(): " << features.size()
                << ", expectedFeaturesSize: " << expectedFeaturesSize;
    }

    std::string expectedFeatureName = "packageOverrides3_1";
    const FeatureConfig &cfg_1 = features[0];

    if (cfg_1.mFeatureName != expectedFeatureName) {
        return testing::AssertionFailure()
                << "cfg.mFeatureName: " << cfg_1.mFeatureName
                << ", expected: " << expectedFeatureName;
    }

    bool expectedEnabled = false;
    if (cfg_1.mEnabled != expectedEnabled) {
        return testing::AssertionFailure()
                << "cfg.mEnabled: " << cfg_1.mEnabled
                << ", expected: " << expectedEnabled;
    }

    std::vector<uint32_t> expectedGpuVendorIDs = {
            0,      // GpuVendorID::VENDOR_ID_TEST
            0x13B5, // GpuVendorID::VENDOR_ID_ARM
    };
    if (cfg_1.mGpuVendorIDs.size() != expectedGpuVendorIDs.size()) {
        return testing::AssertionFailure()
                << "cfg.mGpuVendorIDs.size(): " << cfg_1.mGpuVendorIDs.size()
                << ", expected: " << expectedGpuVendorIDs.size();
    }
    for (int i = 0; i < expectedGpuVendorIDs.size(); i++) {
        if (cfg_1.mGpuVendorIDs[i] != expectedGpuVendorIDs[i]) {
            std::stringstream msg;
            msg << "cfg.mGpuVendorIDs[" << i << "]: 0x" << std::hex << cfg_1.mGpuVendorIDs[i]
                << ", expected: 0x" << std::hex << expectedGpuVendorIDs[i];
            return testing::AssertionFailure() << msg.str();
        }
    }

    expectedFeatureName = "packageOverrides3_2";
    const FeatureConfig &cfg_2 = features[1];

    if (cfg_2.mFeatureName != expectedFeatureName) {
        return testing::AssertionFailure()
                << "cfg.mFeatureName: " << cfg_2.mFeatureName
                << ", expected: " << expectedFeatureName;
    }

    expectedEnabled = true;
    if (cfg_2.mEnabled != expectedEnabled) {
        return testing::AssertionFailure()
                << "cfg.mEnabled: " << cfg_2.mEnabled
                << ", expected: " << expectedEnabled;
    }

    expectedGpuVendorIDs = {
            0,      // GpuVendorID::VENDOR_ID_TEST
            0x8086, // GpuVendorID::VENDOR_ID_INTEL
    };
    if (cfg_2.mGpuVendorIDs.size() != expectedGpuVendorIDs.size()) {
        return testing::AssertionFailure()
                << "cfg.mGpuVendorIDs.size(): " << cfg_2.mGpuVendorIDs.size()
                << ", expected: " << expectedGpuVendorIDs.size();
    }
    for (int i = 0; i < expectedGpuVendorIDs.size(); i++) {
        if (cfg_2.mGpuVendorIDs[i] != expectedGpuVendorIDs[i]) {
            std::stringstream msg;
            msg << "cfg.mGpuVendorIDs[" << i << "]: 0x" << std::hex << cfg_2.mGpuVendorIDs[i]
                << ", expected: 0x" << std::hex << expectedGpuVendorIDs[i];
            return testing::AssertionFailure() << msg.str();
        }
    }

    return testing::AssertionSuccess();
}

TEST_F(FeatureOverrideParserTest, packageOverrides3) {
    FeatureOverrideParser featureOverrideParser(getTestBinarypbPath(kFilename));
    const FeatureOverrides& overrides = featureOverrideParser.getCachedFeatureOverrides();

    EXPECT_TRUE(validatePackageOverrides3(overrides));
}

testing::AssertionResult validateVendorOverrides(const FeatureOverrides& overrides) {
    size_t expectedGlobalFeaturesSize = 4;
    if (overrides.mGlobalFeatures.size() != expectedGlobalFeaturesSize) {
        return testing::AssertionFailure()
                << "overrides.mGlobalFeatures.size(): " << overrides.mGlobalFeatures.size()
                << ", expected: " << expectedGlobalFeaturesSize;
    }

    bool foundGlobalOverrides1 = false;
    bool foundGlobalOverridesVendorOnly = false;
    for (const auto& cfg : overrides.mGlobalFeatures) {
        if (cfg.mFeatureName == "globalOverrides1") {
            foundGlobalOverrides1 = true;
            if (!cfg.mEnabled) {
                return testing::AssertionFailure()
                        << "globalOverrides1 should be overridden to True by vendor config";
            }
        } else if (cfg.mFeatureName == "globalOverridesVendorOnly") {
            foundGlobalOverridesVendorOnly = true;
            if (!cfg.mEnabled) {
                return testing::AssertionFailure() << "globalOverridesVendorOnly should be enabled";
            }
        } else if (cfg.mFeatureName == "globalOverrides2" ||
                   cfg.mFeatureName == "globalOverrides3") {
            // Retained system global feature overrides
        } else {
            return testing::AssertionFailure() << "unrecognized global override features";
        }
    }
    if (!foundGlobalOverrides1 || !foundGlobalOverridesVendorOnly) {
        return testing::AssertionFailure()
                << "Missing expected global features after combining system and vendor configs";
    }

    size_t expectedPackageFeaturesSize = 4;
    if (overrides.mPackageFeatures.size() != expectedPackageFeaturesSize) {
        return testing::AssertionFailure()
                << "overrides.mPackageFeatures.size(): " << overrides.mPackageFeatures.size()
                << ", expected: " << expectedPackageFeaturesSize;
    }

    const std::string pkg1 = "com.gpuservice_unittest.packageOverrides1";
    if (!overrides.mPackageFeatures.count(pkg1)) {
        return testing::AssertionFailure() << "Missing package " << pkg1;
    }
    const auto& pkg1Features = overrides.mPackageFeatures.at(pkg1);
    if (pkg1Features.size() != 2) {
        return testing::AssertionFailure()
                << "pkg1Features.size(): " << pkg1Features.size() << ", expected: 2";
    }
    for (const auto& cfg : pkg1Features) {
        if (cfg.mFeatureName == "packageOverrides1") {
            if (cfg.mEnabled) {
                return testing::AssertionFailure()
                        << "packageOverrides1 should be overridden to False by vendor config";
            }
        } else if (cfg.mFeatureName == "packageOverridesVendorOnly") {
            if (!cfg.mEnabled) {
                return testing::AssertionFailure()
                        << "packageOverridesVendorOnly should be enabled";
            }
        } else {
            return testing::AssertionFailure() << "unrecognized pkg1 override features";
        }
    }

    const std::string pkgVendor = "com.gpuservice_unittest.packageOverridesVendorOnly";
    if (!overrides.mPackageFeatures.count(pkgVendor)) {
        return testing::AssertionFailure() << "Missing package " << pkgVendor;
    }
    const auto& pkgVendorFeatures = overrides.mPackageFeatures.at(pkgVendor);
    if (pkgVendorFeatures.size() != 1 || pkgVendorFeatures[0].mFeatureName != "pkgVendorFeature") {
        return testing::AssertionFailure() << "Incorrect features for vendor only package";
    }

    return testing::AssertionSuccess();
}

TEST_F(FeatureOverrideParserTest, vendorOverridesSystemAndCombines) {
    const std::string kVendorFilename = "gpuservice_unittest_feature_config_vendor_vk.binarypb";

    // When feature is disabled, it should only contain system feature config flags.
    if (!graphicsenv_flags::vendor_angle_feature_overrides()) {
        FeatureOverrideParser parserDisabled(getTestBinarypbPath(kFilename),
                                             getTestBinarypbPath(kVendorFilename));
        const FeatureOverrides& overridesDisabled = parserDisabled.getCachedFeatureOverrides();

        EXPECT_TRUE(validateFeatureConfigTestTxtpbSizes(overridesDisabled));
        EXPECT_TRUE(validateGlobalOverrides1(overridesDisabled));
        EXPECT_TRUE(validateGlobalOverrides2(overridesDisabled));
        EXPECT_TRUE(validateGlobalOverrides3(overridesDisabled));
        EXPECT_TRUE(validatePackageOverrides1(overridesDisabled));
        EXPECT_TRUE(validatePackageOverrides2(overridesDisabled));
        EXPECT_TRUE(validatePackageOverrides3(overridesDisabled));
    }

    // When feature is enabled, it should contain both system and vendor config flags.
    if (graphicsenv_flags::vendor_angle_feature_overrides()) {
        FeatureOverrideParser parserEnabled(getTestBinarypbPath(kFilename),
                                            getTestBinarypbPath(kVendorFilename));
        const FeatureOverrides& overridesEnabled = parserEnabled.getCachedFeatureOverrides();

        EXPECT_TRUE(validateVendorOverrides(overridesEnabled));
    }
}

} // namespace
} // namespace android
