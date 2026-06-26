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

#include <gtest/gtest.h>

#include <Display/DebugDisplayModeConstraints.h>
#include "DisplayHardware/DisplayMode.h"

namespace android::display {

namespace {

DisplayModePtr createMode(int32_t width, int32_t height, float refreshRate,
                          int32_t modeIdValue = 0) {
    auto modeId = DisplayModeId(modeIdValue);
    return DisplayMode::Builder(PhysicalDisplayId::fromPort(0), hal::HWConfigId(modeIdValue))
            .setId(modeId)
            .setResolution({width, height})
            .setVsyncPeriod(static_cast<nsecs_t>(1e9f / refreshRate))
            .setGroup(0)
            .build();
}

const PhysicalDisplayId kMainDisplayId = PhysicalDisplayId::fromPort(0);
const PhysicalDisplayId kExternalDisplayId1 = PhysicalDisplayId::fromPort(1);
const PhysicalDisplayId kExternalDisplayId2 = PhysicalDisplayId::fromPort(2);

} // namespace

class DebugModeRejectionParserTest : public testing::Test {};

TEST_F(DebugModeRejectionParserTest, ParsesEmptyString) {
    auto constraints = DebugModeRejectionParser::parse("");
    EXPECT_TRUE(constraints.empty());
}

TEST_F(DebugModeRejectionParserTest, ParsesSingleRuleWithDefaults) {
    // defaults: displays=all
    auto constraints = DebugModeRejectionParser::parse("max_pixel_count=1920000");
    ASSERT_EQ(constraints.size(), 1u);
    EXPECT_EQ(constraints[0].selector.type, DebugDisplaySelector::Type::All);
    EXPECT_EQ(constraints[0].maxPixelCount, 1920000u);
}

TEST_F(DebugModeRejectionParserTest, ParsesExternalSelector) {
    auto constraints = DebugModeRejectionParser::parse("displays=external,max_pixel_count=8M");
    ASSERT_EQ(constraints.size(), 1u);
    EXPECT_EQ(constraints[0].selector.type, DebugDisplaySelector::Type::External);
    EXPECT_EQ(constraints[0].maxPixelCount, 8000000u);
}

TEST_F(DebugModeRejectionParserTest, ParsesSpecificIdSelector) {
    auto constraints = DebugModeRejectionParser::parse("displays=id123,max_pixel_count=2M");
    ASSERT_EQ(constraints.size(), 1u);
    EXPECT_EQ(constraints[0].selector.type, DebugDisplaySelector::Type::Id);
    ASSERT_EQ(constraints[0].selector.ids.size(), 1u);
    EXPECT_EQ(constraints[0].selector.ids[0], 123u);
    EXPECT_EQ(constraints[0].maxPixelCount, 2000000u);
}

TEST_F(DebugModeRejectionParserTest, ParsesMultipleIdsSelector) {
    auto constraints = DebugModeRejectionParser::parse("displays=id1+id2+id3,max_pixel_count=2M");
    ASSERT_EQ(constraints.size(), 1u);
    EXPECT_EQ(constraints[0].selector.type, DebugDisplaySelector::Type::Id);
    std::vector<uint64_t> expectedIds = {1u, 2u, 3u};
    EXPECT_EQ(constraints[0].selector.ids, expectedIds);
}

TEST_F(DebugModeRejectionParserTest, ParsesMultipleRules) {
    auto constraints = DebugModeRejectionParser::parse(
            "displays=external,max_pixel_count=2M;max_pixel_count=8M");
    ASSERT_EQ(constraints.size(), 2u);

    EXPECT_EQ(constraints[0].selector.type, DebugDisplaySelector::Type::External);
    EXPECT_EQ(constraints[0].maxPixelCount, 2000000u);

    EXPECT_EQ(constraints[1].selector.type, DebugDisplaySelector::Type::All);
    EXPECT_EQ(constraints[1].maxPixelCount, 8000000u);
}

TEST_F(DebugModeRejectionParserTest, ParsesSuffixes) {
    auto k = DebugModeRejectionParser::parse("max_pixel_count=10K");
    ASSERT_EQ(k.size(), 1u);
    EXPECT_EQ(k[0].maxPixelCount, 10000u);

    auto m = DebugModeRejectionParser::parse("max_pixel_count=1M");
    ASSERT_EQ(m.size(), 1u);
    EXPECT_EQ(m[0].maxPixelCount, 1000000u);

    auto b = DebugModeRejectionParser::parse("max_pixel_count=2B");
    ASSERT_EQ(b.size(), 1u);
    EXPECT_EQ(b[0].maxPixelCount, 2000000000u);
}

TEST_F(DebugModeRejectionParserTest, HandlesInvalidInputGracefully) {
    // Should skip invalid keys but parse valid ones if possible
    auto constraints = DebugModeRejectionParser::parse("invalid_key=value;max_pixel_count=100");

    ASSERT_GE(constraints.size(), 1u);
    EXPECT_EQ(constraints[0].maxPixelCount, 100u);
}

class DebugModeConstraintVerifierTest : public testing::Test {
protected:
    // Helper to create a specific constraint without parsing
    DebugDisplayModeConstraint createConstraint(DebugDisplaySelector::Type type, uint64_t maxPixels,
                                                std::vector<uint64_t> ids = {}) {
        DebugDisplayModeConstraint constraint;
        constraint.selector.type = type;
        constraint.selector.ids = ids;
        constraint.maxPixelCount = maxPixels;
        return constraint;
    }

    std::function<bool(PhysicalDisplayId)> isExternal = [](PhysicalDisplayId id) {
        return id != kMainDisplayId;
    };
};

TEST_F(DebugModeConstraintVerifierTest, RejectsWhenPixelsExceedLimit_AllDisplays) {
    // Limit: 2M pixels (approx 1080p)
    std::vector<DebugDisplayModeConstraint> constraints = {
            createConstraint(DebugDisplaySelector::Type::All, 2000000)};
    DebugModeConstraintVerifier verifier(std::move(constraints), isExternal);

    auto mode4k = createMode(3840, 2160, 60.f);

    // Proposed 4k on main -> reject
    EXPECT_FALSE(verifier.shouldAccept({}, {{kMainDisplayId, mode4k}}));
}

TEST_F(DebugModeConstraintVerifierTest, AcceptsWhenPixelsWithinLimit_AllDisplays) {
    // Limit: 2.1M pixels (accept 1080p)
    std::vector<DebugDisplayModeConstraint> constraints = {
            createConstraint(DebugDisplaySelector::Type::All, 2100000)};
    DebugModeConstraintVerifier verifier(std::move(constraints), isExternal);

    auto mode1080p = createMode(1920, 1080, 60.f);

    // Proposed 1080p on main -> accept
    EXPECT_TRUE(verifier.shouldAccept({}, {{kMainDisplayId, mode1080p}}));
}

TEST_F(DebugModeConstraintVerifierTest, IgnoresInternalDisplays_ExternalSelector) {
    // Limit: 1 pixel (reject almost anything strictly external)
    std::vector<DebugDisplayModeConstraint> constraints = {
            createConstraint(DebugDisplaySelector::Type::External, 1)};
    DebugModeConstraintVerifier verifier(std::move(constraints), isExternal);

    auto mode1080p = createMode(1920, 1080, 60.f);

    // Proposed 1080p on MAIN (Internal) -> accept (ignored by selector)
    EXPECT_TRUE(verifier.shouldAccept({}, {{kMainDisplayId, mode1080p}}));

    // Proposed 1080p on EXTERNAL -> reject
    EXPECT_FALSE(verifier.shouldAccept({}, {{kExternalDisplayId1, mode1080p}}));
}

TEST_F(DebugModeConstraintVerifierTest, RespectsSpecificIdSelector) {
    // Limit: 1 pixel on External1
    std::vector<DebugDisplayModeConstraint> constraints = {
            createConstraint(DebugDisplaySelector::Type::Id, 1, {kExternalDisplayId1.value})};
    DebugModeConstraintVerifier verifier(std::move(constraints), isExternal);

    auto mode1080p = createMode(1920, 1080, 60.f);

    // Proposed on External1 -> reject
    EXPECT_FALSE(verifier.shouldAccept({}, {{kExternalDisplayId1, mode1080p}}));

    // Proposed on External2 -> accept (not selected)
    EXPECT_TRUE(verifier.shouldAccept({}, {{kExternalDisplayId2, mode1080p}}));
}

TEST_F(DebugModeConstraintVerifierTest, SumsPixelsAcrossSelectedDisplays) {
    // Limit: 4M pixels
    std::vector<DebugDisplayModeConstraint> constraints = {
            createConstraint(DebugDisplaySelector::Type::External, 4000000)};
    DebugModeConstraintVerifier verifier(std::move(constraints), isExternal);

    auto mode1080p = createMode(1920, 1080, 60.f);

    // Ext1 is 1080p, proposing Ext2 1080p -> sum is ~4.14M -> reject
    std::vector<std::pair<PhysicalDisplayId, DisplayModePtr>> currentModes = {
            {kExternalDisplayId1, mode1080p}};
    std::vector<std::pair<PhysicalDisplayId, DisplayModePtr>> proposedModes = {
            {kExternalDisplayId2, mode1080p}};

    EXPECT_FALSE(verifier.shouldAccept(currentModes, proposedModes));
}

TEST_F(DebugModeConstraintVerifierTest, ProposedModeOverridesCurrentMode) {
    // Limit: 4M pixels
    std::vector<DebugDisplayModeConstraint> constraints = {
            createConstraint(DebugDisplaySelector::Type::External, 4000000)};
    DebugModeConstraintVerifier verifier(std::move(constraints), isExternal);

    auto mode4k = createMode(3840, 2160, 60.f);
    auto mode1080p = createMode(1920, 1080, 60.f);

    // Ext1 is currently 4K (8M) -> would violate
    // But we propose Ext1 to be 1080p, sum should be 1080p (2M) < 4M -> accept
    std::vector<std::pair<PhysicalDisplayId, DisplayModePtr>> currentModes = {
            {kExternalDisplayId1, mode4k}};
    std::vector<std::pair<PhysicalDisplayId, DisplayModePtr>> proposedModes = {
            {kExternalDisplayId1, mode1080p}};

    EXPECT_TRUE(verifier.shouldAccept(currentModes, proposedModes));
}

} // namespace android::display
