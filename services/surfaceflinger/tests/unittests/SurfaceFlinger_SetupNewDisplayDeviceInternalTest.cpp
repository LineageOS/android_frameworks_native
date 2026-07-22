/*
 * Copyright 2020 The Android Open Source Project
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
#define LOG_TAG "LibSurfaceFlingerUnittests"

#include <common/test/FlagUtils.h>
#include <ftl/fake_guard.h>
#include <gui/BufferItemConsumer.h>
#include <gui/Surface.h>
#include <ui/ScreenPartStatus.h>

#include "DisplayDevice.h"
#include "DisplayHardware/DisplayMode.h"

#include "DisplayTransactionTestHelpers.h"

namespace android {
namespace {

using hal::RenderIntent;
namespace flags = com::android::graphics::surfaceflinger::flags;

// For this variant, SurfaceFlinger should configure itself with wide display
// support, and the display should respond with an non-empty list of supported
// color modes. Wide-color support should be configured.
template <typename Display>
struct WideColorP3ColorimetricSupportedVariant {
    static constexpr bool WIDE_COLOR_SUPPORTED = true;

    static void injectConfigChange(DisplayTransactionTest* test) {
        test->mFlinger.mutableSupportsWideColor() = true;
        test->mFlinger.mutableDisplayColorSetting() = DisplayColorSetting::kUnmanaged;
    }

    static void setupComposerCallExpectations(DisplayTransactionTest* test) {
        EXPECT_CALL(*test->mComposer,
                    getRenderIntents(Display::HWC_DISPLAY_ID, ColorMode::DISPLAY_P3, _))
                .WillOnce(DoAll(SetArgPointee<2>(
                                        std::vector<RenderIntent>({RenderIntent::COLORIMETRIC})),
                                Return(Error::NONE)));
        EXPECT_CALL(*test->mComposer,
                    setColorMode(Display::HWC_DISPLAY_ID, ColorMode::SRGB,
                                 RenderIntent::COLORIMETRIC))
                .WillOnce(Return(Error::NONE));
    }
};

template <typename Display>
struct Hdr10PlusSupportedVariant {
    static constexpr bool HDR10_PLUS_SUPPORTED = true;
    static constexpr bool HDR10_SUPPORTED = true;
    static constexpr bool HDR_HLG_SUPPORTED = false;
    static constexpr bool HDR_DOLBY_VISION_SUPPORTED = false;
    static void setupComposerCallExpectations(DisplayTransactionTest* test) {
        EXPECT_CALL(*test->mComposer, getHdrCapabilities(_, _, _, _, _))
                .WillOnce(DoAll(SetArgPointee<1>(std::vector<Hdr>({
                                        Hdr::HDR10_PLUS,
                                        Hdr::HDR10,
                                })),
                                Return(Error::NONE)));
    }
};

// For this variant, the composer should respond with a non-empty list of HDR
// modes containing HDR10, so HDR10 support should be configured.
template <typename Display>
struct Hdr10SupportedVariant {
    static constexpr bool HDR10_PLUS_SUPPORTED = false;
    static constexpr bool HDR10_SUPPORTED = true;
    static constexpr bool HDR_HLG_SUPPORTED = false;
    static constexpr bool HDR_DOLBY_VISION_SUPPORTED = false;
    static void setupComposerCallExpectations(DisplayTransactionTest* test) {
        EXPECT_CALL(*test->mComposer, getHdrCapabilities(Display::HWC_DISPLAY_ID, _, _, _, _))
                .WillOnce(DoAll(SetArgPointee<1>(std::vector<Hdr>({Hdr::HDR10})),
                                Return(Error::NONE)));
    }
};

// For this variant, the composer should respond with a non-empty list of HDR
// modes containing HLG, so HLG support should be configured.
template <typename Display>
struct HdrHlgSupportedVariant {
    static constexpr bool HDR10_PLUS_SUPPORTED = false;
    static constexpr bool HDR10_SUPPORTED = false;
    static constexpr bool HDR_HLG_SUPPORTED = true;
    static constexpr bool HDR_DOLBY_VISION_SUPPORTED = false;
    static void setupComposerCallExpectations(DisplayTransactionTest* test) {
        EXPECT_CALL(*test->mComposer, getHdrCapabilities(Display::HWC_DISPLAY_ID, _, _, _, _))
                .WillOnce(
                        DoAll(SetArgPointee<1>(std::vector<Hdr>({Hdr::HLG})), Return(Error::NONE)));
    }
};

// For this variant, the composer should respond with a non-empty list of HDR
// modes containing DOLBY_VISION, so DOLBY_VISION support should be configured.
template <typename Display>
struct HdrDolbyVisionSupportedVariant {
    static constexpr bool HDR10_PLUS_SUPPORTED = false;
    static constexpr bool HDR10_SUPPORTED = false;
    static constexpr bool HDR_HLG_SUPPORTED = false;
    static constexpr bool HDR_DOLBY_VISION_SUPPORTED = true;
    static void setupComposerCallExpectations(DisplayTransactionTest* test) {
        EXPECT_CALL(*test->mComposer, getHdrCapabilities(Display::HWC_DISPLAY_ID, _, _, _, _))
                .WillOnce(DoAll(SetArgPointee<1>(std::vector<Hdr>({Hdr::DOLBY_VISION})),
                                Return(Error::NONE)));
    }
};

template <typename Display>
struct Smpte2086PerFrameMetadataSupportVariant {
    static constexpr int PER_FRAME_METADATA_KEYS = HdrMetadata::Type::SMPTE2086;
    static void setupComposerCallExpectations(DisplayTransactionTest* test) {
        EXPECT_CALL(*test->mComposer, getPerFrameMetadataKeys(Display::HWC_DISPLAY_ID))
                .WillOnce(Return(std::vector<PerFrameMetadataKey>({
                        PerFrameMetadataKey::DISPLAY_RED_PRIMARY_X,
                        PerFrameMetadataKey::DISPLAY_RED_PRIMARY_Y,
                        PerFrameMetadataKey::DISPLAY_GREEN_PRIMARY_X,
                        PerFrameMetadataKey::DISPLAY_GREEN_PRIMARY_Y,
                        PerFrameMetadataKey::DISPLAY_BLUE_PRIMARY_X,
                        PerFrameMetadataKey::DISPLAY_BLUE_PRIMARY_Y,
                        PerFrameMetadataKey::WHITE_POINT_X,
                        PerFrameMetadataKey::WHITE_POINT_Y,
                        PerFrameMetadataKey::MAX_LUMINANCE,
                        PerFrameMetadataKey::MIN_LUMINANCE,
                })));
    }
};

template <typename Display>
struct Cta861_3_PerFrameMetadataSupportVariant {
    static constexpr int PER_FRAME_METADATA_KEYS = HdrMetadata::Type::CTA861_3;
    static void setupComposerCallExpectations(DisplayTransactionTest* test) {
        EXPECT_CALL(*test->mComposer, getPerFrameMetadataKeys(Display::HWC_DISPLAY_ID))
                .WillOnce(Return(std::vector<PerFrameMetadataKey>({
                        PerFrameMetadataKey::MAX_CONTENT_LIGHT_LEVEL,
                        PerFrameMetadataKey::MAX_FRAME_AVERAGE_LIGHT_LEVEL,
                })));
    }
};

template <typename Display>
struct Hdr10_Plus_PerFrameMetadataSupportVariant {
    static constexpr int PER_FRAME_METADATA_KEYS = HdrMetadata::Type::HDR10PLUS;
    static void setupComposerCallExpectations(DisplayTransactionTest* test) {
        EXPECT_CALL(*test->mComposer, getPerFrameMetadataKeys(Display::HWC_DISPLAY_ID))
                .WillOnce(Return(std::vector<PerFrameMetadataKey>({
                        PerFrameMetadataKey::HDR10_PLUS_SEI,
                })));
    }
};

using WideColorP3ColorimetricDisplayCase =
        Case<PrimaryDisplayVariant, WideColorP3ColorimetricSupportedVariant<PrimaryDisplayVariant>,
             HdrNotSupportedVariant<PrimaryDisplayVariant>,
             NoPerFrameMetadataSupportVariant<PrimaryDisplayVariant>>;
using Hdr10PlusDisplayCase =
        Case<PrimaryDisplayVariant, WideColorNotSupportedVariant<PrimaryDisplayVariant>,
             Hdr10SupportedVariant<PrimaryDisplayVariant>,
             Hdr10_Plus_PerFrameMetadataSupportVariant<PrimaryDisplayVariant>>;
using Hdr10DisplayCase =
        Case<PrimaryDisplayVariant, WideColorNotSupportedVariant<PrimaryDisplayVariant>,
             Hdr10SupportedVariant<PrimaryDisplayVariant>,
             NoPerFrameMetadataSupportVariant<PrimaryDisplayVariant>>;
using HdrHlgDisplayCase =
        Case<PrimaryDisplayVariant, WideColorNotSupportedVariant<PrimaryDisplayVariant>,
             HdrHlgSupportedVariant<PrimaryDisplayVariant>,
             NoPerFrameMetadataSupportVariant<PrimaryDisplayVariant>>;
using HdrDolbyVisionDisplayCase =
        Case<PrimaryDisplayVariant, WideColorNotSupportedVariant<PrimaryDisplayVariant>,
             HdrDolbyVisionSupportedVariant<PrimaryDisplayVariant>,
             NoPerFrameMetadataSupportVariant<PrimaryDisplayVariant>>;
using HdrSmpte2086DisplayCase =
        Case<PrimaryDisplayVariant, WideColorNotSupportedVariant<PrimaryDisplayVariant>,
             HdrNotSupportedVariant<PrimaryDisplayVariant>,
             Smpte2086PerFrameMetadataSupportVariant<PrimaryDisplayVariant>>;
using HdrCta861_3_DisplayCase =
        Case<PrimaryDisplayVariant, WideColorNotSupportedVariant<PrimaryDisplayVariant>,
             HdrNotSupportedVariant<PrimaryDisplayVariant>,
             Cta861_3_PerFrameMetadataSupportVariant<PrimaryDisplayVariant>>;

class SetupNewDisplayDeviceInternalTest : public DisplayTransactionTest {
public:
    template <typename T>
    void setupNewDisplayDeviceInternalTest();
};

template <typename Case>
void SetupNewDisplayDeviceInternalTest::setupNewDisplayDeviceInternalTest() {
    SET_FLAG_FOR_TEST(com::android::graphics::surfaceflinger::flags::vd_aware_scheduler, true);
    const sp<BBinder> displayToken = sp<BBinder>::make();
    const sp<compositionengine::mock::DisplaySurface> displaySurface =
            sp<compositionengine::mock::DisplaySurface>::make();
    const auto [consumer, surface] =
            BufferItemConsumer::create(AHARDWAREBUFFER_USAGE_CPU_READ_RARELY);

    // --------------------------------------------------------------------
    // Preconditions

    // Wide color displays support is configured appropriately
    Case::WideColorSupport::injectConfigChange(this);

    // The display is setup with the HWC.
    Case::Display::injectHwcDisplay(this);

    // A compositionengine::Display has already been created
    auto compositionDisplay = Case::Display::injectCompositionDisplay(this);

    // --------------------------------------------------------------------
    // Call Expectations

    // Various native window calls will be made.
    Case::Display::setupHwcGetActiveConfigCallExpectations(this);
    Case::Display::setupHwcGetConfigsCallExpectations(this);
    Case::WideColorSupport::setupComposerCallExpectations(this);
    Case::HdrSupport::setupComposerCallExpectations(this);
    Case::PerFrameMetadataSupport::setupComposerCallExpectations(this);

    // --------------------------------------------------------------------
    // Invocation

    std::optional<DisplayDeviceState> stateOpt;

    constexpr auto kConnectionTypeOpt = Case::Display::CONNECTION_TYPE::value;
    if constexpr (kConnectionTypeOpt) {
        const auto displayId = asPhysicalDisplayId(Case::Display::DISPLAY_ID::get());
        ASSERT_TRUE(displayId);
        const auto hwcDisplayId = Case::Display::HWC_DISPLAY_ID_OPT::value;
        ASSERT_TRUE(hwcDisplayId);
        const auto port = Case::Display::PORT::value;
        ASSERT_TRUE(port);
        DisplayModePtr activeMode =
                DisplayMode::Builder(*displayId, Case::Display::HWC_ACTIVE_CONFIG_ID)
                        .setResolution(Case::Display::RESOLUTION)
                        .setVsyncPeriod(DEFAULT_VSYNC_PERIOD)
                        .setDpiX(DEFAULT_DPI)
                        .setDpiY(DEFAULT_DPI)
                        .setGroup(0)
                        .build();

        stateOpt = DisplayDeviceState::createPhysical(*displayId, *hwcDisplayId, *port, activeMode);

        ui::ColorModes colorModes;
        if constexpr (Case::WideColorSupport::WIDE_COLOR_SUPPORTED) {
            colorModes.push_back(ColorMode::DISPLAY_P3);
        }

        const auto it = mFlinger.mutablePhysicalDisplays()
                                .emplace_or_replace(*displayId, displayToken, *displayId, *port,
                                                    android::ScreenPartStatus::UNSUPPORTED,
                                                    *kConnectionTypeOpt, makeModes(activeMode),
                                                    std::move(colorModes), std::nullopt)
                                .first;

        FTL_FAKE_GUARD(kMainThreadContext,
                       mFlinger.mutableDisplayModeController()
                               .registerDisplay(it->second.snapshot(), activeMode->getId(), {}));
    } else {
        constexpr uid_t kOwnerUid = 123;
        stateOpt = DisplayDeviceState::createVirtual(kOwnerUid);
    }

    LOG_ALWAYS_FATAL_IF(!stateOpt);
    DisplayDeviceState& state = *stateOpt;
    state.isSecure = static_cast<bool>(Case::Display::SECURE);
    state.flags = Case::Display::DISPLAY_FLAGS;

    auto device = mFlinger.setupNewDisplayDeviceInternal(displayToken, compositionDisplay, state,
                                                         displaySurface, surface);

    // --------------------------------------------------------------------
    // Postconditions

    ASSERT_NE(nullptr, device);
    EXPECT_NE(nullptr, device->holdRefreshRateSelector());
    EXPECT_EQ(Case::Display::DISPLAY_ID::get(), device->getDisplayIdVariant());
    EXPECT_EQ(static_cast<bool>(Case::Display::VIRTUAL), device->isVirtual());
    EXPECT_EQ(static_cast<bool>(Case::Display::SECURE), device->isSecure());
    EXPECT_EQ(static_cast<bool>(Case::Display::PRIMARY), device->isPrimary());
    EXPECT_EQ(Case::Display::RESOLUTION, device->getSize());
    EXPECT_EQ(Case::WideColorSupport::WIDE_COLOR_SUPPORTED, device->hasWideColorGamut());
    EXPECT_EQ(Case::HdrSupport::HDR10_PLUS_SUPPORTED, device->hasHDR10PlusSupport());
    EXPECT_EQ(Case::HdrSupport::HDR10_SUPPORTED, device->hasHDR10Support());
    EXPECT_EQ(Case::HdrSupport::HDR_HLG_SUPPORTED, device->hasHLGSupport());
    EXPECT_EQ(Case::HdrSupport::HDR_DOLBY_VISION_SUPPORTED, device->hasDolbyVisionSupport());
    EXPECT_EQ(Case::PerFrameMetadataSupport::PER_FRAME_METADATA_KEYS,
              device->getSupportedPerFrameMetadata());
    EXPECT_EQ(Case::Display::DISPLAY_FLAGS & DisplayDevice::eReceivesInput,
              device->receivesInput());

    if constexpr (kConnectionTypeOpt) {
        ftl::FakeGuard guard(kMainThreadContext);
        EXPECT_EQ(Case::Display::HWC_ACTIVE_CONFIG_ID,
                  mFlinger.mutableDisplayModeController()
                          .getActiveMode(device->getPhysicalId())
                          ->modePtr->getHwcId());

        EXPECT_EQ(Case::Display::PORT::value,
                  mFlinger.physicalDisplays()
                          .get(device->getPhysicalId())
                          .transform([](const display::PhysicalDisplay& display) {
                              return display.snapshot().port();
                          }));
    }
}

TEST_F(SetupNewDisplayDeviceInternalTest, createSimplePrimaryDisplay) {
    setupNewDisplayDeviceInternalTest<SimplePrimaryDisplayCase>();
}

TEST_F(SetupNewDisplayDeviceInternalTest, createSimpleExternalDisplay) {
    // External displays must be secondary, as the primary display cannot be disconnected.
    EXPECT_EXIT(setupNewDisplayDeviceInternalTest<SimpleExternalDisplayCase>(),
                testing::KilledBySignal(SIGABRT), "Missing primary display");
}

TEST_F(SetupNewDisplayDeviceInternalTest, createNonHwcVirtualDisplay) {
    setupNewDisplayDeviceInternalTest<NonHwcVirtualDisplayCase>();
}

TEST_F(SetupNewDisplayDeviceInternalTest, createHwcVirtualDisplay) {
    setupNewDisplayDeviceInternalTest<HwcVirtualDisplayCase>();
}

TEST_F(SetupNewDisplayDeviceInternalTest, createWideColorP3Display) {
    setupNewDisplayDeviceInternalTest<WideColorP3ColorimetricDisplayCase>();
}

TEST_F(SetupNewDisplayDeviceInternalTest, createHdr10PlusDisplay) {
    setupNewDisplayDeviceInternalTest<Hdr10PlusDisplayCase>();
}

TEST_F(SetupNewDisplayDeviceInternalTest, createHdr10Display) {
    setupNewDisplayDeviceInternalTest<Hdr10DisplayCase>();
}

TEST_F(SetupNewDisplayDeviceInternalTest, createHdrHlgDisplay) {
    setupNewDisplayDeviceInternalTest<HdrHlgDisplayCase>();
}

TEST_F(SetupNewDisplayDeviceInternalTest, createHdrDolbyVisionDisplay) {
    setupNewDisplayDeviceInternalTest<HdrDolbyVisionDisplayCase>();
}

TEST_F(SetupNewDisplayDeviceInternalTest, createHdrSmpte2086DisplayCase) {
    setupNewDisplayDeviceInternalTest<HdrSmpte2086DisplayCase>();
}

TEST_F(SetupNewDisplayDeviceInternalTest, createHdrCta816_3_DisplayCase) {
    setupNewDisplayDeviceInternalTest<HdrCta861_3_DisplayCase>();
}

TEST_F(SetupNewDisplayDeviceInternalTest, createVirtualDisplayAlignedPacesetter) {
    SET_FLAG_FOR_TEST(flags::vd_aware_scheduler, true);
    ftl::FakeGuard guard(kMainThreadContext);

    // 1. Inject a mock physical display at 120Hz and force it as pacesetter
    const auto physicalId120 = PhysicalDisplayId::fromPort(10);
    const auto mode120Id = DisplayModeId(0);
    auto mode120 = DisplayMode::Builder(physicalId120, hal::HWConfigId(0))
                           .setId(mode120Id)
                           .setResolution(ui::Size(1920, 1080))
                           .setVsyncPeriod((120_Hz).getPeriodNsecs())
                           .build();
    auto physicalSelector = std::make_shared<
            scheduler::RefreshRateSelector>(makeModes(mode120), mode120Id,
                                            scheduler::RefreshRateSelector::Config{});

    FakeDisplayInjectorArgs args120;
    args120.displayId = physicalId120;
    args120.port = 10;
    args120.hwcDisplayId = hal::HWDisplayId(10);
    args120.isPrimary = true;

    auto physicalDevice = mFakeDisplayInjector.injectInternalDisplay(
            [&](FakeDisplayDeviceInjector& injector) {
                injector.setRefreshRateSelector(physicalSelector);
            },
            args120);

    mFlinger.mutableScheduler().forcePacesetterDisplay(physicalId120);
    ASSERT_EQ(120, mFlinger.scheduler()->getPacesetterRefreshRate().getIntValue());

    // 2. Setup Virtual Display preconditions
    const sp<BBinder> displayToken = sp<BBinder>::make();
    const sp<compositionengine::mock::DisplaySurface> displaySurface =
            sp<compositionengine::mock::DisplaySurface>::make();
    const auto [consumer, surface] =
            BufferItemConsumer::create(AHARDWAREBUFFER_USAGE_CPU_READ_RARELY);

    // Construct ceDisplayArgs
    auto ceDisplayArgs = compositionengine::DisplayCreationArgsBuilder()
                                 .setId(DisplayIdGetter<GpuVirtualDisplayIdType>::get())
                                 .setPixels(ui::Size(1024, 768))
                                 .setIsSecure(false)
                                 .setPowerAdvisor(&mPowerAdvisor)
                                 .build();
    auto compositionDisplay =
            compositionengine::impl::createDisplay(mFlinger.getCompositionEngine(), ceDisplayArgs);

    // 3. Configure state with requested refresh rate = 60Hz
    auto state = DisplayDeviceState::createVirtual(123);
    state.requestedRefreshRate = 60_Hz;
    state.width = 1024;
    state.height = 768;

    // 4. Trigger Setup
    auto device = mFlinger.setupNewDisplayDeviceInternal(displayToken, compositionDisplay, state,
                                                         displaySurface, surface);

    // 5. Postcondition Assertions
    ASSERT_NE(nullptr, device);
    auto selector = device->holdRefreshRateSelector();
    ASSERT_NE(nullptr, selector);

    // The selector holds exactly 1 mode representing the divisor-throttled rate
    // (120 / 2 = 60Hz) on startup.
    const auto& modes = selector->displayModes();
    ASSERT_EQ(1u, modes.size());
    const auto modeOpt = modes.get(DisplayModeId(0));
    ASSERT_TRUE(modeOpt.has_value());
    EXPECT_EQ(60, modeOpt->get()->getPeakFps().getIntValue());
}

TEST_F(SetupNewDisplayDeviceInternalTest,
       createVirtualDisplayInitializesSelectorWithRequestedRate) {
    SET_FLAG_FOR_TEST(flags::vd_aware_scheduler, true);
    ftl::FakeGuard guard(kMainThreadContext);

    const sp<BBinder> displayToken = sp<BBinder>::make();
    const sp<compositionengine::mock::DisplaySurface> displaySurface =
            sp<compositionengine::mock::DisplaySurface>::make();
    const auto [consumer, surface] =
            BufferItemConsumer::create(AHARDWAREBUFFER_USAGE_CPU_READ_RARELY);

    auto ceDisplayArgs = compositionengine::DisplayCreationArgsBuilder()
                                 .setId(DisplayIdGetter<GpuVirtualDisplayIdType>::get())
                                 .setPixels(ui::Size(1024, 768))
                                 .setIsSecure(false)
                                 .setPowerAdvisor(&mPowerAdvisor)
                                 .build();
    auto compositionDisplay =
            compositionengine::impl::createDisplay(mFlinger.getCompositionEngine(), ceDisplayArgs);

    auto state = DisplayDeviceState::createVirtual(123);
    state.requestedRefreshRate = 72_Hz;
    state.width = 1024;
    state.height = 768;

    auto device = mFlinger.setupNewDisplayDeviceInternal(displayToken, compositionDisplay, state,
                                                         displaySurface, surface);

    ASSERT_NE(nullptr, device);
    auto selector = device->holdRefreshRateSelector();
    ASSERT_NE(nullptr, selector);

    const auto& modes = selector->displayModes();
    ASSERT_EQ(1u, modes.size());
    const auto mode0Opt = modes.get(DisplayModeId(0));
    ASSERT_TRUE(mode0Opt.has_value());
    EXPECT_EQ(72, mode0Opt->get()->getPeakFps().getIntValue());
}

TEST_F(SetupNewDisplayDeviceInternalTest, pacesetterTransitionRebuiltVirtualSelector) {
    SET_FLAG_FOR_TEST(flags::vd_aware_scheduler, true);
    ftl::FakeGuard guard(kMainThreadContext);

    // 1. Inject Physical 1 (120Hz) and force it as pacesetter
    const auto physicalId120 = PhysicalDisplayId::fromPort(10);
    const auto mode120Id = DisplayModeId(0);
    auto mode120 = DisplayMode::Builder(physicalId120, hal::HWConfigId(0))
                           .setId(mode120Id)
                           .setResolution(ui::Size(1920, 1080))
                           .setVsyncPeriod((120_Hz).getPeriodNsecs())
                           .build();
    auto physicalSelector120 = std::make_shared<
            scheduler::RefreshRateSelector>(makeModes(mode120), mode120Id,
                                            scheduler::RefreshRateSelector::Config{});

    FakeDisplayInjectorArgs args120;
    args120.displayId = physicalId120;
    args120.port = 10;
    args120.hwcDisplayId = hal::HWDisplayId(10);
    args120.isPrimary = true;

    auto physicalDevice120 = mFakeDisplayInjector.injectInternalDisplay(
            [&](FakeDisplayDeviceInjector& injector) {
                injector.setRefreshRateSelector(physicalSelector120);
            },
            args120);

    mFlinger.mutableScheduler().forcePacesetterDisplay(physicalId120);
    ASSERT_EQ(120, mFlinger.scheduler()->getPacesetterRefreshRate().getIntValue());

    // 2. Register a follower Virtual Display requesting 60Hz
    const sp<BBinder> displayToken = sp<BBinder>::make();
    const sp<compositionengine::mock::DisplaySurface> displaySurface =
            sp<compositionengine::mock::DisplaySurface>::make();
    const auto [consumer, surface] =
            BufferItemConsumer::create(AHARDWAREBUFFER_USAGE_CPU_READ_RARELY);

    auto ceDisplayArgs = compositionengine::DisplayCreationArgsBuilder()
                                 .setId(DisplayIdGetter<GpuVirtualDisplayIdType>::get())
                                 .setPixels(ui::Size(1024, 768))
                                 .setIsSecure(false)
                                 .setPowerAdvisor(&mPowerAdvisor)
                                 .build();
    auto compositionDisplay =
            compositionengine::impl::createDisplay(mFlinger.getCompositionEngine(), ceDisplayArgs);

    EXPECT_CALL(*mComposer, getDisplayConfigs(_, _)).Times(0);
    EXPECT_CALL(*mComposer, getDisplayAttribute(_, _, _, _)).Times(0);
    EXPECT_CALL(*mComposer, getActiveConfig(_, _)).Times(0);

    auto state = DisplayDeviceState::createVirtual(123);
    state.requestedRefreshRate = 60_Hz;
    state.width = 1024;
    state.height = 768;

    auto device = mFlinger.setupNewDisplayDeviceInternal(displayToken, compositionDisplay, state,
                                                         displaySurface, surface);
    ASSERT_NE(nullptr, device);
    mFlinger.mutableDisplays().try_emplace(displayToken, device);
    mFlinger.mutableScheduler().Scheduler::registerDisplay(device->getDisplayIdVariant(),
                                                           std::nullopt,
                                                           device->holdRefreshRateSelector(),
                                                           device->getRequestedRefreshRate());

    // VD selector is initialized. Since 60Hz is a divisor of 120Hz, it has exactly 1 mode (60Hz).
    auto selector = device->holdRefreshRateSelector();
    ASSERT_NE(nullptr, selector);
    const auto initModes = selector->displayModes();
    ASSERT_EQ(1u, initModes.size());
    const auto initModeOpt = initModes.get(DisplayModeId(0));
    ASSERT_TRUE(initModeOpt.has_value());
    EXPECT_EQ(60, initModeOpt->get()->getPeakFps().getIntValue());

    // 3. Inject Physical 2 (90Hz)
    const auto physicalId90 = PhysicalDisplayId::fromPort(11);
    const auto mode90Id = DisplayModeId(0);
    auto mode90 = DisplayMode::Builder(physicalId90, hal::HWConfigId(0))
                          .setId(mode90Id)
                          .setResolution(ui::Size(1920, 1080))
                          .setVsyncPeriod((90_Hz).getPeriodNsecs())
                          .build();
    auto physicalSelector90 = std::make_shared<
            scheduler::RefreshRateSelector>(makeModes(mode90), mode90Id,
                                            scheduler::RefreshRateSelector::Config{});

    FakeDisplayInjectorArgs args90;
    args90.displayId = physicalId90;
    args90.port = 11;
    args90.hwcDisplayId = hal::HWDisplayId(11);
    args90.isPrimary = false; // Secondary physical display

    auto physicalDevice90 = mFakeDisplayInjector.injectInternalDisplay(
            [&](FakeDisplayDeviceInjector& injector) {
                injector.setRefreshRateSelector(physicalSelector90);
            },
            args90);

    // 4. Transition the primary pacesetter to Physical 2 (90Hz) and trigger
    // onNewPacesetterDisplay()
    mFlinger.mutableScheduler().forcePacesetterDisplay(physicalId90);
    ASSERT_EQ(90, mFlinger.scheduler()->getPacesetterRefreshRate().getIntValue());
    mFlinger.onNewPacesetterDisplay();

    // 5. Verify that the Virtual Display's selector was dynamically updated by the Scheduler!
    // It must now hold exactly 1 mode matching the divisor-throttled rate of the
    // new physical pacesetter (90 / 2 = 45Hz).
    auto updatedSelector = device->holdRefreshRateSelector();
    ASSERT_NE(nullptr, updatedSelector);
    const auto& modes = updatedSelector->displayModes();
    ASSERT_EQ(1u, modes.size());
    const auto mode0Opt = modes.get(DisplayModeId(0));
    ASSERT_TRUE(mode0Opt.has_value());
    EXPECT_EQ(45, mode0Opt->get()->getPeakFps().getIntValue());
}

TEST_F(SetupNewDisplayDeviceInternalTest, virtualDisplaySelectorNullWhenFlagDisabled) {
    SET_FLAG_FOR_TEST(flags::vd_aware_scheduler, false);
    ftl::FakeGuard guard(kMainThreadContext);

    const sp<BBinder> displayToken = sp<BBinder>::make();
    const sp<compositionengine::mock::DisplaySurface> displaySurface =
            sp<compositionengine::mock::DisplaySurface>::make();
    const auto [consumer, surface] =
            BufferItemConsumer::create(AHARDWAREBUFFER_USAGE_CPU_READ_RARELY);

    auto ceDisplayArgs = compositionengine::DisplayCreationArgsBuilder()
                                 .setId(DisplayIdGetter<GpuVirtualDisplayIdType>::get())
                                 .setPixels(ui::Size(1024, 768))
                                 .setIsSecure(false)
                                 .setPowerAdvisor(&mPowerAdvisor)
                                 .build();
    auto compositionDisplay =
            compositionengine::impl::createDisplay(mFlinger.getCompositionEngine(), ceDisplayArgs);

    auto state = DisplayDeviceState::createVirtual(123);
    state.requestedRefreshRate = 60_Hz;
    state.width = 1024;
    state.height = 768;

    auto device = mFlinger.setupNewDisplayDeviceInternal(displayToken, compositionDisplay, state,
                                                         displaySurface, surface);
    ASSERT_NE(nullptr, device);
    EXPECT_EQ(nullptr, device->holdRefreshRateSelector());
}

} // namespace
} // namespace android
