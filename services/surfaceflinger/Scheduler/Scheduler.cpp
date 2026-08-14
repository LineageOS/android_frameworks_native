/*
 * Copyright 2018 The Android Open Source Project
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

#define ATRACE_TAG ATRACE_TAG_GRAPHICS

#include "Scheduler.h"
#include "DisplayHardware/DisplayMode.h"

#include <android-base/properties.h>
#include <android-base/stringprintf.h>
#include <common/trace.h>
#include <ftl/concat.h>
#include <ftl/enum.h>
#include <ftl/fake_guard.h>
#include <ftl/small_map.h>
#include <gui/WindowInfo.h>
#include <system/window.h>
#include <ui/DisplayMap.h>
#include <ui/StaticDisplayInfo.h>
#include <utils/Timers.h>

#include <scheduler/interface/ICompositor.h>

#include <cinttypes>
#include <cstdint>
#include <functional>
#include <memory>
#include <numeric>

#include <common/FlagManager.h>
#include "EventThread.h"
#include "FrameRateOverrideMappings.h"
#include "FrameTimeline.h"
#include "FrontEnd/LayerHandle.h"
#include "Layer.h"
#include "OneShotTimer.h"
#include "RefreshRateStats.h"
#include "SurfaceFlingerFactory.h"
#include "SurfaceFlingerProperties.h"
#include "TimeStats/TimeStats.h"
#include "VsyncConfiguration.h"
#include "VsyncController.h"
#include "VsyncSchedule.h"

namespace android::scheduler {

Scheduler::Scheduler(ICompositor& compositor, ISchedulerCallback& callback, FeatureFlags features,
                     surfaceflinger::Factory& factory, Fps activeRefreshRate, TimeStats& timeStats)
      : android::impl::MessageQueue(compositor),
        mFeatures(features),
        mVsyncConfiguration(factory.createVsyncConfiguration(activeRefreshRate)),
        mVsyncModulator(sp<VsyncModulator>::make(mVsyncConfiguration->getCurrentConfigs())),
        mRefreshRateStats(std::make_unique<RefreshRateStats>(timeStats, activeRefreshRate)),
        mSchedulerCallback(callback) {}

Scheduler::~Scheduler() {
    // MessageQueue depends on VsyncSchedule, so first destroy it.
    // Otherwise, MessageQueue will get destroyed after Scheduler's dtor,
    // which will cause a use-after-free issue.
    Impl::destroyVsync();

    // Stop timers and wait for their threads to exit.
    mDisplayPowerTimers.clear();
    mTouchTimer.reset();

    // Stop idle timer and clear callbacks, as the RefreshRateSelector may outlive the Scheduler.
    demotePacesetterDisplay(
            {.toggleIdleTimer = !FlagManager::getInstance()
                                         .follower_arbitrary_refresh_rate_selection_combined()});

    if (FlagManager::getInstance().follower_arbitrary_refresh_rate_selection_combined()) {
        std::scoped_lock lock(mDisplayLock);
        for (auto& [_, display] : mDisplays) {
            display.selectorPtr->stopIdleTimer();
        }
    }
}

void Scheduler::initVsync(TokenManager& tokenManager, std::chrono::nanoseconds workDuration) {
    Impl::initVsyncInternal(getVsyncSchedule()->getDispatch(), tokenManager, workDuration);
}

void Scheduler::startTimers() {
    using namespace sysprop;
    using namespace std::string_literals;

    const int32_t defaultTouchTimerValue = sysprop::enable_frame_rate_override(true) ? 200 : 0;
    if (const int32_t millis = set_touch_timer_ms(defaultTouchTimerValue); millis > 0) {
        // Touch events are coming to SF every 100ms, so the timer needs to be higher than that
        mTouchTimer.emplace(
                "TouchTimer", std::chrono::milliseconds(millis),
                [this] { touchTimerCallback(TimerState::Reset); },
                [this] { touchTimerCallback(TimerState::Expired); });
        mTouchTimer->start();
    }

    {
        ftl::FakeGuard guard(mDisplayLock);
        mShouldStartPowerTimers = true;
        for (const auto& [id, _] : mDisplays) {
            if (FlagManager::getInstance().follower_arbitrary_refresh_rate_selection_combined() ||
                mPacesetterDisplayId == id) {
                if (const auto physicalIdOpt = asPhysicalDisplayId(id)) {
                    startPowerTimer(*physicalIdOpt);
                }
            }
        }
    }
}

void Scheduler::startPowerTimer(PhysicalDisplayId displayId) {
    // Skip startPowerTimer() for initial hotplug(s) that happen before startTimers()
    if (!mShouldStartPowerTimers) {
        return;
    }
    {
        std::scoped_lock lock(mPolicyLock);
        mPolicy.displayPowerTimers.try_emplace(displayId, TimerState::Expired);
        mPolicy.displayPowerModes.try_emplace(displayId, hal::PowerMode::ON);
    }

    if (const int64_t millis = sysprop::set_display_power_timer_ms(0); millis > 0) {
        auto timer = std::make_unique<OneShotTimer>(
                "DisplayPowerTimer", std::chrono::milliseconds(millis),
                [this, displayId] { displayPowerTimerCallback(displayId, TimerState::Reset); },
                [this, displayId] { displayPowerTimerCallback(displayId, TimerState::Expired); });
        auto [it, _] = mDisplayPowerTimers.try_emplace(displayId, std::move(timer));
        it->second->start();
    }
}

void Scheduler::initializeIdleTimer(PhysicalDisplayId displayId) {
    if (!FlagManager::getInstance().follower_arbitrary_refresh_rate_selection_combined()) {
        return;
    }

    const auto& displayOpt = FTL_FAKE_GUARD(mDisplayLock, mDisplays.get(displayId));
    if (!displayOpt.has_value()) {
        return;
    }

    {
        std::scoped_lock lock(mPolicyLock);
        mPolicy.idleTimers.try_emplace(displayId, TimerState::Reset);
    }

    displayOpt->get().selectorPtr->setIdleTimerCallbacks(
            {.platform = {.onReset =
                                  [this, displayId] {
                                      idleTimerCallback(displayId, TimerState::Reset);
                                  },
                          .onExpired =
                                  [this, displayId] {
                                      idleTimerCallback(displayId, TimerState::Expired);
                                  }},
             .kernel = {.onReset =
                                [this, displayId] {
                                    kernelIdleTimerCallback(displayId, TimerState::Reset);
                                },
                        .onExpired =
                                [this, displayId] {
                                    kernelIdleTimerCallback(displayId, TimerState::Expired);
                                }},
             .vrr = {.onReset =
                             [this, displayId] {
                                 if (asPhysicalDisplayId(getPacesetterDisplayId()) != displayId)
                                     return;
                                 mSchedulerCallback.vrrDisplayIdle(displayId, false);
                             },
                     .onExpired =
                             [this, displayId] {
                                 if (asPhysicalDisplayId(getPacesetterDisplayId()) != displayId)
                                     return;
                                 mSchedulerCallback.vrrDisplayIdle(displayId, true);
                             }}});
}

bool Scheduler::designatePacesetterDisplay() {
    DisplayIdVariant pacesetterId = selectPacesetterDisplay();

    // Skip an unnecessary demotion/promotion cycle if there's no work to do.
    if ((ftl::FakeGuard(mDisplayLock), mPacesetterDisplayId == pacesetterId)) {
        return false;
    }

    const PromotionParams kPromotionParams = {
            .toggleIdleTimer = !FlagManager::getInstance()
                                        .follower_arbitrary_refresh_rate_selection_combined()};

    demotePacesetterDisplay(kPromotionParams);
    promotePacesetterDisplay(kPromotionParams, pacesetterId);

    return true;
}

bool Scheduler::forcePacesetterDisplay(DisplayIdVariant pacesetterId) {
    {
        std::scoped_lock lock(mDisplayLock);
        mForcedPacesetterDisplayId = pacesetterId;
    }
    return designatePacesetterDisplay();
}

DisplayIdVariant Scheduler::selectPacesetterDisplay(
        std::optional<DisplayIdVariant> desiredPacesetterId) const {
    std::scoped_lock lock(mDisplayLock);
    return selectPacesetterDisplayLocked(desiredPacesetterId);
}

DisplayIdVariant Scheduler::selectPacesetterDisplayLocked(
        std::optional<DisplayIdVariant> desiredPacesetterId) const {
    if (mForcedPacesetterDisplayId.has_value()) {
        return *mForcedPacesetterDisplayId;
    }

    if (desiredPacesetterId.has_value()) {
        return *desiredPacesetterId;
    }

    // We separate displays into Physical and Virtual priority buckets.
    // Physical displays always take precedence over Virtual displays as the pacesetter.
    // Within each bucket, the display with the highest peak refresh rate wins.
    std::optional<DisplayIdVariant> bestPhysicalId;
    Fps bestPhysicalRefreshRate = Fps::fromValue(0);
    std::optional<ui::DisplayConnectionType> bestPhysicalConnectionType;

    std::optional<DisplayIdVariant> bestVirtualId;
    Fps bestVirtualRefreshRate = Fps::fromValue(0);

    for (const auto& [id, display] : mDisplays) {
        const bool isVirtual = isVirtualDisplayId(id);
        if (isVirtual && !FlagManager::getInstance().vd_aware_scheduler()) {
            continue;
        }
        // Only consider displays that are powered ON as pacesetter candidates.
        // Virtual displays are initialized ON upon creation and updated via setDisplayPowerMode.
        if (display.powerMode != hal::PowerMode::ON) {
            continue;
        }

        if (isVirtual) {
            const Fps displayRefreshRate = display.virtualDisplayRequestedRefreshRate;
            if (!bestVirtualId.has_value() ||
                isStrictlyLess(bestVirtualRefreshRate, displayRefreshRate)) {
                bestVirtualId = id;
                bestVirtualRefreshRate = displayRefreshRate;
            }
        } else {
            const Fps displayRefreshRate =
                    display.selectorPtr->getActiveMode().modePtr->getPeakFps();
            if (!bestPhysicalId.has_value() ||
                isStrictlyLess(bestPhysicalRefreshRate, displayRefreshRate)) {
                bestPhysicalId = id;
                bestPhysicalRefreshRate = displayRefreshRate;
                bestPhysicalConnectionType = display.connectionType;
            }
        }
    }

    // Fallback: if no display is ON, prefer a physical display over a virtual one.
    // Note: mDisplays contains all registered displays regardless of whether they are powered
    // ON, OFF, or DOZE. We must explicitly search for a physical display here to maintain
    // legacy fallback behavior safely.
    const bool vdAware = FlagManager::getInstance().vd_aware_scheduler();
    if (!bestPhysicalId && (!vdAware || !bestVirtualId)) {
        for (const auto& [id, display] : mDisplays) {
            if (!isVirtualDisplayId(id)) {
                return id;
            }
        }
        // As a last resort, if there are literally no physical displays registered in the system,
        // we must fall back to returning the first display in the map (which will be a Virtual
        // Display). This preserves the legacy safety guarantee that if mDisplays is not empty,
        // getPacesetterDisplayId() will never hit a fatal nullopt crash.
        return mDisplays.begin()->first;
    }

    DisplayIdVariant newPacesetterId;
    Fps newPacesetterRefreshRate;
    std::optional<ui::DisplayConnectionType> newPacesetterConnectionType;

    if (bestPhysicalId) {
        newPacesetterId = *bestPhysicalId;
        newPacesetterRefreshRate = bestPhysicalRefreshRate;
        newPacesetterConnectionType = bestPhysicalConnectionType;
    } else {
        // We only have virtual displays ON.
        // A Virtual Display (like Android Auto or screen recording) can seamlessly become
        // the pacesetter if all physical screens are off, ensuring its composition loop
        // is driven by its native framerate (e.g. 60Hz) rather than a fallback synthetic vsync.
        newPacesetterId = *bestVirtualId;
        newPacesetterRefreshRate = bestVirtualRefreshRate;
    }

    // The slack in the difference between refresh rate difference to consider them roughly equal
    // for pacesetter selection purposes. E.g. 59.98 and 60.02Hz Should be considered roughly equal.
    const auto isRefreshRateApproxEqual = [&](const Display& display, Fps otherFps) -> bool {
        constexpr float kRefreshRateEpsilon = 0.1f;
        const Fps displayRefreshRate = display.selectorPtr->getActiveMode().modePtr->getPeakFps();
        return std::abs(displayRefreshRate.getValue() - otherFps.getValue()) < kRefreshRateEpsilon;
    };

    if (bestPhysicalId) {
        // If the current pacesetter display is powered on and its refresh rate is not too far off
        // from the newly selected pacesetter display, prefer to keep the current one to avoid
        // churn.
        if (const auto displayOpt = pacesetterDisplayLocked()) {
            const auto& pacesetter = displayOpt->get();
            if (!isVirtualDisplayId(pacesetter.displayId) &&
                pacesetter.powerMode == hal::PowerMode::ON) {
                if (isRefreshRateApproxEqual(pacesetter, newPacesetterRefreshRate)) {
                    newPacesetterId = pacesetter.displayId;
                    newPacesetterConnectionType = pacesetter.connectionType;
                    newPacesetterRefreshRate =
                            pacesetter.selectorPtr->getActiveMode().modePtr->getPeakFps();
                }
            }
        }

        // Prefer external displays as pacesetter, as it is more likely the external display will be
        // the user's main display.
        if (newPacesetterConnectionType != ui::DisplayConnectionType::External) {
            for (const auto& [id, display] : mDisplays) {
                if (isVirtualDisplayId(id) || display.powerMode != hal::PowerMode::ON ||
                    display.connectionType != ui::DisplayConnectionType::External) {
                    continue;
                }

                if (isRefreshRateApproxEqual(display, newPacesetterRefreshRate)) {
                    return id;
                }
            }
        }
    } else {
        // Apply tie breaking for virtual displays (prefer current if roughly equal requested rate)
        if (const auto pacesetterOpt = pacesetterDisplayLocked()) {
            const auto& pacesetter = pacesetterOpt->get();
            if (isVirtualDisplayId(pacesetter.displayId)) {
                const Fps pacesetterRequestedRate = pacesetter.virtualDisplayRequestedRefreshRate;
                if (isApproxEqual(pacesetterRequestedRate, newPacesetterRefreshRate)) {
                    newPacesetterId = pacesetter.displayId;
                    newPacesetterRefreshRate = pacesetterRequestedRate;
                }
            }
        }
    }

    return newPacesetterId;
}

bool Scheduler::resetForcedPacesetterDisplay() {
    {
        std::scoped_lock lock(mDisplayLock);
        if (!mForcedPacesetterDisplayId.has_value()) {
            return false;
        }

        mForcedPacesetterDisplayId.reset();
    }

    return designatePacesetterDisplay();
}

DisplayIdVariant Scheduler::getPacesetterDisplayId() const {
    std::scoped_lock lock(mDisplayLock);
    LOG_ALWAYS_FATAL_IF(!mPacesetterDisplayId, "Missing a pacesetter!");
    return *mPacesetterDisplayId;
}

void Scheduler::registerDisplay(DisplayIdVariant displayId,
                                std::optional<ui::DisplayConnectionType> connectionType,
                                RefreshRateSelectorPtr selectorPtr,
                                Fps virtualDisplayRequestedRefreshRate) {
    auto schedulePtr =
            std::make_shared<VsyncSchedule>(selectorPtr->getActiveMode().modePtr, mFeatures,
                                            [this](PhysicalDisplayId id, bool enable) {
                                                onHardwareVsyncRequest(id, enable);
                                            });

    registerDisplayInternal(displayId, connectionType, std::move(selectorPtr),
                            std::move(schedulePtr), virtualDisplayRequestedRefreshRate);
}

void Scheduler::registerDisplayInternal(DisplayIdVariant displayId,
                                        std::optional<ui::DisplayConnectionType> connectionType,
                                        RefreshRateSelectorPtr selectorPtr,
                                        VsyncSchedulePtr schedulePtr,
                                        Fps virtualDisplayRequestedRefreshRate) {
    const bool isPrimary = (ftl::FakeGuard(mDisplayLock), !mPacesetterDisplayId);

    // Start the idle timer for the first registered (i.e. primary) display.
    const PromotionParams promotionParams = {
            .toggleIdleTimer = isPrimary &&
                    !FlagManager::getInstance()
                             .follower_arbitrary_refresh_rate_selection_combined()};

    RefreshRateSelector& selector = *selectorPtr;
    const bool isNew = [&]() REQUIRES(kMainThreadContext) {
        std::scoped_lock lock(mDisplayLock);
        return mDisplays
                .emplace_or_replace(displayId, displayId, connectionType, std::move(selectorPtr),
                                    std::move(schedulePtr), mFeatures,
                                    virtualDisplayRequestedRefreshRate)
                .second;
    }();

    // TODO(b/543438455): Generalize this so that any display addition that does not change the
    // pacesetter avoids demote/promote cycles. We currently keep this optimization specific to
    // Virtual Displays to preserve legacy behavior for Physical Displays.
    std::optional<DisplayIdVariant> newPacesetterId;
    const bool shouldUpdatePacesetter = [&]() REQUIRES(kMainThreadContext) {
        if (!FlagManager::getInstance().vd_aware_scheduler() || asPhysicalDisplayId(displayId)) {
            return true;
        }
        std::scoped_lock lock(mDisplayLock);
        if (!mPacesetterDisplayId) return true;
        newPacesetterId = selectPacesetterDisplayLocked();
        return *newPacesetterId != *mPacesetterDisplayId;
    }();

    if (shouldUpdatePacesetter) {
        demotePacesetterDisplay(promotionParams);
        promotePacesetterDisplay(promotionParams, newPacesetterId);
    } else {
        std::scoped_lock lock(mDisplayLock);
        updateVirtualDisplayRatesLocked();
    }

    if (const auto physicalIdOpt = asPhysicalDisplayId(displayId)) {
        if (isNew) {
            if (FlagManager::getInstance().follower_arbitrary_refresh_rate_selection_combined()) {
                initializeIdleTimer(*physicalIdOpt);
                selector.startIdleTimer();

                startPowerTimer(*physicalIdOpt);
            }

            // Disable hardware VSYNC if the registration is new, as opposed to a renewal.
            onHardwareVsyncRequest(*physicalIdOpt, false);
        }

        dispatchHotplug(*physicalIdOpt, Hotplug::Connected);
    }
}

void Scheduler::unregisterDisplay(DisplayIdVariant displayId) {
    if (const auto* physicalId = std::get_if<PhysicalDisplayId>(&displayId)) {
        dispatchHotplug(*physicalId, Hotplug::Disconnected);
    }

    // TODO(b/543438455): Generalize this so that any display removal that does not change the
    // pacesetter avoids demote/promote cycles. We currently keep this optimization specific to
    // Virtual Displays to preserve legacy behavior for Physical Displays.
    const bool shouldUpdatePacesetter = [&]() REQUIRES(kMainThreadContext) {
        if (!FlagManager::getInstance().vd_aware_scheduler() || asPhysicalDisplayId(displayId)) {
            return true;
        }
        std::scoped_lock lock(mDisplayLock);
        return mPacesetterDisplayId == displayId;
    }();

    const PromotionParams kPromotionParams = {
            .toggleIdleTimer = !FlagManager::getInstance()
                                        .follower_arbitrary_refresh_rate_selection_combined()};
    if (shouldUpdatePacesetter) {
        demotePacesetterDisplay(kPromotionParams);
    }

    RefreshRateSelectorPtr selectorPtr;
    {
        std::scoped_lock lock(mDisplayLock);

        if (FlagManager::getInstance().follower_arbitrary_refresh_rate_selection_combined()) {
            mDisplays.get(displayId).transform(ftl::unit_fn([&selectorPtr](Display& display) {
                selectorPtr = std::move(display.selectorPtr);
            }));
        }

        mDisplays.erase(displayId);

        // Do not allow removing the final display. Code in the scheduler expects
        // there to be at least one display. (This may be relaxed in the future with
        // headless virtual display.)
        LOG_ALWAYS_FATAL_IF(mDisplays.empty(), "Cannot unregister all displays!");

        if (mForcedPacesetterDisplayId == displayId) {
            mForcedPacesetterDisplayId.reset();
        }
    }

    if (selectorPtr) {
        // Idle timer should not be stopped while holding the `mDisplayLock` to avoid deadlock
        // caused by the timer callback also trying to acquire it.
        selectorPtr->stopIdleTimer();
    }

    if (shouldUpdatePacesetter) {
        promotePacesetterDisplay(kPromotionParams);
    }

    {
        std::scoped_lock lock(mPolicyLock);
        mPolicy.modeOpt.erase(displayId);
        mPolicy.emittedModeOpt.erase(displayId);

        if (const auto* physicalId = std::get_if<PhysicalDisplayId>(&displayId)) {
            mPolicy.idleTimers.erase(*physicalId);
            mPolicy.displayPowerTimers.erase(*physicalId);
            mPolicy.displayPowerModes.erase(*physicalId);

            mDisplayPowerTimers.erase(*physicalId);
        }
    }
}

void Scheduler::run() {
    while (true) {
        waitMessage();
    }
}

void Scheduler::onFrameSignal(ICompositor& compositor, VsyncId vsyncId,
                              TimePoint expectedVsyncTime) {
    const auto debugPresentDelay = mDebugPresentDelay.load();
    mDebugPresentDelay.store(std::nullopt);

    const FrameTargeter::BeginFrameArgs beginFrameArgs =
            {.frameBeginTime = mClock->now(),
             .vsyncId = vsyncId,
             .expectedVsyncTime = expectedVsyncTime,
             .sfWorkDuration = mVsyncModulator->getVsyncConfig().sfWorkDuration,
             .hwcMinWorkDuration = getCurrentVsyncConfigs().hwcMinWorkDuration,
             .debugPresentTimeDelay = debugPresentDelay};

    ftl::NonNull<const Display*> pacesetterPtr = pacesetterPtrLocked();
    pacesetterPtr->targeterPtr->beginFrame(beginFrameArgs, *pacesetterPtr->schedulePtr);

    ui::DisplayVector<DisplayId> presentableDisplays = {asDisplayId(pacesetterPtr->displayId)};
    {
        FrameTargets targets;
        targets.try_emplace(pacesetterPtr->displayId, &pacesetterPtr->targeterPtr->target());

        const bool followerDisplayBackpressure =
                FlagManager::getInstance().follower_display_backpressure_combined();
        if (!followerDisplayBackpressure) {
            expectedVsyncTime = pacesetterPtr->targeterPtr->target().expectedPresentTime();
        }

        for (const auto& [id, display] : mDisplays) {
            if (id == pacesetterPtr->displayId) continue;

            auto followerBeginFrameArgs = beginFrameArgs;
            const TimePoint nextFollowerVsync =
                    display.schedulePtr->vsyncDeadlineAfter(expectedVsyncTime);
            followerBeginFrameArgs.expectedVsyncTime = nextFollowerVsync;

            FrameTargeter& targeter = *display.targeterPtr;
            // TODO(b/480207885): Handle backpressure for Virtual Displays separately in a
            // follow-up CL by skipping composition if the VD's BufferQueue is full and would
            // block if a buffer were dequeued. Present fences do not apply to VDs.
            if (followerDisplayBackpressure && !isLockstepFollowerLocked(id) &&
                !isVirtualDisplayId(id)) {
                const size_t pendingFenceCount =
                        targeter.countPresentFencesPendingAt(beginFrameArgs.frameBeginTime);
                const TimePoint nextFollowerVsync =
                        display.schedulePtr->vsyncDeadlineAfter(beginFrameArgs.frameBeginTime);
                const bool isNextFollowerVsyncBeforeNextPacesetterVsync =
                        nextFollowerVsync < expectedVsyncTime;
                if (pendingFenceCount > 0 &&
                    // Tolerate the temporary lockup caused by backpressure if there's one pending
                    // present, and the vsync is anticipated to happen before the next pacesetter
                    // vsync, as it will resolve itself before the next pacesetter present.
                    !(pendingFenceCount == 1 && isNextFollowerVsyncBeforeNextPacesetterVsync)) {
                    SFTRACE_FORMAT_INSTANT("Avoiding backpressure for follower display %lu",
                                           asDisplayId(id).value);
                    continue;
                }
            }

            targeter.beginFrame(followerBeginFrameArgs, *display.schedulePtr);
            targets.try_emplace(id, &targeter.target());
            presentableDisplays.push_back(asDisplayId(id));
        }

        if (!compositor.commit(pacesetterPtr->displayId, targets)) {
            if (const auto physicalIdOpt = asPhysicalDisplayId(pacesetterPtr->displayId)) {
                compositor.sendNotifyExpectedPresentHint(*physicalIdOpt);
            }
            mSchedulerCallback.onCommitNotComposited();
            return;
        }
    }

    // The pacesetter may have changed or been registered anew during commit.
    pacesetterPtr = pacesetterPtrLocked();

    FrameTargeters targeters;
    targeters.try_emplace(pacesetterPtr->displayId, pacesetterPtr->targeterPtr.get());

    for (auto& [id, display] : mDisplays) {
        if (id == pacesetterPtr->displayId) continue;
        if (!ftl::contains(presentableDisplays, asDisplayId(id))) continue;

        FrameTargeter& targeter = *display.targeterPtr;
        targeters.try_emplace(id, &targeter);
    }

    if (CC_UNLIKELY(mPacesetterFrameDurationFractionToSkip > 0.f)) {
        const auto period = pacesetterPtr->targeterPtr->target().expectedFrameDuration();
        const auto skipDuration = Duration::fromNs(
                static_cast<nsecs_t>(period.ns() * mPacesetterFrameDurationFractionToSkip));
        SFTRACE_FORMAT("Injecting jank for %f%% of the frame (%" PRId64 " ns)",
                       mPacesetterFrameDurationFractionToSkip * 100, skipDuration.ns());
        std::this_thread::sleep_for(skipDuration);
        mPacesetterFrameDurationFractionToSkip = 0.f;
    }

    const auto resultsPerDisplay = compositor.composite(pacesetterPtr->displayId, targeters);
    if (const auto physicalIdOpt = asPhysicalDisplayId(pacesetterPtr->displayId)) {
        compositor.sendNotifyExpectedPresentHint(*physicalIdOpt);
    }
    compositor.sample();

    for (const auto& [id, targeter] : targeters) {
        const auto resultOpt = resultsPerDisplay.get(id);
        LOG_ALWAYS_FATAL_IF(!resultOpt);
        targeter->endFrame(*resultOpt);
    }
}

std::optional<Fps> Scheduler::getFrameRateOverride(uid_t uid) const {
    const bool supportsFrameRateOverrideByContent =
            pacesetterSelectorPtr()->supportsAppFrameRateOverrideByContent();
    return mFrameRateOverrideMappings
            .getFrameRateOverrideForUid(uid, supportsFrameRateOverrideByContent);
}

bool Scheduler::isVsyncValid(TimePoint expectedVsyncTime, uid_t uid,
                             const std::shared_ptr<VsyncSchedule>& vsyncSchedule) const {
    const auto schedule = vsyncSchedule ? vsyncSchedule : getVsyncSchedule();
    if (!schedule) {
        return true;
    }

    if (!FlagManager::getInstance().bugfix_vsync_predictor_phase_mismatch()) {
        const auto frameRate = getFrameRateOverride(uid);
        if (!frameRate.has_value()) {
            return true;
        }

        if (CC_UNLIKELY(SFTRACE_ENABLED())) {
            SFTRACE_FORMAT("%s uid: %d frameRate: %s", __func__, uid,
                           to_string(*frameRate).c_str());
        }

        return schedule->getTracker().isVSyncInPhase(expectedVsyncTime.ns(), *frameRate);
    }
    return schedule->getTracker().isVsyncValid(expectedVsyncTime, uid);
}

bool Scheduler::isVsyncInPhase(TimePoint expectedVsyncTime, Fps frameRate) const {
    return getVsyncSchedule()->getTracker().isVSyncInPhase(expectedVsyncTime.ns(), frameRate);
}

bool Scheduler::throttleVsync(android::TimePoint expectedPresentTime, uid_t uid,
                              const std::shared_ptr<VsyncSchedule>& vsyncSchedule) {
    return !isVsyncValid(expectedPresentTime, uid, vsyncSchedule);
}

Period Scheduler::getVsyncPeriod(uid_t uid) {
    const auto [refreshRate, period] = [this] {
        std::scoped_lock lock(mDisplayLock);
        const auto pacesetterOpt = pacesetterDisplayLocked();
        LOG_ALWAYS_FATAL_IF(!pacesetterOpt);
        const Display& pacesetter = *pacesetterOpt;
        const FrameRateMode& frameRateMode = pacesetter.selectorPtr->getActiveMode();
        const auto refreshRate = frameRateMode.fps;
        const auto displayVsync = frameRateMode.modePtr->getVsyncRate();
        const auto numPeriod = RefreshRateSelector::getFrameRateDivisor(displayVsync, refreshRate);
        return std::make_pair(refreshRate, numPeriod * pacesetter.schedulePtr->period());
    }();

    const Period currentPeriod = period != Period::zero() ? period : refreshRate.getPeriod();

    const auto frameRate = getFrameRateOverride(uid);
    if (!frameRate.has_value()) {
        return currentPeriod;
    }

    const auto divisor = RefreshRateSelector::getFrameRateDivisor(refreshRate, *frameRate);
    if (divisor <= 1) {
        return currentPeriod;
    }

    // TODO(b/299378819): the casting is not needed, but we need a flag as it might change
    // behaviour.
    return Period::fromNs(currentPeriod.ns() * divisor);
}
void Scheduler::onExpectedPresentTimePosted(TimePoint expectedPresentTime) {
    const auto frameRateMode = [this] {
        std::scoped_lock lock(mDisplayLock);
        const auto pacesetterOpt = pacesetterDisplayLocked();
        const Display& pacesetter = *pacesetterOpt;
        return pacesetter.selectorPtr->getActiveMode();
    }();

    if (frameRateMode.modePtr->getVrrConfig()) {
        mSchedulerCallback.onExpectedPresentTimePosted(expectedPresentTime, frameRateMode.modePtr,
                                                       frameRateMode.fps);
    }
}

void Scheduler::createEventThread(TokenManager* tokenManager, std::chrono::nanoseconds workDuration,
                                  std::chrono::nanoseconds readyDuration) {
    mEventThread =
            std::make_unique<android::impl::EventThread>("app", getVsyncSchedule(), tokenManager,
                                                         *this, workDuration, readyDuration);
}

sp<IDisplayEventConnection> Scheduler::createDisplayEventConnection(
        EventRegistrationFlags eventRegistration, const sp<IBinder>& layerHandle) {
    const auto connection = mEventThread->createEventConnection(eventRegistration);
    const auto layerId = static_cast<int32_t>(LayerHandle::getLayerId(layerHandle));

    if (layerId != static_cast<int32_t>(UNASSIGNED_LAYER_ID)) {
        // TODO(b/290409668): Moving the choreographer attachment to be a transaction that will be
        // processed on the main thread.
        mSchedulerCallback.onChoreographerAttached();

        std::scoped_lock lock(mChoreographerLock);
        const auto [iter, emplaced] =
                mAttachedChoreographers.emplace(layerId,
                                                AttachedChoreographers{Fps(), {connection}});
        if (!emplaced) {
            iter->second.connections.emplace(connection);
            connection->frameRate = iter->second.frameRate;
        }
    }
    return connection;
}

void Scheduler::dispatchHotplug(PhysicalDisplayId displayId, Hotplug hotplug) {
    if (hasEventThreads()) {
        mEventThread->onHotplugReceived(displayId, hotplug == Hotplug::Connected);
    }
}

void Scheduler::dispatchHotplugError(int32_t errorCode) {
    if (hasEventThreads()) {
        mEventThread->onHotplugConnectionError(errorCode);
    }
}

void Scheduler::enableSyntheticVsync(bool enable) {
    mEventThread->enableSyntheticVsync(enable);
}

void Scheduler::omitVsyncDispatching(bool omitted) {
    mEventThread->omitVsyncDispatching(omitted);
}

std::pair<FrameRateMode, std::vector<FrameRateOverride>> Scheduler::getFrameRateOverrides() {
    const auto [activeMode, supportsFrameRateOverrideByContent] = [this] {
        std::scoped_lock lock(mDisplayLock);
        const auto pacesetterOpt = pacesetterDisplayLocked();
        LOG_ALWAYS_FATAL_IF(!pacesetterOpt);
        const Display& pacesetter = *pacesetterOpt;
        return std::make_pair(pacesetter.selectorPtr->getActiveMode(),
                              pacesetter.selectorPtr->supportsAppFrameRateOverrideByContent());
    }();

    return {activeMode,
            mFrameRateOverrideMappings.getAllFrameRateOverrides(
                    supportsFrameRateOverrideByContent)};
}

void Scheduler::onFrameRateOverridesChanged() {
    const auto pacesetterId = [this] {
        std::scoped_lock lock(mDisplayLock);
        return FTL_FAKE_GUARD(kMainThreadContext, *mPacesetterDisplayId);
    }();
    if (const auto physicalIdOpt = asPhysicalDisplayId(pacesetterId)) {
        auto [pacesetterMode, overrides] = getFrameRateOverrides();
        const auto vsyncConfigSet = getVsyncConfigsForRefreshRate(pacesetterMode.fps);
        if (FlagManager::getInstance().bugfix_vsync_predictor_phase_mismatch()) {
            getVsyncSchedule()->getTracker().setFrameRateOverrides(overrides);
        }
        mEventThread->onModeAndFrameRateOverridesChanged(*physicalIdOpt, pacesetterMode,
                                                         std::move(overrides),
                                                         pacesetterSelectorPtr()
                                                                 ->getSupportedFrameRates(),
                                                         vsyncConfigSet);
    } else {
        // TODO(b/518816068): Migrate these events to IDisplayEventListener, where VDs are
        // identified by their IBinder token rather than their nonexistent PhysicalDisplayId.
    }
}

void Scheduler::onHdcpLevelsChanged(PhysicalDisplayId displayId, int32_t connectedLevel,
                                    int32_t maxLevel) {
    mEventThread->onHdcpLevelsChanged(displayId, connectedLevel, maxLevel);
}

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-value" // b/369277774
bool Scheduler::updatePolicyContentRequirements(DisplayIdVariant displayId,
                                                const FrameRateMode& mode,
                                                bool forceRecomputeContentRequirements) {
    const bool isPacesetter =
            FTL_FAKE_GUARD(kMainThreadContext,
                           (std::scoped_lock(mDisplayLock), displayId == mPacesetterDisplayId));

    const bool followerArbitraryRefreshRate =
            FlagManager::getInstance().follower_arbitrary_refresh_rate_selection_combined();
    if (isPacesetter || followerArbitraryRefreshRate) {
        std::lock_guard<std::mutex> lock(mPolicyLock);
        mPolicy.emittedModeOpt[displayId] = mode;

        if (forceRecomputeContentRequirements) {
            // Invalidate content based refresh rate selection so it could be calculated
            // again for the new refresh rate.
            if (FlagManager::getInstance().bugfix_force_recompute_content_requirements()) {
                mPolicy.contentRequirementsWithFix.forceRecompute();
            } else {
                mPolicy.contentRequirementsBuggy.clear();
            }
        }
    }
    return isPacesetter;
}
#pragma clang diagnostic pop

bool Scheduler::onDisplayModeChanged(DisplayIdVariant displayId, const FrameRateMode& mode,
                                     bool forceRecomputeContentRequirements) {
    updatePolicyContentRequirements(displayId, mode, forceRecomputeContentRequirements);
    return onDisplayModeAndFrameRateOverridesChanged(displayId, mode,
                                                     forceRecomputeContentRequirements);
}

bool Scheduler::onDisplayModeAndFrameRateOverridesChanged(DisplayIdVariant displayId,
                                                          const FrameRateMode& mode,
                                                          bool forceRecomputeContentRequirements) {
    const bool isPacesetter =
            updatePolicyContentRequirements(displayId, mode, forceRecomputeContentRequirements);

    if (hasEventThreads()) {
        const auto [id, supportedFrameRates] =
                [&]() -> std::pair<DisplayIdVariant, std::vector<float>> {
            std::scoped_lock lock(mDisplayLock);
            if (FlagManager::getInstance().bugfix_on_display_mode_changed_display_id()) {
                return {displayId, selectorPtrLocked(displayId)->getSupportedFrameRates()};
            }

            const auto pacesetterId = FTL_FAKE_GUARD(kMainThreadContext, *mPacesetterDisplayId);
            return {pacesetterId, pacesetterSelectorPtrLocked()->getSupportedFrameRates()};
        }();
        const auto vsyncConfigSet = getVsyncConfigsForRefreshRate(mode.fps);
        const auto [_, overrides] = getFrameRateOverrides();
        if (const auto physicalIdOpt = asPhysicalDisplayId(id)) {
            mEventThread->onModeAndFrameRateOverridesChanged(*physicalIdOpt, mode, overrides,
                                                             supportedFrameRates, vsyncConfigSet);
        } else {
            // TODO(b/518816068): Migrate these events to IDisplayEventListener, where VDs are
            // identified by their IBinder token rather than their nonexistent PhysicalDisplayId.
        }
    }

    return isPacesetter;
}

void Scheduler::onDisplayModeRejected(PhysicalDisplayId displayId, DisplayModeId modeId) {
    if (hasEventThreads()) {
        mEventThread->onModeRejected(displayId, modeId);
    }
}

void Scheduler::emitPacesetterModeChangeIfNeeded() {
    const auto pacesetterId = getPacesetterDisplayId();
    const auto physicalIdOpt = asPhysicalDisplayId(pacesetterId);
    // TODO(b/518816068): Remove the !physicalIdOpt check and allow emitting mode
    // change events for Virtual Displays once IDisplayEventListener is updated to support VDs.
    if (!physicalIdOpt || !mPolicy.modeOpt[pacesetterId] || !mPolicy.emittedModeOpt[pacesetterId]) {
        ALOGW("No mode change to emit");
        return;
    }

    const auto& mode = *mPolicy.modeOpt[pacesetterId];

    if (mode != pacesetterSelectorPtr()->getActiveMode()) {
        // A mode change is pending. The event will be emitted when the mode becomes active.
        return;
    }

    if (mode == *mPolicy.emittedModeOpt[pacesetterId]) {
        // The event was already emitted.
        return;
    }

    mPolicy.emittedModeOpt[pacesetterId] = mode;

    if (hasEventThreads()) {
        const auto vsyncConfigSet = getVsyncConfigsForRefreshRate(mode.fps);
        const auto [pacesetterMode, overrides] = getFrameRateOverrides();
        mEventThread->onModeAndFrameRateOverridesChanged(*physicalIdOpt, mode, overrides,
                                                         pacesetterSelectorPtr()
                                                                 ->getSupportedFrameRates(),
                                                         vsyncConfigSet);
    }
}

void Scheduler::dump(std::string& result) const {
    mEventThread->dump(result);
}

void Scheduler::setDuration(std::chrono::nanoseconds workDuration,
                            std::chrono::nanoseconds readyDuration) {
    if (hasEventThreads()) {
        mEventThread->setDuration(workDuration, readyDuration);
    }
}

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-value" // b/369277774
void Scheduler::updatePhaseConfiguration(DisplayIdVariant displayId, Fps refreshRate) {
    const bool isPacesetter =
            FTL_FAKE_GUARD(kMainThreadContext,
                           (std::scoped_lock(mDisplayLock), displayId == mPacesetterDisplayId));
    if (!isPacesetter) return;

    mRefreshRateStats->setRefreshRate(refreshRate);
    const auto currentConfigs = [=, this] {
        std::scoped_lock lock{mVsyncConfigLock};
        mVsyncConfiguration->setRefreshRateFps(refreshRate);
        return mVsyncConfiguration->getCurrentConfigs();
    }();
    setVsyncConfig(mVsyncModulator->setVsyncConfigSet(currentConfigs));
}
#pragma clang diagnostic pop

void Scheduler::setVsyncConfiguration(const FrameRateMode& mode,
                                      std::unique_ptr<VsyncConfiguration> newConfig) {
    const auto currentConfigs = [&] {
        std::scoped_lock lock{mVsyncConfigLock};
        mVsyncConfiguration = std::move(newConfig);
        return mVsyncConfiguration->getCurrentConfigs();
    }();
    setVsyncConfig(mVsyncModulator->setVsyncConfigSet(currentConfigs));
    onDisplayModeAndFrameRateOverridesChanged(mode.modePtr->getDisplayIdVariant(), mode,
                                              /*clearContentRequirements*/ false);
}

void Scheduler::reloadPhaseConfiguration(const FrameRateMode& mode, Duration minSfDuration,
                                         Duration maxSfDuration, Duration appDuration) {
    setVsyncConfiguration(mode,
                          std::make_unique<impl::WorkDuration>(mode.fps, minSfDuration,
                                                               maxSfDuration, appDuration));
}

void Scheduler::resetPhaseConfiguration(const FrameRateMode& mode) {
    if (android::base::GetBoolProperty("debug.sf.use_phase_offsets_as_durations", false)) {
        setVsyncConfiguration(mode, std::make_unique<impl::WorkDuration>(mode.fps));
    } else {
        setVsyncConfiguration(mode, std::make_unique<impl::PhaseOffsets>(mode.fps));
    }
}

void Scheduler::setActiveDisplayPowerModeForRefreshRateStats(hal::PowerMode powerMode) {
    mRefreshRateStats->setPowerMode(powerMode);
}

void Scheduler::setVsyncConfig(const VsyncConfig& config) {
    setDuration(/* workDuration */ config.appWorkDuration,
                /* readyDuration */ config.sfWorkDuration);
    setDuration(config.sfWorkDuration);
}

void Scheduler::enableHardwareVsync(PhysicalDisplayId id) {
    auto schedule = getVsyncSchedule(id);
    LOG_ALWAYS_FATAL_IF(!schedule);
    schedule->enableHardwareVsync();
}

void Scheduler::disableHardwareVsync(PhysicalDisplayId id, bool disallow) {
    auto schedule = getVsyncSchedule(id);
    LOG_ALWAYS_FATAL_IF(!schedule);
    schedule->disableHardwareVsync(disallow);
}

void Scheduler::resyncAllToHardwareVsync(bool allowToEnable) {
    SFTRACE_CALL();
    std::scoped_lock lock(mDisplayLock);
    ftl::FakeGuard guard(kMainThreadContext);

    for (const auto& [id, display] : mDisplays) {
        if (display.powerMode != hal::PowerMode::OFF) {
            if (const auto* physicalId = std::get_if<PhysicalDisplayId>(&display.displayId)) {
                resyncToHardwareVsyncLocked(*physicalId, allowToEnable);
            }
        }
    }
}

void Scheduler::resyncToHardwareVsyncLocked(PhysicalDisplayId id, bool allowToEnable,
                                            DisplayModePtr modePtr) {
    const auto displayOpt = mDisplays.get(id);
    if (!displayOpt) {
        ALOGW("%s: Invalid display %s!", __func__, to_string(id).c_str());
        return;
    }
    const Display& display = *displayOpt;

    if (display.schedulePtr->isHardwareVsyncAllowed(allowToEnable)) {
        if (!modePtr) {
            modePtr = display.selectorPtr->getActiveMode().modePtr.get();
        }
        if (modePtr->getVsyncRate().isValid()) {
            constexpr bool kForce = false;
            display.schedulePtr->onDisplayModeChanged(ftl::as_non_null(modePtr), kForce);
        }
    }
}

void Scheduler::onHardwareVsyncRequest(PhysicalDisplayId id, bool enabled) {
    static const auto& whence = __func__;
    SFTRACE_NAME(ftl::Concat(whence, ' ', id.value, ' ', enabled).c_str());

    // On main thread to serialize reads/writes of pending hardware VSYNC state.
    static_cast<void>(
            schedule([=, this]() FTL_FAKE_GUARD(mDisplayLock) FTL_FAKE_GUARD(kMainThreadContext) {
                SFTRACE_NAME(ftl::Concat(whence, ' ', id.value, ' ', enabled).c_str());

                if (const auto displayOpt = mDisplays.get(id)) {
                    auto& display = displayOpt->get();
                    display.schedulePtr->setPendingHardwareVsyncState(enabled);

                    if (display.powerMode != hal::PowerMode::OFF) {
                        mSchedulerCallback.requestHardwareVsync(id, enabled);
                    }
                }
            }));
}

void Scheduler::resyncToMode(const FrameRateMode& mode, ResyncToModeOpts opts) {
    const auto physicalIdOpt = asPhysicalDisplayId(mode.modePtr->getDisplayIdVariant());
    if (!physicalIdOpt) return;

    constexpr bool kAllowToEnable = true;
    resyncToHardwareVsync(*physicalIdOpt, kAllowToEnable, mode.modePtr.get());

    const Fps renderRate = [&]() {
        if (opts == ResyncToModeOpts::PeakRenderRate) {
            std::scoped_lock lock(mDisplayLock);
            return selectorPtrLocked(*physicalIdOpt)->getActiveMode().fps;
        } else {
            return mode.fps;
        }
    }();

    constexpr bool kApplyImmediately = true;
    setRenderRate(*physicalIdOpt, renderRate, kApplyImmediately);
    updatePhaseConfiguration(*physicalIdOpt, mode.fps);
}

void Scheduler::setRenderRate(DisplayIdVariant id, Fps renderRate, bool applyImmediately) {
    std::scoped_lock lock(mDisplayLock);
    ftl::FakeGuard guard(kMainThreadContext);

    const auto displayOpt = mDisplays.get(id);
    if (!displayOpt) {
        ALOGW("%s: Invalid display %s!", __func__, to_string(id).c_str());
        return;
    }
    const Display& display = *displayOpt;
    const auto activeMode = display.selectorPtr->getActiveMode();

    using fps_approx_ops::operator!=;
    LOG_ALWAYS_FATAL_IF(renderRate != activeMode.fps,
                        "Mismatch in render frame rates. Selector: %s, Scheduler: %s, Display: "
                        "%s",
                        to_string(activeMode.fps).c_str(), to_string(renderRate).c_str(),
                        to_string(id).c_str());

    ALOGV("%s %s (%s)", __func__, to_string(renderRate).c_str(),
          to_string(activeMode.modePtr->getVsyncRate()).c_str());

    std::vector<FrameRateOverride> overrides = mFrameRateOverrideMappings.getAllFrameRateOverrides(
            display.selectorPtr->supportsAppFrameRateOverrideByContent());
    display.schedulePtr->getTracker().setRenderRate(renderRate, applyImmediately, overrides);
}

bool Scheduler::isLockstepFollower(DisplayIdVariant id) const {
    std::scoped_lock lock(mDisplayLock);
    ftl::FakeGuard guard(kMainThreadContext);
    return isLockstepFollowerLocked(id);
}

bool Scheduler::isLockstepFollowerLocked(DisplayIdVariant id) const {
    const auto displayOpt = mDisplays.get(id);
    if (!displayOpt) {
        ALOGW("%s: Invalid display %s!", __func__, to_string(id).c_str());
        return false;
    }
    const Display& display = *displayOpt;

    const Fps pacesetterRefreshRate = pacesetterSelectorPtrLocked()->getActiveMode().fps;
    const Fps followerRefreshRate = display.selectorPtr->getActiveMode().modePtr->getVsyncRate();
    const float rateDiff = pacesetterRefreshRate.getValue() - followerRefreshRate.getValue();

    constexpr float kRefreshRateEpsilon = 0.1f;
    return rateDiff < kRefreshRateEpsilon;
}

Fps Scheduler::getNextFrameInterval(DisplayIdVariant id,
                                    TimePoint currentExpectedPresentTime) const {
    std::scoped_lock lock(mDisplayLock);
    ftl::FakeGuard guard(kMainThreadContext);

    const auto displayOpt = mDisplays.get(id);
    if (!displayOpt) {
        ALOGW("%s: Invalid display %s!", __func__, to_string(id).c_str());
        return Fps{};
    }
    const Display& display = *displayOpt;
    const Duration threshold =
            display.selectorPtr->getActiveMode().modePtr->getVsyncRate().getPeriod() / 2;
    const TimePoint nextVsyncTime =
            display.schedulePtr->vsyncDeadlineAfter(currentExpectedPresentTime + threshold,
                                                    currentExpectedPresentTime);
    const Duration frameInterval = nextVsyncTime - currentExpectedPresentTime;
    return Fps::fromPeriodNsecs(frameInterval.ns());
}

void Scheduler::resync(ResyncCaller caller) {
    static constexpr int64_t kDefaultResyncOnChoreographerTimeout = ms2ns(750);
    static const int64_t resyncOnTxTimeout =
            sysprop::resync_on_tx_timeout(VSyncTracker::kPredictorThreshold.ns());
    static const int64_t resyncOnChoreographerTimeout =
            sysprop::resync_on_choreographer_timeout(kDefaultResyncOnChoreographerTimeout);

    const nsecs_t now = systemTime();
    const nsecs_t last = (caller == ResyncCaller::Transaction) ? mLastResyncTimeOnTx.exchange(now)
                                                    : mLastResyncTime.exchange(now);
    const nsecs_t ignoreDelay = (caller == ResyncCaller::Transaction) ? resyncOnTxTimeout
                                                        : resyncOnChoreographerTimeout;

    if (ignoreDelay != 0 && now - last > ignoreDelay) {
        resyncAllToHardwareVsync(false /* allowToEnable */);
    }
}

bool Scheduler::addResyncSample(PhysicalDisplayId id, nsecs_t timestamp,
                                std::optional<nsecs_t> hwcVsyncPeriodIn,
                                VSyncTracker::VsyncTimeSource source) {
    if (source == VSyncTracker::VsyncTimeSource::PresentFence ||
        source == VSyncTracker::VsyncTimeSource::Unknown) {
        LOG_ALWAYS_FATAL("Invalid VsyncTimeSource for addResyncSample: %s",
                         ftl::enum_string(source).c_str());
        return false;
    }

    const auto hwcVsyncPeriod = ftl::Optional(hwcVsyncPeriodIn).transform([](nsecs_t nanos) {
        return Period::fromNs(nanos);
    });
    auto schedule = getVsyncSchedule(id);
    if (!schedule) {
        ALOGW("%s: Invalid display %s!", __func__, to_string(id).c_str());
        return false;
    }
    return schedule->addResyncSample(TimePoint::fromNs(timestamp), hwcVsyncPeriod, source);
}

void Scheduler::addPresentFence(PhysicalDisplayId id, std::shared_ptr<FenceTime> fence) {
    SFTRACE_NAME(ftl::Concat(__func__, ' ', id.value).c_str());
    const auto scheduleOpt =
            (ftl::FakeGuard(mDisplayLock), mDisplays.get(id)).and_then([](const Display& display) {
                return display.powerMode == hal::PowerMode::OFF
                        ? std::nullopt
                        : std::make_optional(display.schedulePtr);
            });

    if (!scheduleOpt) return;
    const auto& schedule = scheduleOpt->get();

    const bool needMoreSignals = schedule->getController().addPresentFence(std::move(fence));
    if (needMoreSignals) {
        schedule->enableHardwareVsync();
    } else {
        constexpr bool kDisallow = false;
        schedule->disableHardwareVsync(kDisallow);
    }
}

void Scheduler::registerLayer(Layer* layer, FrameRateCompatibility frameRateCompatibility) {
    // If the content detection feature is off, we still keep the layer history,
    // since we use it for other features (like Frame Rate API), so layers
    // still need to be registered.
    mLayerHistory.registerLayer(layer, mFeatures.test(Feature::kContentDetection),
                                frameRateCompatibility);
}

void Scheduler::deregisterLayer(Layer* layer) {
    mLayerHistory.deregisterLayer(layer);
}

void Scheduler::onLayerDestroyed(Layer* layer) {
    std::scoped_lock lock(mChoreographerLock);
    mAttachedChoreographers.erase(layer->getSequence());
}

void Scheduler::recordLayerHistory(int32_t id, const LayerProps& layerProps, nsecs_t presentTime,
                                   nsecs_t now, LayerHistory::LayerUpdateType updateType) {
    const bool canSwitch =
            FlagManager::getInstance().follower_arbitrary_refresh_rate_selection_combined()
            ? canAnySelectorSwitch()
            : pacesetterSelectorPtr()->canSwitch();

    if (canSwitch) {
        mLayerHistory.record(id, layerProps, presentTime, now, updateType);
    }
}

void Scheduler::setModeChangePending(PhysicalDisplayId displayId, bool pending) {
    std::scoped_lock lock(mDisplayLock);
    ftl::FakeGuard guard(kMainThreadContext);
    const auto displayOpt = mDisplays.get(displayId);
    if (!displayOpt) {
        ALOGW("%s: Invalid display %s!", __func__, to_string(displayId).c_str());
        return;
    }
    displayOpt->get().isModeChangePending = pending;

    mLayerHistory.setModeChangePending(
            std::any_of(mDisplays.cbegin(), mDisplays.cend(),
                        [](const auto& display) { return display.second.isModeChangePending; }));
}

void Scheduler::setDefaultFrameRateCompatibility(
        int32_t id, scheduler::FrameRateCompatibility frameRateCompatibility) {
    mLayerHistory.setDefaultFrameRateCompatibility(id, frameRateCompatibility,
                                                   mFeatures.test(Feature::kContentDetection));
}

void Scheduler::setLayerProperties(int32_t id, const android::scheduler::LayerProps& properties) {
    mLayerHistory.setLayerProperties(id, properties);
}

bool Scheduler::canAnySelectorSwitch() const {
    std::scoped_lock lock(mDisplayLock);
    ftl::FakeGuard guard(kMainThreadContext);

    for (const auto& [_, display] : mDisplays) {
        if (display.powerMode != hal::PowerMode::ON) {
            continue;
        }
        if (display.selectorPtr->canSwitch()) {
            return true;
        }
    }
    return true;
}

void Scheduler::chooseRefreshRateForContent(
        const surfaceflinger::frontend::LayerHierarchy* hierarchy,
        bool updateAttachedChoreographer) {
    const bool canSwitch =
            FlagManager::getInstance().follower_arbitrary_refresh_rate_selection_combined()
            ? canAnySelectorSwitch()
            : pacesetterSelectorPtr()->canSwitch();

    if (!canSwitch) return;

    SFTRACE_CALL();

    LayerHistory::Summary summary = mLayerHistory.summarize(systemTime());
    if (FlagManager::getInstance().bugfix_force_recompute_content_requirements()) {
        applyPolicy(&Policy::contentRequirementsWithFix, std::move(summary));
    } else {
        applyPolicy(&Policy::contentRequirementsBuggy, std::move(summary));
    }

    if (updateAttachedChoreographer) {
        LOG_ALWAYS_FATAL_IF(!hierarchy);

        // update the attached choreographers after we selected the render rate.
        const ftl::Optional<FrameRateMode> modeOpt = [&] {
            std::scoped_lock lock(mPolicyLock);
            ftl::FakeGuard guard(mDisplayLock);
            return mPolicy.modeOpt[*mPacesetterDisplayId];
        }();

        if (modeOpt) {
            updateAttachedChoreographers(*hierarchy, modeOpt->fps);
        }
    }
}

// TODO: b/430651973 - Reset idle timers on a per-display basis once SF supports per-display damage.
void Scheduler::resetAllIdleTimers() {
    std::scoped_lock lock(mDisplayLock);
    ftl::FakeGuard guard(kMainThreadContext);
    for (auto& [_, display] : mDisplays) {
        display.selectorPtr->resetIdleTimer();
    }
}

void Scheduler::onTouchHint() {
    if (mTouchTimer) {
        mTouchTimer->reset();
        pacesetterSelectorPtr()->resetKernelIdleTimer();
    }
}

bool Scheduler::setDisplayPowerMode(DisplayIdVariant id, hal::PowerMode powerMode) {
    {
        std::scoped_lock lock(mDisplayLock);

        const auto displayOpt = mDisplays.get(id);
        LOG_ALWAYS_FATAL_IF(!displayOpt);
        auto& display = displayOpt->get();

        display.powerMode = powerMode;
        display.schedulePtr->getController().setDisplayPowerMode(powerMode);
    }

    // The power mode needs to be updated before we try to update the pacesetter.
    const bool didPacesetterChange = designatePacesetterDisplay();

    if (const auto* physicalId = std::get_if<PhysicalDisplayId>(&id)) {
        const bool isPacesetter = (ftl::FakeGuard(mDisplayLock), mPacesetterDisplayId == id);
        if (isPacesetter ||
            FlagManager::getInstance().follower_arbitrary_refresh_rate_selection_combined()) {
            {
                std::scoped_lock lock(mPolicyLock);
                mPolicy.displayPowerModes.emplace_or_replace(*physicalId, powerMode);
            }

            mDisplayPowerTimers.get(*physicalId)
                    .transform(ftl::unit_fn(
                            [](std::unique_ptr<OneShotTimer>& timer) { timer->reset(); }));

            // Display Power event will boost the refresh rate to performance.
            // Clear Layer History to get fresh FPS detection
            mLayerHistory.clear();
        }
    }

    return didPacesetterChange;
}

auto Scheduler::getVsyncSchedule(std::optional<DisplayIdVariant> idOpt) const
        -> ConstVsyncSchedulePtr {
    std::scoped_lock lock(mDisplayLock);
    return getVsyncScheduleLocked(idOpt);
}

auto Scheduler::getVsyncScheduleLocked(std::optional<DisplayIdVariant> idOpt) const
        -> ConstVsyncSchedulePtr {
    ftl::FakeGuard guard(kMainThreadContext);

    if (!idOpt) {
        LOG_ALWAYS_FATAL_IF(!mPacesetterDisplayId, "Missing a pacesetter!");
        idOpt = mPacesetterDisplayId;
    }

    const auto displayOpt = mDisplays.get(*idOpt);
    if (!displayOpt) {
        return nullptr;
    }
    return displayOpt->get().schedulePtr;
}

void Scheduler::kernelIdleTimerCallback(PhysicalDisplayId displayId, TimerState state) {
    if (asPhysicalDisplayId(getPacesetterDisplayId()) != displayId) return;

    SFTRACE_INT("ExpiredKernelIdleTimer", static_cast<int>(state));
    Fps refreshRate;
    {
        std::scoped_lock lock(mDisplayLock);
        ftl::FakeGuard guard(kMainThreadContext);
        const auto displayOpt = mDisplays.get(displayId);
        if (!displayOpt) {
            ALOGW("%s: Invalid display %s!", __func__, to_string(displayId).c_str());
            return;
        }

        // TODO: b/145561154 - Clean up the kernel idle timer implementation and the refresh rate
        // magic number
        refreshRate = displayOpt->get().selectorPtr->getActiveMode().modePtr->getPeakFps();
    }

    constexpr Fps FPS_THRESHOLD_FOR_KERNEL_TIMER = 65_Hz;
    using namespace fps_approx_ops;

    if (state == TimerState::Reset && refreshRate > FPS_THRESHOLD_FOR_KERNEL_TIMER) {
        // If we're not in performance mode then the kernel timer shouldn't do
        // anything, as the refresh rate during DPU power collapse will be the
        // same.
        resyncAllToHardwareVsync(true /* allowToEnable */);
    } else if (state == TimerState::Expired && refreshRate <= FPS_THRESHOLD_FOR_KERNEL_TIMER) {
        // Disable HW VSYNC if the timer expired, as we don't need it enabled if
        // we're not pushing frames, and if we're in PERFORMANCE mode then we'll
        // need to update the VsyncController model anyway.
        std::scoped_lock lock(mDisplayLock);
        ftl::FakeGuard guard(kMainThreadContext);
        for (const auto& [id, display] : mDisplays) {
            if (asPhysicalDisplayId(id)) {
                constexpr bool kDisallow = false;
                display.schedulePtr->disableHardwareVsync(kDisallow);
            }
        }
    }

    mSchedulerCallback.kernelTimerChanged(displayId, state == TimerState::Expired);
}

void Scheduler::idleTimerCallback(PhysicalDisplayId displayId, TimerState state) {
    if (asPhysicalDisplayId(getPacesetterDisplayId()) != displayId) return;

    applyPolicy(&Policy::idleTimers, state, displayId);
    SFTRACE_INT("ExpiredIdleTimer", static_cast<int>(state));
}

void Scheduler::touchTimerCallback(TimerState state) {
    const TouchState touch = state == TimerState::Reset ? TouchState::Active : TouchState::Inactive;
    // Touch event will boost the refresh rate to performance.
    // Clear layer history to get fresh FPS detection.
    // NOTE: Instead of checking all the layers, we should be checking the layer
    // that is currently on top. b/142507166 will give us this capability.
    if (applyPolicy(&Policy::touch, touch).touch) {
        mLayerHistory.clear();
    }
    SFTRACE_INT("TouchState", static_cast<int>(touch));
}

void Scheduler::displayPowerTimerCallback(PhysicalDisplayId displayId, TimerState state) {
    applyPolicy(&Policy::displayPowerTimers, state, displayId);
    SFTRACE_INT("ExpiredDisplayPowerTimer", static_cast<int>(state));
}

void Scheduler::dump(utils::Dumper& dumper) const {
    using namespace std::string_view_literals;

    {
        utils::Dumper::Section section(dumper, "Features"sv);

        for (Feature feature : ftl::enum_range<Feature>()) {
            if (const auto flagOpt = ftl::flag_name(feature)) {
                dumper.dump(flagOpt->substr(1), mFeatures.test(feature));
            }
        }
    }
    {
        utils::Dumper::Section section(dumper, "Policy"sv);
        {
            std::scoped_lock lock(mDisplayLock);
            ftl::FakeGuard guard(kMainThreadContext);
            dumper.dump("pacesetterDisplayId"sv, mPacesetterDisplayId);
            dumper.dump("forcedPacesetterDisplayId"sv, mForcedPacesetterDisplayId);
        }
        dumper.dump("layerHistory"sv, mLayerHistory.dump());
        dumper.dump("touchTimer"sv, mTouchTimer.transform(&OneShotTimer::interval));
    }

    mFrameRateOverrideMappings.dump(dumper);
    dumper.eol();

    {
        std::scoped_lock lock{mVsyncConfigLock};
        mVsyncConfiguration->dump(dumper.out());
        dumper.eol();
    }

    mRefreshRateStats->dump(dumper.out());
    dumper.eol();

    std::scoped_lock lock(mDisplayLock);
    ftl::FakeGuard guard(kMainThreadContext);

    for (const auto& [id, display] : mDisplays) {
        const bool isPacesetter = id == mPacesetterDisplayId;
        utils::Dumper::Section
                section(dumper,
                        isPacesetter
                                ? ftl::Concat("Pacesetter Display ", asDisplayId(id).value).c_str()
                                : ftl::Concat("Follower Display ", asDisplayId(id).value).c_str());

        display.selectorPtr->dump(dumper);
        display.targeterPtr->dump(dumper);
        dumper.dump("isModeChangePending"sv, display.isModeChangePending);
        if (FlagManager::getInstance().follower_arbitrary_refresh_rate_selection_combined() ||
            isPacesetter) {
            if (const auto* physicalId = std::get_if<PhysicalDisplayId>(&display.displayId)) {
                dumper.dump("displayPowerTimer"sv,
                            mDisplayPowerTimers.get(*physicalId)
                                    .transform([](const std::unique_ptr<OneShotTimer>& timer) {
                                        return timer->interval();
                                    }));
            }
        }
        dumper.eol();
    }
}

void Scheduler::dumpVsync(std::string& out) const {
    std::scoped_lock lock(mDisplayLock);
    ftl::FakeGuard guard(kMainThreadContext);
    if (mPacesetterDisplayId) {
        base::StringAppendF(&out, "VsyncSchedule for pacesetter %s:\n",
                            to_string(*mPacesetterDisplayId).c_str());
        getVsyncScheduleLocked()->dump(out);
    }
    for (auto& [id, display] : mDisplays) {
        if (id == mPacesetterDisplayId) {
            continue;
        }
        base::StringAppendF(&out, "VsyncSchedule for follower %s:\n", to_string(id).c_str());
        display.schedulePtr->dump(out);
    }

    mVsyncModulator->dump(out);
}

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-value" // b/369277774
bool Scheduler::updateFrameRateOverrides(GlobalSignals consideredSignals, Fps displayRefreshRate) {
    std::scoped_lock lock(mPolicyLock);
    return updateFrameRateOverridesLocked(consideredSignals, displayRefreshRate);
}
#pragma clang diagnostic pop

bool Scheduler::updateFrameRateOverridesLocked(GlobalSignals consideredSignals,
                                               Fps displayRefreshRate) {
    if (consideredSignals.idle) return false;

    const auto frameRateOverrides = [&] REQUIRES(mPolicyLock) {
        if (FlagManager::getInstance().bugfix_force_recompute_content_requirements()) {
            return pacesetterSelectorPtr()
                    ->getFrameRateOverrides(mPolicy.contentRequirementsWithFix, displayRefreshRate,
                                            consideredSignals);
        }
        return pacesetterSelectorPtr()->getFrameRateOverrides(mPolicy.contentRequirementsBuggy,
                                                              displayRefreshRate,
                                                              consideredSignals);
    }();

    // Note that RefreshRateSelector::supportsFrameRateOverrideByContent is checked when querying
    // the FrameRateOverrideMappings rather than here.
    const bool changed =
            mFrameRateOverrideMappings.updateFrameRateOverridesByContent(frameRateOverrides);
    if (changed && FlagManager::getInstance().bugfix_vsync_predictor_phase_mismatch()) {
        const auto [_, overrides] = getFrameRateOverrides();
        getVsyncSchedule()->getTracker().setFrameRateOverrides(overrides);
    }
    return changed;
}

RefreshRateSelector* Scheduler::selectorPtrForLayerStack(ui::LayerStack stack) const {
    std::scoped_lock lock(mDisplayLock);

    if (FlagManager::getInstance().follower_arbitrary_refresh_rate_selection_combined()) {
        for (const auto& [_, display] : mDisplays) {
            RefreshRateSelector* selector = display.selectorPtr.get();
            if (selector && selector->getLayerFilter().layerStack == stack) {
                return selector;
            }
        }
    }

    // Fall back to the pacesetter's RefreshRateSelector
    return pacesetterSelectorPtrLocked().get();
}

void Scheduler::updateVirtualDisplayRatesLocked() {
    if (!FlagManager::getInstance().vd_aware_scheduler() || !mPacesetterDisplayId) {
        return;
    }

    const auto pacesetterId = *mPacesetterDisplayId;
    Fps pacesetterRate = 60_Hz;
    if (const auto pacesetterOpt = mDisplays.get(pacesetterId)) {
        const auto& display = pacesetterOpt->get();
        if (display.selectorPtr) {
            pacesetterRate = isVirtualDisplayId(pacesetterId)
                    ? display.virtualDisplayRequestedRefreshRate
                    : display.selectorPtr->getActiveMode().fps;
        }
    }

    for (auto& [displayId, display] : mDisplays) {
        if (!isVirtualDisplayId(displayId)) {
            continue;
        }

        const Fps requestedRate = display.virtualDisplayRequestedRefreshRate;
        const Fps targetRate = pacesetterId == displayId
                ? (requestedRate.isValid() ? requestedRate : 60_Hz)
                : RefreshRateSelector::getDivisorAlignedRate(pacesetterRate, requestedRate);

        if (isApproxEqual(display.selectorPtr->getActiveMode().fps, targetRate)) {
            continue;
        }

        // Update the virtual display's mode in its RefreshRateSelector to align its render
        // rate with a divisor of the pacesetter's refresh rate.
        DisplayModes newModes;
        DisplayModeId nextModeId(0);
        auto currentMode = display.selectorPtr->getActiveMode().modePtr;
        ui::Size resolution = currentMode->getResolution();

        auto newMode = DisplayMode::Builder(*asVirtualDisplayIdVariant(displayId))
                               .setId(nextModeId++)
                               .setResolution(resolution)
                               .setVsyncPeriod(targetRate.getPeriodNsecs())
                               .build();
        newModes.try_emplace(newMode->getId(), newMode);

        display.selectorPtr->updateDisplayModes(std::move(newModes), DisplayModeId(0));
        SFTRACE_INT(ftl::Concat("RenderRateFps_Virtual_Display: ", asDisplayId(displayId).value)
                            .c_str(),
                    targetRate.getIntValue());
    }
}

void Scheduler::promotePacesetterDisplay(PromotionParams params,
                                         std::optional<DisplayIdVariant> pacesetterId) {
    ftl::Optional<ConstDisplayRef> pacesetterOpt;
    {
        std::scoped_lock lock(mDisplayLock);
        pacesetterId = selectPacesetterDisplayLocked(pacesetterId);
        mPacesetterDisplayId = pacesetterId;

        // Update all Virtual Displays to match the new pacesetter role/rate
        updateVirtualDisplayRatesLocked();

        pacesetterOpt = pacesetterDisplayLocked();
    }

    ALOGI("Display %s is the pacesetter", to_string(*pacesetterId).c_str());

    if (!pacesetterOpt.has_value()) {
        return;
    }

    const Display& pacesetter = *pacesetterOpt;
    if (params.toggleIdleTimer) {
        if (const auto* physicalId = std::get_if<PhysicalDisplayId>(&*pacesetterId)) {
            pacesetter.selectorPtr->setIdleTimerCallbacks(
                    {.platform = {.onReset =
                                          [this, physicalId = *physicalId] {
                                              idleTimerCallback(physicalId, TimerState::Reset);
                                          },
                                  .onExpired =
                                          [this, physicalId = *physicalId] {
                                              idleTimerCallback(physicalId, TimerState::Expired);
                                          }},
                     .kernel = {.onReset =
                                        [this, physicalId = *physicalId] {
                                            kernelIdleTimerCallback(physicalId, TimerState::Reset);
                                        },
                                .onExpired =
                                        [this, physicalId = *physicalId] {
                                            kernelIdleTimerCallback(physicalId,
                                                                    TimerState::Expired);
                                        }},
                     .vrr = {.onReset =
                                     [this, physicalId = *physicalId] {
                                         mSchedulerCallback.vrrDisplayIdle(physicalId, false);
                                     },
                             .onExpired =
                                     [this, physicalId = *physicalId] {
                                         mSchedulerCallback.vrrDisplayIdle(physicalId, true);
                                     }}});

            pacesetter.selectorPtr->startIdleTimer();
        }
    }

    constexpr bool kForce = true;
    const auto pacesetterActiveModePtr = pacesetter.selectorPtr->getActiveMode().modePtr;
    pacesetter.schedulePtr->onDisplayModeChanged(pacesetterActiveModePtr, kForce);

    mSchedulerCallback.enableLayerCachingTexturePool(*pacesetterId, true);
    onPacesetterDisplaySizeChanged(pacesetterActiveModePtr->getResolution());

    // New pacesetter means that MessageQueue and EventThread need to use the new pacesetter's
    // VsyncSchedule, and this must happen while mDisplayLock is *not* locked, or else we may
    // deadlock with EventThread.
    applyNewVsyncSchedule(pacesetter.schedulePtr);

    // Cancel the pending refresh rate change, if any, before updating the phase configuration.
    mVsyncModulator->cancelRefreshRateChange();

    {
        std::scoped_lock lock{mVsyncConfigLock};
        mVsyncConfiguration->reset();
    }

    updatePhaseConfiguration(*pacesetterId, pacesetter.selectorPtr->getActiveMode().fps);
}

void Scheduler::applyNewVsyncSchedule(std::shared_ptr<VsyncSchedule> vsyncSchedule) {
    onNewVsyncSchedule(vsyncSchedule->getDispatch());

    if (hasEventThreads()) {
        mEventThread->onNewVsyncSchedule(vsyncSchedule);
    }
}

void Scheduler::demotePacesetterDisplay(PromotionParams params) {
    if (params.toggleIdleTimer) {
        // No need to lock for reads on kMainThreadContext.
        if (const auto pacesetterPtr =
                    FTL_FAKE_GUARD(mDisplayLock, pacesetterSelectorPtrLocked())) {
            pacesetterPtr->stopIdleTimer();
        }
    }

    if (const auto pacesetterIdOpt = FTL_FAKE_GUARD(mDisplayLock, mPacesetterDisplayId)) {
        mSchedulerCallback.enableLayerCachingTexturePool(*pacesetterIdOpt, false);
    }

    // Clear state that depends on the pacesetter's RefreshRateSelector.
    std::scoped_lock lock(mPolicyLock);
    if (FlagManager::getInstance().follower_arbitrary_refresh_rate_selection_combined()) {
        if (FlagManager::getInstance().bugfix_force_recompute_content_requirements()) {
            mPolicy.contentRequirementsWithFix = {};
        } else {
            mPolicy.contentRequirementsBuggy = {};
        }
        mPolicy.touch = TouchState::Inactive;
    } else {
        mPolicy = {};
    }
}

void Scheduler::updateAttachedChoreographersFrameRate(
        const surfaceflinger::frontend::RequestedLayerState& layer, Fps fps) {
    std::scoped_lock lock(mChoreographerLock);

    const auto layerId = static_cast<int32_t>(layer.id);
    const auto choreographers = mAttachedChoreographers.find(layerId);
    if (choreographers == mAttachedChoreographers.end()) {
        return;
    }

    auto& layerChoreographers = choreographers->second;

    layerChoreographers.frameRate = fps;
    SFTRACE_FORMAT_INSTANT("%s: %s for %s", __func__, to_string(fps).c_str(), layer.name.c_str());
    ALOGV("%s: %s for %s", __func__, to_string(fps).c_str(), layer.name.c_str());

    auto it = layerChoreographers.connections.begin();
    while (it != layerChoreographers.connections.end()) {
        sp<EventThreadConnection> choreographerConnection = it->promote();
        if (choreographerConnection) {
            choreographerConnection->frameRate = fps;
            it++;
        } else {
            it = choreographers->second.connections.erase(it);
        }
    }

    if (layerChoreographers.connections.empty()) {
        mAttachedChoreographers.erase(choreographers);
    }
}

int Scheduler::updateAttachedChoreographersInternal(
        const surfaceflinger::frontend::LayerHierarchy& layerHierarchy, Fps displayRefreshRate,
        int parentDivisor) {
    const char* name = layerHierarchy.getLayer() ? layerHierarchy.getLayer()->name.c_str() : "Root";

    int divisor = 0;
    if (layerHierarchy.getLayer()) {
        const auto frameRateCompatibility = layerHierarchy.getLayer()->frameRateCompatibility;
        const auto frameRate = Fps::fromValue(layerHierarchy.getLayer()->frameRate);
        ALOGV("%s: %s frameRate %s parentDivisor=%d", __func__, name, to_string(frameRate).c_str(),
              parentDivisor);

        if (frameRate.isValid()) {
            if (frameRateCompatibility == ANATIVEWINDOW_FRAME_RATE_COMPATIBILITY_FIXED_SOURCE ||
                frameRateCompatibility == ANATIVEWINDOW_FRAME_RATE_EXACT) {
                // Since this layer wants an exact match, we would only set a frame rate if the
                // desired rate is a divisor of the display refresh rate.
                divisor = RefreshRateSelector::getFrameRateDivisor(displayRefreshRate, frameRate);
            } else if (frameRateCompatibility == ANATIVEWINDOW_FRAME_RATE_COMPATIBILITY_DEFAULT) {
                // find the closest frame rate divisor for the desired frame rate.
                divisor = static_cast<int>(
                        std::round(displayRefreshRate.getValue() / frameRate.getValue()));
            }
        }
    }

    // We start by traversing the children, updating their choreographers, and getting back the
    // aggregated frame rate.
    int childrenDivisor = 0;
    for (const auto& [child, _] : layerHierarchy.mChildren) {
        LOG_ALWAYS_FATAL_IF(child == nullptr || child->getLayer() == nullptr);

        ALOGV("%s: %s traversing child %s", __func__, name, child->getLayer()->name.c_str());

        const int childDivisor =
                updateAttachedChoreographersInternal(*child, displayRefreshRate, divisor);
        childrenDivisor = childrenDivisor > 0 ? childrenDivisor : childDivisor;
        if (childDivisor > 0) {
            childrenDivisor = std::gcd(childrenDivisor, childDivisor);
        }
        ALOGV("%s: %s childrenDivisor=%d", __func__, name, childrenDivisor);
    }

    ALOGV("%s: %s divisor=%d", __func__, name, divisor);

    // If there is no explicit vote for this layer. Use the children's vote if exists
    divisor = (divisor == 0) ? childrenDivisor : divisor;
    ALOGV("%s: %s divisor=%d with children", __func__, name, divisor);

    // If there is no explicit vote for this layer or its children, Use the parent vote if exists
    divisor = (divisor == 0) ? parentDivisor : divisor;
    ALOGV("%s: %s divisor=%d with parent", __func__, name, divisor);

    if (layerHierarchy.getLayer()) {
        Fps fps = divisor > 1 ? displayRefreshRate / (unsigned int)divisor : Fps();
        updateAttachedChoreographersFrameRate(*layerHierarchy.getLayer(), fps);
    }

    return divisor;
}

void Scheduler::updateAttachedChoreographers(
        const surfaceflinger::frontend::LayerHierarchy& layerHierarchy, Fps displayRefreshRate) {
    SFTRACE_CALL();
    updateAttachedChoreographersInternal(layerHierarchy, displayRefreshRate, 0);
}

template <typename S, typename T>
auto Scheduler::applyPolicy(S Policy::* statePtr, T&& newState,
                            std::optional<PhysicalDisplayId> displayId) -> GlobalSignals {
    SFTRACE_CALL();
    std::vector<display::DisplayModeRequest> modeRequests;
    std::vector<display::DisplayModeRequest> emitModeChangedEvents;
    GlobalSignals consideredSignals;

    bool refreshRateChanged = false;
    ftl::Optional<FrameRateMode> modeOpt;

    {
        std::scoped_lock lock(mPolicyLock);

        if constexpr (ftl::is_small_map<S>()) {
            auto& currentStateMap = mPolicy.*statePtr;
            auto currentState = currentStateMap.get(*displayId);
            if (currentState == newState) return {};
            currentStateMap.emplace_or_replace(*displayId, std::forward<T>(newState));
        } else {
            auto& currentState = mPolicy.*statePtr;
            if (currentState == newState) return {};
            currentState = std::forward<T>(newState);
        }

        DisplayModeChoiceMap modeChoices;
        {
            std::scoped_lock lock(mDisplayLock);
            ftl::FakeGuard guard(kMainThreadContext);

            modeChoices = chooseDisplayModes();

            std::tie(modeOpt, consideredSignals) =
                    modeChoices.get(*mPacesetterDisplayId)
                            .transform([](const DisplayModeChoice& choice) {
                                return std::make_pair(choice.mode, choice.consideredSignals);
                            })
                            .value();
        }

        modeRequests.reserve(modeChoices.size());
        emitModeChangedEvents.reserve(modeChoices.size());
        for (auto& [id, choice] : modeChoices) {
            modeRequests.emplace_back(
                    display::DisplayModeRequest{.mode = choice.mode, .seamless = true});
            emitModeChangedEvents.emplace_back(
                    display::DisplayModeRequest{.mode = choice.mode,
                                                .emitEvent = choice.consideredSignals
                                                                     .shouldEmitEvent()});
        }

        const bool followerRefreshRateSelection =
                FlagManager::getInstance().follower_arbitrary_refresh_rate_selection_combined();
        bool anyChosenModeDiffers = false;
        bool chosenModeDiffersForPacesetter = false;
        {
            std::scoped_lock lock(mDisplayLock);
            ftl::FakeGuard guard(kMainThreadContext);
            for (const auto& [id, display] : mDisplays) {
                if (isVirtualDisplayId(id)) {
                    continue;
                }
                const auto choiceOpt = modeChoices.get(id);
                if (id != *mPacesetterDisplayId && !followerRefreshRateSelection) {
                    continue;
                }
                if (!choiceOpt) {
                    continue;
                }

                const bool chosenModeDiffers = (mPolicy.modeOpt[id] != choiceOpt->get().mode);
                anyChosenModeDiffers |= chosenModeDiffers;
                if (id == *mPacesetterDisplayId) {
                    chosenModeDiffersForPacesetter = chosenModeDiffers;
                }
            }
        }

        if (anyChosenModeDiffers) {
            refreshRateChanged = true;

            std::scoped_lock lock(mDisplayLock);
            ftl::FakeGuard guard(kMainThreadContext);
            for (const auto& [id, display] : mDisplays) {
                const bool isVD =
                        isVirtualDisplayId(id) && FlagManager::getInstance().vd_aware_scheduler();
                if (id != *mPacesetterDisplayId && !followerRefreshRateSelection && !isVD) {
                    continue;
                }
                if (const auto choiceOpt = modeChoices.get(id)) {
                    mPolicy.modeOpt[id] = choiceOpt->get().mode;
                }
            }
        }

        if (!chosenModeDiffersForPacesetter && consideredSignals.shouldEmitEvent()) {
            // The mode did not change, but we may need to emit if DisplayModeRequest::emitEvent was
            // previously false.
            emitPacesetterModeChangeIfNeeded();
        }
    }
    if (refreshRateChanged) {
        mSchedulerCallback.requestDisplayModes(std::move(modeRequests));
    }

    bool frameRateOverridesChanged = false;
    {
        std::scoped_lock lock(mPolicyLock);
        frameRateOverridesChanged =
                updateFrameRateOverridesLocked(consideredSignals,
                                               mPolicy.modeOpt[getPacesetterDisplayId()]->fps);
    }

    for (auto displayModeRequest : emitModeChangedEvents) {
        const auto mode = displayModeRequest.mode;
        const auto modePtr = mode.modePtr;
        bool const emitModeChangedEvent = refreshRateChanged && displayModeRequest.emitEvent;
        bool forceRecomputeContentRequirements =
                FlagManager::getInstance().bugfix_force_recompute_content_requirements()
                ? emitModeChangedEvent
                : true;
        if (emitModeChangedEvent || frameRateOverridesChanged) {
            onDisplayModeAndFrameRateOverridesChanged(modePtr->getDisplayIdVariant(), mode,
                                                      forceRecomputeContentRequirements);
        }
    }

    return consideredSignals;
}

auto Scheduler::chooseDisplayModes() const -> DisplayModeChoiceMap {
    SFTRACE_CALL();

    DisplayModeChoiceMap modeChoices;

    const Fps pacesetterFps = [&]() REQUIRES(mPolicyLock, mDisplayLock, kMainThreadContext) {
        auto rankedFrameRates = [&]() REQUIRES(mPolicyLock, mDisplayLock, kMainThreadContext) {
            if (FlagManager::getInstance().bugfix_force_recompute_content_requirements()) {
                return pacesetterSelectorPtrLocked()
                        ->getRankedFrameRates(mPolicy.contentRequirementsWithFix,
                                              makeGlobalSignals(*mPacesetterDisplayId));
            } else {
                return pacesetterSelectorPtrLocked()
                        ->getRankedFrameRates(mPolicy.contentRequirementsBuggy,
                                              makeGlobalSignals(*mPacesetterDisplayId));
            }
        }();

        const Fps pacesetterFps = rankedFrameRates.ranking.front().frameRateMode.fps;

        modeChoices.try_emplace(*mPacesetterDisplayId,
                                DisplayModeChoice::from(std::move(rankedFrameRates)));
        return pacesetterFps;
    }();

    // Choose a mode for powered-on follower displays.
    for (const auto& [id, display] : mDisplays) {
        if (id == *mPacesetterDisplayId) continue;
        if (display.powerMode != hal::PowerMode::ON) continue;

        DisplayIdVariant globalSignalsId =
                FlagManager::getInstance().follower_arbitrary_refresh_rate_selection_combined()
                ? id
                : *mPacesetterDisplayId;

        auto rankedFrameRates = [&]() REQUIRES(mPolicyLock, mDisplayLock, kMainThreadContext) {
            if (FlagManager::getInstance().bugfix_force_recompute_content_requirements()) {
                return display.selectorPtr->getRankedFrameRates(mPolicy.contentRequirementsWithFix,
                                                                makeGlobalSignals(globalSignalsId),
                                                                pacesetterFps);
            } else {
                return display.selectorPtr->getRankedFrameRates(mPolicy.contentRequirementsBuggy,
                                                                makeGlobalSignals(globalSignalsId),
                                                                pacesetterFps);
            };
        }();
        modeChoices.try_emplace(id, DisplayModeChoice::from(std::move(rankedFrameRates)));
    }

    return modeChoices;
}

GlobalSignals Scheduler::makeGlobalSignals(DisplayIdVariant displayId) const {
    const auto physicalIdOpt = asPhysicalDisplayId(displayId);
    if (!physicalIdOpt) {
        return {.touch = mTouchTimer && mPolicy.touch == TouchState::Active,
                .idle = false,
                .powerOnImminent = false};
    }

    const bool powerOffAndReset =
            mPolicy.displayPowerTimers.get(*physicalIdOpt)
                    .and_then([&](const auto& timer) REQUIRES(mPolicyLock) {
                        return mPolicy.displayPowerModes.get(*physicalIdOpt)
                                .transform([&](const auto& powerMode) {
                                    return powerMode != hal::PowerMode::ON ||
                                            timer.get() == TimerState::Reset;
                                });
                    })
                    .value_or(false);

    const bool powerOnImminent = powerOffAndReset && mDisplayPowerTimers.contains(*physicalIdOpt);

    const bool displayIdle =
            mPolicy.idleTimers.get(*physicalIdOpt)
                    .transform([](const TimerState& state) { return state == TimerState::Expired; })
                    .value_or(false);

    return {.touch = mTouchTimer && mPolicy.touch == TouchState::Active,
            .idle = displayIdle,
            .powerOnImminent = powerOnImminent};
}

FrameRateMode Scheduler::getPreferredDisplayMode() {
    std::lock_guard<std::mutex> lock(mPolicyLock);
    const auto pacesetterId = FTL_FAKE_GUARD(mDisplayLock, *mPacesetterDisplayId);
    const auto frameRateMode = [&]() REQUIRES(mPolicyLock) {
        if (FlagManager::getInstance().bugfix_force_recompute_content_requirements()) {
            return pacesetterSelectorPtr()
                    ->getRankedFrameRates(mPolicy.contentRequirementsWithFix,
                                          makeGlobalSignals(pacesetterId))
                    .ranking.front()
                    .frameRateMode;
        } else {
            return pacesetterSelectorPtr()
                    ->getRankedFrameRates(mPolicy.contentRequirementsBuggy,
                                          makeGlobalSignals(pacesetterId))
                    .ranking.front()
                    .frameRateMode;
        }
    }();

    // Make sure the stored mode is up to date.
    mPolicy.modeOpt[pacesetterId] = frameRateMode;

    return frameRateMode;
}

void Scheduler::onNewVsyncPeriodChangeTimeline(const hal::VsyncPeriodChangeTimeline& timeline) {
    std::lock_guard<std::mutex> lock(mVsyncTimelineLock);
    mLastVsyncPeriodChangeTimeline = std::make_optional(timeline);

    const auto maxAppliedTime = systemTime() + MAX_VSYNC_APPLIED_TIME.count();
    if (timeline.newVsyncAppliedTimeNanos > maxAppliedTime) {
        mLastVsyncPeriodChangeTimeline->newVsyncAppliedTimeNanos = maxAppliedTime;
    }
}

bool Scheduler::onCompositionPresented(nsecs_t presentTime) {
    std::lock_guard<std::mutex> lock(mVsyncTimelineLock);
    if (mLastVsyncPeriodChangeTimeline && mLastVsyncPeriodChangeTimeline->refreshRequired) {
        if (presentTime < mLastVsyncPeriodChangeTimeline->refreshTimeNanos) {
            // We need to composite again as refreshTimeNanos is still in the future.
            return true;
        }

        mLastVsyncPeriodChangeTimeline->refreshRequired = false;
    }
    return false;
}

void Scheduler::onPacesetterDisplaySizeChanged(ui::Size displaySize) {
    mLayerHistory.setDisplaySize(displaySize);
}

void Scheduler::setGameModeFrameRateForUid(FrameRateOverride frameRateOverride) {
    if (frameRateOverride.frameRateHz > 0.f && frameRateOverride.frameRateHz < 1.f) {
        return;
    }

    // update the frame rate override mapping in LayerHistory
    mLayerHistory.updateGameModeFrameRateOverride(frameRateOverride);

    onFrameRateOverridesChanged();
}

void Scheduler::setGameDefaultFrameRateForUid(FrameRateOverride frameRateOverride) {
    // update the frame rate override mapping in LayerHistory
    mLayerHistory.updateGameDefaultFrameRateOverride(frameRateOverride);
}

void Scheduler::setPreferredRefreshRateForUid(FrameRateOverride frameRateOverride) {
    if (frameRateOverride.frameRateHz > 0.f && frameRateOverride.frameRateHz < 1.f) {
        return;
    }

    mFrameRateOverrideMappings.setPreferredRefreshRateForUid(frameRateOverride);
    onFrameRateOverridesChanged();
}

void Scheduler::updateSmallAreaDetection(
        std::vector<std::pair<int32_t, float>>& uidThresholdMappings) {
    mSmallAreaDetectionAllowMappings.update(uidThresholdMappings);
}

void Scheduler::setSmallAreaDetectionThreshold(int32_t appId, float threshold) {
    mSmallAreaDetectionAllowMappings.setThresholdForAppId(appId, threshold);
}

bool Scheduler::isSmallDirtyArea(int32_t appId, uint32_t dirtyArea) {
    std::optional<float> oThreshold = mSmallAreaDetectionAllowMappings.getThresholdForAppId(appId);
    if (oThreshold) {
        return mLayerHistory.isSmallDirtyArea(dirtyArea, oThreshold.value());
    }
    return false;
}

} // namespace android::scheduler
