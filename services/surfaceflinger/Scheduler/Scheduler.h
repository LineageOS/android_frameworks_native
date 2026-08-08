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

#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <utility>

// TODO(b/129481165): remove the #pragma below and fix conversion issues
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wconversion"
#pragma clang diagnostic ignored "-Wextra"
#include <ui/GraphicTypes.h>
#pragma clang diagnostic pop // ignored "-Wconversion -Wextra"

#include <ftl/fake_guard.h>
#include <ftl/non_null.h>
#include <ftl/optional.h>
#include <scheduler/Features.h>
#include <scheduler/FrameRateMode.h>
#include <scheduler/FrameTargeter.h>
#include <scheduler/Time.h>
#include <scheduler/VsyncConfig.h>
#include <ui/DisplayId.h>
#include <ui/DisplayMap.h>
#include <ui/StaticDisplayInfo.h>

#include "../Clock.h"
#include "DisplayHardware/DisplayMode.h"
#include "EventThread.h"
#include "FrameRateOverrideMappings.h"
#include "ISchedulerCallback.h"
#include "LayerHistory.h"
#include "MessageQueue.h"
#include "OneShotTimer.h"
#include "RefreshRateSelector.h"
#include "SmallAreaDetectionAllowMappings.h"
#include "Utils/Dumper.h"
#include "VsyncConfiguration.h"
#include "VsyncModulator.h"

#include <FrontEnd/LayerHierarchy.h>

namespace android {

class FenceTime;
class TimeStats;

namespace surfaceflinger {
class Factory;
} // namespace surfaceflinger

namespace scheduler {

using GlobalSignals = RefreshRateSelector::GlobalSignals;

class RefreshRateStats;
class TokenManager;
class VsyncConfiguration;
class VsyncSchedule;

class Scheduler : public IEventThreadCallback, android::impl::MessageQueue {
    using Impl = android::impl::MessageQueue;

public:
    Scheduler(ICompositor&, ISchedulerCallback&, FeatureFlags, surfaceflinger::Factory&,
              Fps activeRefreshRate, TimeStats&);
    virtual ~Scheduler();

    void startTimers() REQUIRES(kMainThreadContext) EXCLUDES(mDisplayLock);

    // Automatically selects a pacesetter display. Returns true if a new display was chosen as
    // the pacesetter.
    bool designatePacesetterDisplay() REQUIRES(kMainThreadContext) EXCLUDES(mDisplayLock);

    // Force `pacesetterId` as the pacesetter display, which will remain as the pacesetter display
    // until it is unregistered or the forced pacesetter is reset. Returns true if the forced
    // pacesetter is different from the previous pacesetter.
    bool forcePacesetterDisplay(DisplayIdVariant pacesetterId) REQUIRES(kMainThreadContext)
            EXCLUDES(mDisplayLock);

    // Clears forced pacesetter display if present and automatically selects a new pacesetter. No-op
    // if `mForcedPacesetterDisplayId` is not set.
    bool resetForcedPacesetterDisplay() REQUIRES(kMainThreadContext) EXCLUDES(mDisplayLock);

    DisplayIdVariant getPacesetterDisplayId() const EXCLUDES(mDisplayLock);

    using RefreshRateSelectorPtr = std::shared_ptr<RefreshRateSelector>;

    using ConstVsyncSchedulePtr = std::shared_ptr<const VsyncSchedule>;
    using VsyncSchedulePtr = std::shared_ptr<VsyncSchedule>;

    // Smart wrapper for layer content requirements summary vectors.
    // Intercepts policy wipe requests (.forceRecompute()) during display power state transitions
    // to mark the state as force-recompute rather than erasing existing elements. This guarantees
    // that intermediate evaluation loops read previous heuristic limits instead of falling
    // back to empty (0 layers) peak refresh rate evaluations, while forcing subsequent
    // policy summaries to trigger a fresh mode update loop.
    class ContentRequirements {
    public:
        using Summary = LayerHistory::Summary;

        ContentRequirements() = default;

        // Implicitly constructible from Summary vectors. This design enables direct
        // assignment syntax from both empty initializers (contentRequirements = {}) during
        // resets and computed heuristic moves (currentState = summary) without compiler ambiguity.
        ContentRequirements(Summary summary)
              : mSummary(std::move(summary)), mForceRecompute(false) {}

        // Marks the requirement heuristics to be force-recomputed while preserving vector elements.
        void forceRecompute() { mForceRecompute = true; }

        // Compares against a fresh summary. Fails automatically when mForceRecompute is set
        // to force policy updates to trigger downstream screen mode recalculations.
        bool operator==(const Summary& other) const {
            if (mForceRecompute) return false;
            return mSummary == other;
        }

        // Enables implicit conversion when passed to RefreshRateSelector query methods
        // expecting const std::vector<LayerRequirement>& arguments.
        operator const Summary&() const { return mSummary; }

        bool empty() const { return mSummary.empty(); }

    private:
        friend class SchedulerTest;
        friend class TestableScheduler;

        Summary mSummary;
        bool mForceRecompute = false;
    };

    void registerDisplay(DisplayIdVariant, std::optional<ui::DisplayConnectionType>,
                         RefreshRateSelectorPtr, Fps virtualDisplayRequestedRefreshRate)
            REQUIRES(kMainThreadContext) EXCLUDES(mDisplayLock);
    void unregisterDisplay(DisplayIdVariant) REQUIRES(kMainThreadContext)
            EXCLUDES(mDisplayLock, mPolicyLock);

    void run();

    void initVsync(TokenManager&, std::chrono::nanoseconds workDuration);

    using Impl::setDuration;

    using Impl::getScheduledFrameResult;
    using Impl::scheduleConfigure;
    using Impl::scheduleFrame;
    using Impl::scheduleImmediateFrame;
    using Impl::postMessageDelayed;
    using Impl::cancelMessage;

    // Schedule an asynchronous or synchronous task on the main thread.
    template <typename F, typename T = std::invoke_result_t<F>>
    [[nodiscard]] std::future<T> schedule(F&& f) {
        auto [task, future] = makeTask(std::move(f));
        postMessage(std::move(task));
        return std::move(future);
    }

    template <typename F, typename T = std::invoke_result_t<F>>
    [[nodiscard]] std::future<T> scheduleDelayed(F&& f, nsecs_t uptimeDelay) {
        auto [task, future] = makeTask(std::move(f));
        postMessageDelayed(std::move(task), uptimeDelay);
        return std::move(future);
    }

    void createEventThread(TokenManager*, std::chrono::nanoseconds workDuration,
                           std::chrono::nanoseconds readyDuration);

    sp<IDisplayEventConnection> createDisplayEventConnection(
            EventRegistrationFlags eventRegistration = {}, const sp<IBinder>& layerHandle = nullptr)
            EXCLUDES(mChoreographerLock);

    enum class Hotplug { Connected, Disconnected };
    void dispatchHotplug(PhysicalDisplayId, Hotplug);

    void dispatchHotplugError(int32_t errorCode);

    // Returns true if the DisplayIdVariant is the pacesetter.
    bool updatePolicyContentRequirements(DisplayIdVariant, const FrameRateMode&,
                                         bool forceRecomputeContentRequirements)
            EXCLUDES(mPolicyLock, mDisplayLock);

    // Returns true if the DisplayIdVariant is the pacesetter.
    bool onDisplayModeAndFrameRateOverridesChanged(DisplayIdVariant, const FrameRateMode&,
                                                   bool forceRecomputeContentRequirements)
            EXCLUDES(mPolicyLock, mDisplayLock);

    // Returns true if the DisplayIdVariant is the pacesetter.
    bool onDisplayModeChanged(DisplayIdVariant, const FrameRateMode&,
                              bool forceRecomputeContentRequirements) EXCLUDES(mPolicyLock);

    void onDisplayModeRejected(PhysicalDisplayId, DisplayModeId);

    void enableSyntheticVsync(bool = true) REQUIRES(kMainThreadContext);
    void omitVsyncDispatching(bool) REQUIRES(kMainThreadContext);

    void onHdcpLevelsChanged(PhysicalDisplayId, int32_t, int32_t);

    // Modifies work duration in the event thread.
    void setDuration(std::chrono::nanoseconds workDuration, std::chrono::nanoseconds readyDuration);

    VsyncModulator& vsyncModulator() { return *mVsyncModulator; }

    // In some cases, we should only modulate for the pacesetter display. In those
    // cases, the caller should pass in the relevant display, and the method
    // will no-op if it's not the pacesetter. Other cases are not specific to a
    // display.
    template <typename... Args,
              typename Handler = std::optional<VsyncConfig> (VsyncModulator::*)(Args...)>
    void modulateVsync(std::optional<DisplayIdVariant> id, Handler handler, Args... args) {
        if (id) {
            std::scoped_lock lock(mDisplayLock);
            if (id != mPacesetterDisplayId) {
                return;
            }
        }

        if (const auto config = (*mVsyncModulator.*handler)(args...)) {
            setVsyncConfig(*config);
        }
    }

    void updatePhaseConfiguration(DisplayIdVariant, Fps) EXCLUDES(mVsyncConfigLock);
    void reloadPhaseConfiguration(const FrameRateMode&, Duration minSfDuration,
                                  Duration maxSfDuration, Duration appDuration)
            EXCLUDES(mVsyncConfigLock);
    void resetPhaseConfiguration(const FrameRateMode&) EXCLUDES(mVsyncConfigLock);

    VsyncConfigSet getCurrentVsyncConfigs() const EXCLUDES(mVsyncConfigLock) {
        std::scoped_lock lock{mVsyncConfigLock};
        return mVsyncConfiguration->getCurrentConfigs();
    }

    VsyncConfigSet getVsyncConfigsForRefreshRate(Fps refreshRate) const EXCLUDES(mVsyncConfigLock) {
        std::scoped_lock lock{mVsyncConfigLock};
        return mVsyncConfiguration->getConfigsForRefreshRate(refreshRate);
    }

    static nsecs_t getPresentationDeadline(Fps refreshRate, Duration sfVsyncOffset) {
        // We add an additional 1ms to allow for processing time and
        // differences between the ideal and actual refresh rate.
        return refreshRate.getPeriodNsecs() - sfVsyncOffset.ns() + 1000000;
    }

    // Combines resyncToHardwareVsync, setRenderRate, and updatePhaseConfiguration.
    enum class ResyncToModeOpts { None, PeakRenderRate };
    void resyncToMode(const FrameRateMode&, ResyncToModeOpts = ResyncToModeOpts::None);

    // TODO: b/434757601 - Merge with DMC::setActiveMode.
    void setRenderRate(DisplayIdVariant, Fps renderRate, bool applyImmediately);

    void enableHardwareVsync(PhysicalDisplayId) REQUIRES(kMainThreadContext);
    void disableHardwareVsync(PhysicalDisplayId, bool disallow) REQUIRES(kMainThreadContext);

    // Resyncs the scheduler to hardware vsync.
    // If allowToEnable is true, then hardware vsync will be turned on.
    // Otherwise, if hardware vsync is not already enabled then this method will
    // no-op.
    // If modePtr is nullopt, use the active display mode.
    void resyncToHardwareVsync(PhysicalDisplayId id, bool allowToEnable,
                               DisplayModePtr modePtr = nullptr) EXCLUDES(mDisplayLock) {
        std::scoped_lock lock(mDisplayLock);
        ftl::FakeGuard guard(kMainThreadContext);
        resyncToHardwareVsyncLocked(id, allowToEnable, modePtr);
    }

    void resync(ResyncCaller) override EXCLUDES(mDisplayLock);
    void forceNextResync() {
        mLastResyncTime = 0;
        mLastResyncTimeOnTx = 0;
    }

    // Passes a vsync sample to VsyncController. Returns true if VsyncController detected that the
    // vsync period changed and false otherwise.
    bool addResyncSample(PhysicalDisplayId, nsecs_t timestamp,
                         std::optional<nsecs_t> hwcVsyncPeriod,
                         VSyncTracker::VsyncTimeSource source);
    void addPresentFence(PhysicalDisplayId, std::shared_ptr<FenceTime>)
            REQUIRES(kMainThreadContext);

    // Layers are registered on creation, and unregistered when the weak reference expires.
    void registerLayer(Layer*, FrameRateCompatibility);
    void recordLayerHistory(int32_t id, const LayerProps& layerProps, nsecs_t presentTime,
                            nsecs_t now, LayerHistory::LayerUpdateType) EXCLUDES(mDisplayLock);
    void setModeChangePending(PhysicalDisplayId, bool pending) EXCLUDES(mDisplayLock);
    void setDefaultFrameRateCompatibility(int32_t id, scheduler::FrameRateCompatibility);
    void setLayerProperties(int32_t id, const LayerProps&);
    void deregisterLayer(Layer*);
    void onLayerDestroyed(Layer*) EXCLUDES(mChoreographerLock);

    // Detects content using layer history, and selects a matching refresh rate.
    void chooseRefreshRateForContent(const surfaceflinger::frontend::LayerHierarchy*,
                                     bool updateAttachedChoreographer) EXCLUDES(mDisplayLock);

    void resetAllIdleTimers() EXCLUDES(mDisplayLock);

    // Indicates that touch interaction is taking place.
    void onTouchHint();

    // Returns true if the pacesetter display designation was changed due to power mode change.
    bool setDisplayPowerMode(DisplayIdVariant, hal::PowerMode) REQUIRES(kMainThreadContext)
            EXCLUDES(mPolicyLock);

    // TODO(b/255635821): Track this per display.
    void setActiveDisplayPowerModeForRefreshRateStats(hal::PowerMode) REQUIRES(kMainThreadContext);

    ConstVsyncSchedulePtr getVsyncSchedule(std::optional<DisplayIdVariant> = std::nullopt) const
            EXCLUDES(mDisplayLock);

    VsyncSchedulePtr getVsyncSchedule(std::optional<DisplayIdVariant> idOpt = std::nullopt)
            EXCLUDES(mDisplayLock) {
        return std::const_pointer_cast<VsyncSchedule>(std::as_const(*this).getVsyncSchedule(idOpt));
    }

    const FrameTarget* pacesetterFrameTarget() const EXCLUDES(mDisplayLock) {
        std::scoped_lock lock(mDisplayLock);
        return pacesetterDisplayLocked()
                .transform([](const Display& display) { return &display.targeterPtr->target(); })
                .value_or(nullptr);
    }

    // Returns true if a given vsync timestamp is considered valid vsync
    // for a given uid
    bool isVsyncValid(TimePoint expectedVsyncTime, uid_t uid,
                      const std::shared_ptr<VsyncSchedule>& = nullptr) const;

    bool isVsyncInPhase(TimePoint expectedVsyncTime, Fps frameRate) const;

    void dump(utils::Dumper&) const EXCLUDES(mVsyncConfigLock);
    void dump(std::string&) const;
    void dumpVsync(std::string&) const EXCLUDES(mDisplayLock);

    // Returns the preferred refresh rate and frame rate for the pacesetter display.
    FrameRateMode getPreferredDisplayMode();

    // Notifies the scheduler about a refresh rate timeline change.
    void onNewVsyncPeriodChangeTimeline(const hal::VsyncPeriodChangeTimeline& timeline);

    // Notifies the scheduler once the composition is presented. Returns if recomposite is needed.
    bool onCompositionPresented(nsecs_t presentTime);

    // Notifies the scheduler when the display size has changed. Called from SF's main thread
    void onPacesetterDisplaySizeChanged(ui::Size displaySize);

    // Stores the preferred refresh rate that an app should run at.
    // FrameRateOverride.refreshRateHz == 0 means no preference.
    void setPreferredRefreshRateForUid(FrameRateOverride);

    // Stores the frame rate override that a game should run at set by game interventions.
    // FrameRateOverride.refreshRateHz == 0 means no preference.
    void setGameModeFrameRateForUid(FrameRateOverride) EXCLUDES(mDisplayLock);

    // Stores the frame rate override that a game should run rat set by default game frame rate.
    // FrameRateOverride.refreshRateHz == 0 means no preference, game default game frame rate is not
    // enabled.
    //
    // "ro.surface_flinger.game_default_frame_rate_override" sets the frame rate value,
    // "persist.graphics.game_default_frame_rate.enabled" controls whether this feature is enabled.
    void setGameDefaultFrameRateForUid(FrameRateOverride) EXCLUDES(mDisplayLock);

    void updateSmallAreaDetection(std::vector<std::pair<int32_t, float>>& uidThresholdMappings);

    void setSmallAreaDetectionThreshold(int32_t appId, float threshold);

    // Returns true if the dirty area is less than threshold.
    bool isSmallDirtyArea(int32_t appId, uint32_t dirtyArea);

    // Retrieves the overridden refresh rate for a given uid.
    std::optional<Fps> getFrameRateOverride(uid_t) const EXCLUDES(mDisplayLock);

    std::pair<FrameRateMode, std::vector<FrameRateOverride>> getFrameRateOverrides()
            EXCLUDES(mDisplayLock);

    Period getPacesetterVsyncPeriod() const EXCLUDES(mDisplayLock) {
        return pacesetterSelectorPtr()->getActiveMode().fps.getPeriod();
    }

    Fps getPacesetterRefreshRate() const EXCLUDES(mDisplayLock) {
        return pacesetterSelectorPtr()->getActiveMode().fps;
    }

    // Returns true if the follower's refresh rate is close to the pacesetter's.
    bool isLockstepFollower(DisplayIdVariant) const EXCLUDES(mDisplayLock);

    Fps getNextFrameInterval(DisplayIdVariant, TimePoint currentExpectedPresentTime) const
            EXCLUDES(mDisplayLock);

    // Returns the framerate of the layer with the given sequence ID
    float getLayerFramerate(nsecs_t now, int32_t id) const {
        return mLayerHistory.getLayerFramerate(now, id);
    }

    // Returns true if frame rate overrides has changed.
    bool updateFrameRateOverrides(GlobalSignals, Fps displayRefreshRate) EXCLUDES(mPolicyLock);

    // Returns true if the small dirty detection is enabled for the appId.
    bool supportSmallDirtyDetection(int32_t appId) {
        return mFeatures.test(Feature::kSmallDirtyContentDetection) &&
                mSmallAreaDetectionAllowMappings.getThresholdForAppId(appId).has_value();
    }

    RefreshRateSelector* selectorPtrForLayerStack(ui::LayerStack) const REQUIRES(kMainThreadContext)
            EXCLUDES(mDisplayLock);

    // Injects a delay that is a fraction of the predicted frame duration for the next frame.
    void injectPacesetterDelay(float frameDurationFraction) REQUIRES(kMainThreadContext) {
        mPacesetterFrameDurationFractionToSkip = frameDurationFraction;
    }

    void setDebugPresentDelay(TimePoint delay) { mDebugPresentDelay = delay; }

private:
    friend class TestableScheduler;

    enum class ContentDetectionState { Off, On };
    enum class TimerState { Reset, Expired };
    enum class TouchState { Inactive, Active };

    // impl::MessageQueue overrides:
    void onFrameSignal(ICompositor&, VsyncId, TimePoint expectedVsyncTime) override
            REQUIRES(kMainThreadContext, mDisplayLock) EXCLUDES(mVsyncConfigLock);

    // Used to skip event dispatch before EventThread creation during boot.
    // TODO: b/241285191 - Reorder Scheduler initialization to avoid this.
    bool hasEventThreads() const { return CC_LIKELY(mEventThread); }

    // Update feature state machine to given state when corresponding timer resets or expires.
    void kernelIdleTimerCallback(PhysicalDisplayId, TimerState) EXCLUDES(mDisplayLock);
    void idleTimerCallback(PhysicalDisplayId, TimerState);
    void touchTimerCallback(TimerState);
    void displayPowerTimerCallback(PhysicalDisplayId, TimerState);

    // VsyncSchedule delegate.
    void onHardwareVsyncRequest(PhysicalDisplayId, bool enable);

    void resyncToHardwareVsyncLocked(PhysicalDisplayId, bool allowToEnable,
                                     DisplayModePtr modePtr = nullptr)
            REQUIRES(kMainThreadContext, mDisplayLock);
    void resyncAllToHardwareVsync(bool allowToEnable) EXCLUDES(mDisplayLock);
    void setVsyncConfig(const VsyncConfig&);

    // TODO: b/241286431 - Remove this option, which assumes that the pacesetter does not change
    // when a (secondary) display is registered or unregistered. In the short term, this avoids
    // a deadlock where the main thread joins with the timer thread as the timer thread waits to
    // lock a mutex held by the main thread.
    struct PromotionParams {
        // Whether to stop and start the idle timer.
        bool toggleIdleTimer;
    };

    void promotePacesetterDisplay(PromotionParams,
                                  std::optional<DisplayIdVariant> pacesetterId = std::nullopt)
            REQUIRES(kMainThreadContext) EXCLUDES(mDisplayLock);

    void applyNewVsyncSchedule(std::shared_ptr<VsyncSchedule>) EXCLUDES(mDisplayLock);

    // If toggleIdleTimer is true, the calling thread blocks until the pacesetter's idle timer
    // thread exits, in which case mDisplayLock must not be locked by the caller to avoid deadlock,
    // since the timer thread locks it before exit.
    void demotePacesetterDisplay(PromotionParams) REQUIRES(kMainThreadContext)
            EXCLUDES(mDisplayLock, mPolicyLock);

    void updateVirtualDisplayRatesLocked() REQUIRES(kMainThreadContext, mDisplayLock);

    void registerDisplayInternal(DisplayIdVariant, std::optional<ui::DisplayConnectionType>,
                                 RefreshRateSelectorPtr, VsyncSchedulePtr,
                                 Fps virtualDisplayRequestedRefreshRate)
            REQUIRES(kMainThreadContext) EXCLUDES(mDisplayLock);

    struct Policy;

    // Sets the S state of the policy to the T value under mPolicyLock, and chooses a display mode
    // that fulfills the new policy if the state changed. Returns the signals that were considered.
    template <typename S, typename T>
    GlobalSignals applyPolicy(S Policy::*, T&&, std::optional<PhysicalDisplayId> = std::nullopt)
            EXCLUDES(mPolicyLock);

    struct DisplayModeChoice {
        DisplayModeChoice(FrameRateMode mode, GlobalSignals consideredSignals)
              : mode(std::move(mode)), consideredSignals(consideredSignals) {}

        static DisplayModeChoice from(RefreshRateSelector::RankedFrameRates rankedFrameRates) {
            return {rankedFrameRates.ranking.front().frameRateMode,
                    rankedFrameRates.consideredSignals};
        }

        FrameRateMode mode;
        GlobalSignals consideredSignals;

        bool operator==(const DisplayModeChoice& other) const {
            return mode == other.mode && consideredSignals == other.consideredSignals;
        }

        // For tests.
        friend std::ostream& operator<<(std::ostream& stream, const DisplayModeChoice& choice) {
            return stream << '{' << to_string(*choice.mode.modePtr) << " considering "
                          << choice.consideredSignals.toString().c_str() << '}';
        }
    };

    using DisplayModeChoiceMap = ui::DisplayMap<DisplayIdVariant, DisplayModeChoice>;

    // See mDisplayLock for thread safety.
    DisplayModeChoiceMap chooseDisplayModes() const
            REQUIRES(mPolicyLock, mDisplayLock, kMainThreadContext);

    GlobalSignals makeGlobalSignals(DisplayIdVariant) const REQUIRES(mPolicyLock);

    bool updateFrameRateOverridesLocked(GlobalSignals, Fps displayRefreshRate)
            REQUIRES(mPolicyLock);

    void onFrameRateOverridesChanged();

    void updateAttachedChoreographers(const surfaceflinger::frontend::LayerHierarchy&,
                                      Fps displayRefreshRate);
    int updateAttachedChoreographersInternal(const surfaceflinger::frontend::LayerHierarchy&,
                                             Fps displayRefreshRate, int parentDivisor);
    void updateAttachedChoreographersFrameRate(const surfaceflinger::frontend::RequestedLayerState&,
                                               Fps fps) EXCLUDES(mChoreographerLock);

    void emitPacesetterModeChangeIfNeeded() REQUIRES(mPolicyLock) EXCLUDES(mDisplayLock);

    // IEventThreadCallback overrides
    bool throttleVsync(TimePoint, uid_t, const std::shared_ptr<VsyncSchedule>& = nullptr) override;
    // Get frame interval
    Period getVsyncPeriod(uid_t) override EXCLUDES(mDisplayLock);
    void onExpectedPresentTimePosted(TimePoint expectedPresentTime) override EXCLUDES(mDisplayLock);

    void startPowerTimer(PhysicalDisplayId) EXCLUDES(mPolicyLock) REQUIRES(kMainThreadContext);
    void initializeIdleTimer(PhysicalDisplayId) REQUIRES(kMainThreadContext)
            EXCLUDES(mDisplayLock, mPolicyLock);

    // Returns the display that should be promoted to pacesetter using the following priority:
    // 1. `mForcedPacesetterDisplayId`, if present
    // 2. `desiredPacesetterId`, if specified
    // 3. powered-on display with the highest refresh rate in `mDisplays`
    // NOTE: If displays with highest refresh rates have roughly equal refresh rates,
    // and the current pacesetter is among them, then the current pacesetter will remain the
    // pacesetter.
    DisplayIdVariant selectPacesetterDisplay(
            std::optional<DisplayIdVariant> desiredPacesetterId = std::nullopt) const
            REQUIRES(kMainThreadContext) EXCLUDES(mDisplayLock);
    DisplayIdVariant selectPacesetterDisplayLocked(
            std::optional<DisplayIdVariant> desiredPacesetterId = std::nullopt) const
            REQUIRES(kMainThreadContext, mDisplayLock);

    bool isLockstepFollowerLocked(DisplayIdVariant) const
            REQUIRES(mDisplayLock, kMainThreadContext);

    // Returns true if any powered on display is capable of switching modes.
    bool canAnySelectorSwitch() const EXCLUDES(mDisplayLock);

    std::unique_ptr<EventThread> mEventThread;

    std::atomic<nsecs_t> mLastResyncTime = 0;
    std::atomic<nsecs_t> mLastResyncTimeOnTx = 0;

    const FeatureFlags mFeatures;

    mutable std::mutex mVsyncConfigLock;
    // Stores phase offsets configured per refresh rate.
    std::unique_ptr<VsyncConfiguration> mVsyncConfiguration GUARDED_BY(mVsyncConfigLock);

    // Shifts the VSYNC phase during certain transactions and refresh rate changes.
    const sp<VsyncModulator> mVsyncModulator;

    const std::unique_ptr<RefreshRateStats> mRefreshRateStats;

    // Used to choose refresh rate if content detection is enabled.
    LayerHistory mLayerHistory;

    // Timer used to monitor touch events.
    ftl::Optional<OneShotTimer> mTouchTimer;
    // Timers used to monitor display power mode.
    ui::PhysicalDisplayMap<PhysicalDisplayId, std::unique_ptr<OneShotTimer>> mDisplayPowerTimers;

    bool mShouldStartPowerTimers GUARDED_BY(kMainThreadContext) = false;

    // Injected delay prior to compositing, for simulating jank.
    float mPacesetterFrameDurationFractionToSkip GUARDED_BY(kMainThreadContext) = 0.f;

    ISchedulerCallback& mSchedulerCallback;

    // mDisplayLock may be locked while under mPolicyLock.
    mutable std::mutex mPolicyLock;

    // Only required for reads outside kMainThreadContext. kMainThreadContext is the only writer, so
    // must lock for writes but not reads. See also mPolicyLock for locking order.
    mutable std::mutex mDisplayLock;

    using FrameTargeterPtr = std::unique_ptr<FrameTargeter>;

    struct Display {
        Display(DisplayIdVariant displayId, std::optional<ui::DisplayConnectionType> connectionType,
                RefreshRateSelectorPtr selectorPtr, VsyncSchedulePtr schedulePtr,
                FeatureFlags features, Fps virtualDisplayRequestedRefreshRate)
              : displayId(displayId),
                connectionType(connectionType),
                selectorPtr(std::move(selectorPtr)),
                schedulePtr(std::move(schedulePtr)),
                targeterPtr(std::make_unique<FrameTargeter>(displayId, features)),
                // Physical displays start OFF until setPowerMode(ON) is received.
                // Virtual displays are created ON by default in SurfaceFlinger.
                powerMode(isVirtualDisplayId(displayId) ? hal::PowerMode::ON : hal::PowerMode::OFF),
                virtualDisplayRequestedRefreshRate(virtualDisplayRequestedRefreshRate) {}

        const DisplayIdVariant displayId;
        // Virtual displays have std::nullopt for connectionType.
        const std::optional<ui::DisplayConnectionType> connectionType;

        // Effectively const except in move constructor.
        RefreshRateSelectorPtr selectorPtr;
        VsyncSchedulePtr schedulePtr;
        FrameTargeterPtr targeterPtr;

        hal::PowerMode powerMode;
        bool isModeChangePending = false;
        const Fps virtualDisplayRequestedRefreshRate;
    };

    using DisplayRef = std::reference_wrapper<Display>;
    using ConstDisplayRef = std::reference_wrapper<const Display>;

    ui::DisplayMap<DisplayIdVariant, Display> mDisplays GUARDED_BY(mDisplayLock)
            GUARDED_BY(kMainThreadContext);

    // May be read from any thread, but must only be written from the main thread.
    ftl::Optional<DisplayIdVariant> mPacesetterDisplayId GUARDED_BY(mDisplayLock);

    ftl::Optional<DisplayIdVariant> mForcedPacesetterDisplayId GUARDED_BY(mDisplayLock)
            GUARDED_BY(kMainThreadContext);

    void setVsyncConfiguration(const FrameRateMode&, std::unique_ptr<VsyncConfiguration>)
            EXCLUDES(mVsyncConfigLock);

    ftl::Optional<DisplayRef> pacesetterDisplayLocked() REQUIRES(mDisplayLock) {
        return static_cast<const Scheduler*>(this)->pacesetterDisplayLocked().transform(
                [](const Display& display) { return std::ref(const_cast<Display&>(display)); });
    }

    ftl::Optional<ConstDisplayRef> pacesetterDisplayLocked() const REQUIRES(mDisplayLock) {
        ftl::FakeGuard guard(kMainThreadContext);
        return mPacesetterDisplayId.and_then([this](DisplayIdVariant pacesetterId)
                                                     REQUIRES(mDisplayLock, kMainThreadContext) {
                                                         return mDisplays.get(pacesetterId);
                                                     });
    }

    // The pacesetter must exist as a precondition.
    ftl::NonNull<const Display*> pacesetterPtrLocked() const REQUIRES(mDisplayLock) {
        return ftl::as_non_null(&pacesetterDisplayLocked()->get());
    }

    RefreshRateSelectorPtr pacesetterSelectorPtr() const EXCLUDES(mDisplayLock) {
        std::scoped_lock lock(mDisplayLock);
        return pacesetterSelectorPtrLocked();
    }

    RefreshRateSelectorPtr pacesetterSelectorPtrLocked() const REQUIRES(mDisplayLock) {
        return pacesetterDisplayLocked()
                .transform([](const Display& display) { return display.selectorPtr; })
                .or_else([] { return std::optional<RefreshRateSelectorPtr>(nullptr); })
                .value();
    }

    RefreshRateSelectorPtr selectorPtrLocked(DisplayIdVariant displayId) const
            REQUIRES(mDisplayLock) {
        ftl::FakeGuard guard(kMainThreadContext);
        return mDisplays.get(displayId)
                .transform([](const Display& display) { return display.selectorPtr; })
                .or_else([this] {
                    ftl::FakeGuard guard(mDisplayLock);
                    return std::make_optional(pacesetterSelectorPtrLocked());
                })
                .value();
    }

    ConstVsyncSchedulePtr getVsyncScheduleLocked(
            std::optional<DisplayIdVariant> = std::nullopt) const REQUIRES(mDisplayLock);

    VsyncSchedulePtr getVsyncScheduleLocked(std::optional<DisplayIdVariant> idOpt = std::nullopt)
            REQUIRES(mDisplayLock) {
        return std::const_pointer_cast<VsyncSchedule>(
                static_cast<const Scheduler*>(this)->getVsyncScheduleLocked(idOpt));
    }

    struct Policy {
        // Policy for choosing the display mode.
        LayerHistory::Summary contentRequirementsBuggy;
        ContentRequirements contentRequirementsWithFix;
        ui::PhysicalDisplayMap<PhysicalDisplayId, TimerState> idleTimers;
        TouchState touch = TouchState::Inactive;
        ui::PhysicalDisplayMap<PhysicalDisplayId, TimerState> displayPowerTimers;
        ui::PhysicalDisplayMap<PhysicalDisplayId, hal::PowerMode> displayPowerModes;

        // Chosen display mode.
        std::unordered_map<DisplayIdVariant, ftl::Optional<FrameRateMode>> modeOpt;

        // Display mode of latest emitted event.
        std::unordered_map<DisplayIdVariant, std::optional<FrameRateMode>> emittedModeOpt;
    } mPolicy GUARDED_BY(mPolicyLock);

    std::mutex mChoreographerLock;

    struct AttachedChoreographers {
        Fps frameRate;
        std::unordered_set<wp<EventThreadConnection>, WpHash> connections;
    };
    // Map keyed by layer ID (sequence) to choreographer connections.
    std::unordered_map<int32_t, AttachedChoreographers> mAttachedChoreographers
            GUARDED_BY(mChoreographerLock);

    std::mutex mVsyncTimelineLock;
    std::optional<hal::VsyncPeriodChangeTimeline> mLastVsyncPeriodChangeTimeline
            GUARDED_BY(mVsyncTimelineLock);
    static constexpr std::chrono::nanoseconds MAX_VSYNC_APPLIED_TIME = 200ms;

    FrameRateOverrideMappings mFrameRateOverrideMappings;
    SmallAreaDetectionAllowMappings mSmallAreaDetectionAllowMappings;

    std::atomic<std::optional<TimePoint>> mDebugPresentDelay;

    std::unique_ptr<android::Clock> mClock = std::make_unique<SteadyClock>();
};

} // namespace scheduler
} // namespace android
