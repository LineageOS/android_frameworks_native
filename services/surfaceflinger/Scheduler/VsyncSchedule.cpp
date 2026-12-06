/*
 * Copyright 2021 The Android Open Source Project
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

#include <common/FlagManager.h>

#include <common/trace.h>
#include <ftl/fake_guard.h>
#include <scheduler/Fps.h>
#include <scheduler/Timer.h>

#include "VsyncSchedule.h"

#include "Utils/Dumper.h"
#include "VSyncDispatchTimerQueue.h"
#include "VSyncPredictor.h"
#include "VSyncReactor.h"

#include "../TracedOrdinal.h"

namespace android::scheduler {

class VsyncSchedule::PredictedVsyncTracer {
    // Invoked from the thread of the VsyncDispatch owned by this VsyncSchedule.
    constexpr auto makeVsyncCallback() {
        return [this](nsecs_t, nsecs_t, nsecs_t) {
            mParity = !mParity;
            schedule();
        };
    }

public:
    explicit PredictedVsyncTracer(std::shared_ptr<VsyncDispatch> dispatch)
          : mRegistration(std::move(dispatch), makeVsyncCallback(), __func__) {
        schedule();
    }

private:
    void schedule() { mRegistration.schedule({0, 0, 0}); }

    TracedOrdinal<bool> mParity = {"VSYNC-predicted", 0};
    VSyncCallbackRegistration mRegistration;
};

VsyncSchedule::VsyncSchedule(ftl::NonNull<DisplayModePtr> modePtr, FeatureFlags features,
                             RequestHardwareVsync requestHardwareVsync)
      : mId(modePtr->getDisplayIdVariant()),
        mRequestHardwareVsync(std::move(requestHardwareVsync)),
        mTracker(createTracker(modePtr, features)),
        mDispatch(createDispatch(mTracker,
                                 FlagManager::getInstance().recompute_vsync_before_dispatch() &&
                                         modePtr->getVrrConfig().has_value())),
        mController(createController(modePtr->getDisplayIdVariant(), *mTracker, features)),
        mTracer(features.test(Feature::kTracePredictedVsync)
                        ? std::make_unique<PredictedVsyncTracer>(mDispatch)
                        : nullptr) {}

VsyncSchedule::VsyncSchedule(DisplayIdVariant id, TrackerPtr tracker, DispatchPtr dispatch,
                             ControllerPtr controller, RequestHardwareVsync requestHardwareVsync)
      : mId(id),
        mRequestHardwareVsync(std::move(requestHardwareVsync)),
        mTracker(std::move(tracker)),
        mDispatch(std::move(dispatch)),
        mController(std::move(controller)) {}

VsyncSchedule::~VsyncSchedule() = default;

Period VsyncSchedule::period() const {
    return Period::fromNs(mTracker->currentPeriod());
}

Period VsyncSchedule::minFramePeriod() const {
    return mTracker->minFramePeriod();
}

TimePoint VsyncSchedule::vsyncDeadlineAfter(TimePoint timePoint,
                                            ftl::Optional<TimePoint> lastVsyncOpt) const {
    return TimePoint::fromNs(
            mTracker->nextAnticipatedVSyncTimeFrom(timePoint.ns(),
                                                   lastVsyncOpt.transform(
                                                           [](TimePoint t) { return t.ns(); })));
}

void VsyncSchedule::dump(std::string& out) const {
    utils::Dumper dumper(out);
    {
        std::lock_guard<std::mutex> lock(mHwVsyncLock);
        dumper.dump("hwVsyncState", ftl::enum_string(mHwVsyncState));

        ftl::FakeGuard guard(kMainThreadContext);
        dumper.dump("pendingHwVsyncState", ftl::enum_string(mPendingHwVsyncState));
        dumper.eol();
    }

    out.append("VsyncController:\n");
    mController->dump(out);

    out.append("VsyncDispatch:\n");
    mDispatch->dump(out);
}

VsyncSchedule::TrackerPtr VsyncSchedule::createTracker(ftl::NonNull<DisplayModePtr> modePtr,
                                                       FeatureFlags features) {
    size_t historySize = 20;
    size_t minSamples = 6;
    const bool isVrr = modePtr->getVrrConfig().has_value();
    const bool hasPresentFences = features.test(Feature::kPresentFences);

    if (isVrr && hasPresentFences) {
        if (FlagManager::getInstance().use_last_vsync_predict_v2()) {
            // Establish a stable baseline by requiring at least 2 samples, handling potential
            // drift from idle while maintaining the one-sample prediction algorithm.
            historySize = 2;
            minSamples = 2;
        } else if (FlagManager::getInstance().use_last_vsync_predict()) {
            historySize = 1;
            minSamples = 1;
        }
    }

    const bool isOneSampleMode = historySize <= 2;
    ALOGI("%s: Using %s prediction mode for display %s", __func__,
          isOneSampleMode ? "one sample" : "default",
          to_string(modePtr->getDisplayIdVariant()).c_str());

    constexpr uint32_t kDiscardOutlierPercent = 20;

    return std::make_unique<VSyncPredictor>(std::make_unique<SystemClock>(), modePtr, historySize,
                                            minSamples, kDiscardOutlierPercent);
}

VsyncSchedule::DispatchPtr VsyncSchedule::createDispatch(TrackerPtr tracker,
                                                         bool recomputeVsyncBeforeDispatch) {
    using namespace std::chrono_literals;

    // TODO(b/144707443): Tune constants.
    constexpr std::chrono::nanoseconds kGroupDispatchWithin = 500us;
    constexpr std::chrono::nanoseconds kSnapToSameVsyncWithin = 3ms;

    return std::make_unique<VSyncDispatchTimerQueue>(std::make_unique<Timer>(), std::move(tracker),
                                                     kGroupDispatchWithin.count(),
                                                     kSnapToSameVsyncWithin.count(),
                                                     recomputeVsyncBeforeDispatch);
}

VsyncSchedule::ControllerPtr VsyncSchedule::createController(DisplayIdVariant id,
                                                             VsyncTracker& tracker,
                                                             FeatureFlags features) {
    // TODO(b/144707443): Tune constants.
    constexpr size_t kMaxPendingFences = 20;
    const bool hasKernelIdleTimer = features.test(Feature::kKernelIdleTimer);

    auto reactor = std::make_unique<VSyncReactor>(id, std::make_unique<SystemClock>(), tracker,
                                                  kMaxPendingFences, hasKernelIdleTimer);

    reactor->setIgnorePresentFences(!features.test(Feature::kPresentFences));
    return reactor;
}

void VsyncSchedule::onDisplayModeChanged(ftl::NonNull<DisplayModePtr> modePtr, bool force) {
    std::lock_guard<std::mutex> lock(mHwVsyncLock);
    mController->onDisplayModeChanged(modePtr, force);
    // During pacesetter promotion (inside promotePacesetterDisplay), this is called
    // for the elected pacesetter. If the pacesetter is a Virtual Display, it is
    // synthetic and does not support hardware VSYNC. We must bypass enabling
    // hardware VSYNC to prevent a fatal assertion abort inside enableHardwareVsyncLocked(),
    // while still allowing the VsyncController to update its logical rate model.
    if (asPhysicalDisplayId(mId).has_value()) {
        enableHardwareVsyncLocked();
    }
}

bool VsyncSchedule::addResyncSample(TimePoint timestamp, ftl::Optional<Period> hwcVsyncPeriod,
                                    VSyncTracker::VsyncTimeSource source) {
    bool needsHwVsync = false;
    bool periodFlushed = false;
    {
        std::lock_guard<std::mutex> lock(mHwVsyncLock);
        if (mHwVsyncState == HwVsyncState::Enabled) {
            needsHwVsync = mController->addHwVsyncTimestamp(timestamp.ns(),
                                                            hwcVsyncPeriod.transform(&Period::ns),
                                                            &periodFlushed, source);
        }
    }
    if (needsHwVsync) {
        enableHardwareVsync();
    } else {
        constexpr bool kDisallow = false;
        disableHardwareVsync(kDisallow);
    }
    return periodFlushed;
}

void VsyncSchedule::enableHardwareVsync() {
    std::lock_guard<std::mutex> lock(mHwVsyncLock);
    enableHardwareVsyncLocked();
}

void VsyncSchedule::enableHardwareVsyncLocked() {
    SFTRACE_CALL();
    const auto physicalIdOpt = asPhysicalDisplayId(mId);
    LOG_ALWAYS_FATAL_IF(!physicalIdOpt.has_value(), "%s must be called on physical display!",
                        __func__);

    if (mHwVsyncState == HwVsyncState::Disabled) {
        mController->resetModel();
        mRequestHardwareVsync(*physicalIdOpt, true);
        mHwVsyncState = HwVsyncState::Enabled;
    }
}

void VsyncSchedule::disableHardwareVsync(bool disallow) {
    SFTRACE_CALL();
    const auto physicalIdOpt = asPhysicalDisplayId(mId);

    LOG_ALWAYS_FATAL_IF(!physicalIdOpt.has_value(), "%s must be called on physical display!",
                        __func__);

    std::lock_guard<std::mutex> lock(mHwVsyncLock);
    switch (mHwVsyncState) {
        case HwVsyncState::Enabled:
            mRequestHardwareVsync(*physicalIdOpt, false);
            [[fallthrough]];
        case HwVsyncState::Disabled:
            mHwVsyncState = disallow ? HwVsyncState::Disallowed : HwVsyncState::Disabled;
            break;
        case HwVsyncState::Disallowed:
            break;
    }
}

bool VsyncSchedule::isHardwareVsyncAllowed(bool makeAllowed) {
    std::lock_guard<std::mutex> lock(mHwVsyncLock);
    if (makeAllowed && mHwVsyncState == HwVsyncState::Disallowed) {
        mHwVsyncState = HwVsyncState::Disabled;
    }
    return mHwVsyncState != HwVsyncState::Disallowed;
}

void VsyncSchedule::setPendingHardwareVsyncState(bool enabled) {
    mPendingHwVsyncState = enabled ? HwVsyncState::Enabled : HwVsyncState::Disabled;
}

bool VsyncSchedule::getPendingHardwareVsyncState() const {
    return mPendingHwVsyncState == HwVsyncState::Enabled;
}

bool VsyncSchedule::isModeChangeInProgress() const {
    return mController->isModeChangeInProgress();
}

} // namespace android::scheduler
