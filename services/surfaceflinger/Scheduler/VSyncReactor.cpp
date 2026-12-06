/*
 * Copyright 2019 The Android Open Source Project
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

//#define LOG_NDEBUG 0

#include <assert.h>
#include <common/trace.h>
#include <cutils/properties.h>
#include <ftl/concat.h>
#include <log/log.h>

#include "../TracedOrdinal.h"
#include "VSyncDispatch.h"
#include "VSyncReactor.h"
#include "VSyncTracker.h"

namespace android::scheduler {

using base::StringAppendF;

VsyncController::~VsyncController() = default;

nsecs_t SystemClock::now() const {
    return systemTime(SYSTEM_TIME_MONOTONIC);
}

VSyncReactor::VSyncReactor(DisplayIdVariant id, std::unique_ptr<Clock> clock, VSyncTracker& tracker,
                           size_t pendingFenceLimit, bool supportKernelIdleTimer)
      : mId(id),
        mClock(std::move(clock)),
        mTracker(tracker),
        mPendingLimit(pendingFenceLimit),
        mSupportKernelIdleTimer(supportKernelIdleTimer) {}

VSyncReactor::~VSyncReactor() = default;

bool VSyncReactor::updateTrackerWithSignaledFences() {
    bool timestampAccepted = true;
    for (auto it = mUnfiredFences.begin(); it != mUnfiredFences.end();) {
        auto const time = (*it)->getSignalTime();
        if (time == Fence::SIGNAL_TIME_PENDING) {
            it++;
        } else if (time == Fence::SIGNAL_TIME_INVALID) {
            it = mUnfiredFences.erase(it);
        } else {
            timestampAccepted &=
                    addVsyncTimestampLocked(time, VSyncTracker::VsyncTimeSource::PresentFence);

            it = mUnfiredFences.erase(it);
        }
    }
    return timestampAccepted;
}

bool VSyncReactor::addPresentFence(std::shared_ptr<FenceTime> fence) {
    SFTRACE_CALL();

    if (!fence) {
        return false;
    }

    nsecs_t const signalTime = fence->getCachedSignalTime();
    if (signalTime == Fence::SIGNAL_TIME_INVALID) {
        return true;
    }

    std::lock_guard lock(mMutex);
    if (mExternalIgnoreFences || mInternalIgnoreFences) {
        SFTRACE_FORMAT_INSTANT("mExternalIgnoreFences=%d mInternalIgnoreFences=%d",
                               mExternalIgnoreFences, mInternalIgnoreFences);
        return true;
    }

    bool timestampAccepted = updateTrackerWithSignaledFences();
    if (signalTime == Fence::SIGNAL_TIME_PENDING) {
        if (mPendingLimit == mUnfiredFences.size()) {
            mUnfiredFences.erase(mUnfiredFences.begin());
        }
        mUnfiredFences.push_back(std::move(fence));
    } else {
        timestampAccepted &=
                addVsyncTimestampLocked(signalTime, VSyncTracker::VsyncTimeSource::PresentFence);
    }

    if (!timestampAccepted) {
        mMoreSamplesNeeded = true;
        setIgnorePresentFencesInternal(true);
        mPeriodConfirmationInProgress = true;
    }

    return mMoreSamplesNeeded;
}

void VSyncReactor::setIgnorePresentFences(bool ignore) {
    std::lock_guard lock(mMutex);
    mExternalIgnoreFences = ignore;
    updateIgnorePresentFencesInternal();
}

void VSyncReactor::setIgnorePresentFencesInternal(bool ignore) {
    mInternalIgnoreFences = ignore;
    updateIgnorePresentFencesInternal();
}

void VSyncReactor::updateIgnorePresentFencesInternal() {
    if (mExternalIgnoreFences || mInternalIgnoreFences) {
        updateTrackerWithSignaledFences();
        mUnfiredFences.clear();
    }
}

void VSyncReactor::startPeriodTransitionInternal(ftl::NonNull<DisplayModePtr> modePtr) {
    SFTRACE_FORMAT("%s %s", __func__, to_string(mId).c_str());

    mPeriodConfirmationInProgress = true;
    mModePtrTransitioningTo = modePtr.get();
    mMoreSamplesNeeded = true;
    setIgnorePresentFencesInternal(true);

    if (!mDisplayModeId.has_value() || mDisplayModeId.value() != modePtr->getId()) {
        mModeChangeInProgress = true;
    }
    mDisplayModeId = modePtr->getId();
}

void VSyncReactor::endPeriodTransition() {
    SFTRACE_FORMAT("%s %s", __func__, to_string(mId).c_str());
    mModePtrTransitioningTo.reset();
    mPeriodConfirmationInProgress = false;
    mModeChangeInProgress = false;
    mLastHwVsync.reset();
}

void VSyncReactor::onDisplayModeChanged(ftl::NonNull<DisplayModePtr> modePtr, bool force) {
    SFTRACE_INT64(ftl::Concat("VSR-", __func__, " ", asDisplayId(mId).value).c_str(),
                  modePtr->getVsyncRate().getPeriodNsecs());
    std::lock_guard lock(mMutex);
    mLastHwVsync.reset();

    if (FlagManager::getInstance().vd_aware_scheduler() && isVirtualDisplayId(mId)) {
        mTracker.setDisplayModePtr(modePtr);
        // Virtual Displays are synthetic and do not receive HW VSync samples.
        // We must manually trigger resetModel() so the VSyncPredictor updates its
        // internal rate map with the new idealPeriod() and seeds a fresh timestamp.
        mTracker.resetModel();
        endPeriodTransition();
        setIgnorePresentFencesInternal(false);
        mMoreSamplesNeeded = false;
        mDisplayModeId = modePtr->getId();
        return;
    }

    // kernel idle timer is not applicable for VRR
    const bool supportKernelIdleTimer = mSupportKernelIdleTimer && !modePtr->getVrrConfig();
    if (!supportKernelIdleTimer && mTracker.isCurrentMode(modePtr) && !force) {
        endPeriodTransition();
        setIgnorePresentFencesInternal(false);
        mMoreSamplesNeeded = false;
    } else {
        startPeriodTransitionInternal(modePtr);
    }
}

bool VSyncReactor::periodConfirmed(nsecs_t vsync_timestamp, std::optional<nsecs_t> HwcVsyncPeriod) {
    if (!mPeriodConfirmationInProgress) {
        return false;
    }

    if (mDisplayPowerMode == hal::PowerMode::DOZE ||
        mDisplayPowerMode == hal::PowerMode::DOZE_SUSPEND) {
        return true;
    }

    auto const lastHwVsync = mLastHwVsync.get();
    if (!lastHwVsync && !HwcVsyncPeriod) {
        return false;
    }

    const std::optional<Period> newPeriod = mModePtrTransitioningTo
            ? mModePtrTransitioningTo->getVsyncRate().getPeriod()
            : std::optional<Period>{};
    const bool periodIsChanging = newPeriod && (newPeriod->ns() != mTracker.currentPeriod());
    if (mSupportKernelIdleTimer && !periodIsChanging) {
        // Clear out the Composer-provided period and use the allowance logic below
        HwcVsyncPeriod = {};
        if (!lastHwVsync) {
            return false;
        }
    }

    auto const period = newPeriod ? newPeriod->ns() : mTracker.currentPeriod();
    static constexpr int allowancePercent = 10;
    static constexpr std::ratio<allowancePercent, 100> allowancePercentRatio;
    auto const allowance = period * allowancePercentRatio.num / allowancePercentRatio.den;
    if (HwcVsyncPeriod) {
        return std::abs(*HwcVsyncPeriod - period) < allowance;
    }

    auto const distance = vsync_timestamp - *lastHwVsync;
    return std::abs(distance - period) < allowance;
}

bool VSyncReactor::addHwVsyncTimestamp(nsecs_t timestamp, std::optional<nsecs_t> hwcVsyncPeriod,
                                       bool* periodFlushed, VSyncTracker::VsyncTimeSource source) {
    assert(periodFlushed);

    std::lock_guard lock(mMutex);
    if (periodConfirmed(timestamp, hwcVsyncPeriod)) {
        SFTRACE_FORMAT("VSR %" PRIu64 ": period confirmed", asDisplayId(mId).value);
        if (mModePtrTransitioningTo) {
            mTracker.setDisplayModePtr(ftl::as_non_null(mModePtrTransitioningTo));
            *periodFlushed = true;
        }

        if (mLastHwVsync.get() && !mLastHwVsync.isFirst()) {
            addVsyncTimestampLocked(*mLastHwVsync.get(), source);
        }
        addVsyncTimestampLocked(timestamp, source);

        endPeriodTransition();
        mMoreSamplesNeeded = mTracker.needsMoreSamples();
    } else if (mPeriodConfirmationInProgress) {
        SFTRACE_FORMAT("VSR %" PRIu64 ": still confirming period", asDisplayId(mId).value);
        mLastHwVsync.set(timestamp);
        // Add the first vsync callback to the tracker to be based on a fresh vsync
        if (mLastHwVsync.isFirst()) {
            addVsyncTimestampLocked(*mLastHwVsync.get(), source);
        }
        mMoreSamplesNeeded = true;
        *periodFlushed = false;
    } else {
        SFTRACE_FORMAT("VSR %" PRIu64 ": adding sample", asDisplayId(mId).value);
        *periodFlushed = false;
        addVsyncTimestampLocked(timestamp, source);
        mMoreSamplesNeeded = mTracker.needsMoreSamples();
    }

    if (mExternalIgnoreFences) {
      // keep HWVSync on as long as we ignore present fences.
      mMoreSamplesNeeded = true;
    }

    if (!mMoreSamplesNeeded) {
        setIgnorePresentFencesInternal(false);
    }
    return mMoreSamplesNeeded;
}

void VSyncReactor::setDisplayPowerMode(hal::PowerMode powerMode) {
    std::scoped_lock lock(mMutex);
    mDisplayPowerMode = powerMode;
}

void VSyncReactor::resetModel() {
    std::lock_guard lock(mMutex);
    updateTrackerWithSignaledFences();
    mTracker.resetModel();
}

void VSyncReactor::reportModelAccuracyMetric(VSyncTracker::ModelAccuracy accuracy,
                                             VSyncTracker::VsyncTimeSource source,
                                             bool accepted) const {
    const ModelAccuracyMetric metric = {accuracy, source, isModeChangeInProgress(), accepted};
    SFTRACE_FORMAT(VSYNC_PREDICTION_ERROR_REPORT ": %s", metric.to_string().c_str());
}

bool VSyncReactor::addVsyncTimestampLocked(nsecs_t timestamp,
                                           VSyncTracker::VsyncTimeSource source) {
    const auto accuracy = mTracker.getModelAccuracy(timestamp);
    const bool accepted = mTracker.addVsyncTimestamp(timestamp);
    reportModelAccuracyMetric(accuracy, source, accepted);
    return accepted;
}

void VSyncReactor::dump(std::string& result) const {
    std::lock_guard lock(mMutex);
    StringAppendF(&result, "VsyncReactor in use\n");
    StringAppendF(&result, "Has %zu unfired fences\n", mUnfiredFences.size());
    StringAppendF(&result, "mInternalIgnoreFences=%d mExternalIgnoreFences=%d\n",
                  mInternalIgnoreFences, mExternalIgnoreFences);
    StringAppendF(&result, "mMoreSamplesNeeded=%d mPeriodConfirmationInProgress=%d\n",
                  mMoreSamplesNeeded, mPeriodConfirmationInProgress);
    if (mModePtrTransitioningTo) {
        StringAppendF(&result, "mModePtrTransitioningTo=%s\n",
                      to_string(*mModePtrTransitioningTo).c_str());
    } else {
        StringAppendF(&result, "mModePtrTransitioningTo=nullptr\n");
    }

    if (mLastHwVsync.get()) {
        StringAppendF(&result, "Last HW vsync was %.2fms ago\n",
                      (mClock->now() - *mLastHwVsync.get()) / 1e6f);
    } else {
        StringAppendF(&result, "No Last HW vsync\n");
    }

    StringAppendF(&result, "VSyncTracker:\n");
    mTracker.dump(result);
}

} // namespace android::scheduler
