/*
 * Copyright (C) 2025 The Android Open Source Project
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

#include <android/gui/DisplayCaptureArgs.h>
#include <android/gui/FrameTimelineInfo.h>
#include <android/gui/IScreenCaptureListener.h>
#include <android/gui/LayerCaptureArgs.h>
#include <android/gui/TransactionBarrier.h>
#include <binder/Parcelable.h>
#include <gui/LayerState.h>
#include <gui/OoprTransaction.h>
#include <gui/PidUid.h>
#include <unistd.h>
#include <variant>

namespace android {

struct TransactionListenerCallbacks {
    std::vector<ListenerCallbacks> mFlattenedListenerCallbacks;
    // Note: mHasListenerCallbacks can be true even if mFlattenedListenerCallbacks is
    // empty because it reflects the unflattened map.
    bool mHasListenerCallbacks = false;

    status_t writeToParcel(Parcel* parcel) const;
    status_t readFromParcel(const Parcel* parcel);
    void clear();
    bool operator==(const TransactionListenerCallbacks& rhs) const = default;
    bool operator!=(const TransactionListenerCallbacks& rhs) const = default;
};

struct TransactionScreenCaptureRequest : public Parcelable {
    TransactionScreenCaptureRequest() = default;
    TransactionScreenCaptureRequest(
            std::variant<gui::DisplayCaptureArgs, gui::LayerCaptureArgs> args,
            sp<gui::IScreenCaptureListener> listener)
          : args(std::move(args)), listener(std::move(listener)) {}

    std::variant<gui::DisplayCaptureArgs, gui::LayerCaptureArgs> args;
    sp<gui::IScreenCaptureListener> listener;

    status_t writeToParcel(Parcel* parcel) const override;
    status_t readFromParcel(const Parcel* parcel) override;

    bool operator==(const TransactionScreenCaptureRequest& rhs) const {
        return args == rhs.args && 
            IInterface::asBinder(listener) == IInterface::asBinder(rhs.listener);
    }
};

// Class to store all the transaction data and the parcelling logic
class TransactionState {
public:
    TransactionState() : mOriginPidForFrameTimeline(gui::Pid::INVALID) {}
    explicit TransactionState(gui::Pid originPidForFrameTimeline)
          : mOriginPidForFrameTimeline(originPidForFrameTimeline) {}
    TransactionState(TransactionState const& other) = default;
    TransactionState(TransactionState&& other) = default;
    TransactionState(uint64_t id, uint32_t flags, int64_t desiredPresentTime, bool isAutoTimestamp,
                     gui::Pid originPidForFrameTimeline)
          : mId(id),
            mFlags(flags),
            mDesiredPresentTime(desiredPresentTime),
            mIsAutoTimestamp(isAutoTimestamp),
            mOriginPidForFrameTimeline(originPidForFrameTimeline) {}

    TransactionState& operator=(TransactionState const& other) = default;
    TransactionState& operator=(TransactionState&& other) = default;

    status_t writeToParcel(Parcel* parcel) const;
    status_t readFromParcel(const Parcel* parcel);
    layer_state_t* getLayerState(const sp<SurfaceControl>& sc);
    DisplayState& getDisplayState(const sp<IBinder>& token);

    // Returns the current id of the transaction.
    // The id is updated every time the transaction is applied.
    uint64_t getId() const { return mId; }
    std::vector<uint64_t> getMergedTransactionIds() const { return mMergedTransactionIds; }
    void merge(TransactionState&& other,
               const std::function<void(const layer_state_t&)>& onBufferOverwrite);

    // copied from FrameTimelineInfo::merge()
    void mergeFrameTimelineInfo(const FrameTimelineInfo& other);

    void sanitize(uint32_t permissions);
    void clear();
    bool operator==(const TransactionState& rhs) const = default;
    bool operator!=(const TransactionState& rhs) const = default;

    uint64_t mId = 0;
    uint32_t mFlags = 0;
    // mDesiredPresentTime is the time in nanoseconds that the client would like the transaction
    // to be presented. When it is not possible to present at exactly that time, it will be
    // presented after the time has passed.
    //
    // If the client didn't pass a desired presentation time, mDesiredPresentTime will be
    // populated to the time setBuffer was called, and mIsAutoTimestamp will be set to true.
    //
    // Desired present times that are more than 1 second in the future may be ignored.
    // When a desired present time has already passed, the transaction will be presented as soon
    // as possible.
    //
    // Transactions from the same process are presented in the same order that they are applied.
    // The desired present time does not affect this ordering.
    int64_t mDesiredPresentTime = 0;
    bool mIsAutoTimestamp = true;

    // The vsync id provided by Choreographer.getVsyncId and the input event id
    gui::FrameTimelineInfo mFrameTimelineInfo = {};
    std::vector<client_cache_t> mUncacheBuffers = {};
    std::vector<uint64_t> mMergedTransactionIds = {};
    TransactionListenerCallbacks mCallbacks = TransactionListenerCallbacks();
    InputWindowCommands mInputWindowCommands = {};
    // Tracks the client setting the early wakeup request
    std::vector<gui::EarlyWakeupInfo> mEarlyWakeupInfos = {};
    std::vector<ComposerState> mComposerStates = {};
    std::vector<DisplayState> mDisplayStates = {};
    std::vector<gui::TransactionBarrier> mBarriers = {};
    std::vector<gui::OoprTransaction> mOoprTransactions = {};
    // This is a client-provided PID. It should only be used for FrameTimeline
    // because it can be spoofed by the client.
    gui::Pid mOriginPidForFrameTimeline = gui::Pid::INVALID;

    std::vector<TransactionScreenCaptureRequest> mScreenCaptureRequests;

    // Keep track of the last MAX_BARRIERS_LENGTH transaction barriers.
    // Ordered most recently merged to least recently merged.
    static constexpr size_t MAX_BARRIERS_LENGTH = 10u;

    // We keep track of the last MAX_MERGE_HISTORY_LENGTH merged transaction ids.
    // Ordered most recently merged to least recently merged.
    static constexpr size_t MAX_MERGE_HISTORY_LENGTH = 10u;
};

}; // namespace android
