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

#pragma once

#include <memory>
#include <vector>
#include "FrontEnd/LayerCreationArgs.h"
#include "renderengine/ExternalTexture.h"

#include <PowerAdvisor/Workload.h>
#include <common/FlagManager.h>
#include <ftl/flags.h>
#include <gui/LayerState.h>
#include <gui/TransactionState.h>
#include <system/window.h>

namespace android {

enum TraverseBuffersReturnValues {
    CONTINUE_TRAVERSAL,
    STOP_TRAVERSAL,
    DELETE_AND_CONTINUE_TRAVERSAL,
};

enum class LatchedFenceState {
    Unset,
    LatchedSignaled,           // The fence state was signaled when latched
    LatchedUnsignaled,         // The fence state was unsignaled when latched
    DelayLatchFenceUnsignaled, // The fence was unsignaled which caused a delay in latching the
                               // buffer (latched signaled)
    DelayLatchFenceLatchedUnsignaled, // The fence was unsignaled which caused a delay, and was
                                      // eventually latched unsignaled
};

struct ResolvedTransparencyVerificationRequest {
    uint32_t layerId = 0;
    bool dispatchInput = false;

    bool operator==(const ResolvedTransparencyVerificationRequest& rhs) const = default;
};

// Extends the client side composer state by resolving buffer.
class ResolvedComposerState : public ComposerState {
public:
    ResolvedComposerState() = default;
    ResolvedComposerState(ComposerState&& source) { state = std::move(source.state); }
    std::shared_ptr<renderengine::ExternalTexture> externalTexture;
    uint32_t layerId = UNASSIGNED_LAYER_ID;
    uint32_t parentId = UNASSIGNED_LAYER_ID;
    uint32_t relativeParentId = UNASSIGNED_LAYER_ID;
    uint32_t touchCropId = UNASSIGNED_LAYER_ID;
    uint32_t stopLayerId = UNASSIGNED_LAYER_ID;
    std::vector<ResolvedTransparencyVerificationRequest> layerIdsToVerifyTransparency;

    std::optional<uint64_t> getFrameNumber() const {
        if (!state.surface) return std::nullopt;
        if (state.hasBufferChanges() && !externalTexture) return std::nullopt;
        return state.getFrameNumber();
    }
    bool hasFrameUpdate() const { return getFrameNumber().has_value(); }
};

struct QueuedTransactionState {
    QueuedTransactionState() = default;
    QueuedTransactionState(QueuedTransactionState&&) = default;

    QueuedTransactionState(const FrameTimelineInfo& frameTimelineInfo,
                           std::vector<ResolvedComposerState> composerStates,
                           std::vector<DisplayState> displayStates, uint32_t transactionFlags,
                           const sp<IBinder>& applyToken,
                           const InputWindowCommands& inputWindowCommands,
                           int64_t desiredPresentTime, bool isAutoTimestamp,
                           std::vector<uint64_t> uncacheBufferIds, int64_t postTime,
                           bool hasListenerCallbacks,
                           std::vector<ListenerCallbacks> listenerCallbacks, int originPid,
                           int originUid, gui::Pid callingPidForFrameTimeline,
                           uint64_t transactionId, std::vector<uint64_t> mergedTransactionIds,
                           std::vector<gui::EarlyWakeupInfo> earlyWakeupInfos,
                           std::vector<gui::TransactionBarrier> transactionBarriers)
          : frameTimelineInfo(frameTimelineInfo),
            states(std::move(composerStates)),
            displays(std::move(displayStates)),
            flags(transactionFlags),
            applyToken(applyToken),
            inputWindowCommands(inputWindowCommands),
            desiredPresentTime(desiredPresentTime),
            isAutoTimestamp(isAutoTimestamp),
            uncacheBufferIds(std::move(uncacheBufferIds)),
            postTime(postTime),
            hasListenerCallbacks(hasListenerCallbacks),
            listenerCallbacks(std::move(listenerCallbacks)),
            originPid(originPid),
            originUid(originUid),
            callingPidForFrameTimeline(callingPidForFrameTimeline),
            id(transactionId),
            mergedTransactionIds(std::move(mergedTransactionIds)),
            earlyWakeupInfos(std::move(earlyWakeupInfos)),
            transactionBarriers(std::move(transactionBarriers)) {}

    // Invokes `void(const layer_state_t&)` visitor for matching layers.
    template <typename Visitor>
    void traverseStatesWithBuffers(Visitor&& visitor) const {
        for (const auto& state : states) {
            if (state.hasFrameUpdate()) {
                visitor(state.state);
            }
        }
    }

    template <typename Visitor>
    void traverseStatesWithBuffersWhileTrue(Visitor&& visitor) NO_THREAD_SAFETY_ANALYSIS {
        for (auto state = states.begin(); state != states.end();) {
            if (state->hasFrameUpdate()) {
                int result = visitor(*state);
                if (result == STOP_TRAVERSAL) return;
                if (result == DELETE_AND_CONTINUE_TRAVERSAL) {
                    state = states.erase(state);
                    continue;
                }
            }
            state++;
        }
    }

    // TODO: b/430651973 - Remove FrameHint. Instead, reset the idle timer (of the relevant physical
    // display) on the main thread if commit leads to composite. Then, RefreshRateOverlay should be
    // able to setFrameRate once, rather than for each transaction.
    bool isFrameActive() const {
        if (!displays.empty()) return true;

        for (const auto& state : states) {
            const bool frameRateChanged = state.state.what & layer_state_t::eFrameRateChanged;
            const bool frameRateIsNoVote = frameRateChanged &&
                    state.state.frameRateCompatibility == ANATIVEWINDOW_FRAME_RATE_NO_VOTE;
            const bool frameRateCategoryChanged =
                    state.state.what & layer_state_t::eFrameRateCategoryChanged;
            const bool frameRateCategoryIsNoPreference = frameRateCategoryChanged &&
                    state.state.frameRateCategory ==
                            ANATIVEWINDOW_FRAME_RATE_CATEGORY_NO_PREFERENCE;
            if (!frameRateIsNoVote && !frameRateCategoryIsNoPreference) {
                return true;
            }
        }

        return false;
    }

    FrameTimelineInfo frameTimelineInfo;
    std::vector<ResolvedComposerState> states;
    std::vector<DisplayState> displays;
    uint32_t flags;
    sp<IBinder> applyToken;
    InputWindowCommands inputWindowCommands;
    int64_t desiredPresentTime;
    bool isAutoTimestamp;
    std::vector<uint64_t> uncacheBufferIds;
    nsecs_t postTime;
    bool hasListenerCallbacks;
    std::vector<ListenerCallbacks> listenerCallbacks;
    int originPid;
    int originUid;
    gui::Pid callingPidForFrameTimeline = gui::Pid::INVALID;
    uint64_t id;
    bool sentFenceTimeoutWarning = false;
    LatchedFenceState latchedFenceState = LatchedFenceState::Unset;
    std::vector<uint64_t> mergedTransactionIds;
    std::vector<gui::EarlyWakeupInfo> earlyWakeupInfos;
    std::vector<gui::TransactionBarrier> transactionBarriers;
    ftl::Flags<adpf::Workload> workloadHint;
    std::vector<TransactionScreenCaptureRequest> screenCaptureRequests;

private:
    friend class TransactionTracingTest_addTransactions_Test;
    // Only accessed in tests.
    QueuedTransactionState(const QueuedTransactionState&) = default;
};

} // namespace android
