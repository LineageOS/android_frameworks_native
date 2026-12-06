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

#pragma once

#include <atomic>
#include <chrono>
#include <deque>
#include <memory>
#include <mutex>
#include <optional>
#include <string>

#include <android-base/stringprintf.h>
#include <android/gui/ISystemContentPriorityConstants.h>
#include <android/tracing/frameworks_native_trace_packet.pbzero.h>
#include <common/FlagManager.h>
#include <ftl/static_vector.h>
#include <gui/ISurfaceComposer.h>
#include <gui/JankInfo.h>
#include <gui/LayerMetadata.h>
#include <gui/PidUid.h>
#include <perfetto/tracing.h>
#include <ui/FenceTime.h>
#include <utils/RefBase.h>
#include <utils/String16.h>
#include <utils/Timers.h>
#include <utils/Vector.h>

#include <scheduler/Fps.h>

#include "../QueuedTransactionState.h"
#include "../TimeStats/TimeStats.h"
#include "PowerAdvisor/CompositionDataWrapper.h"

namespace android::scheduler {

class FrameTimelineTest;

struct FrameTimelineDisplayState {
    bool poweredOn = true;
    bool modeChangeInProgress = false;
    bool powerModeChangeInProgress = false;
};

using namespace std::chrono_literals;

// Metadata indicating how the frame was presented w.r.t expected present time.
enum class FramePresentMetadata : int8_t {
    // Frame was presented on time
    OnTimePresent,
    // Frame was presented late
    LatePresent,
    // Frame was presented early
    EarlyPresent,
    // Unknown/initial state
    UnknownPresent,
};

// Metadata comparing the frame's actual finish time to the expected deadline.
enum class FrameReadyMetadata : int8_t {
    // App/SF finished on time. Early finish is treated as on time since the goal of any component
    // is to finish before the deadline.
    OnTimeFinish,
    // App/SF finished work later than expected
    LateFinish,
    // Unknown/initial state
    UnknownFinish,
};

// Metadata comparing the frame's actual start time to the expected start time.
enum class FrameStartMetadata : int8_t {
    // App/SF started on time
    OnTimeStart,
    // App/SF started later than expected
    LateStart,
    // App/SF started earlier than expected
    EarlyStart,
    // Unknown/initial state
    UnknownStart,
};

/*
 * Collection of timestamps that can be used for both predictions and actual times.
 */
struct TimelineItem {
    TimelineItem(const nsecs_t startTime = 0, const nsecs_t endTime = 0,
                 const nsecs_t presentTime = 0, const nsecs_t desiredPresentTime = 0)
          : startTime(startTime),
            endTime(endTime),
            presentTime(presentTime),
            desiredPresentTime(desiredPresentTime) {}

    nsecs_t startTime;
    nsecs_t endTime;
    nsecs_t presentTime;
    nsecs_t desiredPresentTime;

    bool operator==(const TimelineItem& other) const {
        return startTime == other.startTime && endTime == other.endTime &&
                presentTime == other.presentTime && desiredPresentTime != other.desiredPresentTime;
    }

    bool operator!=(const TimelineItem& other) const { return !(*this == other); }
};

struct JankClassificationThresholds {
    // The various thresholds for App and SF. If the actual timestamp falls within the threshold
    // compared to prediction, we treat it as on time.
    nsecs_t presentThreshold =
            std::chrono::duration_cast<std::chrono::nanoseconds>(2ms).count();
    nsecs_t deadlineThreshold = std::chrono::duration_cast<std::chrono::nanoseconds>(0ms).count();
    nsecs_t startThreshold = std::chrono::duration_cast<std::chrono::nanoseconds>(2ms).count();
};

/*
 * TokenManager generates a running number token for a set of predictions made by VsyncPredictor. It
 * saves these predictions for a short period of time and returns the predictions for a given token,
 * if it hasn't expired.
 */
class TokenManager {
public:
    virtual ~TokenManager() = default;

    // Generates a token for the given set of predictions. Stores the predictions for 120ms and
    // destroys it later.
    virtual int64_t generateTokenForPredictions(TimelineItem&& prediction) = 0;

    // Returns the stored predictions for a given token, if the predictions haven't expired.
    virtual std::optional<TimelineItem> getPredictionsForToken(int64_t token) const = 0;
};

enum class PredictionState {
    Valid,   // Predictions obtained successfully from the TokenManager
    Expired, // TokenManager no longer has the predictions
    None,    // Predictions are either not present or didn't come from TokenManager
};

/*
 * Trace cookie is used to send start and end timestamps of <Surface/Display>Frames separately
 * without needing to resend all the other information. We send all info to perfetto, along with a
 * new cookie, in the start of a frame. For the corresponding end, we just send the same cookie.
 * This helps in reducing the amount of data emitted by the producer.
 */
class TraceCookieCounter {
public:
    int64_t getCookieForTracing();

private:
    // Friend class for testing
    friend class android::scheduler::FrameTimelineTest;

    std::atomic<int64_t> mTraceCookie = 0;
};

/*
 * Helper class to hold two values for a variable, and use one of them based on a flag.
 * Used during jank classification transitions.
 */
template <typename T>
class ValueWithLegacy {
public:
    explicit ValueWithLegacy(T value) : mLegacyValue(value), mValue(value) {}
    T& legacy() { return mLegacyValue; }
    T& value() { return mValue; }
    const T& legacy() const { return mLegacyValue; }
    const T& value() const { return mValue; }

private:
    T mLegacyValue;
    T mValue;
};

class SurfaceFrame {
public:
    enum class PresentState {
        Presented, // Buffer was latched and presented by SurfaceFlinger
        Dropped,   // Buffer was dropped by SurfaceFlinger
        Unknown,   // Initial state, SurfaceFlinger hasn't seen this buffer yet
    };

    // Only FrameTimeline can construct a SurfaceFrame as it provides Predictions(through
    // TokenManager), Thresholds and TimeStats pointer.
    SurfaceFrame(const FrameTimelineInfo& frameTimelineInfo, gui::Pid ownerPid, uid_t ownerUid,
                 int32_t layerId, std::string layerName, std::string debugName,
                 PredictionState predictionState, scheduler::TimelineItem&& predictions,
                 std::shared_ptr<TimeStats> timeStats, JankClassificationThresholds thresholds,
                 TraceCookieCounter* traceCookieCounter, bool isBuffer, GameMode,
                 int32_t systemContentPriority, LatchedFenceState latchedFenceState,
                 gui::Pid callingPid, bool noMoreResync, bool hasReliablePresentFences);
    ~SurfaceFrame() = default;

    bool isSelfJanky() const;

    // Returns std::nullopt if the frame hasn't been classified yet.
    // Used by both SF and FrameTimeline.
    std::optional<int32_t> getJankType() const;
    std::optional<JankSeverityType> getJankSeverityType() const;
    std::optional<float> getJankSeverityScore() const;

    // Functions called by SF
    int64_t getToken() const { return mToken.value; };
    int32_t getInputEventId() const { return mInputEventId; };
    TimelineItem getPredictions() const { return mPredictions; };
    // Actual timestamps of the app are set individually at different functions.
    // Start time (if the app provides) and Queue time are accessible after queueing the frame,
    // whereas Acquire Fence time is available only during latch. Drop time is available at the time
    // the buffer was dropped.
    void setActualStartTime(nsecs_t actualStartTime);
    void setActualQueueTime(nsecs_t actualQueueTime);
    void setAcquireFenceTime(nsecs_t acquireFenceTime);
    void setDesiredPresentTime(nsecs_t desiredPresentTime);
    void setDropTime(nsecs_t dropTime);

    void setSynthesizedToken(int64_t token) {
        mToken.value = token;
        mToken.isSynthesized = true;
    }

    struct LastFrameTimestamps {
        nsecs_t latchTime = 0;
        nsecs_t expectedPresentTime = 0;
    };
    void setPresentState(PresentState presentState,
                         LastFrameTimestamps lastFrameTimestamps = {.latchTime = 0,
                                                                    .expectedPresentTime = 0});
    void setRenderRate(Fps renderRate);
    // Return the render rate if it exists, otherwise returns the DisplayFrame's render rate.
    Fps getRenderRate() const;
    void setGpuComposition();

    // When a bufferless SurfaceFrame is promoted to a buffer SurfaceFrame, we also have to update
    // isBuffer.
    void promoteToBuffer();

    // Functions called by FrameTimeline
    // BaseTime is the smallest timestamp in this SurfaceFrame.
    // Used for dumping all timestamps relative to the oldest, making it easy to read.
    nsecs_t getBaseTime() const;
    // Sets the actual present time, appropriate metadata and classifies the jank.
    // displayRefreshRate, displayDeadlineDelta, and displayPresentDelta are propagated from the
    // display frame.
    void onPresent(nsecs_t presentTime, int32_t displayFrameJankTypeLegacy,
                   int32_t displayFrameJankType, Fps refreshRate,
                   Fps displayFrameRenderRate, nsecs_t displayDeadlineDelta,
                   nsecs_t displayPresentJitter, const FrameTimelineDisplayState& displayState);
    // Sets the frame as none janky as there was no real display frame.
    void onCommitNotComposited(Fps refreshRate, Fps displayFrameRenderRate,
                               const FrameTimelineDisplayState& displayState);
    // All the timestamps are dumped relative to the baseTime
    template <typename Period>
    void dump(std::string& result, const std::string& indent, nsecs_t baseTime) const;
    // Dumps only the layer, token, is buffer, jank metadata, prediction and present states.
    std::string miniDump() const;
    // Emits a packet for perfetto tracing. The function body will be executed only if tracing is
    // enabled. The displayFrameToken is needed to link the SurfaceFrame to the corresponding
    // DisplayFrame at the trace processor side. useBootTimeClock is a boolean indicating if the
    // boottime clock should be used to avoid drifts.
    void trace(int64_t displayFrameToken, bool useBootTimeClock,
               bool filterFramesBeforeTraceStarts) const;

    // Getter functions used only by FrameTimelineTests and SurfaceFrame internally
    TimelineItem getActuals() const;
    gui::Pid getOwnerPid() const { return mOwnerPid; };
    uid_t getOwnerUid() const { return mOwnerUid; };
    int32_t getLayerId() const { return mLayerId; };
    PredictionState getPredictionState() const;
    PresentState getPresentState() const;
    FrameReadyMetadata getFrameReadyMetadata() const;
    FramePresentMetadata getFramePresentMetadata() const;
    std::optional<int32_t> getJankTypeLegacy() const;
    FramePresentMetadata getFramePresentMetadataLegacy() const;
    FrameReadyMetadata getFrameReadyMetadataLegacy() const;
    nsecs_t getDropTime() const;
    bool getIsBuffer() const;
    LatchedFenceState getLatchedFenceState() const { return mLatchedFenceState; }
    bool isLatchedUnsignaled() const;

    void setPreviousSurfaceFrame(const std::weak_ptr<SurfaceFrame>&);

    struct PreviousFrameData {
        enum class Status {
            Valid,
            OutOfOrder,
            Unknown,
            FrameHistoryTooLong,
        };
        Status status;
        TimelineItem predictions;
        TimelineItem actuals;
        nsecs_t vsyncResyncedJitter;
        nsecs_t animationTime;
        int64_t animationCounter;

        static PreviousFrameData unknown() {
            return PreviousFrameData{Status::Unknown,
                                     {},
                                     {},
                                     0,
                                     kUnspecifiedAnimationTime,
                                     kUnspecifiedAnimationCounter};
        }
        static PreviousFrameData tooFarBack() {
            return PreviousFrameData{Status::FrameHistoryTooLong,
                                     {},
                                     {},
                                     0,
                                     kUnspecifiedAnimationTime,
                                     kUnspecifiedAnimationCounter};
        }
        static PreviousFrameData outOfOrder() {
            return PreviousFrameData{Status::OutOfOrder,
                                     {},
                                     {},
                                     0,
                                     kUnspecifiedAnimationTime,
                                     kUnspecifiedAnimationCounter};
        }
        static PreviousFrameData create(TimelineItem predictions, TimelineItem actuals,
                                        nsecs_t vsyncResyncedJitter, nsecs_t animationTime,
                                        int64_t animationCounter) {
            return PreviousFrameData{Status::Valid,       predictions,   actuals,
                                     vsyncResyncedJitter, animationTime, animationCounter};
        }
    };
    PreviousFrameData previousFrameDataLocked() const REQUIRES(mMutex);

    static constexpr nsecs_t kUnspecifiedAnimationTime = -1;
    static constexpr nsecs_t kFirstFrameAnimationTime = 0;
    static constexpr int64_t kUnspecifiedAnimationCounter = -1;

    // For prediction expired frames, this delta is subtracted from the actual end time to get a
    // start time decent enough to see in traces.
    // TODO(b/172587309): Remove this when we have actual start times.
    static constexpr nsecs_t kPredictionExpiredStartTimeDelta =
            std::chrono::duration_cast<std::chrono::nanoseconds>(2ms).count();

    // Used for finding the previously presented frame in case of render thread animations.
    // 10 was chosen to cover up to 80ms on UI thread delay on 120hz.
    static constexpr int32_t kMaxPreviousFrames = 10;

    adpf::hal::FrameProducer makePowerTimelineProducer() const;

private:
    // Friend class for testing
    friend class android::scheduler::FrameTimelineTest;

    void tracePredictions(int64_t displayFrameToken, bool useBootTimeClock,
                          bool filterFramesBeforeTraceStarts) const;
    void traceActuals(int64_t displayFrameToken, bool useBootTimeClock,
                      bool filterFramesBeforeTraceStarts) const;
    void tracePredictions(gui::Pid pid, int64_t displayFrameToken, bool useBootTimeClock,
                          bool filterFramesBeforeTraceStarts) const;
    void traceActuals(gui::Pid pid, int64_t displayFrameToken, bool useBootTimeClock,
                      bool filterFramesBeforeTraceStarts) const;
    void classifyJankLocked(int32_t displayFrameJankTypeLegacy,
                            int32_t displayFrameJankType, const Fps& refreshRate,
                            Fps displayFrameRenderRate,
                            const FrameTimelineDisplayState& displayState,
                            nsecs_t* outDeadlineDelta, nsecs_t* outPresentDelay) REQUIRES(mMutex);
    void classifyJankLegacyLocked(int32_t displayFrameJankTypeLegacy, const Fps& refreshRate,
                                  Fps displayFrameRenderRate, nsecs_t* outDeadlineDelta,
                                  nsecs_t* outPresentDelay) REQUIRES(mMutex);

    void finalizeJankAndEmitDataLocked(int32_t displayFrameJankTypeLegacy,
                                       int32_t displayFrameJankType, Fps refreshRate,
                                       Fps displayFrameRenderRate, nsecs_t displayDeadlineDelta,
                                       nsecs_t displayPresentJitter,
                                       const FrameTimelineDisplayState& displayState,
                                       bool allowTimelineIdJankReporting) REQUIRES(mMutex);

    static constexpr float kJankSeverityScoreCutOff = 0.1f;

    struct Token {
        int64_t value = FrameTimelineInfo::INVALID_VSYNC_ID;
        bool isSynthesized = false;

        bool operator>(const Token& other) const { return value > other.value; }
        bool operator==(int64_t otherValue) const { return value == otherValue; }
        bool operator!=(int64_t otherValue) const { return value != otherValue; }

        std::string toString() const {
            std::string result;
            android::base::StringAppendF(&result, "%" PRId64 " (synthesized: %d)", value,
                                         isSynthesized);
            return result;
        }
    };
    Token mToken;
    const int32_t mInputEventId;
    const nsecs_t mVsyncResyncedJitter;
    const nsecs_t mDequeueBufferDuration;
    const nsecs_t mAnimationTime;
    const int64_t mAnimationCounter;
    const gui::Pid mOwnerPid;
    const uid_t mOwnerUid;
    const gui::Pid mCallingPid;
    const std::string mLayerName;
    const std::string mDebugName;
    const int32_t mLayerId;
    PresentState mPresentState GUARDED_BY(mMutex);
    const PredictionState mPredictionState;
    const TimelineItem mPredictions;
    TimelineItem mActuals GUARDED_BY(mMutex);
    std::shared_ptr<TimeStats> mTimeStats;
    const JankClassificationThresholds mJankClassificationThresholds;
    nsecs_t mActualQueueTime GUARDED_BY(mMutex) = 0;
    nsecs_t mDropTime GUARDED_BY(mMutex) = 0;
    mutable std::mutex mMutex;
    // Bitmask for the type of jank
    ValueWithLegacy<int32_t> mJankType GUARDED_BY(mMutex) = ValueWithLegacy<int32_t>{
            JankType::None};
    // Enum for the severity of jank
    JankSeverityType mJankSeverityTypeLegacy GUARDED_BY(mMutex) = JankSeverityType::None;
    // Indicates if this frame was composited by the GPU or not
    bool mGpuComposition GUARDED_BY(mMutex) = false;
    // Refresh rate for this frame.
    Fps mDisplayFrameRenderRate GUARDED_BY(mMutex);
    // Rendering rate for this frame.
    std::optional<Fps> mRenderRate GUARDED_BY(mMutex);
    // Enum for the type of present
    ValueWithLegacy<FramePresentMetadata> mFramePresentMetadata GUARDED_BY(mMutex) =
            ValueWithLegacy<FramePresentMetadata>{FramePresentMetadata::UnknownPresent};
    // Enum for the type of finish
    ValueWithLegacy<FrameReadyMetadata> mFrameReadyMetadata GUARDED_BY(mMutex) =
            ValueWithLegacy<FrameReadyMetadata>{FrameReadyMetadata::UnknownFinish};

    // Time when the previous buffer from the same layer was latched by SF, togther with the
    // expected present time for that buffer. This is used in checking for BufferStuffing where
    // the current buffer is expected to be ready but the previous buffer was latched instead.
    LastFrameTimestamps mLastFrameTimestamps GUARDED_BY(mMutex) = {};
    // TraceCookieCounter is used to obtain the cookie for sendig trace packets to perfetto. Using a
    // reference here because the counter is owned by FrameTimeline, which outlives SurfaceFrame.
    TraceCookieCounter& mTraceCookieCounter;
    // Tells if the SurfaceFrame is representing a buffer or a transaction without a
    // buffer(animations)
    bool mIsBuffer;
    // GameMode from the layer. Used in metrics.
    GameMode mGameMode = GameMode::Unsupported;
    // Acquire fence time
    std::optional<nsecs_t> mAcquireFenceTime;
    int32_t mSystemContentPriority = gui::ISystemContentPriorityConstants::Unset;
    const LatchedFenceState mLatchedFenceState;

    std::weak_ptr<SurfaceFrame> mPreviousSurfaceFrame GUARDED_BY(mMutex);

    // Alternative jank classification, ValueWithLegacy for now.
    nsecs_t mPresentDelay GUARDED_BY(mMutex) = 0;
    float mJankDebugMetadata GUARDED_BY(mMutex) = 0.0f;
    nsecs_t mExpectedPresentDelta GUARDED_BY(mMutex) = 0;
    nsecs_t mActualPresentDelta GUARDED_BY(mMutex) = 0;
    JankSeverityType mJankSeverity GUARDED_BY(mMutex) = JankSeverityType::None;
    float mJankScore GUARDED_BY(mMutex) = 0.0f;
    const bool mNoMoreResync;
    const bool mHasReliablePresentFences;
};

/*
 * Maintains a history of SurfaceFrames grouped together by the vsync time in which they were
 * presented
 */
class FrameTimeline {
public:
    virtual ~FrameTimeline() = default;
    virtual TokenManager* getTokenManager() = 0;

    // Initializes the Perfetto DataSource that emits DisplayFrame and SurfaceFrame events. Test
    // classes can avoid double registration by mocking this function.
    virtual void onBootFinished() = 0;

    // Create a new surface frame, set the predictions based on a token and return it to the caller.
    // Debug name is the human-readable debugging string for dumpsys.
    virtual std::shared_ptr<SurfaceFrame> createSurfaceFrameForToken(
            const FrameTimelineInfo& frameTimelineInfo, gui::Pid ownerPid, uid_t ownerUid,
            int32_t layerId, std::string layerName, std::string debugName, bool isBuffer, GameMode,
            int32_t systemContentPriority, LatchedFenceState latchedFenceState,
            gui::Pid callingPid) = 0;

    // Adds a new SurfaceFrame to the current DisplayFrame. Frames from multiple layers can be
    // composited into one display frame.
    virtual void addSurfaceFrame(std::shared_ptr<SurfaceFrame> surfaceFrame) = 0;

    // The first function called by SF for the current DisplayFrame. Fetches SF predictions based on
    // the token and sets the actualSfWakeTime for the current DisplayFrame.
    virtual void setSfWakeUp(int64_t token, nsecs_t wakeupTime, Fps refreshRate, Fps renderRate,
                             FrameTimelineDisplayState displayState = {}) = 0;

    // Sets the sfPresentTime and finalizes the current DisplayFrame. Tracks the
    // given present fence until it's signaled, and updates the present timestamps of all presented
    // SurfaceFrames in that vsync. If a gpuFence was also provided, its tracked in the
    // corresponding DisplayFrame.
    virtual void setSfPresent(nsecs_t sfPresentTime, const std::shared_ptr<FenceTime>& presentFence,
                              const std::shared_ptr<FenceTime>& gpuFence) = 0;

    // Tells FrameTimeline that a frame was committed but not composited. This is used to flush
    // all the associated surface frames.
    virtual void onCommitNotComposited() = 0;

    // Passes detailed timing data to adpf to regulate graphics pipeline performance per app layer
    virtual void populatePowerTimeline(adpf::CompositionDataWrapper& powerTimeline) = 0;

    // Args:
    // -jank : Dumps only the Display Frames that are either janky themselves
    //         or contain janky Surface Frames.
    // -all : Dumps the entire list of DisplayFrames and the SurfaceFrames contained within
    virtual void parseArgs(const Vector<String16>& args, std::string& result) = 0;

    // Sets the max number of display frames that can be stored. Called by SF backdoor.
    virtual void setMaxDisplayFrames(uint32_t size) = 0;

    // Computes the historical fps for the provided set of layer IDs
    // The fps is compted from the linear timeline of present timestamps for DisplayFrames
    // containing at least one layer ID.
    virtual float computeFps(const std::unordered_set<int32_t>& layerIds) = 0;

    // Supports the legacy FrameStats interface
    virtual void generateFrameStats(int32_t layer, size_t count, FrameStats* outStats) const = 0;

    // Restores the max number of display frames to default. Called by SF backdoor.
    virtual void reset() = 0;

    // Called when a layer is destroyed. Used for data cleanup.
    virtual void onLayerDestroyed(int32_t layerId) = 0;

    virtual void setHasReliablePresentFences(bool hasReliablePresentFences) = 0;

    virtual std::string dumpStateForTesting() = 0;
};

namespace impl {

class TokenManager : public android::scheduler::TokenManager {
public:
    TokenManager() : mCurrentToken(FrameTimelineInfo::INVALID_VSYNC_ID + 1) {}
    ~TokenManager() = default;

    int64_t generateTokenForPredictions(TimelineItem&& predictions) override;
    std::optional<TimelineItem> getPredictionsForToken(int64_t token) const override;

private:
    // Friend class for testing
    friend class android::scheduler::FrameTimelineTest;

    void flushTokens(nsecs_t flushTime) REQUIRES(mMutex);

    static constexpr size_t kMaxTokens = 500;
    ftl::StaticVector<std::pair<int64_t, TimelineItem>, kMaxTokens> mPredictions GUARDED_BY(mMutex);
    int64_t mCurrentToken GUARDED_BY(mMutex);
    mutable std::mutex mMutex;
};

class FrameTimeline : public android::scheduler::FrameTimeline {
public:
    class FrameTimelineDataSource : public perfetto::DataSource<FrameTimelineDataSource> {
    public:
        nsecs_t getStartTime() const { return mTraceStartTime; }

    private:
        void OnSetup(const SetupArgs&) override {};
        void OnStart(const StartArgs&) override { mTraceStartTime = systemTime(); };
        void OnStop(const StopArgs&) override {};

        nsecs_t mTraceStartTime = 0;
    };

    /*
     * DisplayFrame should be used only internally within FrameTimeline. All members and methods are
     * guarded by FrameTimeline's mMutex.
     */
    class DisplayFrame {
    public:
        DisplayFrame(std::shared_ptr<TimeStats> timeStats, JankClassificationThresholds thresholds,
                     TraceCookieCounter* traceCookieCounter);
        virtual ~DisplayFrame() = default;
        // Dumpsys interface - dumps only if the DisplayFrame itself is janky or is at least one
        // SurfaceFrame is janky.
        void dumpJank(std::string& result, nsecs_t baseTime, int displayFrameCount) const;
        // Dumpsys interface - dumps all data irrespective of jank
        template <typename Period>
        void dumpAll(std::string& result, nsecs_t baseTime) const;
        // Emits a packet for perfetto tracing. The function body will be executed only if tracing
        // is enabled. useBootTimeClock is a boolean indicating if the boottime clock should be used
        // to avoid drifts.
        nsecs_t trace(gui::Pid surfaceFlingerPid, bool useBootTimeClock,
                      nsecs_t previousPredictionPresentTime,
                      bool filterFramesBeforeTraceStarts) const;
        // Sets the token, vsyncPeriod, predictions and SF start time.
        void onSfWakeUp(int64_t token, Fps refreshRate, Fps renderRate,
                        std::optional<TimelineItem> predictions, nsecs_t wakeUpTime,
                        FrameTimelineDisplayState displayState);
        // Sets the appropriate metadata and classifies the jank.
        void onPresent(nsecs_t signalTime, nsecs_t previousPredictedPresentTime,
                       nsecs_t previousActualPresentTime);
        // Flushes all the surface frames as those were not generating any actual display frames.
        void onCommitNotComposited();
        // Adds the provided SurfaceFrame to the current display frame.
        void addSurfaceFrame(std::shared_ptr<SurfaceFrame> surfaceFrame);

        void setPredictions(PredictionState predictionState, TimelineItem predictions);
        void setActualStartTime(nsecs_t actualStartTime);
        void setActualEndTime(nsecs_t actualEndTime);
        void setGpuFence(const std::shared_ptr<FenceTime>& gpuFence);

        // BaseTime is the smallest timestamp in a DisplayFrame.
        // Used for dumping all timestamps relative to the oldest, making it easy to read.
        nsecs_t getBaseTime() const;
        float getJankScore() const { return mJankScore; }

        // Functions to be used only in testing.
        TimelineItem getActuals() const { return mSurfaceFlingerActuals; };
        TimelineItem getPredictions() const { return mSurfaceFlingerPredictions; };
        FrameStartMetadata getFrameStartMetadata() const { return mFrameStartMetadata; };
        FramePresentMetadata getFramePresentMetadata() const {
            return mFramePresentMetadata.value();
        };
        FramePresentMetadata getFramePresentMetadataLegacy() const {
            return mFramePresentMetadata.legacy();
        };
        FrameReadyMetadata getFrameReadyMetadata() const { return mFrameReadyMetadata; };
        int32_t getJankType() const { return mJankType.value(); }
        int32_t getJankTypeLegacy() const { return mJankType.legacy(); }
        JankSeverityType getJankSeverityType() const { return mJankSeverityTypeLegacy; }
        const std::vector<std::shared_ptr<SurfaceFrame>>& getSurfaceFrames() const {
            return mSurfaceFrames;
        }

        uint32_t getLatchedUnsignaledCount() const { return mLatchedUnsignaledCount; }
        uint32_t getAddressableUnsignaledLatchCount() const {
            return mAddressableUnsignaledLatchCount;
        }

    private:
        template <typename Period>
        void dump(std::string& result, nsecs_t baseTime) const;
        void tracePredictions(gui::Pid surfaceFlingerPid, bool useBootTimeClock,
                              bool filterFramesBeforeTraceStarts) const;
        void traceActuals(gui::Pid surfaceFlingerPid, bool useBootTimeClock,
                          bool filterFramesBeforeTraceStarts) const;
        void addSkippedFrame(gui::Pid surfaceFlingerPid, bool useBootTimeClock,
                             nsecs_t previousActualPresentTime,
                             bool filterFramesBeforeTraceStarts) const;
        void classifyJank(nsecs_t& deadlineDelta, nsecs_t& deltaToVsync,
                          nsecs_t previousPredictedPresentTime, nsecs_t previousActualPresentTime);
        void classifyJankLegacy(nsecs_t presentDelay, nsecs_t previousActualPresentTime);

        int64_t mToken = FrameTimelineInfo::INVALID_VSYNC_ID;

        /* Usage of TimelineItem w.r.t SurfaceFlinger
         * startTime    Time when SurfaceFlinger wakes up to handle transactions and buffer updates
         * endTime      Time when SurfaceFlinger sends a composited frame to Display
         * presentTime  Time when the composited frame was presented on screen
         */
        TimelineItem mSurfaceFlingerPredictions;
        TimelineItem mSurfaceFlingerActuals;
        std::shared_ptr<TimeStats> mTimeStats;
        const JankClassificationThresholds mJankClassificationThresholds;

        // Collection of predictions and actual values sent over by Layers
        std::vector<std::shared_ptr<SurfaceFrame>> mSurfaceFrames;

        PredictionState mPredictionState = PredictionState::None;
        // Bitmask for the type of jank
        ValueWithLegacy<int32_t> mJankType{JankType::None};
        // Enum for the severity of jank
        JankSeverityType mJankSeverityTypeLegacy = JankSeverityType::None;
        // A valid gpu fence indicates that the DisplayFrame was composited by the GPU
        std::shared_ptr<FenceTime> mGpuFence = FenceTime::NO_FENCE;
        // Enum for the type of present
        ValueWithLegacy<FramePresentMetadata> mFramePresentMetadata{
                FramePresentMetadata::UnknownPresent};
        // Enum for the type of finish
        FrameReadyMetadata mFrameReadyMetadata = FrameReadyMetadata::UnknownFinish;
        // Enum for the type of start
        FrameStartMetadata mFrameStartMetadata = FrameStartMetadata::UnknownStart;
        // The refresh rate (vsync period) in nanoseconds as seen by SF during this DisplayFrame's
        // timeline
        Fps mRefreshRate;
        // The current render rate for this DisplayFrame.
        Fps mRenderRate;
        // TraceCookieCounter is used to obtain the cookie for sendig trace packets to perfetto.
        // Using a reference here because the counter is owned by FrameTimeline, which outlives
        // DisplayFrame.
        TraceCookieCounter& mTraceCookieCounter;

        uint32_t mLatchedUnsignaledCount = 0;
        uint32_t mAddressableUnsignaledLatchCount = 0;

        // Alternative jank classification, ValueWithLegacy for now.
        nsecs_t mPresentDelay = 0;
        float mJankDebugMetadata = 0.0f;
        FrameTimelineDisplayState mDisplayState = {};
        nsecs_t mExpectedPresentDelta = 0;
        nsecs_t mActualPresentDelta = 0;
        JankSeverityType mJankSeverity = JankSeverityType::None;
        float mJankScore = 0.0f;
    };

    FrameTimeline(std::shared_ptr<TimeStats> timeStats, gui::Pid surfaceFlingerPid,
                  JankClassificationThresholds thresholds = {}, bool useBootTimeClock = true,
                  bool filterFramesBeforeTraceStarts = true,
                  bool noMoreResync = FlagManager::getInstance().no_more_resync());
    ~FrameTimeline() = default;

    scheduler::TokenManager* getTokenManager() override { return &mTokenManager; }
    std::shared_ptr<SurfaceFrame> createSurfaceFrameForToken(
            const FrameTimelineInfo& frameTimelineInfo, gui::Pid ownerPid, uid_t ownerUid,
            int32_t layerId, std::string layerName, std::string debugName, bool isBuffer, GameMode,
            int32_t systemContentPriority, LatchedFenceState latchedFenceState,
            gui::Pid callingPid) override;
    void addSurfaceFrame(std::shared_ptr<scheduler::SurfaceFrame> surfaceFrame) override;
    void setSfWakeUp(int64_t token, nsecs_t wakeupTime, Fps refreshRate, Fps renderRate,
                     FrameTimelineDisplayState displayState = {}) override;
    void setSfPresent(nsecs_t sfPresentTime, const std::shared_ptr<FenceTime>& presentFence,
                      const std::shared_ptr<FenceTime>& gpuFence = FenceTime::NO_FENCE) override;

    void populatePowerTimeline(adpf::CompositionDataWrapper& powerTimeline) override;

    void onCommitNotComposited() override;
    void parseArgs(const Vector<String16>& args, std::string& result) override;
    void setMaxDisplayFrames(uint32_t size) override;
    float computeFps(const std::unordered_set<int32_t>& layerIds) override;
    void generateFrameStats(int32_t layer, size_t count, FrameStats* outStats) const override;
    void reset() override;
    void onLayerDestroyed(int32_t layerId) override;
    void setHasReliablePresentFences(bool hasReliablePresentFences) override {
        mHasReliablePresentFences = hasReliablePresentFences;
    }
    std::string dumpStateForTesting() override;

    // Sets up the perfetto tracing backend and data source.
    void onBootFinished() override;
    // Registers the data source with the perfetto backend. Called as part of onBootFinished()
    // and should not be called manually outside of tests.
    void registerDataSource();

    static constexpr char kFrameTimelineDataSource[] = "android.surfaceflinger.frametimeline";

    static constexpr Fps kThresholdFpsForAnimation = 20_Hz;
    static constexpr float kDeltaFramesRatioThreshold = 0.30f;

private:
    // Friend class for testing
    friend class android::scheduler::FrameTimelineTest;

    void flushPendingPresentFences() REQUIRES(mMutex);
    std::optional<size_t> getFirstSignalFenceIndex() const REQUIRES(mMutex);
    void finalizeCurrentDisplayFrame() REQUIRES(mMutex);
    void dumpAll(std::string& result);
    void dumpJank(std::string& result);

    // Sliding window of display frames. TODO(b/168072834): compare perf with fixed size array
    std::deque<std::shared_ptr<DisplayFrame>> mDisplayFrames GUARDED_BY(mMutex);
    std::vector<std::pair<std::shared_ptr<FenceTime>, std::shared_ptr<DisplayFrame>>>
            mPendingPresentFences GUARDED_BY(mMutex);
    std::shared_ptr<DisplayFrame> mCurrentDisplayFrame GUARDED_BY(mMutex);
    TokenManager mTokenManager;
    TraceCookieCounter mTraceCookieCounter;
    mutable std::mutex mMutex;
    const bool mUseBootTimeClock;
    const bool mFilterFramesBeforeTraceStarts;
    uint32_t mMaxDisplayFrames;
    std::shared_ptr<TimeStats> mTimeStats;
    const gui::Pid mSurfaceFlingerPid;
    nsecs_t mPreviousActualPresentTime = 0;
    nsecs_t mPreviousPredictionPresentTime = 0;
    const JankClassificationThresholds mJankClassificationThresholds;
    const bool mNoMoreResync;
    bool mHasReliablePresentFences = true;
    static constexpr uint32_t kDefaultMaxDisplayFrames = 64;
    // The initial container size for the vector<SurfaceFrames> inside display frame. Although
    // this number doesn't represent any bounds on the number of surface frames that can go in a
    // display frame, this is a good starting size for the vector so that we can avoid the
    // internal vector resizing that happens with push_back.
    static constexpr uint32_t kNumSurfaceFramesInitial = 10;

    std::unordered_map<int32_t /*layerId*/, std::weak_ptr<SurfaceFrame>> mPreviousSurfaceFrames
            GUARDED_BY(mMutex);
};

} // namespace impl
} // namespace android::scheduler
