/*
 * Copyright (C) 2010 The Android Open Source Project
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

#define LOG_TAG "InputDispatcher"
#define ATRACE_TAG ATRACE_TAG_INPUT

#define LOG_NDEBUG 1

#include <android-base/chrono_utils.h>
#include <android-base/logging.h>
#include <android-base/stringprintf.h>
#include <android/os/IInputConstants.h>
#include <binder/Binder.h>
#include <com_android_input_flags.h>
#include <ftl/enum.h>
#include <input/InputDevice.h>
#include <input/PrintTools.h>
#include <input/TraceTools.h>
#include <jni.h>
#include <log/log_event_list.h>
#include <openssl/mem.h>
#include <private/android_filesystem_config.h>
#include <unistd.h>
#include <utils/StrongPointer.h>
#include <utils/Trace.h>

#include <cerrno>
#include <chrono>
#include <cinttypes>
#include <climits>
#include <cstddef>
#include <ctime>
#include <expected>
#include <flat_map>
#include <optional>
#include <queue>
#include <sstream>
#include <unordered_set>
#include <variant>

#include "../InputDeviceMetricsSource.h"

#include "CancellationOptions.h"
#include "Connection.h"
#include "DebugConfig.h"
#include "InputDispatcher.h"
#include "InputEventTimeline.h"
#include "InputTracingThreadedBackend.h"
#include "LatencyAggregatorWithHistograms.h"
#include "ProtoLog.h"
#include "trace/InputTracer.h"

#define INDENT "  "
#define INDENT2 "    "
#define INDENT3 "      "
#define INDENT4 "        "

using namespace android::ftl::flag_operators;
using android::base::Error;
using android::base::HwTimeoutMultiplier;
using android::base::Result;
using android::base::StringPrintf;
using android::gui::DisplayInfo;
using android::gui::FocusRequest;
using android::gui::TouchOcclusionMode;
using android::gui::WindowInfo;
using android::gui::WindowInfoHandle;
using android::os::InputEventInjectionResult;
using android::os::InputEventInjectionSync;
namespace input_flags = com::android::input::flags;

namespace android::inputdispatcher {

namespace {

template <class Entry>
void ensureEventTraced(const Entry& entry) {
    if (!entry.traceTracker) {
        LOG(FATAL) << "Expected event entry to be traced, but it wasn't: " << entry;
    }
}

// Helper to get a trace tracker from a traced key or motion entry.
const std::unique_ptr<trace::EventTrackerInterface>& getTraceTracker(const EventEntry& entry) {
    switch (entry.type) {
        case EventEntry::Type::MOTION: {
            const auto& motion = static_cast<const MotionEntry&>(entry);
            ensureEventTraced(motion);
            return motion.traceTracker;
        }
        case EventEntry::Type::KEY: {
            const auto& key = static_cast<const KeyEntry&>(entry);
            ensureEventTraced(key);
            return key.traceTracker;
        }
        default: {
            const static std::unique_ptr<trace::EventTrackerInterface> kNullTracker;
            return kNullTracker;
        }
    }
}

// Temporarily releases a held mutex for the lifetime of the instance.
// Named to match std::scoped_lock
class scoped_unlock {
public:
    explicit scoped_unlock(std::mutex& mutex) : mMutex(mutex) { mMutex.unlock(); }
    ~scoped_unlock() { mMutex.lock(); }

private:
    std::mutex& mMutex;
};

// Default input dispatching timeout if there is no focused application or paused window
// from which to determine an appropriate dispatching timeout.
const std::chrono::duration DEFAULT_INPUT_DISPATCHING_TIMEOUT = std::chrono::milliseconds(
        android::os::IInputConstants::UNMULTIPLIED_DEFAULT_DISPATCHING_TIMEOUT_MILLIS *
        HwTimeoutMultiplier());

// The default minimum time gap between two user activity poke events.
const std::chrono::milliseconds DEFAULT_USER_ACTIVITY_POKE_INTERVAL = 100ms;

const std::chrono::duration STALE_EVENT_TIMEOUT = std::chrono::seconds(10) * HwTimeoutMultiplier();

// Log a warning when an event takes longer than this to process, even if an ANR does not occur.
constexpr nsecs_t SLOW_EVENT_PROCESSING_WARNING_TIMEOUT = 2000 * 1000000LL; // 2sec

// Log a warning when an interception call takes longer than this to process.
constexpr std::chrono::milliseconds SLOW_INTERCEPTION_THRESHOLD = 50ms;

// Number of recent events to keep for debugging purposes.
constexpr size_t RECENT_QUEUE_MAX_SIZE = 10;

// Interval at which we should push the atom gathering input event latencies in
// LatencyAggregatorWithHistograms
constexpr nsecs_t LATENCY_STATISTICS_PUSH_INTERVAL = 6 * 3600 * 1000000000LL; // 6 hours

int32_t foldButtonState(int32_t buttonState) {
    int32_t resolvedButtonState = buttonState & ~AMOTION_EVENT_BUTTON_TASK;
    if (resolvedButtonState & AMOTION_EVENT_BUTTON_SIDE) {
        resolvedButtonState &= ~AMOTION_EVENT_BUTTON_SIDE;
        resolvedButtonState |= AMOTION_EVENT_BUTTON_BACK;
    }
    if (resolvedButtonState & AMOTION_EVENT_BUTTON_EXTRA) {
        resolvedButtonState &= ~AMOTION_EVENT_BUTTON_EXTRA;
        resolvedButtonState |= AMOTION_EVENT_BUTTON_FORWARD;
    }
    return resolvedButtonState;
}

int32_t foldActionButton(int32_t actionButton) {
    if (actionButton == AMOTION_EVENT_BUTTON_SIDE) {
        return AMOTION_EVENT_BUTTON_BACK;
    }
    if (actionButton == AMOTION_EVENT_BUTTON_EXTRA) {
        return AMOTION_EVENT_BUTTON_FORWARD;
    }
    return actionButton;
}

// Event log tags. See EventLogTags.logtags for reference.
constexpr int LOGTAG_INPUT_INTERACTION = 62000;
constexpr int LOGTAG_INPUT_FOCUS = 62001;
constexpr int LOGTAG_INPUT_CANCEL = 62003;

const ui::Transform kIdentityTransform;

inline nsecs_t now() {
    return systemTime(SYSTEM_TIME_MONOTONIC);
}

inline const std::string binderToString(const sp<IBinder>& binder) {
    if (binder == nullptr) {
        return "<null>";
    }
    return StringPrintf("%p", binder.get());
}

static std::string uidString(const gui::Uid& uid) {
    return uid.toString();
}

Result<void> checkKeyAction(int32_t action) {
    switch (action) {
        case AKEY_EVENT_ACTION_DOWN:
        case AKEY_EVENT_ACTION_UP:
            return {};
        default:
            return Error() << "Key event has invalid action code " << action;
    }
}

Result<void> validateKeyEvent(int32_t action) {
    return checkKeyAction(action);
}

Result<void> checkMotionAction(int32_t action, int32_t actionButton, int32_t pointerCount) {
    switch (MotionEvent::getActionMasked(action)) {
        case AMOTION_EVENT_ACTION_DOWN:
        case AMOTION_EVENT_ACTION_UP: {
            if (pointerCount != 1) {
                return Error() << "invalid pointer count " << pointerCount;
            }
            return {};
        }
        case AMOTION_EVENT_ACTION_MOVE:
        case AMOTION_EVENT_ACTION_HOVER_ENTER:
        case AMOTION_EVENT_ACTION_HOVER_MOVE:
        case AMOTION_EVENT_ACTION_HOVER_EXIT: {
            if (pointerCount < 1) {
                return Error() << "invalid pointer count " << pointerCount;
            }
            return {};
        }
        case AMOTION_EVENT_ACTION_CANCEL:
        case AMOTION_EVENT_ACTION_OUTSIDE:
        case AMOTION_EVENT_ACTION_SCROLL:
            return {};
        case AMOTION_EVENT_ACTION_POINTER_DOWN:
        case AMOTION_EVENT_ACTION_POINTER_UP: {
            const int32_t index = MotionEvent::getActionIndex(action);
            if (index < 0) {
                return Error() << "invalid index " << index << " for "
                               << MotionEvent::actionToString(action);
            }
            if (index >= pointerCount) {
                return Error() << "invalid index " << index << " for pointerCount " << pointerCount;
            }
            if (pointerCount <= 1) {
                return Error() << "invalid pointer count " << pointerCount << " for "
                               << MotionEvent::actionToString(action);
            }
            return {};
        }
        case AMOTION_EVENT_ACTION_BUTTON_PRESS:
        case AMOTION_EVENT_ACTION_BUTTON_RELEASE: {
            if (actionButton == 0) {
                return Error() << "action button should be nonzero for "
                               << MotionEvent::actionToString(action);
            }
            return {};
        }
        default:
            return Error() << "invalid action " << action;
    }
}

int64_t millis(std::chrono::nanoseconds t) {
    return std::chrono::duration_cast<std::chrono::milliseconds>(t).count();
}

Result<void> validateMotionEvent(int32_t action, int32_t actionButton, size_t pointerCount,
                                 const PointerProperties* pointerProperties) {
    Result<void> actionCheck = checkMotionAction(action, actionButton, pointerCount);
    if (!actionCheck.has_value()) {
        return actionCheck;
    }
    if (pointerCount < 1 || pointerCount > MAX_POINTERS) {
        return Error() << "Motion event has invalid pointer count " << pointerCount
                       << "; value must be between 1 and " << MAX_POINTERS << ".";
    }
    std::bitset<MAX_POINTER_ID + 1> pointerIdBits;
    for (size_t i = 0; i < pointerCount; i++) {
        int32_t id = pointerProperties[i].id;
        if (id < 0 || id > MAX_POINTER_ID) {
            return Error() << "Motion event has invalid pointer id " << id
                           << "; value must be between 0 and " << MAX_POINTER_ID;
        }
        if (pointerIdBits.test(id)) {
            return Error() << "Motion event has duplicate pointer id " << id;
        }
        pointerIdBits.set(id);
    }
    return {};
}

Result<void> validateInputEvent(const InputEvent& event) {
    switch (event.getType()) {
        case InputEventType::KEY: {
            const KeyEvent& key = static_cast<const KeyEvent&>(event);
            const int32_t action = key.getAction();
            return validateKeyEvent(action);
        }
        case InputEventType::MOTION: {
            const MotionEvent& motion = static_cast<const MotionEvent&>(event);
            const int32_t action = motion.getAction();
            const size_t pointerCount = motion.getPointerCount();
            const PointerProperties* pointerProperties = motion.getPointerProperties();
            const int32_t actionButton = motion.getActionButton();
            return validateMotionEvent(action, actionButton, pointerCount, pointerProperties);
        }
        default: {
            return {};
        }
    }
}

std::bitset<MAX_POINTER_ID + 1> getPointerIds(const std::vector<PointerProperties>& pointers) {
    std::bitset<MAX_POINTER_ID + 1> pointerIds;
    for (const PointerProperties& pointer : pointers) {
        pointerIds.set(pointer.id);
    }
    return pointerIds;
}

std::string dumpRegion(const Region& region) {
    if (region.isEmpty()) {
        return "<empty>";
    }

    std::string dump;
    bool first = true;
    Region::const_iterator cur = region.begin();
    Region::const_iterator const tail = region.end();
    while (cur != tail) {
        if (first) {
            first = false;
        } else {
            dump += "|";
        }
        dump += StringPrintf("[%d,%d][%d,%d]", cur->left, cur->top, cur->right, cur->bottom);
        cur++;
    }
    return dump;
}

std::string dumpQueue(const std::deque<std::unique_ptr<DispatchEntry>>& queue,
                      nsecs_t currentTime) {
    constexpr size_t maxEntries = 50; // max events to print
    constexpr size_t skipBegin = maxEntries / 2;
    const size_t skipEnd = queue.size() - maxEntries / 2;
    // skip from maxEntries / 2 ... size() - maxEntries/2
    // only print from 0 .. skipBegin and then from skipEnd .. size()

    std::string dump;
    for (size_t i = 0; i < queue.size(); i++) {
        const DispatchEntry& entry = *queue[i];
        if (i >= skipBegin && i < skipEnd) {
            dump += StringPrintf(INDENT4 "<skipped %zu entries>\n", skipEnd - skipBegin);
            i = skipEnd - 1; // it will be incremented to "skipEnd" by 'continue'
            continue;
        }
        dump.append(INDENT4);
        dump += entry.eventEntry->getDescription();
        dump += StringPrintf(", seq=%" PRIu32 ", targetFlags=%s, age=%" PRId64 "ms", entry.seq,
                             entry.targetFlags.string().c_str(),
                             ns2ms(currentTime - entry.eventEntry->eventTime));
        if (entry.deliveryTime != 0) {
            // This entry was delivered, so add information on how long we've been waiting
            dump += StringPrintf(", wait=%" PRId64 "ms", ns2ms(currentTime - entry.deliveryTime));
        }
        dump.append("\n");
    }
    return dump;
}

/**
 * Find the entry in std::unordered_map by key, and return it.
 * If the entry is not found, return a default constructed entry.
 *
 * Useful when the entries are vectors, since an empty vector will be returned
 * if the entry is not found.
 * Also useful when the entries are sp<>. If an entry is not found, nullptr is returned.
 */
template <typename K, typename V>
V getValueByKey(const std::unordered_map<K, V>& map, K key) {
    auto it = map.find(key);
    return it != map.end() ? it->second : V{};
}

template <typename K, typename V>
V getValueByKey(const std::flat_map<K, V>& map, K key) {
    auto it = map.find(key);
    return it != map.end() ? it->second : V{};
}

bool haveSameToken(const sp<WindowInfoHandle>& first, const sp<WindowInfoHandle>& second) {
    if (first == second) {
        return true;
    }

    if (first == nullptr || second == nullptr) {
        return false;
    }

    return first->getToken() == second->getToken();
}

bool haveSameApplicationToken(const WindowInfo* first, const WindowInfo* second) {
    if (first == nullptr || second == nullptr) {
        return false;
    }
    return first->applicationInfo.token != nullptr &&
            first->applicationInfo.token == second->applicationInfo.token;
}

template <typename T>
size_t firstMarkedBit(T set) {
    // TODO: replace with std::countr_zero from <bit> when that's available
    LOG_ALWAYS_FATAL_IF(set.none());
    size_t i = 0;
    while (!set.test(i)) {
        i++;
    }
    return i;
}

std::unique_ptr<DispatchEntry> createDispatchEntry(const IdGenerator& idGenerator,
                                                   const InputTarget& inputTarget,
                                                   std::shared_ptr<const EventEntry> eventEntry,
                                                   ftl::Flags<InputTarget::Flags> inputTargetFlags,
                                                   int64_t vsyncId,
                                                   trace::InputTracerInterface* tracer) {
    const bool zeroCoords = inputTargetFlags.test(InputTarget::Flags::ZERO_COORDS);
    const sp<WindowInfoHandle> win = inputTarget.windowHandle;
    const std::optional<int32_t> windowId =
            win ? std::make_optional(win->getInfo()->id) : std::nullopt;
    // Assume the only targets that are not associated with a window are focus input monitors, and
    // use the system UID for monitors for tracing purposes.
    const gui::Uid uid = win ? win->getInfo()->ownerUid : gui::Uid(AID_SYSTEM);

    if (inputTarget.useDefaultPointerTransform() && !zeroCoords) {
        const ui::Transform& transform = inputTarget.getDefaultPointerTransform();
        return std::make_unique<DispatchEntry>(eventEntry, inputTargetFlags, transform,
                                               inputTarget.rawTransform,
                                               inputTarget.globalScaleFactor, uid, vsyncId,
                                               windowId);
    }

    ALOG_ASSERT(eventEntry->type == EventEntry::Type::MOTION);
    const MotionEntry& motionEntry = static_cast<const MotionEntry&>(*eventEntry);

    std::vector<PointerCoords> pointerCoords{motionEntry.getPointerCount()};
    float xCursorPosition = motionEntry.xCursorPosition;
    float yCursorPosition = motionEntry.yCursorPosition;

    const ui::Transform* transform = &kIdentityTransform;
    const ui::Transform* displayTransform = &kIdentityTransform;
    if (zeroCoords) {
        std::for_each(pointerCoords.begin(), pointerCoords.end(), [](auto& pc) { pc.clear(); });
        xCursorPosition = AMOTION_EVENT_INVALID_CURSOR_POSITION;
        yCursorPosition = AMOTION_EVENT_INVALID_CURSOR_POSITION;
    } else {
        // Use the first pointer information to normalize all other pointers. This could be any
        // pointer as long as all other pointers are normalized to the same value and the final
        // DispatchEntry uses the transform for the normalized pointer.
        transform =
                &inputTarget.getTransformForPointer(firstMarkedBit(inputTarget.getPointerIds()));
        const ui::Transform inverseTransform = transform->inverse();
        displayTransform = &inputTarget.rawTransform;

        // Iterate through all pointers in the event to normalize against the first.
        for (size_t i = 0; i < motionEntry.getPointerCount(); i++) {
            PointerCoords& newCoords = pointerCoords[i];
            const auto pointerId = motionEntry.pointerProperties[i].id;
            const ui::Transform& currTransform = inputTarget.getTransformForPointer(pointerId);

            newCoords.copyFrom(motionEntry.pointerCoords[i]);
            // First, apply the current pointer's transform to update the coordinates into
            // window space.
            MotionEvent::calculateTransformedCoordsInPlace(newCoords, motionEntry.source,
                                                           motionEntry.flags, currTransform);
            // Next, apply the inverse transform of the normalized coordinates so the
            // current coordinates are transformed into the normalized coordinate space.
            MotionEvent::calculateTransformedCoordsInPlace(newCoords, motionEntry.source,
                                                           motionEntry.flags, inverseTransform);
        }
    }

    std::unique_ptr<MotionEntry> combinedMotionEntry =
            std::make_unique<MotionEntry>(idGenerator.nextId(), motionEntry.injectionState,
                                          motionEntry.eventTime, motionEntry.deviceId,
                                          motionEntry.source, motionEntry.displayId,
                                          motionEntry.policyFlags, motionEntry.action,
                                          motionEntry.actionButton, motionEntry.flags,
                                          motionEntry.metaState, motionEntry.buttonState,
                                          motionEntry.classification, motionEntry.xPrecision,
                                          motionEntry.yPrecision, xCursorPosition, yCursorPosition,
                                          motionEntry.downTime, motionEntry.pointerProperties,
                                          pointerCoords);
    if (tracer) {
        combinedMotionEntry->traceTracker =
                tracer->traceDerivedEvent(*combinedMotionEntry, *motionEntry.traceTracker);
    }

    std::unique_ptr<DispatchEntry> dispatchEntry =
            std::make_unique<DispatchEntry>(std::move(combinedMotionEntry), inputTargetFlags,
                                            *transform, *displayTransform,
                                            inputTarget.globalScaleFactor, uid, vsyncId, windowId);
    return dispatchEntry;
}

template <typename T>
bool sharedPointersEqual(const std::shared_ptr<T>& lhs, const std::shared_ptr<T>& rhs) {
    if (lhs == nullptr && rhs == nullptr) {
        return true;
    }
    if (lhs == nullptr || rhs == nullptr) {
        return false;
    }
    return *lhs == *rhs;
}

KeyEvent createKeyEvent(const KeyEntry& entry) {
    KeyEvent event;
    event.initialize(entry.id, entry.deviceId, entry.source, entry.displayId, INVALID_HMAC,
                     entry.action, entry.flags, entry.keyCode, entry.scanCode, entry.metaState,
                     entry.repeatCount, entry.downTime, entry.eventTime);
    return event;
}

bool shouldReportMetricsForConnection(const Connection& connection) {
    // Do not keep track of gesture monitors. They receive every event and would disproportionately
    // affect the statistics.
    if (connection.isFocusMonitor) {
        return false;
    }
    // If the connection is experiencing ANR, let's skip it. We have separate ANR metrics
    if (!connection.responsive) {
        return false;
    }
    return true;
}

bool shouldReportFinishedEvent(const DispatchEntry& dispatchEntry, const Connection& connection) {
    const EventEntry& eventEntry = *dispatchEntry.eventEntry;
    const int32_t& inputEventId = eventEntry.id;
    if (inputEventId == android::os::IInputConstants::INVALID_INPUT_EVENT_ID) {
        return false;
    }
    // Only track latency for events that originated from hardware
    if (eventEntry.isSynthesized()) {
        return false;
    }
    const EventEntry::Type& inputEventEntryType = eventEntry.type;
    if (inputEventEntryType == EventEntry::Type::KEY) {
        const KeyEntry& keyEntry = static_cast<const KeyEntry&>(eventEntry);
        if (keyEntry.flags & AKEY_EVENT_FLAG_CANCELED) {
            return false;
        }
    } else if (inputEventEntryType == EventEntry::Type::MOTION) {
        const MotionEntry& motionEntry = static_cast<const MotionEntry&>(eventEntry);
        if (motionEntry.action == AMOTION_EVENT_ACTION_CANCEL ||
            motionEntry.action == AMOTION_EVENT_ACTION_HOVER_EXIT) {
            return false;
        }
    } else {
        // Not a key or a motion
        return false;
    }
    if (!shouldReportMetricsForConnection(connection)) {
        return false;
    }
    return true;
}

/**
 * Connection is responsive if it has no events in the waitQueue that are older than the
 * current time.
 */
bool isConnectionResponsive(const Connection& connection) {
    const nsecs_t currentTime = now();
    for (const auto& dispatchEntry : connection.waitQueue) {
        if (dispatchEntry->timeoutTime < currentTime) {
            return false;
        }
    }
    return true;
}

// Returns true if the event type passed as argument represents a user activity.
bool isUserActivityEvent(const EventEntry& eventEntry) {
    switch (eventEntry.type) {
        case EventEntry::Type::DEVICE_RESET:
        case EventEntry::Type::DRAG:
        case EventEntry::Type::FOCUS:
        case EventEntry::Type::POINTER_CAPTURE_CHANGED:
        case EventEntry::Type::SENSOR:
        case EventEntry::Type::TOUCH_MODE_CHANGED:
            return false;
        case EventEntry::Type::KEY:
        case EventEntry::Type::MOTION:
            return true;
    }
}

// Returns true if the given window's frame can occlude pointer events at the given display
// location.
bool windowOccludesTouchAt(const WindowInfo& windowInfo, ui::LogicalDisplayId displayId, float x,
                           float y, const ui::Transform& displayTransform) {
    if (windowInfo.displayId != displayId) {
        return false;
    }
    const auto frame = displayTransform.transform(windowInfo.frame);
    const auto p = floor(displayTransform.transform(x, y));
    return p.x >= frame.left && p.x < frame.right && p.y >= frame.top && p.y < frame.bottom;
}

bool isPointerFromStylus(const MotionEntry& entry, int32_t pointerIndex) {
    return isFromSource(entry.source, AINPUT_SOURCE_STYLUS) &&
            isStylusToolType(entry.pointerProperties[pointerIndex].toolType);
}

// Determines if the given window can be targeted as InputTarget::Flags::FOREGROUND.
// Foreground events are only sent to "foreground targetable" windows, but not all gestures sent to
// such window are necessarily targeted with the flag. For example, an event with ACTION_OUTSIDE can
// be sent to such a window, but it is not a foreground event and doesn't use
// InputTarget::Flags::FOREGROUND.
bool canReceiveForegroundTouches(const WindowInfo& info) {
    // A non-touchable window can still receive touch events (e.g. in the case of
    // STYLUS_INTERCEPTOR), so prevent such windows from receiving foreground events for touches.
    return !info.inputConfig.test(gui::WindowInfo::InputConfig::NOT_TOUCHABLE) && !info.isSpy();
}

bool isWindowOwnedBy(const sp<WindowInfoHandle>& windowHandle, gui::Pid pid, gui::Uid uid) {
    if (windowHandle == nullptr) {
        return false;
    }
    const WindowInfo* windowInfo = windowHandle->getInfo();
    if (pid == windowInfo->ownerPid && uid == windowInfo->ownerUid) {
        return true;
    }
    return false;
}

// Checks targeted injection using the window's owner's uid.
// Returns an empty string if an entry can be sent to the given window, or an error message if the
// entry is a targeted injection whose uid target doesn't match the window owner.
std::optional<std::string> verifyTargetedInjection(const sp<WindowInfoHandle>& window,
                                                   const EventEntry& entry) {
    if (entry.injectionState == nullptr || !entry.injectionState->targetUid) {
        // The event was not injected, or the injected event does not target a window.
        return {};
    }
    const auto uid = *entry.injectionState->targetUid;
    if (window == nullptr) {
        return "No valid window target for injection into uid " + uid.toString() + ".";
    }
    if (entry.injectionState->targetUid != window->getInfo()->ownerUid) {
        return "Injected event targeted at uid " + uid.toString() +
                " would be dispatched to window '" + window->getName() + "' owned by uid " +
                window->getInfo()->ownerUid.toString() + ".";
    }
    return {};
}

std::pair<float, float> resolveTouchedPosition(const MotionEntry& entry) {
    const bool isFromMouse = isFromSource(entry.source, AINPUT_SOURCE_MOUSE);
    // Always dispatch mouse events to cursor position.
    if (isFromMouse) {
        return {entry.xCursorPosition, entry.yCursorPosition};
    }

    const int32_t pointerIndex = MotionEvent::getActionIndex(entry.action);
    return {entry.pointerCoords[pointerIndex].getAxisValue(AMOTION_EVENT_AXIS_X),
            entry.pointerCoords[pointerIndex].getAxisValue(AMOTION_EVENT_AXIS_Y)};
}

std::optional<nsecs_t> getDownTime(const EventEntry& eventEntry) {
    if (eventEntry.type == EventEntry::Type::KEY) {
        const KeyEntry& keyEntry = static_cast<const KeyEntry&>(eventEntry);
        return keyEntry.downTime;
    } else if (eventEntry.type == EventEntry::Type::MOTION) {
        const MotionEntry& motionEntry = static_cast<const MotionEntry&>(eventEntry);
        return motionEntry.downTime;
    }
    return std::nullopt;
}

/**
 * Compare the old touch state to the new touch state, and generate the corresponding touched
 * windows (== input targets).
 * If a window had the hovering pointer, but now it doesn't, produce HOVER_EXIT for that window.
 * If the pointer just entered the new window, produce HOVER_ENTER.
 * For pointers remaining in the window, produce HOVER_MOVE.
 */
std::vector<TouchedWindow> getHoveringWindowsLocked(const TouchState* oldState,
                                                    const TouchState& newTouchState,
                                                    const MotionEntry& entry,
                                                    std::function<void()> dump) {
    const int32_t maskedAction = MotionEvent::getActionMasked(entry.action);

    if (maskedAction == AMOTION_EVENT_ACTION_SCROLL) {
        // ACTION_SCROLL events should not affect the hovering pointer dispatch
        return {};
    }
    std::vector<TouchedWindow> out;

    // We should consider all hovering pointers here. But for now, just use the first one
    const PointerProperties& pointer = entry.pointerProperties[0];

    // If the pointer is no longer in the new window set, send HOVER_EXIT.
    if (oldState != nullptr) {
        oldState->forEachHoveringWindow(
                entry.deviceId, pointer.id, [&](const TouchedWindow& oldWindow) {
                    const bool isStillHovering =
                            newTouchState.hasHoveringPointer(oldWindow.windowHandle, entry.deviceId,
                                                             pointer.id);
                    if (!isStillHovering) {
                        TouchedWindow touchedWindow;
                        touchedWindow.windowHandle = oldWindow.windowHandle;
                        touchedWindow.dispatchMode = InputTarget::DispatchMode::HOVER_EXIT;
                        touchedWindow.targetFlags = oldWindow.targetFlags;
                        out.push_back(touchedWindow);
                    }
                });
    }

    newTouchState
            .forEachHoveringWindow(entry.deviceId, pointer.id, [&](const TouchedWindow& newWindow) {
                const bool wasHovering = oldState != nullptr &&
                        oldState->hasHoveringPointer(newWindow.windowHandle, entry.deviceId,
                                                     pointer.id);
                TouchedWindow touchedWindow;
                touchedWindow.windowHandle = newWindow.windowHandle;
                if (!wasHovering) {
                    // Any windows that have this pointer now, and didn't have it before, should get
                    // HOVER_ENTER
                    touchedWindow.dispatchMode = InputTarget::DispatchMode::HOVER_ENTER;
                } else {
                    // This pointer was already sent to the window. Use ACTION_HOVER_MOVE.
                    if (CC_UNLIKELY(maskedAction != AMOTION_EVENT_ACTION_HOVER_MOVE)) {
                        android::base::LogSeverity severity = android::base::LogSeverity::FATAL;
                        if (!input_flags::a11y_crash_on_inconsistent_event_stream() &&
                            entry.flags.test(MotionFlag::IS_ACCESSIBILITY_EVENT)) {
                            // The Accessibility injected touch exploration event stream
                            // has known inconsistencies, so log ERROR instead of
                            // crashing the device with FATAL.
                            severity = android::base::LogSeverity::ERROR;
                        }
                        dump();
                        LOG(severity) << "Expected ACTION_HOVER_MOVE instead of "
                                      << entry.getDescription();
                    }
                    touchedWindow.dispatchMode = InputTarget::DispatchMode::AS_IS;
                }
                const auto [x, y] = resolveTouchedPosition(entry);
                touchedWindow.addHoveringPointer(entry.deviceId, pointer, x, y);
                if (canReceiveForegroundTouches(*newWindow.windowHandle->getInfo())) {
                    touchedWindow.targetFlags |= InputTarget::Flags::FOREGROUND;
                }
                // Copy the stored target flags.
                touchedWindow.targetFlags |= newWindow.targetFlags;
                out.push_back(touchedWindow);
            });
    return out;
}

template <typename T>
std::vector<T>& operator+=(std::vector<T>& left, const std::vector<T>& right) {
    left.insert(left.end(), right.begin(), right.end());
    return left;
}

// Filter windows in a TouchState and targets in a vector to remove untrusted windows/targets from
// both.
void filterUntrustedTargets(TouchState& touchState, std::vector<InputTarget>& targets) {
    std::erase_if(touchState.windows, [&](const TouchedWindow& window) {
        if (!window.windowHandle->getInfo()->inputConfig.test(
                    WindowInfo::InputConfig::TRUSTED_OVERLAY)) {
            // In addition to TouchState, erase this window from the input targets! We don't have a
            // good way to do this today except by adding a nested loop.
            // TODO(b/282025641): simplify this code once InputTargets are being identified
            // separately from TouchedWindows.
            std::erase_if(targets, [&](const InputTarget& target) {
                return target.connection->getToken() == window.windowHandle->getToken();
            });
            return true;
        }
        return false;
    });
}

bool shouldSplitTouch(int32_t source) {
    // We should never split mouse events. This is because the events that are produced by touchpad
    // are sent to InputDispatcher as two fingers (for example, pinch zoom), but they need to be
    // dispatched to the same window. In those cases, the behaviour is also slightly different from
    // default because the events should be sent to the cursor position rather than the x,y values
    // of each of the fingers.
    // The "normal" (uncaptured) events produced by touchpad and by mouse have SOURCE_MOUSE.
    return !isFromSource(source, AINPUT_SOURCE_MOUSE);
}

Result<void> validateWindowInfosUpdate(const gui::WindowInfosUpdate& update) {
    std::unordered_set<int32_t> windowIds;
    for (const WindowInfo& info : update.windowInfos) {
        const auto [_, inserted] = windowIds.insert(info.id);
        if (!inserted) {
            return Error() << "Duplicate entry for " << info;
        }
    }
    return {};
}

int32_t getUserActivityEventType(const EventEntry& eventEntry) {
    switch (eventEntry.type) {
        case EventEntry::Type::KEY: {
            return USER_ACTIVITY_EVENT_BUTTON;
        }
        case EventEntry::Type::MOTION: {
            const MotionEntry& motionEntry = static_cast<const MotionEntry&>(eventEntry);
            if (MotionEvent::isTouchEvent(motionEntry.source, motionEntry.action)) {
                return USER_ACTIVITY_EVENT_TOUCH;
            }
            return USER_ACTIVITY_EVENT_OTHER;
        }
        default: {
            LOG_ALWAYS_FATAL("%s events are not user activity",
                             ftl::enum_string(eventEntry.type).c_str());
        }
    }
}

std::pair<bool /*cancelPointers*/, bool /*cancelNonPointers*/> expandCancellationMode(
        CancellationOptions::Mode mode) {
    switch (mode) {
        case CancellationOptions::Mode::CANCEL_ALL_EVENTS:
            return {true, true};
        case CancellationOptions::Mode::CANCEL_POINTER_EVENTS:
            return {true, false};
        case CancellationOptions::Mode::CANCEL_NON_POINTER_EVENTS:
            return {false, true};
        case CancellationOptions::Mode::CANCEL_FALLBACK_EVENTS:
            return {false, true};
        case CancellationOptions::Mode::CANCEL_HOVER_EVENTS:
            return {true, false};
    }
}

class ScopedSyntheticEventTracer {
public:
    ScopedSyntheticEventTracer(std::unique_ptr<trace::InputTracerInterface>& tracer)
          : mTracer(tracer), mProcessingTimestamp(now()) {
        if (mTracer) {
            mEventTracker = mTracer->createTrackerForSyntheticEvent();
        }
    }

    ~ScopedSyntheticEventTracer() {
        if (mTracer) {
            mTracer->eventProcessingComplete(*mEventTracker, mProcessingTimestamp);
        }
    }

    const std::unique_ptr<trace::EventTrackerInterface>& getTracker() const {
        return mEventTracker;
    }

private:
    const std::unique_ptr<trace::InputTracerInterface>& mTracer;
    std::unique_ptr<trace::EventTrackerInterface> mEventTracker;
    const nsecs_t mProcessingTimestamp;
};

InputTarget createInputTarget(const std::shared_ptr<Connection>& connection,
                              const sp<android::gui::WindowInfoHandle>& windowHandle,
                              InputTarget::DispatchMode dispatchMode,
                              ftl::Flags<InputTarget::Flags> targetFlags,
                              const ui::Transform& rawTransform,
                              std::optional<nsecs_t> firstDownTimeInTarget) {
    LOG_ALWAYS_FATAL_IF(connection == nullptr);
    InputTarget inputTarget{connection};
    inputTarget.windowHandle = windowHandle;
    inputTarget.dispatchMode = dispatchMode;
    inputTarget.flags = targetFlags;
    inputTarget.globalScaleFactor = windowHandle->getInfo()->globalScaleFactor;
    inputTarget.rawTransform = rawTransform;
    inputTarget.firstDownTimeInTarget = firstDownTimeInTarget;
    return inputTarget;
}

std::string dumpWindowForTouchOcclusion(const WindowInfo& info, bool isTouchedWindow) {
    return StringPrintf(INDENT2 "* %spackage=%s/%s, id=%" PRId32 ", mode=%s, alpha=%.2f, "
                                "frame=[%" PRId32 ",%" PRId32 "][%" PRId32 ",%" PRId32
                                "], touchableRegion=%s, window={%s}, inputConfig={%s}, "
                                "hasToken=%s, applicationInfo.name=%s, applicationInfo.token=%s\n",
                        isTouchedWindow ? "[TOUCHED] " : "", info.packageName.c_str(),
                        info.ownerUid.toString().c_str(), info.id,
                        toString(info.touchOcclusionMode).c_str(), info.alpha, info.frame.left,
                        info.frame.top, info.frame.right, info.frame.bottom,
                        dumpRegion(info.touchableRegion).c_str(), info.name.c_str(),
                        info.inputConfig.string().c_str(), toString(info.token != nullptr),
                        info.applicationInfo.name.c_str(),
                        binderToString(info.applicationInfo.token).c_str());
}

void checkInputWindowPreconditions(
        const std::flat_map<ui::LogicalDisplayId, std::vector<sp<WindowInfoHandle>>>&
                handlesPerDisplay) {
    for (const auto& [_, windowInfoHandles] : handlesPerDisplay) {
        for (const sp<WindowInfoHandle>& window : windowInfoHandles) {
            const WindowInfo& info = *window->getInfo();

            // Ensure all tokens are null if the window has feature NO_INPUT_CHANNEL
            const bool noInputChannel =
                info.inputConfig.test(WindowInfo::InputConfig::NO_INPUT_CHANNEL);
            if (noInputChannel && window->getToken() != nullptr) {
                ALOGE("%s has feature NO_INPUT_CHANNEL, but a non-null token. Clearing",
                    window->getName().c_str());
                window->releaseChannel();
            }

            // Ensure all spy windows are trusted overlays
            LOG_ALWAYS_FATAL_IF(info.isSpy() &&
                                        !info.inputConfig.test(
                                                WindowInfo::InputConfig::TRUSTED_OVERLAY),
                                "%s has feature SPY, but is not a trusted overlay.",
                                window->getName().c_str());

            // Ensure all stylus interceptors are trusted overlays
            LOG_ALWAYS_FATAL_IF(info.interceptsStylus() &&
                                        !info.inputConfig.test(
                                                WindowInfo::InputConfig::TRUSTED_OVERLAY),
                                "%s has feature INTERCEPTS_STYLUS, but is not a trusted overlay.",
                                window->getName().c_str());

            // Ensure all do-not-pilfer requests come from trusted overlays
            LOG_ALWAYS_FATAL_IF(info.inputConfig.test(WindowInfo::InputConfig::DO_NOT_PILFER) &&
                                        !info.inputConfig.test(
                                                WindowInfo::InputConfig::TRUSTED_OVERLAY),
                                "%s has feature DO_NOT_PILFER, but is not a trusted overlay.",
                                window->getName().c_str());
        }
    }
}

} // namespace

// --- InputDispatcher ---

InputDispatcher::InputDispatcher(InputDispatcherPolicyInterface& policy, JavaVM* vm)
      : InputDispatcher(policy, input_trace::impl::createInputTracingBackendIfEnabled(vm), vm) {}

InputDispatcher::InputDispatcher(
        InputDispatcherPolicyInterface& policy,
        std::shared_ptr<input_trace::InputTracingBackendInterface> traceBackend, JavaVM* vm)
      : mVm(vm),
        mPolicy(policy),

        mLooper(sp<Looper>::make(false)),
        mLastDropReason(DropReason::NOT_DROPPED),
        mIdGenerator(IdGenerator::Source::INPUT_DISPATCHER),
        mWindowInfosVsyncId(-1),
        mMinTimeBetweenUserActivityPokes(DEFAULT_USER_ACTIVITY_POKE_INTERVAL),
        mConnectionManager(mLooper),
        mTouchStates(mWindowInfos, mConnectionManager),
        mNextUnblockedEvent(nullptr),
        mDispatchEnabled(false),
        mDispatchFrozen(false),
        mInputFilterEnabled(false),
        mFocusedDisplayId(ui::LogicalDisplayId::DEFAULT),
        mWindowTokenWithPointerCapture(nullptr),
        mAwaitedApplicationDisplayId(ui::LogicalDisplayId::INVALID),
        mInputEventTimelineProcessor(std::unique_ptr<InputEventTimelineProcessor>(
                new LatencyAggregatorWithHistograms())),
        mLatencyTracker(*mInputEventTimelineProcessor, mInputDevices) {
    mReporter = createInputReporter();

    mKeyRepeatState.lastKeyEntry = nullptr;

    if (traceBackend) {
        mTracer = std::make_unique<trace::impl::InputTracer>(traceBackend);
    }

    mLastUserActivityTimes.fill(0);
}

InputDispatcher::~InputDispatcher() {
    std::scoped_lock _l(mLock);

    resetKeyRepeatLocked();
    drainInboundQueueLocked();
    mCommandQueue.clear();
}

status_t InputDispatcher::start() {
    if (mThread) {
        return ALREADY_EXISTS;
    }
    protolog::Initialize();
    mThread = std::make_unique<InputThread>(
            "InputDispatcher", [this]() { dispatchOnce(); }, [this]() { mLooper->wake(); },
            /*isInCriticalPath=*/true, mVm);
    return OK;
}

status_t InputDispatcher::stop() {
    if (mThread && mThread->isCallingThread()) {
        ALOGE("InputDispatcher cannot be stopped from its own thread!");
        return INVALID_OPERATION;
    }
    mThread.reset();
    return OK;
}

void InputDispatcher::dispatchOnce() {
    nsecs_t nextWakeupTime = LLONG_MAX;
    { // acquire lock
        std::scoped_lock _l(mLock);
        mDispatcherIsAlive.notify_all();

        // Run a dispatch loop if there are no pending commands.
        // The dispatch loop might enqueue commands to run afterwards.
        if (!haveCommandsLocked()) {
            dispatchOnceInnerLocked(/*byref*/ nextWakeupTime);
        }

        // Run all pending commands if there are any.
        // If any commands were run then force the next poll to wake up immediately.
        if (runCommandsLockedInterruptable()) {
            nextWakeupTime = LLONG_MIN;
        }

        // If we are still waiting for ack on some events,
        // we might have to wake up earlier to check if an app is ANRing.
        // This call is guarded by the enable_anr_warning_callback_input_dispatcher flag
        nextWakeupTime = std::min({nextWakeupTime,
                                   // Notify the process that an ANR is imminent (pre-ANR), a few
                                   // seconds before the actual ANR handling runs.
                                   processPreAnrsLocked(),
                                   // The ANRs are then processed.
                                   processAnrsLocked()});

        processLatencyStatisticsLocked();

        // We are about to enter an infinitely long sleep, because we have no commands or
        // pending or queued events
        if (nextWakeupTime == LLONG_MAX) {
            mDispatcherEnteredIdle.notify_all();
        }
    } // release lock

    // Wait for callback or timeout or wake.  (make sure we round up, not down)
    nsecs_t currentTime = now();
    int timeoutMillis = toMillisecondTimeoutDelay(currentTime, nextWakeupTime);
    mLooper->pollOnce(timeoutMillis);
}

/**
 * Raise ANR if there is no focused window.
 * Before the ANR is raised, do a final state check:
 * 1. The currently focused application must be the same one we are waiting for.
 * 2. Ensure we still don't have a focused window.
 */
void InputDispatcher::processNoFocusedWindowAnrLocked() {
    LOG_IF(FATAL, !mNoFocusedWindowAnrState.has_value()) << "Must have a valid ANR state";

    // Check if the application that we are waiting for is still focused.
    std::shared_ptr<InputApplicationHandle> focusedApplication =
            getValueByKey(mFocusedApplicationHandlesByDisplay, mAwaitedApplicationDisplayId);
    if (focusedApplication == nullptr ||
        focusedApplication->getApplicationToken() !=
                mNoFocusedWindowAnrState->applicationHandle->getApplicationToken()) {
        // Unexpected because we should have reset the ANR timer when focused application changed
        ALOGE("Waited for a focused window, but focused application has already changed to %s",
              focusedApplication->getName().c_str());
        return; // The focused application has changed.
    }

    const sp<WindowInfoHandle>& focusedWindowHandle =
            getFocusedWindowHandleLocked(mAwaitedApplicationDisplayId);
    if (focusedWindowHandle != nullptr) {
        return; // We now have a focused window. No need for ANR.
    }
    onAnrLocked(mNoFocusedWindowAnrState->applicationHandle);
}

nsecs_t InputDispatcher::processConnectionPreAnrsLocked() {
    const nsecs_t preAnrTime = mAnrTracker.firstPreAnrTimeout();
    if (preAnrTime == LLONG_MAX) {
        return LLONG_MAX;
    }

    const nsecs_t currentTime = now();
    if (currentTime < preAnrTime) {
        return preAnrTime;
    }

    const sp<IBinder> connectionToken = mAnrTracker.popNextPreAnr();
    if (connectionToken == nullptr) {
        return LLONG_MAX;
    }
    std::shared_ptr<Connection> connection = mConnectionManager.getConnection(connectionToken);
    if (connection == nullptr) {
        return LLONG_MAX;
    }
    LOG_IF(INFO, DEBUG_FOCUS) << "Potential ANR on connection "
                              << connection->getInputChannelName().c_str()
                              << " soon. Triggering pre-ANR tracing.";
    onPreAnrLocked(connection);
    // We have enqueued a pre-ANR command, so we need to wake up immediately for the next poll.
    return LLONG_MIN;
}

/**
 * Processes a potential "No Focused Window" pre-ANR and sends a notification if the timeout
 * is approaching.
 *
 * This function checks if we are waiting for a focused window and if the ANR timeout
 * is close. If the remaining time is within half of the total timeout duration (or the
 * default pre-ANR timeout window, whichever is longer), it triggers a pre-ANR notification
 * by calling onPreAnrLocked.
 *
 * Returns the time at which the next check for a "No Focused Window" pre-ANR notification
 *         should occur. Returns LLONG_MAX if there's no pending ANR state or if the
 *         notification has already been triggered. Returns LLONG_MIN if a notification
 *         was just enqueued, to ensure an immediate wakeup.
 */
nsecs_t InputDispatcher::processNoFocusedWindowPreAnrLocked() {
    // We don't have a no focused window target, or we have already notified the policy, nothing
    // further to do.
    if (!mNoFocusedWindowAnrState || mNoFocusedWindowAnrState->notifiedPreAnr) {
        return LLONG_MAX;
    }

    const nsecs_t currentTime = now();

    // We notify the policy for pre-ANR at half of the timeout duration.
    const std::chrono::nanoseconds preAnrTimeout = mNoFocusedWindowAnrState->timeoutDuration / 2;
    const nsecs_t preAnrTime = mNoFocusedWindowAnrState->timeoutEndTime - preAnrTimeout.count();

    // In the common case, we are not yet in the pre-ANR window.
    if (currentTime < preAnrTime) {
        return preAnrTime;
    }

    const std::chrono::nanoseconds elapsed = mNoFocusedWindowAnrState->timeoutDuration -
            std::chrono::nanoseconds(mNoFocusedWindowAnrState->timeoutEndTime - currentTime);

    LOG_IF(INFO, DEBUG_FOCUS) << "Potential 'No Focused Window' ANR in "
                              << ns2ms(mNoFocusedWindowAnrState->timeoutEndTime - currentTime)
                              << "ms. app="
                              << mNoFocusedWindowAnrState->applicationHandle->getName()
                              << " elapsedTime=" << elapsed.count() << "ns";

    onPreAnrLocked(mNoFocusedWindowAnrState->applicationHandle, mNoFocusedWindowAnrState->eventId,
                   std::chrono::duration_cast<std::chrono::milliseconds>(elapsed),
                   mNoFocusedWindowAnrState->timeoutDuration);
    mNoFocusedWindowAnrState->notifiedPreAnr = true;

    // We have enqueued a pre-ANR command, so we need to wake up immediately.
    return LLONG_MIN;
}

/**
 * Processes all pending pre-ANRs and returns the earliest next wakeup time.
 *
 * This function serves as the top-level entry point for pre-ANR processing. It delegates
 * to type-specific helpers for each ANR category (like No Focused Window) and
 * aggregates their results to determine the earliest time at which the next pre-ANR
 * check should occur.
 *
 * Returns the earliest next wakeup time across all pre-ANR types. Returns LLONG_MAX
 *         if the feature is disabled or no pre-ANRs require attention.
 */
nsecs_t InputDispatcher::processPreAnrsLocked() {
    if (!mAnrWarningCallbackInputDispatcherEnabled) {
        return LLONG_MAX;
    }
    return std::min(processConnectionPreAnrsLocked(), processNoFocusedWindowPreAnrLocked());
}

void InputDispatcher::onPreAnrLocked(
        const std::shared_ptr<InputApplicationHandle>& inputApplicationHandle, int32_t eventId,
        std::chrono::milliseconds elapsedDuration, std::chrono::milliseconds timeoutDuration) {
    auto command = [this, app = inputApplicationHandle, eventId, elapsedDuration,
                    timeoutDuration]() REQUIRES(mLock) {
        scoped_unlock unlock(mLock);
        mPolicy.notifyPreNoFocusedWindowAnr(app, eventId, elapsedDuration, timeoutDuration);
    };
    postCommandLocked(std::move(command));
}

void InputDispatcher::onPreAnrLocked(const std::shared_ptr<Connection>& connection) {
    if (connection == nullptr) {
        ALOGI("Pre ANR notification was requested with a null connection, skipping");
        return;
    }

    if (connection->waitQueue.empty()) {
        ALOGI("Connection %s has recovered, skipping pre-ANR notification",
              connection->getInputChannelName().c_str());
        return;
    }

    const sp<IBinder>& connectionToken = connection->getToken();
    DispatchEntry& oldestEntry = *connection->waitQueue.front();

    const int32_t eventId = oldestEntry.eventEntry->id;
    const std::chrono::milliseconds elapsedMs =
            std::chrono::milliseconds(ns2ms(now() - oldestEntry.deliveryTime));
    const std::chrono::milliseconds timeoutDuration =
            duration_cast<std::chrono::milliseconds>(getDispatchingTimeoutLocked(connection));
    const std::optional<gui::Pid> pid = getReportedPidLocked(*connection);

    auto command = [this, connectionToken, pid, eventId, elapsedMs, timeoutDuration]()
                           REQUIRES(mLock) {
                               scoped_unlock unlock(mLock);
                               mPolicy.notifyPreWindowUnresponsive(connectionToken, pid, eventId,
                                                                   elapsedMs, timeoutDuration);
                           };
    postCommandLocked(std::move(command));
}

/**
 * Check if any of the connections' wait queues have events that are too old.
 * If we waited for events to be ack'ed for more than the window timeout, raise an ANR.
 * Return the time at which we should wake up next.
 */
nsecs_t InputDispatcher::processAnrsLocked() {
    const nsecs_t currentTime = now();
    nsecs_t nextAnrCheck = LLONG_MAX;
    // Check if we are waiting for a focused window to appear. Raise ANR if waited too long
    if (mNoFocusedWindowAnrState.has_value()) {
        if (currentTime >= mNoFocusedWindowAnrState->timeoutEndTime) {
            processNoFocusedWindowAnrLocked();
            resetNoFocusedWindowTimeoutLocked();
            return LLONG_MIN;
        } else {
            // Keep waiting. We will drop the event when mNoFocusedWindowAnrState->timeoutEndTime
            // comes.
            nextAnrCheck = mNoFocusedWindowAnrState->timeoutEndTime;
        }
    }

    // Check if any connection ANRs are due
    nextAnrCheck = std::min(nextAnrCheck, mAnrTracker.firstTimeout());
    if (currentTime < nextAnrCheck) { // most likely scenario
        return nextAnrCheck;          // everything is normal. Let's check again at nextAnrCheck
    }

    // If we reached here, we have an unresponsive connection.
    std::shared_ptr<Connection> connection =
            mConnectionManager.getConnection(mAnrTracker.firstToken());
    if (connection == nullptr) {
        ALOGE("Could not find connection for entry %" PRId64, mAnrTracker.firstTimeout());
        // As we no longer have entry for this connection, remove it form Anr tracker to prevent
        // samme error being logged multiple times.
        mAnrTracker.eraseToken(mAnrTracker.firstToken());
        return nextAnrCheck;
    }
    connection->responsive = false;
    // Stop waking up for this unresponsive connection
    mAnrTracker.eraseToken(connection->getToken());
    onAnrLocked(connection);
    return LLONG_MIN;
}

/**
 * Check if enough time has passed since the last latency statistics push.
 */
void InputDispatcher::processLatencyStatisticsLocked() {
    const nsecs_t currentTime = now();
    // Log the atom recording latency statistics if more than 6 hours passed from the last
    // push
    if (currentTime - mLastStatisticPushTime >= LATENCY_STATISTICS_PUSH_INTERVAL) {
        mInputEventTimelineProcessor->pushLatencyStatistics();
        mLastStatisticPushTime = currentTime;
    }
}

std::chrono::nanoseconds InputDispatcher::getDispatchingTimeoutLocked(
        const std::shared_ptr<Connection>& connection) {
    if (connection->isFocusMonitor) {
        return mConnectionManager.findMonitorTimeoutByToken(connection->getToken())
                .value_or(DEFAULT_INPUT_DISPATCHING_TIMEOUT);
    }
    const sp<WindowInfoHandle> window = mWindowInfos.findWindowHandle(connection->getToken());
    if (window != nullptr) {
        return window->getDispatchingTimeout(DEFAULT_INPUT_DISPATCHING_TIMEOUT);
    }
    return DEFAULT_INPUT_DISPATCHING_TIMEOUT;
}

std::optional<gui::Pid> InputDispatcher::getReportedPidLocked(const Connection& connection) const {
    const sp<IBinder>& connectionToken = connection.getToken();
    if (connection.isFocusMonitor) {
        return mConnectionManager.findMonitorPidByToken(connectionToken);
    }

    const sp<WindowInfoHandle> handle = mWindowInfos.findWindowHandle(connectionToken);
    if (handle == nullptr) {
        return std::nullopt;
    }
    return handle->getInfo()->ownerPid;
}

void InputDispatcher::dispatchOnceInnerLocked(nsecs_t& nextWakeupTime) {
    nsecs_t currentTime = now();

    // Reset the key repeat timer whenever normal dispatch is suspended while the
    // device is in a non-interactive state.  This is to ensure that we abort a key
    // repeat if the device is just coming out of sleep.
    if (!mDispatchEnabled) {
        resetKeyRepeatLocked();
    }

    // If dispatching is frozen, do not process timeouts or try to deliver any new events.
    if (mDispatchFrozen) {
        LOG_IF(INFO, DEBUG_FOCUS) << "Dispatch frozen.  Waiting some more.";
        return;
    }

    // Ready to start a new event.
    if (mInboundQueue.empty()) {
        // Legacy behaviour: only synthesize repeats if the queue is completely empty.
        // It's not clear whether that's intentional.
        // TODO(b/493759313): add a unit test for this and figure out why it is so.
        nextWakeupTime = std::min(nextWakeupTime, processKeyRepeatLocked(currentTime));
    }
    if (mInboundQueue.empty()) {
        // No pending event, and nothing in the inbound queue. Therefore, nothing to do here.
        return;
    }

    // Inbound queue has at least one entry.
    std::shared_ptr<const EventEntry> pendingEvent = mInboundQueue.front();
    // Now we have an event to dispatch.
    // All events are eventually dequeued and processed this way, even if we intend to drop them.
    LOG_ALWAYS_FATAL_IF(pendingEvent == nullptr);

    // Poke user activity for this event, but only once.
    if (!pendingEvent->dispatchInProgress &&
        (pendingEvent->policyFlags.test(PolicyFlag::PASS_TO_USER))) {
        pokeUserActivityLocked(*pendingEvent);
    }

    bool done = false;
    DropReason dropReason = DropReason::NOT_DROPPED;
    if (!(pendingEvent->policyFlags.test(PolicyFlag::PASS_TO_USER))) {
        dropReason = DropReason::POLICY;
    } else if (!mDispatchEnabled) {
        dropReason = DropReason::DISABLED;
    }

    if (mNextUnblockedEvent == pendingEvent) {
        mNextUnblockedEvent = nullptr;
    }

    switch (pendingEvent->type) {
        case EventEntry::Type::DEVICE_RESET: {
            const DeviceResetEntry& typedEntry =
                    static_cast<const DeviceResetEntry&>(*pendingEvent);
            done = dispatchDeviceResetLocked(currentTime, typedEntry);
            dropReason = DropReason::NOT_DROPPED; // device resets are never dropped
            break;
        }

        case EventEntry::Type::FOCUS: {
            std::shared_ptr<const FocusEntry> typedEntry =
                    std::static_pointer_cast<const FocusEntry>(pendingEvent);
            dispatchFocusLocked(currentTime, typedEntry);
            done = true;
            dropReason = DropReason::NOT_DROPPED; // focus events are never dropped
            break;
        }

        case EventEntry::Type::TOUCH_MODE_CHANGED: {
            const auto typedEntry = std::static_pointer_cast<const TouchModeEntry>(pendingEvent);
            dispatchTouchModeChangeLocked(currentTime, typedEntry);
            done = true;
            dropReason = DropReason::NOT_DROPPED; // touch mode events are never dropped
            break;
        }

        case EventEntry::Type::POINTER_CAPTURE_CHANGED: {
            const auto typedEntry =
                    std::static_pointer_cast<const PointerCaptureChangedEntry>(pendingEvent);
            dispatchPointerCaptureChangedLocked(currentTime, typedEntry, dropReason);
            done = true;
            break;
        }

        case EventEntry::Type::DRAG: {
            std::shared_ptr<const DragEntry> typedEntry =
                    std::static_pointer_cast<const DragEntry>(pendingEvent);
            dispatchDragLocked(currentTime, typedEntry);
            done = true;
            break;
        }

        case EventEntry::Type::KEY: {
            std::shared_ptr<const KeyEntry> keyEntry =
                    std::static_pointer_cast<const KeyEntry>(pendingEvent);
            if (dropReason == DropReason::NOT_DROPPED && isStaleEvent(currentTime, *keyEntry)) {
                dropReason = DropReason::STALE;
            }
            if (dropReason == DropReason::NOT_DROPPED && mNextUnblockedEvent) {
                dropReason = DropReason::BLOCKED;
            }
            done = dispatchKeyLocked(currentTime, keyEntry, &dropReason, nextWakeupTime);
            break;
        }

        case EventEntry::Type::MOTION: {
            std::shared_ptr<const MotionEntry> motionEntry =
                    std::static_pointer_cast<const MotionEntry>(pendingEvent);
            if (dropReason == DropReason::NOT_DROPPED && isStaleEvent(currentTime, *motionEntry)) {
                // The event is stale. However, only drop stale events if there isn't an ongoing
                // gesture. That would allow us to complete the processing of the current stroke.
                if (!mTouchStates.hasTouchingOrHoveringPointers(motionEntry->displayId,
                                                                motionEntry->deviceId)) {
                    dropReason = DropReason::STALE;
                }
            }
            if (dropReason == DropReason::NOT_DROPPED && mNextUnblockedEvent) {
                if (!isFromSource(motionEntry->source, AINPUT_SOURCE_CLASS_POINTER)) {
                    // Only drop events that are focus-dispatched.
                    dropReason = DropReason::BLOCKED;
                }
            }
            done = dispatchMotionLocked(currentTime, motionEntry, &dropReason, nextWakeupTime);
            break;
        }

        case EventEntry::Type::SENSOR: {
            std::shared_ptr<const SensorEntry> sensorEntry =
                    std::static_pointer_cast<const SensorEntry>(pendingEvent);

            //  Sensor timestamps use SYSTEM_TIME_BOOTTIME time base, so we can't use
            // 'currentTime' here, get SYSTEM_TIME_BOOTTIME instead.
            nsecs_t bootTime = systemTime(SYSTEM_TIME_BOOTTIME);
            if (dropReason == DropReason::NOT_DROPPED && isStaleEvent(bootTime, *sensorEntry)) {
                dropReason = DropReason::STALE;
            }
            dispatchSensorLocked(currentTime, sensorEntry, &dropReason, nextWakeupTime);
            done = true;
            break;
        }
    }

    if (done) {
        mInboundQueue.pop_front();
        traceInboundQueueLengthLocked();
        if (dropReason != DropReason::NOT_DROPPED) {
            dropInboundEventLocked(*pendingEvent, dropReason);
        }
        mLastDropReason = dropReason;

        if (mTracer) {
            if (auto& traceTracker = getTraceTracker(*pendingEvent); traceTracker != nullptr) {
                mTracer->eventProcessingComplete(*traceTracker, currentTime);
            }
        }

        releaseInboundEventLocked(pendingEvent);
        nextWakeupTime = LLONG_MIN; // force next poll to wake up immediately
    }
}

bool InputDispatcher::isStaleEvent(nsecs_t currentTime, const EventEntry& entry) {
    return mPolicy.isStaleEvent(currentTime, entry.eventTime);
}

/**
 * Return true if the events preceding this incoming motion event should be dropped
 * Return false otherwise (the default behaviour)
 */
bool InputDispatcher::shouldPruneInboundQueueLocked(const MotionEntry& motionEntry) const {
    const bool isPointerDownEvent = motionEntry.action == AMOTION_EVENT_ACTION_DOWN &&
            isFromSource(motionEntry.source, AINPUT_SOURCE_CLASS_POINTER);

    // Optimize case where the current application is unresponsive and the user
    // decides to touch a window in a different application.
    // If the application takes too long to catch up then we drop all events preceding
    // the touch into the other window.
    if (isPointerDownEvent && mNoFocusedWindowAnrState.has_value()) {
        const ui::LogicalDisplayId displayId = motionEntry.displayId;
        const auto [x, y] = resolveTouchedPosition(motionEntry);
        const bool isStylus = isPointerFromStylus(motionEntry, /*pointerIndex=*/0);

        sp<WindowInfoHandle> touchedWindowHandle =
                mWindowInfos.findTouchedWindowAt(displayId, x, y, isStylus);
        if (touchedWindowHandle != nullptr &&
            touchedWindowHandle->getApplicationToken() !=
                    mNoFocusedWindowAnrState->applicationHandle->getApplicationToken()) {
            // User touched a different application than the one we are waiting on.
            ALOGI("Pruning input queue because user touched a different application while waiting "
                  "for %s",
                  mNoFocusedWindowAnrState->applicationHandle->getName().c_str());
            return true;
        }

        // Alternatively, maybe there's a spy window that could handle this event.
        const std::vector<sp<WindowInfoHandle>> touchedSpies =
                findTouchedSpyWindowsAt(displayId, x, y, isStylus, motionEntry.deviceId,
                                        mWindowInfos);
        for (const auto& windowHandle : touchedSpies) {
            const std::shared_ptr<Connection> connection =
                    mConnectionManager.getConnection(windowHandle->getToken());
            if (connection != nullptr && connection->responsive) {
                // This spy window could take more input. Drop all events preceding this
                // event, so that the spy window can get a chance to receive the stream.
                ALOGW("Pruning the input queue because %s is unresponsive, but we have a "
                      "responsive spy window that may handle the event.",
                      mNoFocusedWindowAnrState->applicationHandle->getName().c_str());
                return true;
            }
        }
    }

    return false;
}

bool InputDispatcher::enqueueInboundEventLocked(std::unique_ptr<EventEntry> newEntry) {
    bool needWake = mInboundQueue.empty();
    mInboundQueue.push_back(std::move(newEntry));
    const EventEntry& entry = *(mInboundQueue.back());
    traceInboundQueueLengthLocked();

    switch (entry.type) {
        case EventEntry::Type::KEY: {
            LOG_ALWAYS_FATAL_IF(!entry.policyFlags.test(PolicyFlag::TRUSTED),
                                "Unexpected untrusted event.");

            const KeyEntry& keyEntry = static_cast<const KeyEntry&>(entry);
            if (mTracer) {
                ensureEventTraced(keyEntry);
            }

            // If a new up event comes in, and an event with same key code has been asked
            // to try again later because of the policy. We have to reset the intercept key wake up
            // time for it may have been handled in the policy and could be dropped.
            if (keyEntry.action == AKEY_EVENT_ACTION_UP && mInboundQueue.size() > 1 &&
                mInboundQueue.front()->type == EventEntry::Type::KEY) {
                const KeyEntry& pendingKey = static_cast<const KeyEntry&>(*mInboundQueue.front());
                if (pendingKey.keyCode == keyEntry.keyCode &&
                    pendingKey.interceptKeyResult ==
                            KeyEntry::InterceptKeyResult::TRY_AGAIN_LATER) {
                    pendingKey.interceptKeyResult = KeyEntry::InterceptKeyResult::UNKNOWN;
                    pendingKey.interceptKeyWakeupTime = 0;
                    needWake = true;
                }
            }
            break;
        }

        case EventEntry::Type::MOTION: {
            LOG_ALWAYS_FATAL_IF(!entry.policyFlags.test(PolicyFlag::TRUSTED),
                                "Unexpected untrusted event.");
            const auto& motionEntry = static_cast<const MotionEntry&>(entry);
            if (mTracer) {
                ensureEventTraced(motionEntry);
            }
            if (shouldPruneInboundQueueLocked(motionEntry)) {
                mNextUnblockedEvent = mInboundQueue.back();
                needWake = true;
            }

            const bool isPointerDownEvent = motionEntry.action == AMOTION_EVENT_ACTION_DOWN &&
                    isFromSource(motionEntry.source, AINPUT_SOURCE_CLASS_POINTER);
            if (isPointerDownEvent && mKeyIsWaitingForEventsTimeout) {
                // Prevent waiting too long for unprocessed events: if we have a pending key event,
                // and some other events have not yet been processed, the dispatcher will wait for
                // these events to be processed before dispatching the key event. This is because
                // the unprocessed events may cause the focus to change (for example, by launching a
                // new window or tapping a different window). To prevent waiting too long, we force
                // the key to be sent to the currently focused window when a new tap comes in.
                ALOGD("Received a new pointer down event, stop waiting for events to process and "
                      "just send the pending key event to the currently focused window.");
                mKeyIsWaitingForEventsTimeout = now();
                needWake = true;
            }
            break;
        }
        case EventEntry::Type::FOCUS: {
            LOG_ALWAYS_FATAL("Focus events should be inserted using enqueueFocusEventLocked");
            break;
        }
        case EventEntry::Type::TOUCH_MODE_CHANGED:
        case EventEntry::Type::DEVICE_RESET:
        case EventEntry::Type::SENSOR:
        case EventEntry::Type::POINTER_CAPTURE_CHANGED:
        case EventEntry::Type::DRAG: {
            // nothing to do
            break;
        }
    }

    return needWake;
}

void InputDispatcher::requeueHoverEventsLocked(
        const std::vector<ui::LogicalDisplayId>& displayIds) {
    for (const ui::LogicalDisplayId& displayId : displayIds) {
        auto it = mLastHoverEvents.find(displayId);
        if (it == mLastHoverEvents.end()) {
            continue;
        }
        const std::shared_ptr<const MotionEntry>& entry = it->second;
        if (IdGenerator::getSource(entry->id) != IdGenerator::Source::INPUT_READER) {
            // Only synthesize events for events that originated from InputReader.
            // This avoids inconsistencies with synthetic or injected events.
            continue;
        }
        std::unique_ptr<MotionEntry> newEntry =
                std::make_unique<MotionEntry>(mIdGenerator.nextId(), /*injectionState=*/nullptr,
                                              now(), entry->deviceId, entry->source,
                                              entry->displayId, entry->policyFlags,
                                              AMOTION_EVENT_ACTION_HOVER_MOVE, entry->actionButton,
                                              entry->flags, entry->metaState, entry->buttonState,
                                              entry->classification, entry->xPrecision,
                                              entry->yPrecision, entry->xCursorPosition,
                                              entry->yCursorPosition, entry->downTime,
                                              entry->pointerProperties, entry->pointerCoords);
        if (mTracer) {
            newEntry->traceTracker = mTracer->traceInboundEvent(*newEntry);
        }
        LOG(INFO) << "Re-enqueuing synthetic HOVER_MOVE for display " << displayId.toString()
                  << " to re-evaluate hover state.";
        enqueueInboundEventLocked(std::move(newEntry));
    }
}

void InputDispatcher::addRecentEventLocked(std::shared_ptr<const EventEntry> entry) {
    // Do not store sensor event in recent queue to avoid flooding the queue.
    if (entry->type != EventEntry::Type::SENSOR) {
        mRecentQueue.push_back(entry);
    }
    if (mRecentQueue.size() > RECENT_QUEUE_MAX_SIZE) {
        mRecentQueue.pop_front();
    }
}

sp<WindowInfoHandle> InputDispatcher::DispatcherWindowInfo::findTouchedWindowAt(
        ui::LogicalDisplayId displayId, float x, float y, bool isStylus,
        const sp<android::gui::WindowInfoHandle> ignoreWindow) const {
    // Traverse windows from front to back to find touched window.
    const auto& windowHandles = getWindowHandlesForDisplay(displayId);
    for (const sp<WindowInfoHandle>& windowHandle : windowHandles) {
        if (ignoreWindow && haveSameToken(windowHandle, ignoreWindow)) {
            continue;
        }

        const WindowInfo& info = *windowHandle->getInfo();
        if (!info.isSpy() && windowAcceptsTouchAt(info, displayId, x, y, isStylus)) {
            return windowHandle;
        }
    }
    return nullptr;
}

std::vector<InputTarget> InputDispatcher::DispatcherTouchState::findOutsideTargets(
        ui::LogicalDisplayId displayId, const sp<gui::WindowInfoHandle>& touchedWindow,
        int32_t pointerId, std::function<void()> dump) {
    if (touchedWindow == nullptr) {
        return {};
    }
    // Traverse windows from front to back until we encounter the touched window.
    std::vector<InputTarget> outsideTargets;
    const auto& windowHandles = mWindowInfos.getWindowHandlesForDisplay(displayId);
    for (const sp<WindowInfoHandle>& windowHandle : windowHandles) {
        if (windowHandle == touchedWindow) {
            // Stop iterating once we found a touched window. Any WATCH_OUTSIDE_TOUCH window
            // below the touched window will not get ACTION_OUTSIDE event.
            return outsideTargets;
        }

        const WindowInfo& info = *windowHandle->getInfo();
        if (info.inputConfig.test(WindowInfo::InputConfig::WATCH_OUTSIDE_TOUCH)) {
            std::bitset<MAX_POINTER_ID + 1> pointerIds;
            pointerIds.set(pointerId);
            addPointerWindowTarget(windowHandle, InputTarget::DispatchMode::OUTSIDE,
                                   ftl::Flags<InputTarget::Flags>(), pointerIds,
                                   /*firstDownTimeInTarget=*/std::nullopt,
                                   /*pointerDisplayId=*/std::nullopt, dump, outsideTargets);
        }
    }
    return outsideTargets;
}

std::vector<sp<WindowInfoHandle>> InputDispatcher::findTouchedSpyWindowsAt(
        ui::LogicalDisplayId displayId, float x, float y, bool isStylus, DeviceId deviceId,
        const DispatcherWindowInfo& windowInfos) {
    // Traverse windows from front to back and gather the touched spy windows.
    std::vector<sp<WindowInfoHandle>> spyWindows;
    const auto& windowHandles = windowInfos.getWindowHandlesForDisplay(displayId);
    for (const sp<WindowInfoHandle>& windowHandle : windowHandles) {
        const WindowInfo& info = *windowHandle->getInfo();
        if (!windowInfos.windowAcceptsTouchAt(info, displayId, x, y, isStylus)) {
            // Skip if the pointer is outside of the window.
            continue;
        }
        if (!info.isSpy()) {
            // The first touched non-spy window was found, so return the spy windows touched so far.
            return spyWindows;
        }

        const bool spyWithSameTokenAlreadyAdded =
                std::ranges::any_of(spyWindows, [&windowHandle](const sp<WindowInfoHandle>& spy) {
                    return spy->getToken() == windowHandle->getToken();
                });
        if (spyWithSameTokenAlreadyAdded) {
            // A clone of this window is already receiving the event
            continue;
        }
        spyWindows.push_back(windowHandle);
    }
    return spyWindows;
}

void InputDispatcher::dropInboundEventLocked(const EventEntry& entry, DropReason dropReason) {
    const char* reason;
    switch (dropReason) {
        case DropReason::POLICY:
            LOG_IF(INFO, debugInboundEventDetails()) << "Dropped event because policy consumed it.";
            reason = "inbound event was dropped because the policy consumed it";
            break;
        case DropReason::DISABLED:
            if (mLastDropReason != DropReason::DISABLED) {
                ALOGI("Dropped event because input dispatch is disabled.");
            }
            reason = "inbound event was dropped because input dispatch is disabled";
            break;
        case DropReason::BLOCKED:
            LOG(INFO) << "Dropping because the current application is not responding and the user "
                         "has started interacting with a different application: "
                      << entry.getDescription();
            reason = "inbound event was dropped because the current application is not responding "
                     "and the user has started interacting with a different application";
            break;
        case DropReason::STALE:
            ALOGI("Dropped event because it is stale.");
            reason = "inbound event was dropped because it is stale";
            break;
        case DropReason::NO_POINTER_CAPTURE:
            ALOGI("Dropped event because there is no window with Pointer Capture.");
            reason = "inbound event was dropped because there is no window with Pointer Capture";
            break;
        case DropReason::NOT_DROPPED: {
            LOG_ALWAYS_FATAL("Should not be dropping a NOT_DROPPED event");
            return;
        }
    }

    switch (entry.type) {
        case EventEntry::Type::KEY: {
            const KeyEntry& keyEntry = static_cast<const KeyEntry&>(entry);
            CancellationOptions options(CancellationOptions::Mode::CANCEL_NON_POINTER_EVENTS,
                                        reason, keyEntry.traceTracker);
            options.displayId = keyEntry.displayId;
            options.deviceId = keyEntry.deviceId;
            synthesizeCancellationEventsForAllConnectionsLocked(std::move(options));
            break;
        }
        case EventEntry::Type::MOTION: {
            const MotionEntry& motionEntry = static_cast<const MotionEntry&>(entry);
            if (motionEntry.source & AINPUT_SOURCE_CLASS_POINTER) {
                CancellationOptions options(CancellationOptions::Mode::CANCEL_POINTER_EVENTS,
                                            reason, motionEntry.traceTracker);
                options.displayId = motionEntry.displayId;
                options.deviceId = motionEntry.deviceId;
                synthesizeCancellationEventsForAllConnectionsLocked(std::move(options));
            } else {
                CancellationOptions options(CancellationOptions::Mode::CANCEL_NON_POINTER_EVENTS,
                                           reason, motionEntry.traceTracker);
                options.displayId = motionEntry.displayId;
                options.deviceId = motionEntry.deviceId;
                synthesizeCancellationEventsForAllConnectionsLocked(std::move(options));
            }
            break;
        }
        case EventEntry::Type::SENSOR: {
            break;
        }
        case EventEntry::Type::POINTER_CAPTURE_CHANGED:
        case EventEntry::Type::DRAG: {
            break;
        }
        case EventEntry::Type::FOCUS:
        case EventEntry::Type::TOUCH_MODE_CHANGED:
        case EventEntry::Type::DEVICE_RESET: {
            LOG_ALWAYS_FATAL("Should not drop %s events", ftl::enum_string(entry.type).c_str());
            break;
        }
    }
}

bool InputDispatcher::haveCommandsLocked() const {
    return !mCommandQueue.empty();
}

bool InputDispatcher::runCommandsLockedInterruptable() {
    if (mCommandQueue.empty()) {
        return false;
    }

    do {
        auto command = std::move(mCommandQueue.front());
        mCommandQueue.pop_front();
        // Commands are run with the lock held, but may release and re-acquire the lock from within.
        command();
    } while (!mCommandQueue.empty());
    return true;
}

void InputDispatcher::postCommandLocked(Command&& command) {
    mCommandQueue.push_back(command);
}

void InputDispatcher::drainInboundQueueLocked() {
    while (!mInboundQueue.empty()) {
        std::shared_ptr<const EventEntry> entry = mInboundQueue.front();
        mInboundQueue.pop_front();
        releaseInboundEventLocked(entry);
    }
    traceInboundQueueLengthLocked();
}

void InputDispatcher::releaseInboundEventLocked(std::shared_ptr<const EventEntry> entry) {
    const std::shared_ptr<InjectionState>& injectionState = entry->injectionState;
    if (injectionState && injectionState->injectionResult == InputEventInjectionResult::PENDING) {
        LOG_IF(INFO, DEBUG_DISPATCH_CYCLE) << "Injected inbound event was dropped.";
        setInjectionResult(*entry, InputEventInjectionResult::FAILED);
    }
    if (entry == mNextUnblockedEvent) {
        mNextUnblockedEvent = nullptr;
    }
    addRecentEventLocked(entry);
}

void InputDispatcher::resetKeyRepeatLocked() {
    if (mKeyRepeatState.lastKeyEntry) {
        mKeyRepeatState.lastKeyEntry = nullptr;
    }
}

nsecs_t InputDispatcher::processKeyRepeatLocked(nsecs_t currentTime) {
    if (!mKeyRepeatState.lastKeyEntry) {
        // There is no key currently being repeated.
        return LLONG_MAX;
    }

    if (currentTime >= mKeyRepeatState.nextRepeatTime) {
        // The repeat timeout has expired. Synthesize a new key repeat event and push it to the
        // inbound queue. Request an immediate wake up to process the newly queued event.
        mInboundQueue.push_back(synthesizeKeyRepeatLocked(currentTime));
        traceInboundQueueLengthLocked();
        return LLONG_MIN;
    }

    // The key is being repeated, but the timeout has not yet expired.
    // Return the time at which the next repeat should occur.
    return mKeyRepeatState.nextRepeatTime;
}

std::shared_ptr<KeyEntry> InputDispatcher::synthesizeKeyRepeatLocked(nsecs_t currentTime) {
    std::shared_ptr<const KeyEntry> entry = mKeyRepeatState.lastKeyEntry;

    ftl::Flags<PolicyFlag> policyFlags = entry->policyFlags &
            (ftl::Flags<PolicyFlag>(POLICY_FLAG_RAW_MASK) | PolicyFlag::PASS_TO_USER |
             PolicyFlag::TRUSTED);

    int32_t resolvedFlags = entry->flags & ~AKEY_EVENT_FLAG_LONG_PRESS;
    const int32_t newRepeatCount = entry->repeatCount + 1;
    if (newRepeatCount == 1) {
        // This flag is only set for the first key repeat
        resolvedFlags |= AKEY_EVENT_FLAG_LONG_PRESS;
    }

    std::shared_ptr<KeyEntry> newEntry =
            std::make_unique<KeyEntry>(mIdGenerator.nextId(), /*injectionState=*/nullptr,
                                       currentTime, entry->deviceId, entry->source,
                                       entry->displayId, policyFlags, entry->action, resolvedFlags,
                                       entry->keyCode, entry->scanCode, entry->metaState,
                                       newRepeatCount, entry->downTime);

    newEntry->syntheticRepeat = true;
    if (mTracer) {
        newEntry->traceTracker = mTracer->traceInboundEvent(*newEntry);
    }

    mKeyRepeatState.lastKeyEntry = newEntry;
    mKeyRepeatState.nextRepeatTime = currentTime + mConfig.keyRepeatDelay;
    return newEntry;
}

bool InputDispatcher::dispatchDeviceResetLocked(nsecs_t currentTime,
                                                const DeviceResetEntry& entry) {
    LOG_IF(INFO, DEBUG_OUTBOUND_EVENT_DETAILS)
            << "dispatchDeviceReset - eventTime=" << entry.eventTime
            << "ns, deviceId=" << entry.deviceId;

    // Reset key repeating in case a keyboard device was disabled or enabled.
    if (mKeyRepeatState.lastKeyEntry && mKeyRepeatState.lastKeyEntry->deviceId == entry.deviceId) {
        resetKeyRepeatLocked();
    }

    ScopedSyntheticEventTracer traceContext(mTracer);
    CancellationOptions options(CancellationOptions::Mode::CANCEL_ALL_EVENTS, "device was reset",
                               traceContext.getTracker());
    options.deviceId = entry.deviceId;
    synthesizeCancellationEventsForAllConnectionsLocked(std::move(options));

    // Remove all active pointers from this device
    mTouchStates.removeAllPointersForDevice(entry.deviceId);
    return true;
}

void InputDispatcher::enqueueFocusEventLocked(const sp<IBinder>& windowToken, bool hasFocus,
                                              const std::string& reason,
                                              android::os::FocusDirection direction) {
    std::unique_ptr<FocusEntry> focusEntry =
            std::make_unique<FocusEntry>(mIdGenerator.nextId(), now(), windowToken, hasFocus,
                                         reason, direction);

    // This event should go to the front of the queue, but behind all other focus events
    // Find the last focus event, and insert right after it
    auto it = std::find_if(mInboundQueue.rbegin(), mInboundQueue.rend(),
                           [](const std::shared_ptr<const EventEntry>& event) {
                               return event->type == EventEntry::Type::FOCUS;
                           });

    // Maintain the order of focus events. Insert the entry after all other focus events.
    mInboundQueue.insert(it.base(), std::move(focusEntry));
}

void InputDispatcher::dispatchFocusLocked(nsecs_t currentTime,
                                          std::shared_ptr<const FocusEntry> entry) {
    std::shared_ptr<Connection> connection =
            mConnectionManager.getConnection(entry->connectionToken);
    if (connection == nullptr) {
        return; // Connection has gone away
    }
    entry->dispatchInProgress = true;
    std::string message = std::string("Focus ") + (entry->hasFocus ? "entering " : "leaving ") +
            connection->getInputChannelName();
    std::string reason = std::string("reason=").append(entry->reason);
    android_log_event_list(LOGTAG_INPUT_FOCUS) << message << reason << LOG_ID_EVENTS;
    PROTOLOG_I("INPUT_FOCUS", "Focus %s '%s', reason=%s",
               (entry->hasFocus ? "entering" : "leaving"),
               connection->getInputChannelName().c_str(), entry->reason.c_str());
    dispatchEventLocked(currentTime, entry, {{connection}});
}

void InputDispatcher::dispatchPointerCaptureChangedLocked(
        nsecs_t currentTime, const std::shared_ptr<const PointerCaptureChangedEntry>& entry,
        DropReason& dropReason) {
    dropReason = DropReason::NOT_DROPPED;

    const bool haveWindowWithPointerCapture = mWindowTokenWithPointerCapture != nullptr;
    sp<IBinder> token;

    if (entry->pointerCaptureRequest.isEnable()) {
        // Enable Pointer Capture.
        if (haveWindowWithPointerCapture &&
            (entry->pointerCaptureRequest == mCurrentPointerCaptureRequest)) {
            // This can happen if pointer capture is disabled and re-enabled before we notify the
            // app of the state change, so there is no need to notify the app.
            ALOGI("Skipping dispatch of Pointer Capture being enabled: no state change.");
            return;
        }
        if (!mCurrentPointerCaptureRequest.isEnable()) {
            // This can happen if a window requests capture and immediately releases capture.
            ALOGW("No window requested Pointer Capture.");
            dropReason = DropReason::NO_POINTER_CAPTURE;
            return;
        }
        if (entry->pointerCaptureRequest.seq != mCurrentPointerCaptureRequest.seq) {
            ALOGI("Skipping dispatch of Pointer Capture being enabled: sequence number mismatch.");
            return;
        }

        token = mFocusResolver.getFocusedWindowToken(mFocusedDisplayId);
        LOG_ALWAYS_FATAL_IF(!token, "Cannot find focused window for Pointer Capture.");
        LOG_ALWAYS_FATAL_IF(token != entry->pointerCaptureRequest.window,
                            "Unexpected requested window for Pointer Capture.");
        mWindowTokenWithPointerCapture = token;
    } else {
        // Disable Pointer Capture.
        // We do not check if the sequence number matches for requests to disable Pointer Capture
        // for two reasons:
        //  1. Pointer Capture can be disabled by a focus change, which means we can get two entries
        //     to disable capture with the same sequence number: one generated by
        //     disablePointerCaptureForcedLocked() and another as an acknowledgement of Pointer
        //     Capture being disabled in InputReader.
        //  2. We respect any request to disable Pointer Capture generated by InputReader, since the
        //     actual Pointer Capture state that affects events being generated by input devices is
        //     in InputReader.
        if (!haveWindowWithPointerCapture) {
            // Pointer capture was already forcefully disabled because of focus change.
            dropReason = DropReason::NOT_DROPPED;
            return;
        }
        token = mWindowTokenWithPointerCapture;
        mWindowTokenWithPointerCapture = nullptr;
        clearPointerCaptureLocked();
    }

    auto connection = mConnectionManager.getConnection(token);
    if (connection == nullptr) {
        // Window has gone away, clean up Pointer Capture state.
        mWindowTokenWithPointerCapture = nullptr;
        clearPointerCaptureLocked();
        return;
    }
    entry->dispatchInProgress = true;
    dispatchEventLocked(currentTime, entry, {{connection}});

    dropReason = DropReason::NOT_DROPPED;
}

void InputDispatcher::dispatchTouchModeChangeLocked(
        nsecs_t currentTime, const std::shared_ptr<const TouchModeEntry>& entry) {
    const std::vector<sp<WindowInfoHandle>>& windowHandles =
            mWindowInfos.getWindowHandlesForDisplay(entry->displayId);
    if (windowHandles.empty()) {
        return;
    }
    const std::vector<InputTarget> inputTargets =
            getInputTargetsFromWindowHandlesLocked(windowHandles, entry->inTouchMode);

    if (inputTargets.empty()) {
        return;
    }
    entry->dispatchInProgress = true;
    dispatchEventLocked(currentTime, entry, inputTargets);
}

// TODO: Rename this function to "getVisibleInputTargetsFromWindowHandlesLocked"
std::vector<InputTarget> InputDispatcher::getInputTargetsFromWindowHandlesLocked(
        const std::vector<sp<WindowInfoHandle>>& windowHandles, bool inTouchMode) const {
    std::vector<InputTarget> inputTargets;
    for (const sp<WindowInfoHandle>& handle : windowHandles) {
        if (mDispatchTouchModeToVisibleWindowsOnly &&
            handle->getInfo()->inputConfig.test(WindowInfo::InputConfig::NOT_VISIBLE)) {
            continue;
        }
        const sp<IBinder>& token = handle->getToken();
        if (token == nullptr) {
            continue;
        }
        std::shared_ptr<Connection> connection = mConnectionManager.getConnection(token);
        if (connection == nullptr) {
            continue; // Connection has gone away
        }

        if (mDispatchTouchModeToVisibleWindowsOnly) {
            connection->mLastDispatchedInTouchMode = inTouchMode;
        }

        inputTargets.emplace_back(connection);
    }
    return inputTargets;
}

void InputDispatcher::dispatchTouchModeToNewlyVisibleWindowsLocked(
        ui::LogicalDisplayId displayId, const std::vector<sp<WindowInfoHandle>>& oldWindowHandles,
        const std::vector<sp<WindowInfoHandle>>& newWindowHandles) {
    if (!mDispatchTouchModeToVisibleWindowsOnly) {
        return;
    }

    const std::vector<sp<IBinder>> newlyVisibleWindows =
            computeNewlyVisibleWindowsLocked(oldWindowHandles, newWindowHandles);

    if (newlyVisibleWindows.empty()) {
        return;
    }

    bool inTouchMode = kDefaultInTouchMode;
    auto touchModeIt = mTouchModePerDisplay.find(displayId);
    if (touchModeIt != mTouchModePerDisplay.end()) {
        inTouchMode = touchModeIt->second;
    }

    std::vector<InputTarget> inputTargets;
    for (const auto& token : newlyVisibleWindows) {
        std::shared_ptr<Connection> connection = mConnectionManager.getConnection(token);
        if (connection != nullptr) {
            if (connection->mLastDispatchedInTouchMode == inTouchMode) {
                continue; // Skip redundant touch mode event
            }
            connection->mLastDispatchedInTouchMode = inTouchMode;
            inputTargets.emplace_back(connection);
        }
    }

    if (inputTargets.empty()) {
        return;
    }

    nsecs_t currentTime = now();
    auto touchModeEntry = std::make_shared<TouchModeEntry>(mIdGenerator.nextId(), currentTime,
                                                           inTouchMode, displayId);
    touchModeEntry->dispatchInProgress = true;
    dispatchEventLocked(currentTime, touchModeEntry, inputTargets);
}

std::vector<sp<IBinder>> InputDispatcher::computeNewlyVisibleWindowsLocked(
        const std::vector<sp<WindowInfoHandle>>& oldWindowHandles,
        const std::vector<sp<WindowInfoHandle>>& newWindowHandles) const {
    std::unordered_set<sp<IBinder>, StrongPointerHash<IBinder>> newlyVisibleWindows;
    for (const auto& handle : newWindowHandles) {
        if (!handle->getInfo()->inputConfig.test(WindowInfo::InputConfig::NOT_VISIBLE)) {
            const sp<IBinder>& token = handle->getToken();
            if (token != nullptr) {
                newlyVisibleWindows.insert(token);
            }
        }
    }

    for (const auto& handle : oldWindowHandles) {
        if (!handle->getInfo()->inputConfig.test(WindowInfo::InputConfig::NOT_VISIBLE)) {
            const sp<IBinder>& token = handle->getToken();
            if (token != nullptr) {
                newlyVisibleWindows.erase(token);
            }
        }
    }

    return std::vector<sp<IBinder>>(newlyVisibleWindows.begin(), newlyVisibleWindows.end());
}

bool InputDispatcher::dispatchKeyLocked(nsecs_t currentTime, std::shared_ptr<const KeyEntry> entry,
                                        DropReason* dropReason, nsecs_t& nextWakeupTime) {
    // Preprocessing.
    if (!entry->dispatchInProgress) {
        if (!entry->syntheticRepeat && entry->action == AKEY_EVENT_ACTION_DOWN &&
            entry->policyFlags.test(PolicyFlag::TRUSTED) &&
            !entry->policyFlags.test(PolicyFlag::DISABLE_KEY_REPEAT)) {
            if (mKeyRepeatState.lastKeyEntry &&
                mKeyRepeatState.lastKeyEntry->keyCode == entry->keyCode &&
                // We have seen two identical key downs in a row which indicates that the device
                // driver is automatically generating key repeats itself.  We take note of the
                // repeat here, but we disable our own next key repeat timer since it is clear that
                // we will not need to synthesize key repeats ourselves.
                mKeyRepeatState.lastKeyEntry->deviceId == entry->deviceId) {
                // Make sure we don't get key down from a different device. If a different
                // device Id has same key pressed down, the new device Id will replace the
                // current one to hold the key repeat with repeat count reset.
                // In the future when got a KEY_UP on the device id, drop it and do not
                // stop the key repeat on current device.
                entry->repeatCount = mKeyRepeatState.lastKeyEntry->repeatCount + 1;
                resetKeyRepeatLocked();
                mKeyRepeatState.nextRepeatTime = LLONG_MAX; // don't generate repeats ourselves
            } else {
                // Not a repeat.  Save key down state in case we do see a repeat later.
                resetKeyRepeatLocked();
                mKeyRepeatState.nextRepeatTime = entry->eventTime + mConfig.keyRepeatTimeout;
            }
            mKeyRepeatState.lastKeyEntry = entry;
        } else if (entry->action == AKEY_EVENT_ACTION_UP && mKeyRepeatState.lastKeyEntry &&
                   mKeyRepeatState.lastKeyEntry->deviceId != entry->deviceId) {
            // The key on device 'deviceId' is still down, do not stop key repeat
            LOG_IF(INFO, debugInboundEventDetails())
                    << "deviceId=" << entry->deviceId << " got KEY_UP as stale";
        } else if (!entry->syntheticRepeat) {
            resetKeyRepeatLocked();
        }

        if (entry->repeatCount == 1) {
            entry->flags |= AKEY_EVENT_FLAG_LONG_PRESS;
        } else {
            entry->flags &= ~AKEY_EVENT_FLAG_LONG_PRESS;
        }

        entry->dispatchInProgress = true;

        logOutboundKeyDetails("dispatchKey - ", *entry);
    }

    // Handle case where the policy asked us to try again later last time.
    if (entry->interceptKeyResult == KeyEntry::InterceptKeyResult::TRY_AGAIN_LATER) {
        if (currentTime < entry->interceptKeyWakeupTime) {
            nextWakeupTime = std::min(nextWakeupTime, entry->interceptKeyWakeupTime);
            return false; // wait until next wakeup
        }
        entry->interceptKeyResult = KeyEntry::InterceptKeyResult::UNKNOWN;
        entry->interceptKeyWakeupTime = 0;
    }

    const ui::LogicalDisplayId displayId = getTargetDisplayId(*entry);
    // Give the policy a chance to intercept the key.
    if (entry->interceptKeyResult == KeyEntry::InterceptKeyResult::UNKNOWN) {
        if (entry->policyFlags.test(PolicyFlag::PASS_TO_USER)) {
            sp<IBinder> focusedWindowToken = mFocusResolver.getFocusedWindowToken(displayId);

            auto command = [this, focusedWindowToken, displayId, entry]() REQUIRES(mLock) {
                doInterceptKeyBeforeDispatchingCommand(focusedWindowToken, displayId, *entry);
            };
            postCommandLocked(std::move(command));
            return false; // wait for the command to run
        } else {
            entry->interceptKeyResult = KeyEntry::InterceptKeyResult::CONTINUE;
        }
    } else if (entry->interceptKeyResult == KeyEntry::InterceptKeyResult::SKIP) {
        if (*dropReason == DropReason::NOT_DROPPED) {
            *dropReason = DropReason::POLICY;
        }
    }

    // Clean up if dropping the event.
    if (*dropReason != DropReason::NOT_DROPPED) {
        setInjectionResult(*entry,
                           *dropReason == DropReason::POLICY ? InputEventInjectionResult::SUCCEEDED
                                                             : InputEventInjectionResult::FAILED);
        mReporter->reportDroppedKey(entry->id);
        // Poke user activity for consumed keys, as it may have not been reported due to
        // the focused window requesting user activity to be disabled
        if (*dropReason == DropReason::POLICY &&
            (entry->policyFlags.test(PolicyFlag::PASS_TO_USER))) {
            pokeUserActivityLocked(*entry);
        }
        return true;
    }

    // Identify targets.
    std::expected<sp<WindowInfoHandle>, InputEventInjectionResult> result =
            findFocusedWindowTargetLocked(currentTime, *entry, nextWakeupTime);

    if (!result.has_value()) {
        if (result.error() == InputEventInjectionResult::PENDING) {
            return false;
        }
        setInjectionResult(*entry, result.error());
        return true;
    }
    sp<WindowInfoHandle>& focusedWindow = *result;
    LOG_ALWAYS_FATAL_IF(focusedWindow == nullptr);

    setInjectionResult(*entry, InputEventInjectionResult::SUCCEEDED);

    std::vector<InputTarget> inputTargets;
    addWindowTargetLocked(focusedWindow, InputTarget::DispatchMode::AS_IS,
                          InputTarget::Flags::FOREGROUND, getDownTime(*entry), inputTargets);

    // Add monitor channels from event's or focused display.
    addFocusInputMonitoringTargetsLocked(inputTargets, displayId);

    if (mTracer) {
        ensureEventTraced(*entry);
        for (const auto& target : inputTargets) {
            mTracer->dispatchToTargetHint(*entry->traceTracker, target);
        }
    }

    if (entry->interceptKeyResult == KeyEntry::InterceptKeyResult::FALLBACK) {
        findAndDispatchFallbackEvent(currentTime, entry, inputTargets);
        // Drop the key.
        return true;
    }

    // Dispatch the key.
    dispatchEventLocked(currentTime, entry, inputTargets);
    return true;
}

void InputDispatcher::findAndDispatchFallbackEvent(nsecs_t currentTime,
                                                   std::shared_ptr<const KeyEntry> entry,
                                                   std::vector<InputTarget>& inputTargets) {
    // Find the fallback associated with the incoming key event and dispatch it.
    KeyEvent event = createKeyEvent(*entry);
    const int32_t originalKeyCode = entry->keyCode;

    // Fetch the fallback event.
    KeyCharacterMap::FallbackAction fallback;
    for (const InputDeviceInfo& deviceInfo : mInputDevices) {
        if (deviceInfo.getId() == entry->deviceId) {
            const KeyCharacterMap* map = deviceInfo.getKeyCharacterMap();

            LOG_ALWAYS_FATAL_IF(map == nullptr, "No KeyCharacterMap for device %d",
                                entry->deviceId);
            map->getFallbackAction(entry->keyCode, entry->metaState, &fallback);
            break;
        }
    }

    if (fallback.keyCode == AKEYCODE_UNKNOWN) {
        // No fallback detected.
        return;
    }

    std::unique_ptr<KeyEntry> fallbackKeyEntry =
            std::make_unique<KeyEntry>(mIdGenerator.nextId(), entry->injectionState,
                                       event.getEventTime(), event.getDeviceId(), event.getSource(),
                                       event.getDisplayId(), entry->policyFlags, entry->action,
                                       event.getFlags() | AKEY_EVENT_FLAG_FALLBACK,
                                       fallback.keyCode, event.getScanCode(), /*metaState=*/0,
                                       event.getRepeatCount(), event.getDownTime());

    if (mTracer) {
        fallbackKeyEntry->traceTracker =
                mTracer->traceDerivedEvent(*fallbackKeyEntry, *entry->traceTracker);
    }

    for (const InputTarget& inputTarget : inputTargets) {
        std::shared_ptr<Connection> connection = inputTarget.connection;
        if (!connection->responsive || (connection->status != Connection::Status::NORMAL)) {
            return;
        }

        connection->inputState.setFallbackKey(originalKeyCode, fallback.keyCode);
        if (entry->action == AKEY_EVENT_ACTION_UP) {
            connection->inputState.removeFallbackKey(originalKeyCode);
        }

        if (mTracer) {
            mTracer->dispatchToTargetHint(*fallbackKeyEntry->traceTracker, inputTarget);
        }
        enqueueDispatchEntryAndStartDispatchCycleLocked(currentTime, connection,
                                                        std::move(fallbackKeyEntry), inputTarget);
    }
}

void InputDispatcher::logOutboundKeyDetails(const char* prefix, const KeyEntry& entry) {
    LOG_IF(INFO, DEBUG_OUTBOUND_EVENT_DETAILS)
            << prefix << "eventTime=" << entry.eventTime << "ns, deviceId=" << entry.deviceId
            << ", source=0x" << std::hex << entry.source
            << ", displayId=" << entry.displayId.toString()
            << ", policyFlags=" << entry.policyFlags.string() << ", action=0x" << entry.action
            << ", flags=0x" << entry.flags << ", keyCode=0x" << entry.keyCode << ", scanCode=0x"
            << entry.scanCode << ", metaState=0x" << entry.metaState << ", repeatCount=" << std::dec
            << entry.repeatCount << ", downTime=" << entry.downTime << "ns";
}

void InputDispatcher::dispatchSensorLocked(nsecs_t currentTime,
                                           const std::shared_ptr<const SensorEntry>& entry,
                                           DropReason* dropReason, nsecs_t& nextWakeupTime) {
    LOG_IF(INFO, DEBUG_OUTBOUND_EVENT_DETAILS)
            << "notifySensorEvent eventTime=" << entry->eventTime
            << "ns, hwTimestamp=" << entry->hwTimestamp << ", deviceId=" << entry->deviceId
            << ", source=0x" << std::hex << entry->source << std::dec
            << ", sensorType=" << ftl::enum_string(entry->sensorType);
    auto command = [this, entry]() REQUIRES(mLock) {
        scoped_unlock unlock(mLock);

        if (entry->accuracyChanged) {
            mPolicy.notifySensorAccuracy(entry->deviceId, entry->sensorType, entry->accuracy);
        }
        mPolicy.notifySensorEvent(entry->deviceId, entry->sensorType, entry->accuracy,
                                  entry->hwTimestamp, entry->values);
    };
    postCommandLocked(std::move(command));
}

bool InputDispatcher::flushSensor(int deviceId, InputDeviceSensorType sensorType) {
    LOG_IF(INFO, DEBUG_OUTBOUND_EVENT_DETAILS)
            << "flushSensor deviceId=" << deviceId
            << ", sensorType=" << ftl::enum_string(sensorType).c_str();
    { // acquire lock
        std::scoped_lock _l(mLock);
        std::erase_if(mInboundQueue,
                      [this, deviceId, sensorType](const std::shared_ptr<const EventEntry>& entry)
                              REQUIRES(mLock) {
                                  if (entry->type != EventEntry::Type::SENSOR) {
                                      return false;
                                  }
                                  const auto& sensorEntry = static_cast<const SensorEntry&>(*entry);
                                  if (sensorEntry.deviceId != deviceId ||
                                      sensorEntry.sensorType != sensorType) {
                                      return false;
                                  }
                                  releaseInboundEventLocked(entry);
                                  return true;
                              });
    }
    return true;
}

bool InputDispatcher::dispatchMotionLocked(nsecs_t currentTime,
                                           std::shared_ptr<const MotionEntry> entry,
                                           DropReason* dropReason, nsecs_t& nextWakeupTime) {
    ATRACE_CALL();
    // Preprocessing.
    if (!entry->dispatchInProgress) {
        entry->dispatchInProgress = true;

        logOutboundMotionDetails("dispatchMotion - ", *entry);
    }

    // Clean up if dropping the event.
    if (*dropReason != DropReason::NOT_DROPPED) {
        setInjectionResult(*entry,
                           *dropReason == DropReason::POLICY ? InputEventInjectionResult::SUCCEEDED
                                                             : InputEventInjectionResult::FAILED);
        return true;
    }

    const bool isPointerEvent = isFromSource(entry->source, AINPUT_SOURCE_CLASS_POINTER);

    // Identify targets.
    std::vector<InputTarget> inputTargets;

    InputEventInjectionResult injectionResult;
    if (isPointerEvent) {
        // Pointer event.  (eg. touchscreen)
        const int32_t maskedAction = MotionEvent::getActionMasked(entry->action);
        const ui::LogicalDisplayId displayId = entry->displayId;

        // Track the latest hover event on each display.
        switch (maskedAction) {
            case AMOTION_EVENT_ACTION_HOVER_ENTER:
            case AMOTION_EVENT_ACTION_HOVER_MOVE: {
                auto displayIt = mLastHoverEvents.find(displayId);
                if (displayIt != mLastHoverEvents.end() &&
                    displayIt->second->deviceId != entry->deviceId) {
                    LOG(WARNING) << "Hovering device changed unexpectedly on display "
                                 << displayId.val() << ". Expected " << displayIt->second->deviceId
                                 << ", got " << entry->deviceId;
                }
                mLastHoverEvents[displayId] = entry;
                break;
            }
            case AMOTION_EVENT_ACTION_HOVER_EXIT: {
                auto displayIt = mLastHoverEvents.find(displayId);
                if (displayIt != mLastHoverEvents.end() &&
                    displayIt->second->deviceId == entry->deviceId) {
                    mLastHoverEvents.erase(displayIt);
                }
                break;
            }
        }

        if (mDragState &&
            (entry->action & AMOTION_EVENT_ACTION_MASK) == AMOTION_EVENT_ACTION_POINTER_DOWN) {
            // If drag and drop ongoing and pointer down occur: pilfer drag window pointers
            pilferPointersLocked(mDragState->dragWindow->getToken());
        }

        std::expected<std::vector<InputTarget>, InputEventInjectionResult> result =
                mTouchStates
                        .findTouchedWindowTargets(currentTime, *entry,
                                                  mDragState ? mDragState->dragWindow : nullptr,
                                                  std::bind_front(&InputDispatcher::
                                                                          addDragEventLocked,
                                                                  this),
                                                  std::bind_front(&InputDispatcher::
                                                                          logDispatchStateLocked,
                                                                  this, /*delay=*/0ms));

        if (result.has_value()) {
            inputTargets = std::move(*result);
            injectionResult = InputEventInjectionResult::SUCCEEDED;
        } else {
            injectionResult = result.error();
        }
    } else {
        // Non touch event.  (eg. trackball)
        std::expected<sp<WindowInfoHandle>, InputEventInjectionResult> result =
                findFocusedWindowTargetLocked(currentTime, *entry, nextWakeupTime);
        if (result.has_value()) {
            sp<WindowInfoHandle>& focusedWindow = *result;
            LOG_ALWAYS_FATAL_IF(focusedWindow == nullptr);
            addWindowTargetLocked(focusedWindow, InputTarget::DispatchMode::AS_IS,
                                  InputTarget::Flags::FOREGROUND, getDownTime(*entry),
                                  inputTargets);
            injectionResult = InputEventInjectionResult::SUCCEEDED;
        } else {
            injectionResult = result.error();
        }
    }
    if (injectionResult == InputEventInjectionResult::PENDING) {
        return false;
    }

    setInjectionResult(*entry, injectionResult);
    if (injectionResult == InputEventInjectionResult::TARGET_MISMATCH) {
        return true;
    }
    if (injectionResult != InputEventInjectionResult::SUCCEEDED) {
        CancellationOptions::Mode mode(
                isPointerEvent ? CancellationOptions::Mode::CANCEL_POINTER_EVENTS
                               : CancellationOptions::Mode::CANCEL_NON_POINTER_EVENTS);
        CancellationOptions options(mode, "input event injection failed", entry->traceTracker);
        options.displayId = entry->displayId;
        synthesizeCancellationEventsForMonitorsLocked(options);
        return true;
    }

    if (!isPointerEvent) {
        // Add monitor channels from event's or focused display.
        addFocusInputMonitoringTargetsLocked(inputTargets, getTargetDisplayId(*entry));
    }

    if (mTracer) {
        ensureEventTraced(*entry);
        for (const auto& target : inputTargets) {
            mTracer->dispatchToTargetHint(*entry->traceTracker, target);
        }
    }

    // Dispatch the motion.
    dispatchEventLocked(currentTime, entry, inputTargets);
    return true;
}

void InputDispatcher::enqueueDragEventLocked(const sp<WindowInfoHandle>& windowHandle,
                                             bool isExiting, const int32_t rawX, const int32_t rawY,
                                             const uint32_t inputSource, const int32_t metaState) {
    const vec2 xy = windowHandle->getInfo()->transform.transform(vec2(rawX, rawY));
    std::unique_ptr<DragEntry> dragEntry =
            std::make_unique<DragEntry>(mIdGenerator.nextId(), now(), windowHandle->getToken(),
                                        isExiting, xy.x, xy.y, inputSource, metaState);

    enqueueInboundEventLocked(std::move(dragEntry));
}

void InputDispatcher::dispatchDragLocked(nsecs_t currentTime,
                                         std::shared_ptr<const DragEntry> entry) {
    std::shared_ptr<Connection> connection =
            mConnectionManager.getConnection(entry->connectionToken);
    if (connection == nullptr) {
        return; // Connection has gone away
    }
    entry->dispatchInProgress = true;
    dispatchEventLocked(currentTime, entry, {{connection}});
}

void InputDispatcher::logOutboundMotionDetails(const char* prefix, const MotionEntry& entry) {
    if (DEBUG_OUTBOUND_EVENT_DETAILS) {
        ALOGD("%seventTime=%" PRId64 "ns, deviceId=%d, source=%s, displayId=%s, policyFlags=%s, "
              "action=%s, actionButton=0x%x, flags=%s, "
              "metaState=0x%x, buttonState=0x%x, downTime=%" PRId64 "ns",
              prefix, entry.eventTime, entry.deviceId,
              inputEventSourceToString(entry.source).c_str(), entry.displayId.toString().c_str(),
              entry.policyFlags.string().c_str(), MotionEvent::actionToString(entry.action).c_str(),
              entry.actionButton, entry.flags.string().c_str(), entry.metaState, entry.buttonState,
              entry.downTime);

        for (uint32_t i = 0; i < entry.getPointerCount(); i++) {
            ALOGD("  Pointer %d: id=%d, toolType=%s, "
                  "x=%f, y=%f, pressure=%f, size=%f, "
                  "touchMajor=%f, touchMinor=%f, toolMajor=%f, toolMinor=%f, orientation=%f",
                  i, entry.pointerProperties[i].id,
                  ftl::enum_string(entry.pointerProperties[i].toolType).c_str(),
                  entry.pointerCoords[i].getAxisValue(AMOTION_EVENT_AXIS_X),
                  entry.pointerCoords[i].getAxisValue(AMOTION_EVENT_AXIS_Y),
                  entry.pointerCoords[i].getAxisValue(AMOTION_EVENT_AXIS_PRESSURE),
                  entry.pointerCoords[i].getAxisValue(AMOTION_EVENT_AXIS_SIZE),
                  entry.pointerCoords[i].getAxisValue(AMOTION_EVENT_AXIS_TOUCH_MAJOR),
                  entry.pointerCoords[i].getAxisValue(AMOTION_EVENT_AXIS_TOUCH_MINOR),
                  entry.pointerCoords[i].getAxisValue(AMOTION_EVENT_AXIS_TOOL_MAJOR),
                  entry.pointerCoords[i].getAxisValue(AMOTION_EVENT_AXIS_TOOL_MINOR),
                  entry.pointerCoords[i].getAxisValue(AMOTION_EVENT_AXIS_ORIENTATION));
        }
    }
}

void InputDispatcher::dispatchEventLocked(nsecs_t currentTime,
                                          std::shared_ptr<const EventEntry> eventEntry,
                                          const std::vector<InputTarget>& inputTargets) {
    ATRACE_CALL();
    LOG_IF(INFO, DEBUG_DISPATCH_CYCLE) << "dispatchEventToCurrentInputTargets";

    processInteractionsLocked(*eventEntry, inputTargets);

    ALOG_ASSERT(eventEntry->dispatchInProgress); // should already have been set to true

    pokeUserActivityLocked(*eventEntry);

    for (const InputTarget& inputTarget : inputTargets) {
        std::shared_ptr<Connection> connection = inputTarget.connection;
        prepareDispatchCycleLocked(currentTime, connection, eventEntry, inputTarget);
    }
}

void InputDispatcher::cancelEventsForAnrLocked(const std::shared_ptr<Connection>& connection) {
    // We will not be breaking any connections here, even if the policy wants us to abort dispatch.
    // If the policy decides to close the app, we will get a channel removal event via
    // unregisterInputChannel, and will clean up the connection that way. We are already not
    // sending new pointers to the connection when it blocked, but focused events will continue to
    // pile up.
    ALOGW("Canceling events for %s because it is unresponsive",
          connection->getInputChannelName().c_str());
    if (connection->status != Connection::Status::NORMAL) {
        return;
    }
    ScopedSyntheticEventTracer traceContext(mTracer);
    CancellationOptions options(CancellationOptions::Mode::CANCEL_ALL_EVENTS,
                               "application not responding", traceContext.getTracker());

    sp<WindowInfoHandle> windowHandle;
    if (!connection->isFocusMonitor) {
        windowHandle = mWindowInfos.findWindowHandle(connection->getToken());
        if (windowHandle == nullptr) {
            // The window that is receiving this ANR was removed, so there is no need to generate
            // cancellations, because the cancellations would have already been generated when
            // the window was removed.
            return;
        }
    }
    synthesizeCancellationEventsForConnectionLocked(connection, options, windowHandle);
}

void InputDispatcher::resetNoFocusedWindowTimeoutLocked() {
    LOG_IF(INFO, DEBUG_FOCUS) << "Resetting ANR timeouts.";
    mNoFocusedWindowAnrState.reset();
}

/**
 * Get the display id that the given event should go to. If this event specifies a valid display id,
 * then it should be dispatched to that display. Otherwise, the event goes to the focused display.
 * Focused display is the display that the user most recently interacted with.
 */
ui::LogicalDisplayId InputDispatcher::getTargetDisplayId(const EventEntry& entry) {
    ui::LogicalDisplayId displayId{ui::LogicalDisplayId::INVALID};
    switch (entry.type) {
        case EventEntry::Type::KEY: {
            const KeyEntry& keyEntry = static_cast<const KeyEntry&>(entry);
            displayId = keyEntry.displayId;
            break;
        }
        case EventEntry::Type::MOTION: {
            const MotionEntry& motionEntry = static_cast<const MotionEntry&>(entry);
            displayId = motionEntry.displayId;
            break;
        }
        case EventEntry::Type::TOUCH_MODE_CHANGED:
        case EventEntry::Type::POINTER_CAPTURE_CHANGED:
        case EventEntry::Type::FOCUS:
        case EventEntry::Type::DEVICE_RESET:
        case EventEntry::Type::SENSOR:
        case EventEntry::Type::DRAG: {
            ALOGE("%s events do not have a target display", ftl::enum_string(entry.type).c_str());
            return ui::LogicalDisplayId::INVALID;
        }
    }
    return displayId == ui::LogicalDisplayId::INVALID ? mFocusedDisplayId : displayId;
}

bool InputDispatcher::shouldWaitToSendKeyLocked(nsecs_t currentTime,
                                                const char* focusedWindowName) {
    if (mAnrTracker.empty()) {
        // already processed all events that we waited for
        mKeyIsWaitingForEventsTimeout = std::nullopt;
        return false;
    }

    if (!mKeyIsWaitingForEventsTimeout.has_value()) {
        // Start the timer
        // Wait to send key because there are unprocessed events that may cause focus to change
        mKeyIsWaitingForEventsTimeout = currentTime +
                std::chrono::duration_cast<std::chrono::nanoseconds>(
                        mPolicy.getKeyWaitingForEventsTimeout())
                        .count();
        return true;
    }

    // We still have pending events, and already started the timer
    if (currentTime < *mKeyIsWaitingForEventsTimeout) {
        return true; // Still waiting
    }

    // Waited too long, and some connection still hasn't processed all motions
    // Just send the key to the focused window
    ALOGW("Dispatching key to %s even though there are other unprocessed events",
          focusedWindowName);
    mKeyIsWaitingForEventsTimeout = std::nullopt;
    return false;
}

std::expected<sp<WindowInfoHandle>, InputEventInjectionResult>
InputDispatcher::findFocusedWindowTargetLocked(nsecs_t currentTime, const EventEntry& entry,
                                               nsecs_t& nextWakeupTime) {
    ui::LogicalDisplayId displayId = getTargetDisplayId(entry);
    sp<WindowInfoHandle> focusedWindowHandle = getFocusedWindowHandleLocked(displayId);
    std::shared_ptr<InputApplicationHandle> focusedApplicationHandle =
            getValueByKey(mFocusedApplicationHandlesByDisplay, displayId);

    // If there is no currently focused window and no focused application
    // then drop the event.
    if (focusedWindowHandle == nullptr && focusedApplicationHandle == nullptr) {
        ALOGI("Dropping %s event because there is no focused window or focused application in "
              "display %s.",
              ftl::enum_string(entry.type).c_str(), displayId.toString().c_str());
        return std::unexpected(InputEventInjectionResult::FAILED);
    }

    // Drop key events if requested by input feature
    if (focusedWindowHandle != nullptr &&
        shouldDropInput(entry, focusedWindowHandle, mWindowInfos)) {
        return std::unexpected(InputEventInjectionResult::FAILED);
    }

    // Compatibility behavior: raise ANR if there is a focused application, but no focused window.
    // Only start counting when we have a focused event to dispatch. The ANR is canceled if we
    // start interacting with another application via touch (app switch). This code can be removed
    // if the "no focused window ANR" is moved to the policy. Input doesn't know whether
    // an app is expected to have a focused window.
    if (focusedWindowHandle == nullptr && focusedApplicationHandle != nullptr) {
        if (!mNoFocusedWindowAnrState.has_value()) {
            // We just discovered that there's no focused window. Start the ANR timer
            std::chrono::nanoseconds timeout = focusedApplicationHandle->getDispatchingTimeout(
                    DEFAULT_INPUT_DISPATCHING_TIMEOUT);
            const nsecs_t noFocusedWindowEndTime = currentTime + timeout.count();
            mNoFocusedWindowAnrState =
                    NoFocusedWindowAnrState(entry.eventTime, noFocusedWindowEndTime,
                                            focusedApplicationHandle, entry.id,
                                            std::chrono::duration_cast<std::chrono::milliseconds>(
                                                    timeout));
            mAwaitedApplicationDisplayId = displayId;
            ALOGW("Waiting because no window has focus but %s may eventually add a "
                  "window when it finishes starting up. Will wait for %" PRId64 "ms",
                  focusedApplicationHandle->getName().c_str(), millis(timeout));
            nextWakeupTime = std::min(nextWakeupTime, mNoFocusedWindowAnrState->timeoutEndTime);
            return std::unexpected(InputEventInjectionResult::PENDING);
        } else if (currentTime > mNoFocusedWindowAnrState->timeoutEndTime) {
            // Already raised ANR. Drop the event
            ALOGE("Dropping %s event because there is no focused window",
                  ftl::enum_string(entry.type).c_str());
            return std::unexpected(InputEventInjectionResult::FAILED);
        } else {
            // Still waiting for the focused window
            return std::unexpected(InputEventInjectionResult::PENDING);
        }
    }

    // we have a valid, non-null focused window
    resetNoFocusedWindowTimeoutLocked();

    // Verify targeted injection.
    if (const auto err = verifyTargetedInjection(focusedWindowHandle, entry); err) {
        ALOGW("Dropping injected event: %s", (*err).c_str());
        return std::unexpected(InputEventInjectionResult::TARGET_MISMATCH);
    }

    if (focusedWindowHandle->getInfo()->inputConfig.test(
                WindowInfo::InputConfig::PAUSE_DISPATCHING)) {
        ALOGI("Waiting because %s is paused", focusedWindowHandle->getName().c_str());
        return std::unexpected(InputEventInjectionResult::PENDING);
    }

    // If the event is a key event, then we must wait for all previous events to
    // complete before delivering it because previous events may have the
    // side-effect of transferring focus to a different window and we want to
    // ensure that the following keys are sent to the new window.
    //
    // Suppose the user touches a button in a window then immediately presses "A".
    // If the button causes a pop-up window to appear then we want to ensure that
    // the "A" key is delivered to the new pop-up window.  This is because users
    // often anticipate pending UI changes when typing on a keyboard.
    // To obtain this behavior, we must serialize key events with respect to all
    // prior input events.
    if (entry.type == EventEntry::Type::KEY) {
        if (shouldWaitToSendKeyLocked(currentTime, focusedWindowHandle->getName().c_str())) {
            nextWakeupTime = std::min(nextWakeupTime, *mKeyIsWaitingForEventsTimeout);
            return std::unexpected(InputEventInjectionResult::PENDING);
        }
    }
    // Success!
    return focusedWindowHandle;
}

std::expected<std::vector<InputTarget>, InputEventInjectionResult>
InputDispatcher::DispatcherTouchState::findTouchedWindowTargets(
        nsecs_t currentTime, const MotionEntry& entry,
        const sp<android::gui::WindowInfoHandle> dragWindow,
        std::function<void(const MotionEntry&)> addDragEvent, std::function<void()> dump) {
    ATRACE_CALL();

    std::vector<InputTarget> targets;
    // For security reasons, we defer updating the touch state until we are sure that
    // event injection will be allowed.
    const ui::LogicalDisplayId displayId = entry.displayId;
    const int32_t action = entry.action;
    const int32_t maskedAction = MotionEvent::getActionMasked(action);

    // Copy current touch state into tempTouchState.
    // This state will be used to update saved touch state at the end of this function.
    // If no state for the specified display exists, then our initial state will be empty.
    const TouchState* oldState = getTouchStateForMotionEntry(entry);
    TouchState tempTouchState;
    if (oldState != nullptr) {
        tempTouchState = *oldState;
    }

    const bool isSplit = shouldSplitTouch(entry.source);

    const bool isHoverAction = (maskedAction == AMOTION_EVENT_ACTION_HOVER_MOVE ||
                                maskedAction == AMOTION_EVENT_ACTION_HOVER_ENTER ||
                                maskedAction == AMOTION_EVENT_ACTION_HOVER_EXIT);
    // A DOWN could be generated from POINTER_DOWN if the initial pointers did not land into any
    // touchable windows.
    const bool wasDown = oldState != nullptr && oldState->isDown(entry.deviceId);
    const bool isDown = (maskedAction == AMOTION_EVENT_ACTION_DOWN) ||
            (maskedAction == AMOTION_EVENT_ACTION_POINTER_DOWN && !wasDown);
    const bool newGesture = isDown || maskedAction == AMOTION_EVENT_ACTION_SCROLL ||
            maskedAction == AMOTION_EVENT_ACTION_HOVER_ENTER ||
            maskedAction == AMOTION_EVENT_ACTION_HOVER_MOVE;

    if (isDown && tempTouchState.hasHoveringPointers(entry.deviceId)) {
        // Compatibility behaviour: ACTION_DOWN causes HOVER_EXIT to get generated.
        tempTouchState.clearHoveringPointers(entry.deviceId);
    }

    if (isHoverAction) {
        if (wasDown) {
            // Started hovering, but the device is already down: reject the hover event
            LOG(ERROR) << "Got hover event " << entry.getDescription()
                       << " but the device is already down " << oldState->dump();
            return std::unexpected(InputEventInjectionResult::FAILED);
        }
        // For hover actions, we will treat 'tempTouchState' as a new state, so let's erase
        // all of the existing hovering pointers and recompute.
        tempTouchState.clearHoveringPointers(entry.deviceId);
    }

    if (newGesture || (isSplit && maskedAction == AMOTION_EVENT_ACTION_POINTER_DOWN)) {
        /* Case 1: New splittable pointer going down, or need target for hover or scroll. */
        const auto [x, y] = resolveTouchedPosition(entry);
        const int32_t pointerIndex = MotionEvent::getActionIndex(action);
        const PointerProperties& pointer = entry.pointerProperties[pointerIndex];
        // Outside targets should be added upon first dispatched DOWN event. That means, this should
        // be a pointer that would generate ACTION_DOWN, *and* touch should not already be down.
        const bool isStylus = isPointerFromStylus(entry, pointerIndex);
        sp<WindowInfoHandle> newTouchedWindowHandle =
                mWindowInfos.findTouchedWindowAt(displayId, x, y, isStylus);

        if (isDown) {
            targets += findOutsideTargets(displayId, newTouchedWindowHandle, pointer.id, dump);
        }
        LOG_IF(INFO, newTouchedWindowHandle == nullptr)
                << "No new touched window at (" << std::format("{:.1f}, {:.1f}", x, y)
                << ") in display " << displayId;

        // Verify targeted injection.
        if (const auto err = verifyTargetedInjection(newTouchedWindowHandle, entry); err) {
            ALOGW("Dropping injected touch event: %s", (*err).c_str());
            return std::unexpected(InputEventInjectionResult::TARGET_MISMATCH);
        }

        if (newTouchedWindowHandle != nullptr &&
            maskedAction == AMOTION_EVENT_ACTION_POINTER_DOWN) {
            // Check if this should be redirected to another window, in case this window previously
            // called 'transferTouch' for this gesture.
            const auto it =
                    std::find_if(tempTouchState.windows.begin(), tempTouchState.windows.end(),
                                 [&](const TouchedWindow& touchedWindow) {
                                     return touchedWindow.forwardingWindowToken ==
                                             newTouchedWindowHandle->getToken() &&
                                             touchedWindow.hasTouchingPointers(entry.deviceId);
                                 });
            if (it != tempTouchState.windows.end()) {
                LOG(INFO) << "Forwarding pointer from " << newTouchedWindowHandle->getName()
                          << " to " << it->windowHandle->getName();
                newTouchedWindowHandle = it->windowHandle;
            }
        }

        std::vector<sp<WindowInfoHandle>> newTouchedWindows =
                findTouchedSpyWindowsAt(displayId, x, y, isStylus, entry.deviceId, mWindowInfos);
        if (newTouchedWindowHandle != nullptr) {
            // Process the foreground window first so that it is the first to receive the event.
            newTouchedWindows.insert(newTouchedWindows.begin(), newTouchedWindowHandle);
        }

        if (newTouchedWindows.empty() && !isHoverAction) {
            LOG(INFO) << "Dropping event because there is no touchable window at (" << x << ", "
                      << y << ") on display " << displayId << ": " << entry;
            return std::unexpected(InputEventInjectionResult::FAILED);
        }

        for (const sp<WindowInfoHandle>& windowHandle : newTouchedWindows) {
            if (!canWindowReceiveMotion(windowHandle, entry)) {
                continue;
            }

            // Set target flags.
            ftl::Flags<InputTarget::Flags> targetFlags =
                    getTargetFlags(windowHandle, {x, y}, isSplit);

            if (isHoverAction) {
                // The "windowHandle" is the target of this hovering pointer.
                tempTouchState.addHoveringPointerToWindow(windowHandle, targetFlags, entry.deviceId,
                                                          pointer, x, y);
            }

            // Update the temporary touch state.

            if (!isHoverAction) {
                const bool isDownOrPointerDown = maskedAction == AMOTION_EVENT_ACTION_DOWN ||
                        maskedAction == AMOTION_EVENT_ACTION_POINTER_DOWN;
                Result<void> addResult =
                        tempTouchState.addOrUpdateWindow(windowHandle,
                                                         InputTarget::DispatchMode::AS_IS,
                                                         targetFlags, entry.deviceId, {pointer},
                                                         isDownOrPointerDown
                                                                 ? std::make_optional(
                                                                           entry.eventTime)
                                                                 : std::nullopt,
                                                         /*forwardingWindowToken=*/nullptr);
                if (!addResult.has_value()) {
                    LOG(ERROR) << "Error while processing " << entry << " for "
                               << windowHandle->getName();
                    dump();
                }
                // If this is the pointer going down and the touched window has a wallpaper
                // then also add the touched wallpaper windows so they are locked in for the
                // duration of the touch gesture. We do not collect wallpapers during HOVER_MOVE or
                // SCROLL because the wallpaper engine only supports touch events.  We would need to
                // add a mechanism similar to View.onGenericMotionEvent to enable wallpapers to
                // handle these events.
                if (isDownOrPointerDown && targetFlags.test(InputTarget::Flags::FOREGROUND) &&
                    windowHandle->getInfo()->inputConfig.test(
                            gui::WindowInfo::InputConfig::DUPLICATE_TOUCH_TO_WALLPAPER)) {
                    sp<WindowInfoHandle> wallpaper =
                            mWindowInfos.findWallpaperWindowBelow(windowHandle);
                    if (wallpaper != nullptr) {
                        ftl::Flags<InputTarget::Flags> wallpaperFlags =
                                InputTarget::Flags::WINDOW_IS_OBSCURED |
                                InputTarget::Flags::WINDOW_IS_PARTIALLY_OBSCURED;
                        if (isSplit) {
                            wallpaperFlags |= InputTarget::Flags::SPLIT;
                        }
                        tempTouchState.addOrUpdateWindow(wallpaper,
                                                         InputTarget::DispatchMode::AS_IS,
                                                         wallpaperFlags, entry.deviceId, {pointer},
                                                         entry.eventTime,
                                                         /*forwardingWindowToken=*/nullptr);
                    }
                }
            }
        }

        // If a window is already pilfering some pointers, give it this new pointer as well and
        // make it pilfering. This will prevent other non-spy windows from getting this pointer,
        // which is a specific behaviour that we want.
        for (TouchedWindow& touchedWindow : tempTouchState.windows) {
            if (touchedWindow.hasTouchingPointer(entry.deviceId, pointer.id) &&
                touchedWindow.hasPilferingPointers(entry.deviceId)) {
                // This window is already pilfering some pointers, and this new pointer is also
                // going to it. Therefore, take over this pointer and don't give it to anyone
                // else.
                touchedWindow.addPilferingPointer(entry.deviceId, pointer.id);
            }
        }

        // Restrict all pilfered pointers to the pilfering windows.
        tempTouchState.cancelPointersForNonPilferingWindows();
    } else {
        /* Case 2: Pointer move, up, cancel or non-splittable pointer down. */

        // If the pointer is not currently down, then ignore the event.
        if (!tempTouchState.isDown(entry.deviceId) &&
            maskedAction != AMOTION_EVENT_ACTION_HOVER_EXIT) {
            LOG_IF(INFO, DEBUG_DROPPED_EVENTS_VERBOSE)
                    << "Dropping event because the pointer for device " << entry.deviceId
                    << " is not down or we previously dropped the pointer down event in display "
                    << displayId << ": " << entry.getDescription();
            return std::unexpected(InputEventInjectionResult::FAILED);
        }

        // If the pointer is not currently hovering, then ignore the event.
        if (maskedAction == AMOTION_EVENT_ACTION_HOVER_EXIT) {
            const int32_t pointerId = entry.pointerProperties[0].id;
            if (oldState == nullptr ||
                !oldState->hasAnyWindowWithHoveringPointer(entry.deviceId, pointerId)) {
                LOG(INFO) << "Dropping event because the hovering pointer is not in any windows in "
                             "display "
                          << displayId << ": " << entry.getDescription();
                return std::unexpected(InputEventInjectionResult::FAILED);
            }
            tempTouchState.removeHoveringPointer(entry.deviceId, pointerId);
        }

        addDragEvent(entry);

        // Check whether touches should slip outside of the current foreground window.
        if (maskedAction == AMOTION_EVENT_ACTION_MOVE && entry.getPointerCount() == 1 &&
            tempTouchState.isSlippery(entry.deviceId)) {
            const auto [x, y] = resolveTouchedPosition(entry);
            const bool isStylus = isPointerFromStylus(entry, /*pointerIndex=*/0);
            sp<WindowInfoHandle> oldTouchedWindowHandle =
                    tempTouchState.getFirstForegroundWindowHandle(entry.deviceId);
            LOG_ALWAYS_FATAL_IF(oldTouchedWindowHandle == nullptr);
            sp<WindowInfoHandle> newTouchedWindowHandle =
                    mWindowInfos.findTouchedWindowAt(displayId, x, y, isStylus);

            // Verify targeted injection.
            if (const auto err = verifyTargetedInjection(newTouchedWindowHandle, entry); err) {
                ALOGW("Dropping injected event: %s", (*err).c_str());
                return std::unexpected(InputEventInjectionResult::TARGET_MISMATCH);
            }

            // Do not slide events to the window which can not receive motion event
            if (newTouchedWindowHandle != nullptr &&
                !canWindowReceiveMotion(newTouchedWindowHandle, entry)) {
                newTouchedWindowHandle = nullptr;
            }

            if (newTouchedWindowHandle != nullptr &&
                !haveSameToken(oldTouchedWindowHandle, newTouchedWindowHandle)) {
                ALOGI("Touch is slipping out of window %s into window %s in display %s",
                      oldTouchedWindowHandle->getName().c_str(),
                      newTouchedWindowHandle->getName().c_str(), displayId.toString().c_str());

                // Make a slippery exit from the old window.
                std::bitset<MAX_POINTER_ID + 1> pointerIds;
                const PointerProperties& pointer = entry.pointerProperties[0];
                pointerIds.set(pointer.id);

                const TouchedWindow& touchedWindow =
                        tempTouchState.getTouchedWindow(oldTouchedWindowHandle);
                addPointerWindowTarget(oldTouchedWindowHandle,
                                       InputTarget::DispatchMode::SLIPPERY_EXIT,
                                       ftl::Flags<InputTarget::Flags>(), pointerIds,
                                       touchedWindow.getDownTimeInTarget(entry.deviceId),
                                       /*pointerDisplayId=*/std::nullopt, dump, targets);

                // Make a slippery entrance into the new window.

                ftl::Flags<InputTarget::Flags> targetFlags =
                        getTargetFlags(newTouchedWindowHandle, {x, y}, isSplit);

                tempTouchState.addOrUpdateWindow(newTouchedWindowHandle,
                                                 InputTarget::DispatchMode::SLIPPERY_ENTER,
                                                 targetFlags, entry.deviceId, {pointer},
                                                 entry.eventTime,
                                                 /*forwardingWindowToken=*/nullptr);

                // Check if the wallpaper window should deliver the corresponding event.
                slipWallpaperTouch(targetFlags, oldTouchedWindowHandle, newTouchedWindowHandle,
                                   tempTouchState, entry, targets, dump);
                tempTouchState.removeTouchingPointerFromWindow(entry.deviceId, pointer.id,
                                                               oldTouchedWindowHandle);
            }
        }

        // Update the pointerIds for non-splittable when it received pointer down.
        if (!isSplit && maskedAction == AMOTION_EVENT_ACTION_POINTER_DOWN) {
            // If no split, we suppose all touched windows should receive pointer down.
            const int32_t pointerIndex = MotionEvent::getActionIndex(action);
            std::vector<PointerProperties> touchingPointers{entry.pointerProperties[pointerIndex]};
            for (TouchedWindow& touchedWindow : tempTouchState.windows) {
                // Ignore drag window for it should just track one pointer.
                if (dragWindow == touchedWindow.windowHandle) {
                    continue;
                }
                if (!touchedWindow.hasTouchingPointers(entry.deviceId)) {
                    continue;
                }
                touchedWindow.addTouchingPointers(entry.deviceId, touchingPointers);
            }
        }
    }

    // Update dispatching for hover enter and exit.
    {
        std::vector<TouchedWindow> hoveringWindows =
                getHoveringWindowsLocked(oldState, tempTouchState, entry, dump);
        // Hardcode to single hovering pointer for now.
        std::bitset<MAX_POINTER_ID + 1> pointerIds;
        pointerIds.set(entry.pointerProperties[0].id);
        for (const TouchedWindow& touchedWindow : hoveringWindows) {
            if (touchedWindow.dispatchMode == InputTarget::DispatchMode::AS_IS &&
                IdGenerator::getSource(entry.id) == IdGenerator::Source::INPUT_DISPATCHER) {
                // Synthetic events (INPUT_DISPATCHER) are generated to re-evaluate hover states
                // (HOVER_ENTER/HOVER_EXIT) on window topology changes. If a window was already
                // hovering (AS_IS), dispatching this synthetic HOVER_MOVE would be redundant.
                LOG(INFO) << "Skipping redundant synthetic HOVER_MOVE for window "
                          << touchedWindow.windowHandle->getName()
                          << " because it is already hovering.";
                continue;
            }
            addPointerWindowTarget(touchedWindow.windowHandle, touchedWindow.dispatchMode,
                                   touchedWindow.targetFlags, pointerIds,
                                   touchedWindow.getDownTimeInTarget(entry.deviceId),
                                   /*pointerDisplayId=*/std::nullopt, dump, targets);
        }
    }

    // Ensure that all touched windows are valid for injection.
    if (entry.injectionState != nullptr) {
        std::string errs;
        for (const TouchedWindow& touchedWindow : tempTouchState.windows) {
            if (touchedWindow.windowHandle->getInfo()->isSpy()) {
                continue;
            }
            const auto err = verifyTargetedInjection(touchedWindow.windowHandle, entry);
            if (err) errs += "\n  - " + *err;
        }
        if (!errs.empty()) {
            ALOGW("Dropping targeted injection: At least one touched window is not owned by uid "
                  "%s:%s",
                  entry.injectionState->targetUid->toString().c_str(), errs.c_str());
            return std::unexpected(InputEventInjectionResult::TARGET_MISMATCH);
        }
    }

    // Check whether windows listening for outside touches are owned by the same UID. If the owner
    // has a different UID, then we will not reveal coordinate information to this window.
    if (isDown) {
        sp<WindowInfoHandle> foregroundWindowHandle =
                tempTouchState.getFirstForegroundWindowHandle(entry.deviceId);
        if (foregroundWindowHandle) {
            const auto foregroundWindowUid = foregroundWindowHandle->getInfo()->ownerUid;
            for (InputTarget& target : targets) {
                if (target.dispatchMode == InputTarget::DispatchMode::OUTSIDE) {
                    sp<WindowInfoHandle> targetWindow =
                            mWindowInfos.findWindowHandle(target.connection->getToken());
                    if (targetWindow->getInfo()->ownerUid != foregroundWindowUid) {
                        target.flags |= InputTarget::Flags::ZERO_COORDS;
                    }
                }
            }
        }
    }

    // If this is a touchpad navigation gesture, it needs to only be sent to trusted targets, as we
    // only want the system UI to handle these gestures.
    const bool isTouchpadNavGesture = isFromSource(entry.source, AINPUT_SOURCE_MOUSE) &&
            entry.classification == MotionClassification::MULTI_FINGER_SWIPE;
    if (isTouchpadNavGesture) {
        filterUntrustedTargets(/* byref */ tempTouchState, /* byref */ targets);
    }

    // Output targets from the touch state.
    for (const TouchedWindow& touchedWindow : tempTouchState.windows) {
        std::vector<PointerProperties> touchingPointers =
                touchedWindow.getTouchingPointers(entry.deviceId);
        if (touchingPointers.empty()) {
            continue;
        }
        addPointerWindowTarget(touchedWindow.windowHandle, touchedWindow.dispatchMode,
                               touchedWindow.targetFlags, getPointerIds(touchingPointers),
                               touchedWindow.getDownTimeInTarget(entry.deviceId),
                               /*pointerDisplayId=*/displayId, dump, targets);
    }

    // During targeted injection, only allow owned targets to receive events
    std::erase_if(targets, [&](const InputTarget& target) {
        LOG_ALWAYS_FATAL_IF(target.windowHandle == nullptr);
        const auto err = verifyTargetedInjection(target.windowHandle, entry);
        if (err) {
            LOG(WARNING) << "Dropping injected event from " << target.windowHandle->getName()
                         << ": " << (*err);
            return true;
        }
        return false;
    });

    if (targets.empty()) {
        LOG(INFO) << "Dropping event because no targets were found: " << entry.getDescription();
        return std::unexpected(InputEventInjectionResult::FAILED);
    }

    // If we only have windows getting ACTION_OUTSIDE, then drop the event, because there is no
    // window that is actually receiving the entire gesture.
    if (std::all_of(targets.begin(), targets.end(), [](const InputTarget& target) {
            return target.dispatchMode == InputTarget::DispatchMode::OUTSIDE;
        })) {
        LOG(INFO) << "Dropping event because all windows would just receive ACTION_OUTSIDE: "
                  << entry.getDescription();
        return std::unexpected(InputEventInjectionResult::FAILED);
    }

    // Now that we have generated all of the input targets for this event, reset the dispatch
    // mode for all touched window to AS_IS.
    for (TouchedWindow& touchedWindow : tempTouchState.windows) {
        touchedWindow.dispatchMode = InputTarget::DispatchMode::AS_IS;
    }

    // Update final pieces of touch state if the injector had permission.
    if (maskedAction == AMOTION_EVENT_ACTION_UP) {
        // Pointer went up.
        tempTouchState.removeTouchingPointer(entry.deviceId, entry.pointerProperties[0].id);
    } else if (maskedAction == AMOTION_EVENT_ACTION_CANCEL) {
        // All pointers up or canceled.
        tempTouchState.removeAllPointersForDevice(entry.deviceId);
    } else if (maskedAction == AMOTION_EVENT_ACTION_POINTER_UP) {
        // One pointer went up.
        const int32_t pointerIndex = MotionEvent::getActionIndex(action);
        const uint32_t pointerId = entry.pointerProperties[pointerIndex].id;
        tempTouchState.removeTouchingPointer(entry.deviceId, pointerId);
    }

    // Save changes unless the action was scroll in which case the temporary touch
    // state was only valid for this one action.
    if (maskedAction != AMOTION_EVENT_ACTION_SCROLL) {
        if (displayId >= ui::LogicalDisplayId::DEFAULT) {
            tempTouchState.clearWindowsWithoutPointers();
            saveTouchStateForMotionEntry(entry, std::move(tempTouchState));
        } else {
            eraseTouchStateForMotionEntry(entry);
        }
    }

    return targets;
}

void InputDispatcher::finishDragAndDrop(ui::LogicalDisplayId displayId, float x, float y,
                                        int32_t metaState) {
    // Prevent stylus interceptor windows from affecting drag and drop behavior for now, until we
    // have an explicit reason to support it.
    constexpr bool isStylus = false;

    sp<WindowInfoHandle> dropWindow =
            mWindowInfos.findTouchedWindowAt(displayId, x, y, isStylus, /*ignoreWindow=*/
                                             mDragState->dragWindow);
    vec2 raw = mWindowInfos.getDisplayTransform(displayId).transform(x, y);

    if (dropWindow) {
        vec2 local = dropWindow->getInfo()->transform.transform(x, y);
        sendDropWindowCommandLocked(dropWindow->getToken(), local, raw, metaState);
    } else {
        ALOGW("No window found when drop.");
        sendDropWindowCommandLocked(nullptr, {0, 0}, raw, metaState);
    }
    mDragState.reset();
}

void InputDispatcher::addDragEventLocked(const MotionEntry& entry) {
    if (!mDragState || mDragState->deviceId != entry.deviceId ||
        !mWindowInfos.areDisplaysConnected(mDragState->dragWindow->getInfo()->displayId,
                                           entry.displayId)) {
        return;
    }

    if (!mDragState->isStartDrag) {
        mDragState->isStartDrag = true;
        mDragState->isStylusButtonDownAtStart =
                (entry.buttonState & AMOTION_EVENT_BUTTON_STYLUS_PRIMARY) != 0;
    }

    // Update DragState with input source and meta state from the current MotionEntry.
    // This ensures that the DragEvents sent to the application reflect the most
    // recent modifier key state and input source associated with the drag pointer's
    // movement. While the input source is unlikely to change mid-drag, updating it
    // consistently with the meta state provides a current snapshot.
    mDragState->inputSource = entry.source;
    mDragState->metaState = entry.metaState;

    // Find the pointer index by id.
    int32_t pointerIndex = 0;
    for (; static_cast<uint32_t>(pointerIndex) < entry.getPointerCount(); pointerIndex++) {
        const PointerProperties& pointerProperties = entry.pointerProperties[pointerIndex];
        if (pointerProperties.id == mDragState->pointerId) {
            break;
        }
    }

    if (uint32_t(pointerIndex) == entry.getPointerCount()) {
        LOG_ALWAYS_FATAL("Should find a valid pointer index by id %d", mDragState->pointerId);
    }

    const int32_t maskedAction = entry.action & AMOTION_EVENT_ACTION_MASK;
    const int32_t x = entry.pointerCoords[pointerIndex].getX();
    const int32_t y = entry.pointerCoords[pointerIndex].getY();

    switch (maskedAction) {
        case AMOTION_EVENT_ACTION_MOVE: {
            // Handle the special case : stylus button no longer pressed.
            bool isStylusButtonDown =
                    (entry.buttonState & AMOTION_EVENT_BUTTON_STYLUS_PRIMARY) != 0;
            if (mDragState->isStylusButtonDownAtStart && !isStylusButtonDown) {
                finishDragAndDrop(entry.displayId, x, y, mDragState->metaState);
                return;
            }

            // Prevent stylus interceptor windows from affecting drag and drop behavior for now,
            // until we have an explicit reason to support it.
            constexpr bool isStylus = false;

            sp<WindowInfoHandle> hoverWindowHandle =
                    mWindowInfos.findTouchedWindowAt(entry.displayId, x, y, isStylus,
                                                     /*ignoreWindow=*/mDragState->dragWindow);
            // enqueue drag exit if needed.
            if (hoverWindowHandle != mDragState->dragHoverWindowHandle &&
                !haveSameToken(hoverWindowHandle, mDragState->dragHoverWindowHandle)) {
                if (mDragState->dragHoverWindowHandle != nullptr) {
                    enqueueDragEventLocked(mDragState->dragHoverWindowHandle, /*isExiting=*/true, x,
                                           y, mDragState->inputSource, mDragState->metaState);
                }
                mDragState->dragHoverWindowHandle = hoverWindowHandle;
            }
            // enqueue drag location if needed.
            if (hoverWindowHandle != nullptr) {
                enqueueDragEventLocked(hoverWindowHandle, /*isExiting=*/false, x, y,
                                       mDragState->inputSource, mDragState->metaState);
            }
            break;
        }

        case AMOTION_EVENT_ACTION_POINTER_UP:
            if (MotionEvent::getActionIndex(entry.action) != pointerIndex) {
                break;
            }
            // The drag pointer is up.
            [[fallthrough]];
        case AMOTION_EVENT_ACTION_UP:
            finishDragAndDrop(entry.displayId, x, y, mDragState->metaState);
            break;
        case AMOTION_EVENT_ACTION_CANCEL: {
            ALOGD("Receiving cancel when drag and drop.");
            sendDropWindowCommandLocked(nullptr, /*location=*/{0, 0}, /*rawLocation=*/{0, 0},
                                        mDragState->metaState);
            mDragState.reset();
            break;
        }
    }
}

void InputDispatcher::addWindowTargetLocked(const sp<WindowInfoHandle>& windowHandle,
                                            InputTarget::DispatchMode dispatchMode,
                                            ftl::Flags<InputTarget::Flags> targetFlags,
                                            std::optional<nsecs_t> firstDownTimeInTarget,
                                            std::vector<InputTarget>& inputTargets) const {
    std::vector<InputTarget>::iterator it =
            std::find_if(inputTargets.begin(), inputTargets.end(),
                         [&windowHandle](const InputTarget& inputTarget) {
                             return inputTarget.connection->getToken() == windowHandle->getToken();
                         });

    const WindowInfo* windowInfo = windowHandle->getInfo();

    if (it == inputTargets.end()) {
        std::shared_ptr<Connection> connection =
                mConnectionManager.getConnection(windowHandle->getToken());
        if (connection == nullptr) {
            ALOGW("Not creating InputTarget for %s, no input channel",
                  windowHandle->getName().c_str());
            return;
        }
        inputTargets.push_back(
                createInputTarget(connection, windowHandle, dispatchMode, targetFlags,
                                  mWindowInfos.getRawTransform(*windowHandle->getInfo()),
                                  firstDownTimeInTarget));
        it = inputTargets.end() - 1;
    }

    if (it->flags != targetFlags) {
        LOG(ERROR) << "Flags don't match! targetFlags=" << targetFlags.string() << ", it=" << *it;
    }
    if (it->globalScaleFactor != windowInfo->globalScaleFactor) {
        LOG(ERROR) << "Mismatch! it->globalScaleFactor=" << it->globalScaleFactor
                   << ", windowInfo->globalScaleFactor=" << windowInfo->globalScaleFactor;
    }
}

void InputDispatcher::DispatcherTouchState::addPointerWindowTarget(
        const sp<android::gui::WindowInfoHandle>& windowHandle,
        InputTarget::DispatchMode dispatchMode, ftl::Flags<InputTarget::Flags> targetFlags,
        std::bitset<MAX_POINTER_ID + 1> pointerIds, std::optional<nsecs_t> firstDownTimeInTarget,
        std::optional<ui::LogicalDisplayId> pointerDisplayId, std::function<void()> dump,
        std::vector<InputTarget>& inputTargets) {
    if (pointerIds.none()) {
        for (const auto& target : inputTargets) {
            LOG(INFO) << "Target: " << target;
        }
        LOG(FATAL) << "No pointers specified for " << windowHandle->getName();
        return;
    }
    std::vector<InputTarget>::iterator it =
            std::find_if(inputTargets.begin(), inputTargets.end(),
                         [&windowHandle](const InputTarget& inputTarget) {
                             return inputTarget.connection->getToken() == windowHandle->getToken();
                         });

    // This is a hack, because the actual entry could potentially be an ACTION_DOWN event that
    // causes a HOVER_EXIT to be generated. That means that the same entry of ACTION_DOWN would
    // have DISPATCH_AS_HOVER_EXIT and DISPATCH_AS_IS. And therefore, we have to create separate
    // input targets for hovering pointers and for touching pointers.
    // This also occurs if a window is expected to receive both action_outside and HOVER_EXIT.
    // If we picked an existing input target above, but it's for HOVER_EXIT - let's use a new
    // target instead.
    if (it != inputTargets.end() &&
        (it->dispatchMode == InputTarget::DispatchMode::HOVER_EXIT ||
         it->dispatchMode == InputTarget::DispatchMode::OUTSIDE)) {
        // Force the code below to create a new input target
        it = inputTargets.end();
    }

    const WindowInfo& windowInfo = *windowHandle->getInfo();

    if (it == inputTargets.end()) {
        std::shared_ptr<Connection> connection = mConnectionManager.getConnection(windowInfo.token);
        if (connection == nullptr) {
            ALOGW("Not creating InputTarget for %s, no input channel", windowInfo.name.c_str());
            return;
        }
        inputTargets.push_back(
                createInputTarget(connection, windowHandle, dispatchMode, targetFlags,
                                  mWindowInfos.getRawTransform(*windowHandle->getInfo(),
                                                               pointerDisplayId),
                                  firstDownTimeInTarget));
        it = inputTargets.end() - 1;
    }

    if (it->dispatchMode != dispatchMode) {
        LOG(ERROR) << __func__ << ": DispatchMode doesn't match! ignoring new mode="
                   << ftl::enum_string(dispatchMode) << ", it=" << *it;
    }
    if (it->flags != targetFlags) {
        LOG(ERROR) << __func__ << ": Flags don't match! new targetFlags=" << targetFlags.string()
                   << ", it=" << *it;
    }
    if (it->globalScaleFactor != windowInfo.globalScaleFactor) {
        LOG(ERROR) << __func__ << ": Mismatch! it->globalScaleFactor=" << it->globalScaleFactor
                   << ", windowInfo->globalScaleFactor=" << windowInfo.globalScaleFactor;
    }
    ui::Transform transform = windowInfo.transform;
    if (!windowInfo.inputConfig.test(WindowInfo::InputConfig::DISPLAY_TOPOLOGY_AWARE) &&
        pointerDisplayId.has_value() && windowInfo.displayId != pointerDisplayId.value()) {
        transform = transform *
                (mWindowInfos.getDisplayTransform(windowInfo.displayId).inverse() *
                 mWindowInfos.getCrossDisplayTransform(/*sourceDisplay=*/pointerDisplayId.value(),
                                                       /*destinationDisplay=*/windowInfo.displayId));
    }
    Result<void> result = it->addPointers(pointerIds, transform);
    if (!result.has_value()) {
        dump();
        LOG(FATAL) << result.error().message();
    }
}

void InputDispatcher::addFocusInputMonitoringTargetsLocked(std::vector<InputTarget>& inputTargets,
                                                           ui::LogicalDisplayId displayId) {
    mConnectionManager
            .forEachMonitorConnection(displayId,
                                      [&](const std::shared_ptr<Connection>& connection) {
                                          if (!connection->responsive) {
                                              ALOGW("Ignoring unresponsive monitor: %s",
                                                    connection->getInputChannelName().c_str());
                                              return;
                                          }

                                          InputTarget target{connection};
                                          // target.firstDownTimeInTarget is not set for
                                          // monitors. It is only required in split
                                          // touch. Focus event monitoring works as intended
                                          // even without setting firstDownTimeInTarget. Since
                                          // monitors don't have windows, use the
                                          // display transform as the raw transform.
                                          base::ScopedLockAssertion assumeLocked(mLock);
                                          target.rawTransform =
                                                  mWindowInfos.getDisplayTransform(displayId);
                                          target.setDefaultPointerTransform(target.rawTransform);
                                          inputTargets.push_back(target);
                                      });
}

/**
 * Indicate whether one window handle should be considered as obscuring
 * another window handle. We only check a few preconditions. Actually
 * checking the bounds is left to the caller.
 */
static bool canBeObscuredBy(const sp<WindowInfoHandle>& windowHandle,
                            const sp<WindowInfoHandle>& otherHandle) {
    // Compare by token so cloned layers aren't counted
    if (haveSameToken(windowHandle, otherHandle)) {
        return false;
    }
    auto info = windowHandle->getInfo();
    auto otherInfo = otherHandle->getInfo();
    if (otherInfo->inputConfig.test(WindowInfo::InputConfig::NOT_VISIBLE)) {
        return false;
    } else if (otherInfo->alpha == 0 &&
               otherInfo->inputConfig.test(WindowInfo::InputConfig::NOT_TOUCHABLE)) {
        // Those act as if they were invisible, so we don't need to flag them.
        // We do want to potentially flag touchable windows even if they have 0
        // opacity, since they can consume touches and alter the effects of the
        // user interaction (eg. apps that rely on
        // Flags::WINDOW_IS_PARTIALLY_OBSCURED should still be told about those
        // windows), hence we also check for FLAG_NOT_TOUCHABLE.
        return false;
    } else if (info->ownerUid == otherInfo->ownerUid) {
        // If ownerUid is the same we don't generate occlusion events as there
        // is no security boundary within an uid.
        return false;
    } else if (otherInfo->inputConfig.test(gui::WindowInfo::InputConfig::TRUSTED_OVERLAY)) {
        return false;
    } else if (otherInfo->displayId != info->displayId) {
        return false;
    }
    return true;
}

/**
 * Returns touch occlusion information in the form of TouchOcclusionInfo. To check if the touch is
 * untrusted, one should check:
 *
 * 1. If result.hasBlockingOcclusion is true.
 *    If it's, it means the touch should be blocked due to a window with occlusion mode of
 *    BLOCK_UNTRUSTED.
 *
 * 2. If result.obscuringOpacity > mMaximumObscuringOpacityForTouch.
 *    If it is (and 1 is false), then the touch should be blocked because a stack of windows
 *    (possibly only one) with occlusion mode of USE_OPACITY from one UID resulted in a composed
 *    obscuring opacity above the threshold. Note that if there was no window of occlusion mode
 *    USE_OPACITY, result.obscuringOpacity would've been 0 and since
 *    mMaximumObscuringOpacityForTouch >= 0, the condition above would never be true.
 *
 * If neither of those is true, then it means the touch can be allowed.
 */
InputDispatcher::DispatcherWindowInfo::TouchOcclusionInfo
InputDispatcher::DispatcherWindowInfo::computeTouchOcclusionInfo(
        const sp<WindowInfoHandle>& windowHandle, float x, float y) const {
    const WindowInfo* windowInfo = windowHandle->getInfo();
    ui::LogicalDisplayId displayId = windowInfo->displayId;
    const std::vector<sp<WindowInfoHandle>>& windowHandles = getWindowHandlesForDisplay(displayId);
    TouchOcclusionInfo info;
    info.hasBlockingOcclusion = false;
    info.obscuringOpacity = 0;
    info.obscuringUid = gui::Uid::INVALID;
    std::map<gui::Uid, float> opacityByUid;
    for (const sp<WindowInfoHandle>& otherHandle : windowHandles) {
        if (windowHandle == otherHandle) {
            break; // All future windows are below us. Exit early.
        }
        const WindowInfo* otherInfo = otherHandle->getInfo();
        if (canBeObscuredBy(windowHandle, otherHandle) &&
            windowOccludesTouchAt(*otherInfo, displayId, x, y, getDisplayTransform(displayId)) &&
            !haveSameApplicationToken(windowInfo, otherInfo)) {
            if (DEBUG_TOUCH_OCCLUSION) {
                info.debugInfo.push_back(
                        dumpWindowForTouchOcclusion(*otherInfo, /*isTouchedWindow=*/false));
            }
            // canBeObscuredBy() has returned true above, which means this window is untrusted, so
            // we perform the checks below to see if the touch can be propagated or not based on the
            // window's touch occlusion mode
            if (otherInfo->touchOcclusionMode == TouchOcclusionMode::BLOCK_UNTRUSTED) {
                info.hasBlockingOcclusion = true;
                info.obscuringUid = otherInfo->ownerUid;
                info.obscuringPackage = otherInfo->packageName;
                break;
            }
            if (otherInfo->touchOcclusionMode == TouchOcclusionMode::USE_OPACITY) {
                const auto uid = otherInfo->ownerUid;
                float opacity =
                        (opacityByUid.find(uid) == opacityByUid.end()) ? 0 : opacityByUid[uid];
                // Given windows A and B:
                // opacity(A, B) = 1 - [1 - opacity(A)] * [1 - opacity(B)]
                opacity = 1 - (1 - opacity) * (1 - otherInfo->alpha);
                opacityByUid[uid] = opacity;
                if (opacity > info.obscuringOpacity) {
                    info.obscuringOpacity = opacity;
                    info.obscuringUid = uid;
                    info.obscuringPackage = otherInfo->packageName;
                }
            }
        }
    }
    if (DEBUG_TOUCH_OCCLUSION) {
        info.debugInfo.push_back(
                dumpWindowForTouchOcclusion(*windowInfo, /*isTouchedWindow=*/true));
    }
    return info;
}

bool InputDispatcher::DispatcherWindowInfo::isTouchTrusted(
        const TouchOcclusionInfo& occlusionInfo) const {
    if (occlusionInfo.hasBlockingOcclusion) {
        ALOGW("Untrusted touch due to occlusion by %s/%s", occlusionInfo.obscuringPackage.c_str(),
              occlusionInfo.obscuringUid.toString().c_str());
        return false;
    }
    if (occlusionInfo.obscuringOpacity > mMaximumObscuringOpacityForTouch) {
        ALOGW("Untrusted touch due to occlusion by %s/%s (obscuring opacity = "
              "%.2f, maximum allowed = %.2f)",
              occlusionInfo.obscuringPackage.c_str(), occlusionInfo.obscuringUid.toString().c_str(),
              occlusionInfo.obscuringOpacity, mMaximumObscuringOpacityForTouch);
        return false;
    }
    return true;
}

bool InputDispatcher::DispatcherWindowInfo::isWindowObscuredAtPoint(
        const sp<WindowInfoHandle>& windowHandle, float x, float y) const {
    ui::LogicalDisplayId displayId = windowHandle->getInfo()->displayId;
    const std::vector<sp<WindowInfoHandle>>& windowHandles = getWindowHandlesForDisplay(displayId);
    for (const sp<WindowInfoHandle>& otherHandle : windowHandles) {
        if (windowHandle == otherHandle) {
            break; // All future windows are below us. Exit early.
        }
        const WindowInfo* otherInfo = otherHandle->getInfo();
        if (canBeObscuredBy(windowHandle, otherHandle) &&
            windowOccludesTouchAt(*otherInfo, displayId, x, y, getDisplayTransform(displayId))) {
            return true;
        }
    }
    return false;
}

bool InputDispatcher::DispatcherWindowInfo::isWindowObscured(
        const sp<WindowInfoHandle>& windowHandle) const {
    ui::LogicalDisplayId displayId = windowHandle->getInfo()->displayId;
    const std::vector<sp<WindowInfoHandle>>& windowHandles = getWindowHandlesForDisplay(displayId);
    const WindowInfo* windowInfo = windowHandle->getInfo();
    for (const sp<WindowInfoHandle>& otherHandle : windowHandles) {
        if (windowHandle == otherHandle) {
            break; // All future windows are below us. Exit early.
        }
        const WindowInfo* otherInfo = otherHandle->getInfo();
        if (canBeObscuredBy(windowHandle, otherHandle) && otherInfo->overlaps(windowInfo)) {
            return true;
        }
    }
    return false;
}

std::string InputDispatcher::getApplicationWindowLabel(
        const InputApplicationHandle* applicationHandle, const sp<WindowInfoHandle>& windowHandle) {
    if (applicationHandle != nullptr) {
        if (windowHandle != nullptr) {
            return applicationHandle->getName() + " - " + windowHandle->getName();
        } else {
            return applicationHandle->getName();
        }
    } else if (windowHandle != nullptr) {
        return windowHandle->getInfo()->applicationInfo.name + " - " + windowHandle->getName();
    } else {
        return "<unknown application or window>";
    }
}

void InputDispatcher::pokeUserActivityLocked(const EventEntry& eventEntry) {
    if (!isUserActivityEvent(eventEntry)) {
        // Not poking user activity if the event type does not represent a user activity
        return;
    }

    const int32_t eventType = getUserActivityEventType(eventEntry);

    // Note that we're directly getting the time diff between the current event and the previous
    // event. This is assuming that the first user event always happens at a timestamp that is
    // greater than `mMinTimeBetweenUserActivityPokes` (otherwise, the first user event will
    // wrongly be dropped). In real life, `mMinTimeBetweenUserActivityPokes` is a much smaller
    // value than the potential first user activity event time, so this is ok.
    std::chrono::nanoseconds timeSinceLastEvent =
            std::chrono::nanoseconds(eventEntry.eventTime - mLastUserActivityTimes[eventType]);
    if (timeSinceLastEvent < mMinTimeBetweenUserActivityPokes) {
        return;
    }

    ui::LogicalDisplayId displayId = getTargetDisplayId(eventEntry);
    sp<WindowInfoHandle> focusedWindowHandle = getFocusedWindowHandleLocked(displayId);
    const WindowInfo* windowDisablingUserActivityInfo = nullptr;
    if (focusedWindowHandle != nullptr) {
        const WindowInfo* info = focusedWindowHandle->getInfo();
        if (info->inputConfig.test(WindowInfo::InputConfig::DISABLE_USER_ACTIVITY)) {
            windowDisablingUserActivityInfo = info;
        }
    }

    switch (eventEntry.type) {
        case EventEntry::Type::MOTION: {
            const MotionEntry& motionEntry = static_cast<const MotionEntry&>(eventEntry);
            if (motionEntry.action == AMOTION_EVENT_ACTION_CANCEL) {
                return;
            }
            if (windowDisablingUserActivityInfo != nullptr) {
                LOG_IF(INFO, DEBUG_DISPATCH_CYCLE)
                        << "Not poking user activity: disabled by window '"
                        << windowDisablingUserActivityInfo->name << "'.";
                return;
            }
            break;
        }
        case EventEntry::Type::KEY: {
            const KeyEntry& keyEntry = static_cast<const KeyEntry&>(eventEntry);
            if (keyEntry.flags & AKEY_EVENT_FLAG_CANCELED) {
                return;
            }
            // Don't inhibit events that were intercepted or are not passed to
            // the apps, like system shortcuts
            if (windowDisablingUserActivityInfo != nullptr &&
                keyEntry.interceptKeyResult != KeyEntry::InterceptKeyResult::SKIP) {
                LOG_IF(INFO, DEBUG_DISPATCH_CYCLE)
                        << "Not poking user activity: disabled by window '"
                        << windowDisablingUserActivityInfo->name << "'.";
                return;
            }
            break;
        }
        default: {
            LOG_ALWAYS_FATAL("%s events are not user activity",
                             ftl::enum_string(eventEntry.type).c_str());
            break;
        }
    }

    mLastUserActivityTimes[eventType] = eventEntry.eventTime;
    auto command = [this, eventTime = eventEntry.eventTime, eventType, displayId]()
                           REQUIRES(mLock) {
                               scoped_unlock unlock(mLock);
                               mPolicy.pokeUserActivity(eventTime, eventType, displayId);
                           };
    postCommandLocked(std::move(command));
}

void InputDispatcher::prepareDispatchCycleLocked(nsecs_t currentTime,
                                                 const std::shared_ptr<Connection>& connection,
                                                 std::shared_ptr<const EventEntry> eventEntry,
                                                 const InputTarget& inputTarget) {
    ATRACE_NAME_IF(ATRACE_ENABLED(),
                   StringPrintf("prepareDispatchCycleLocked(inputChannel=%s, id=0x%" PRIx32 ")",
                                connection->getInputChannelName().c_str(), eventEntry->id));
    LOG_IF(INFO, DEBUG_DISPATCH_CYCLE)
            << "channel '" << connection->getInputChannelName()
            << "' ~ prepareDispatchCycle - flags=" << inputTarget.flags.string()
            << ", globalScaleFactor=" << inputTarget.globalScaleFactor
            << ", pointerIds=" << bitsetToString(inputTarget.getPointerIds()) << " "
            << inputTarget.getPointerInfoString();

    // Skip this event if the connection status is not normal.
    // We don't want to enqueue additional outbound events if the connection is broken.
    if (connection->status != Connection::Status::NORMAL) {
        LOG_IF(INFO, DEBUG_DISPATCH_CYCLE) << "channel '" << connection->getInputChannelName()
                                           << "' ~ Dropping event because the channel status is "
                                           << ftl::enum_string(connection->status);
        return;
    }

    // Split a motion event if needed.
    if (inputTarget.flags.test(InputTarget::Flags::SPLIT)) {
        LOG_ALWAYS_FATAL_IF(eventEntry->type != EventEntry::Type::MOTION,
                            "Entry type %s should not have Flags::SPLIT",
                            ftl::enum_string(eventEntry->type).c_str());

        const MotionEntry& originalMotionEntry = static_cast<const MotionEntry&>(*eventEntry);
        if (inputTarget.getPointerIds().count() != originalMotionEntry.getPointerCount()) {
            if (!inputTarget.firstDownTimeInTarget.has_value()) {
                logDispatchStateLocked();
                LOG(FATAL) << "Splitting motion events requires a down time to be set for the "
                              "target on connection "
                           << connection->getInputChannelName() << " for "
                           << originalMotionEntry.getDescription();
            }
            std::unique_ptr<MotionEntry> splitMotionEntry =
                    splitMotionEvent(originalMotionEntry, inputTarget.getPointerIds(),
                                     inputTarget.firstDownTimeInTarget.value());
            if (!splitMotionEntry) {
                return; // split event was dropped
            }
            if (splitMotionEntry->action == AMOTION_EVENT_ACTION_CANCEL) {
                std::string reason = std::string("reason=pointer cancel on split window");
                android_log_event_list(LOGTAG_INPUT_CANCEL)
                        << connection->getInputChannelName().c_str() << reason << LOG_ID_EVENTS;
            }
            if (DEBUG_FOCUS) {
                ALOGD("channel '%s' ~ Split motion event.",
                      connection->getInputChannelName().c_str());
                logOutboundMotionDetails("  ", *splitMotionEntry);
            }
            enqueueDispatchEntryAndStartDispatchCycleLocked(currentTime, connection,
                                                            std::move(splitMotionEntry),
                                                            inputTarget);
            return;
        }
    }

    // Not splitting.  Enqueue dispatch entries for the event as is.
    enqueueDispatchEntryAndStartDispatchCycleLocked(currentTime, connection, eventEntry,
                                                    inputTarget);
}

void InputDispatcher::enqueueDispatchEntryAndStartDispatchCycleLocked(
        nsecs_t currentTime, const std::shared_ptr<Connection>& connection,
        std::shared_ptr<const EventEntry> eventEntry, const InputTarget& inputTarget) {
    ATRACE_NAME_IF(ATRACE_ENABLED(),
                   StringPrintf("enqueueDispatchEntryAndStartDispatchCycleLocked(inputChannel=%s, "
                                "id=0x%" PRIx32 ")",
                                connection->getInputChannelName().c_str(), eventEntry->id));

    const bool wasEmpty = connection->outboundQueue.empty();

    enqueueDispatchEntryLocked(connection, eventEntry, inputTarget);

    // If the outbound queue was previously empty, start the dispatch cycle going.
    if (wasEmpty && !connection->outboundQueue.empty()) {
        startDispatchCycleLocked(currentTime, connection);
    }
}

void InputDispatcher::enqueueDispatchEntryLocked(const std::shared_ptr<Connection>& connection,
                                                 std::shared_ptr<const EventEntry> eventEntry,
                                                 const InputTarget& inputTarget) {
    const bool isKeyOrMotion = eventEntry->type == EventEntry::Type::KEY ||
            eventEntry->type == EventEntry::Type::MOTION;
    if (isKeyOrMotion && !inputTarget.windowHandle && !connection->isFocusMonitor) {
        LOG(FATAL) << "All InputTargets for non-monitors must be associated with a window; target: "
                   << inputTarget << " connection: " << connection->getInputChannelName()
                   << " entry: " << eventEntry->getDescription();
    }
    // This is a new event.
    // Enqueue a new dispatch entry onto the outbound queue for this connection.
    std::unique_ptr<DispatchEntry> dispatchEntry =
            createDispatchEntry(mIdGenerator, inputTarget, eventEntry, inputTarget.flags,
                                mWindowInfosVsyncId, mTracer.get());

    // Use the eventEntry from dispatchEntry since the entry may have changed and can now be a
    // different EventEntry than what was passed in.
    eventEntry = dispatchEntry->eventEntry;
    // Apply target flags and update the connection's input state.
    switch (eventEntry->type) {
        case EventEntry::Type::KEY: {
            const KeyEntry& keyEntry = static_cast<const KeyEntry&>(*eventEntry);
            if (!connection->inputState.trackKey(keyEntry, keyEntry.flags)) {
                LOG(WARNING) << "channel " << connection->getInputChannelName()
                             << "~ dropping inconsistent event: " << *dispatchEntry;
                return; // skip the inconsistent event
            }
            break;
        }

        case EventEntry::Type::MOTION: {
            std::shared_ptr<const MotionEntry> resolvedMotion =
                    std::static_pointer_cast<const MotionEntry>(eventEntry);
            {
                // Determine the resolved motion entry.
                const MotionEntry& motionEntry = static_cast<const MotionEntry&>(*eventEntry);
                int32_t resolvedAction = motionEntry.action;
                ftl::Flags<MotionFlag> resolvedFlags = motionEntry.flags;

                const int32_t resolvedButtonState = foldButtonState(motionEntry.buttonState);
                const int32_t resolvedActionButton = foldActionButton(motionEntry.actionButton);

                if (resolvedAction == AMOTION_EVENT_ACTION_BUTTON_PRESS ||
                    resolvedAction == AMOTION_EVENT_ACTION_BUTTON_RELEASE) {
                    const int32_t oldButtonState =
                            (resolvedAction == AMOTION_EVENT_ACTION_BUTTON_PRESS)
                            ? (motionEntry.buttonState & ~motionEntry.actionButton)
                            : (motionEntry.buttonState | motionEntry.actionButton);

                    if (foldButtonState(oldButtonState) == resolvedButtonState) {
                        LOG(INFO) << "Dropping " << motionEntry.getDescription()
                                  << " because the button folding resulted in no state change";
                        return; // Drop the event
                    }
                }

                if (inputTarget.dispatchMode == InputTarget::DispatchMode::OUTSIDE) {
                    resolvedAction = AMOTION_EVENT_ACTION_OUTSIDE;
                } else if (inputTarget.dispatchMode == InputTarget::DispatchMode::HOVER_EXIT) {
                    resolvedAction = AMOTION_EVENT_ACTION_HOVER_EXIT;
                } else if (inputTarget.dispatchMode == InputTarget::DispatchMode::HOVER_ENTER) {
                    resolvedAction = AMOTION_EVENT_ACTION_HOVER_ENTER;
                } else if (inputTarget.dispatchMode == InputTarget::DispatchMode::SLIPPERY_EXIT) {
                    resolvedAction = AMOTION_EVENT_ACTION_CANCEL;
                } else if (inputTarget.dispatchMode == InputTarget::DispatchMode::SLIPPERY_ENTER) {
                    resolvedAction = AMOTION_EVENT_ACTION_DOWN;
                }
                if (resolvedAction == AMOTION_EVENT_ACTION_HOVER_MOVE &&
                    !connection->inputState.isHovering(motionEntry.deviceId, motionEntry.source,
                                                       motionEntry.displayId)) {
                    LOG_IF(INFO, DEBUG_DISPATCH_CYCLE)
                            << "channel '" << connection->getInputChannelName().c_str()
                            << "' ~ enqueueDispatchEntryLocked: filling in missing hover enter "
                               "event";
                    resolvedAction = AMOTION_EVENT_ACTION_HOVER_ENTER;
                }

                if (resolvedAction == AMOTION_EVENT_ACTION_CANCEL) {
                    resolvedFlags |= MotionFlag::CANCELED;
                }
                if (dispatchEntry->targetFlags.test(InputTarget::Flags::WINDOW_IS_OBSCURED)) {
                    resolvedFlags |= MotionFlag::WINDOW_IS_OBSCURED;
                }
                if (dispatchEntry->targetFlags.test(
                            InputTarget::Flags::WINDOW_IS_PARTIALLY_OBSCURED)) {
                    resolvedFlags |= MotionFlag::WINDOW_IS_PARTIALLY_OBSCURED;
                }
                if (dispatchEntry->targetFlags.test(InputTarget::Flags::NO_FOCUS_CHANGE)) {
                    resolvedFlags |= MotionFlag::NO_FOCUS_CHANGE;
                }

                dispatchEntry->resolvedMotionFlags = resolvedFlags;
                bool shouldCreateNewMotionEntry = resolvedAction != motionEntry.action ||
                        resolvedButtonState != motionEntry.buttonState ||
                        resolvedActionButton != motionEntry.actionButton;

                ui::LogicalDisplayId resolvedDisplayId = motionEntry.displayId;
                if (!connection->isFocusMonitor) {
                    const WindowInfo& windowInfo = *inputTarget.windowHandle->getInfo();
                    if (motionEntry.displayId.isValid() &&
                        motionEntry.displayId != windowInfo.displayId &&
                        !windowInfo.inputConfig.test(
                                gui::WindowInfo::InputConfig::DISPLAY_TOPOLOGY_AWARE)) {
                        shouldCreateNewMotionEntry = true;
                        resolvedDisplayId = windowInfo.displayId;
                    }
                }

                if (shouldCreateNewMotionEntry) {
                    std::optional<std::vector<PointerCoords>> usingCoords;
                    std::optional<std::vector<PointerProperties>> usingProperties;
                    if (resolvedAction == AMOTION_EVENT_ACTION_HOVER_EXIT ||
                        resolvedAction == AMOTION_EVENT_ACTION_CANCEL) {
                        // This is a HOVER_EXIT or an ACTION_CANCEL event that was synthesized by
                        // the dispatcher, and therefore the coordinates of this event are currently
                        // incorrect. These events should use the coordinates of the last dispatched
                        // ACTION_MOVE or HOVER_MOVE. We need to query InputState to get this data.
                        const bool hovering = resolvedAction == AMOTION_EVENT_ACTION_HOVER_EXIT;
                        std::optional<std::pair<std::vector<PointerProperties>,
                                                std::vector<PointerCoords>>>
                                pointerInfo =
                                        connection->inputState.getPointersOfLastEvent(motionEntry,
                                                                                      hovering);
                        if (pointerInfo) {
                            usingProperties = pointerInfo->first;
                            usingCoords = pointerInfo->second;
                        }
                    }
                    {
                        // Generate a new MotionEntry with a new eventId using the resolved action
                        // and flags, and set it as the resolved entry.
                        auto newEntry = std::make_shared<
                                MotionEntry>(mIdGenerator.nextId(), motionEntry.injectionState,
                                             motionEntry.eventTime, motionEntry.deviceId,
                                             motionEntry.source, resolvedDisplayId,
                                             motionEntry.policyFlags, resolvedAction,
                                             resolvedActionButton, resolvedFlags,
                                             motionEntry.metaState, resolvedButtonState,
                                             motionEntry.classification, motionEntry.xPrecision,
                                             motionEntry.yPrecision, motionEntry.xCursorPosition,
                                             motionEntry.yCursorPosition, motionEntry.downTime,
                                             usingProperties.value_or(
                                                     motionEntry.pointerProperties),
                                             usingCoords.value_or(motionEntry.pointerCoords));
                        if (mTracer) {
                            ensureEventTraced(motionEntry);
                            newEntry->traceTracker =
                                    mTracer->traceDerivedEvent(*newEntry,
                                                               *motionEntry.traceTracker);
                        }
                        resolvedMotion = newEntry;
                    }
                    if (ATRACE_ENABLED()) {
                        std::string message = StringPrintf("Transmute MotionEvent(id=0x%" PRIx32
                                                           ") to MotionEvent(id=0x%" PRIx32 ").",
                                                           motionEntry.id, resolvedMotion->id);
                        ATRACE_NAME(message.c_str());
                    }

                    // Set the resolved motion entry in the DispatchEntry.
                    dispatchEntry->eventEntry = resolvedMotion;
                    eventEntry = resolvedMotion;
                }
            }

            // Check if we need to cancel any of the ongoing gestures. We don't support multiple
            // devices being active at the same time in the same window, so if a new device is
            // active, cancel the gesture from the old device.
            std::unique_ptr<EventEntry> cancelEvent =
                    connection->inputState.cancelConflictingInputStream(*resolvedMotion);
            if (cancelEvent != nullptr) {
                LOG(INFO) << "Canceling pointers for device " << resolvedMotion->deviceId << " in "
                          << connection->getInputChannelName() << " with event "
                          << cancelEvent->getDescription();
                if (mTracer) {
                    static_cast<MotionEntry&>(*cancelEvent).traceTracker =
                            mTracer->traceDerivedEvent(*cancelEvent, *resolvedMotion->traceTracker);
                }
                std::unique_ptr<DispatchEntry> cancelDispatchEntry =
                        createDispatchEntry(mIdGenerator, inputTarget, std::move(cancelEvent),
                                            ftl::Flags<InputTarget::Flags>(), mWindowInfosVsyncId,
                                            mTracer.get());

                // Send these cancel events to the queue before sending the event from the new
                // device.
                connection->outboundQueue.emplace_back(std::move(cancelDispatchEntry));
            }

            if (!connection->inputState.trackMotion(*resolvedMotion,
                                                    dispatchEntry->resolvedMotionFlags)) {
                LOG(WARNING) << "channel " << connection->getInputChannelName()
                             << "~ dropping inconsistent event: " << *dispatchEntry;
                return; // skip the inconsistent event
            }
            if (dispatchEntry->resolvedMotionFlags.test(MotionFlag::NO_FOCUS_CHANGE) &&
                (resolvedMotion->policyFlags.test(PolicyFlag::TRUSTED))) {
                // Skip reporting pointer down outside focus to the policy.
                break;
            }

            dispatchPointerDownOutsideFocus(resolvedMotion->source, resolvedMotion->action,
                                            inputTarget.connection->getToken());

            break;
        }
        case EventEntry::Type::FOCUS:
        case EventEntry::Type::TOUCH_MODE_CHANGED:
        case EventEntry::Type::POINTER_CAPTURE_CHANGED:
        case EventEntry::Type::DRAG: {
            break;
        }
        case EventEntry::Type::SENSOR: {
            LOG_ALWAYS_FATAL("SENSOR events should not go to apps via input channel");
            break;
        }
        case EventEntry::Type::DEVICE_RESET: {
            LOG_ALWAYS_FATAL("%s events should not go to apps",
                             ftl::enum_string(eventEntry->type).c_str());
            break;
        }
    }

    // Remember that we are waiting for this dispatch to complete.
    if (dispatchEntry->hasForegroundTarget()) {
        incrementPendingForegroundDispatches(*eventEntry);
    }

    // Enqueue the dispatch entry.
    connection->outboundQueue.emplace_back(std::move(dispatchEntry));
    traceOutboundQueueLength(*connection);
}

/**
 * This function is for debugging and metrics collection. It has two roles.
 *
 * The first role is to log input interaction with windows, which helps determine what the user was
 * interacting with. For example, if user is touching launcher, we will see an input_interaction log
 * that user started interacting with launcher window, as well as any other window that received
 * that gesture, such as the wallpaper or other spy windows. A new input_interaction is only logged
 * when the set of tokens that received the event changes. It is not logged again as long as the
 * user is interacting with the same windows.
 *
 * The second role is to track input device activity for metrics collection. For each input event,
 * we report the set of UIDs that the input device interacted with to the policy. Unlike for the
 * input_interaction logs, the device interaction is reported even when the set of interaction
 * tokens do not change.
 *
 * For these purposes, we do not count ACTION_OUTSIDE, ACTION_UP and ACTION_CANCEL actions as
 * interaction. This includes up and cancel events for both keys and motions.
 */
void InputDispatcher::processInteractionsLocked(const EventEntry& entry,
                                                const std::vector<InputTarget>& targets) {
    DeviceId deviceId;
    nsecs_t eventTime;
    // Skip ACTION_UP events, and all events other than keys and motions
    if (entry.type == EventEntry::Type::KEY) {
        const KeyEntry& keyEntry = static_cast<const KeyEntry&>(entry);
        if (keyEntry.action == AKEY_EVENT_ACTION_UP) {
            return;
        }
        deviceId = keyEntry.deviceId;
        eventTime = keyEntry.eventTime;
    } else if (entry.type == EventEntry::Type::MOTION) {
        const MotionEntry& motionEntry = static_cast<const MotionEntry&>(entry);
        if (motionEntry.action == AMOTION_EVENT_ACTION_UP ||
            motionEntry.action == AMOTION_EVENT_ACTION_CANCEL ||
            MotionEvent::getActionMasked(motionEntry.action) == AMOTION_EVENT_ACTION_POINTER_UP) {
            return;
        }
        deviceId = motionEntry.deviceId;
        eventTime = motionEntry.eventTime;
    } else {
        return; // Not a key or a motion
    }

    std::set<gui::Uid> interactionUids;
    std::unordered_set<sp<IBinder>, StrongPointerHash<IBinder>> newConnectionTokens;
    std::vector<std::shared_ptr<Connection>> newConnections;
    for (const InputTarget& target : targets) {
        if (target.dispatchMode == InputTarget::DispatchMode::OUTSIDE) {
            continue; // Skip windows that receive ACTION_OUTSIDE
        }

        sp<IBinder> token = target.connection->getToken();
        newConnectionTokens.insert(std::move(token));
        newConnections.emplace_back(target.connection);
        if (target.windowHandle) {
            interactionUids.emplace(target.windowHandle->getInfo()->ownerUid);
        }
    }

    auto command = [this, deviceId, eventTime, uids = std::move(interactionUids)]()
                           REQUIRES(mLock) {
                               scoped_unlock unlock(mLock);
                               mPolicy.notifyDeviceInteraction(deviceId, eventTime, uids);
                           };
    postCommandLocked(std::move(command));

    const ui::LogicalDisplayId displayId = getTargetDisplayId(entry);
    if (const auto& it = mInteractionConnectionTokensByDisplay.find(displayId);
        it != mInteractionConnectionTokensByDisplay.end() && newConnectionTokens == it->second) {
        return; // no change
    }
    mInteractionConnectionTokensByDisplay[displayId] = newConnectionTokens;

    std::string targetList = "[";
    for (const std::shared_ptr<Connection>& connection : newConnections) {
        targetList += connection->getInputChannelName() + ",";
    }
    if (!newConnections.empty()) {
        targetList.pop_back();
    }
    targetList += "]";
    const std::string message =
            "Interaction with: " + targetList + ", on displayId " + displayId.toString();
    android_log_event_list(LOGTAG_INPUT_INTERACTION) << message << LOG_ID_EVENTS;
}

void InputDispatcher::dispatchPointerDownOutsideFocus(uint32_t source, int32_t action,
                                                      const sp<IBinder>& token) {
    int32_t maskedAction = action & AMOTION_EVENT_ACTION_MASK;
    uint32_t maskedSource = source & AINPUT_SOURCE_CLASS_MASK;
    if (maskedSource != AINPUT_SOURCE_CLASS_POINTER || maskedAction != AMOTION_EVENT_ACTION_DOWN) {
        return;
    }

    sp<IBinder> focusedToken = mFocusResolver.getFocusedWindowToken(mFocusedDisplayId);
    if (focusedToken == token) {
        // ignore since token is focused
        return;
    }

    auto command = [this, token]() REQUIRES(mLock) {
        scoped_unlock unlock(mLock);
        mPolicy.onPointerDownOutsideFocus(token);
    };
    postCommandLocked(std::move(command));
}

status_t InputDispatcher::publishMotionEvent(Connection& connection,
                                             DispatchEntry& dispatchEntry) const {
    const EventEntry& eventEntry = *(dispatchEntry.eventEntry);
    const MotionEntry& motionEntry = static_cast<const MotionEntry&>(eventEntry);

    PointerCoords scaledCoords[MAX_POINTERS];
    const PointerCoords* usingCoords = motionEntry.pointerCoords.data();

    // TODO(b/316355518): Do not modify coords before dispatch.
    // Set the X and Y offset and X and Y scale depending on the input source.
    if ((motionEntry.source & AINPUT_SOURCE_CLASS_POINTER) &&
        !(dispatchEntry.targetFlags.test(InputTarget::Flags::ZERO_COORDS))) {
        float globalScaleFactor = dispatchEntry.globalScaleFactor;
        if (globalScaleFactor != 1.0f) {
            for (uint32_t i = 0; i < motionEntry.getPointerCount(); i++) {
                scaledCoords[i] = motionEntry.pointerCoords[i];
                // Don't apply window scale here since we don't want scale to affect raw
                // coordinates. The scale will be sent back to the client and applied
                // later when requesting relative coordinates.
                scaledCoords[i].scale(globalScaleFactor, /*windowXScale=*/1, /*windowYScale=*/1);
            }
            usingCoords = scaledCoords;
        }
    }

    std::array<uint8_t, 32> hmac = getSignature(motionEntry, dispatchEntry);

    // Publish the motion event.
    return connection.inputPublisher
            .publishMotionEvent(dispatchEntry.seq, motionEntry.id, motionEntry.deviceId,
                                motionEntry.source, motionEntry.displayId, std::move(hmac),
                                motionEntry.action, motionEntry.actionButton,
                                dispatchEntry.resolvedMotionFlags, motionEntry.metaState,
                                motionEntry.buttonState, motionEntry.classification,
                                dispatchEntry.transform, motionEntry.xPrecision,
                                motionEntry.yPrecision, motionEntry.xCursorPosition,
                                motionEntry.yCursorPosition, dispatchEntry.rawTransform,
                                motionEntry.downTime, motionEntry.eventTime,
                                motionEntry.getPointerCount(), motionEntry.pointerProperties.data(),
                                usingCoords);
}

void InputDispatcher::startDispatchCycleLocked(nsecs_t currentTime,
                                               const std::shared_ptr<Connection>& connection) {
    ATRACE_NAME_IF(ATRACE_ENABLED(),
                   "startDispatchCycleLocked(inputChannel=" + connection->getInputChannelName() +
                           ")");
    LOG_IF(INFO, DEBUG_DISPATCH_CYCLE)
            << "channel '" << connection->getInputChannelName() << "' ~ startDispatchCycle";

    while (connection->status == Connection::Status::NORMAL && !connection->outboundQueue.empty()) {
        std::unique_ptr<DispatchEntry>& dispatchEntry = connection->outboundQueue.front();
        dispatchEntry->deliveryTime = currentTime;
        const std::chrono::nanoseconds timeout = getDispatchingTimeoutLocked(connection);
        dispatchEntry->timeoutTime = currentTime + timeout.count();

        // Publish the event.
        status_t status;
        const EventEntry& eventEntry = *(dispatchEntry->eventEntry);
        switch (eventEntry.type) {
            case EventEntry::Type::KEY: {
                const KeyEntry& keyEntry = static_cast<const KeyEntry&>(eventEntry);
                std::array<uint8_t, 32> hmac = getSignature(keyEntry, *dispatchEntry);
                LOG_IF(INFO, DEBUG_OUTBOUND_EVENT_DETAILS)
                        << "Publishing " << *dispatchEntry << " to "
                        << connection->getInputChannelName();

                // Publish the key event.
                status =
                        connection->inputPublisher
                                .publishKeyEvent(dispatchEntry->seq, keyEntry.id, keyEntry.deviceId,
                                                 keyEntry.source, keyEntry.displayId,
                                                 std::move(hmac), keyEntry.action, keyEntry.flags,
                                                 keyEntry.keyCode, keyEntry.scanCode,
                                                 keyEntry.metaState, keyEntry.repeatCount,
                                                 keyEntry.downTime, keyEntry.eventTime);
                if (mTracer) {
                    ensureEventTraced(keyEntry);
                    mTracer->traceEventDispatch(*dispatchEntry, *keyEntry.traceTracker);
                }
                break;
            }

            case EventEntry::Type::MOTION: {
                LOG_IF(INFO, DEBUG_OUTBOUND_EVENT_DETAILS)
                        << "Publishing " << *dispatchEntry << " to "
                        << connection->getInputChannelName();
                const MotionEntry& motionEntry = static_cast<const MotionEntry&>(eventEntry);
                status = publishMotionEvent(*connection, *dispatchEntry);
                if (status == BAD_VALUE) {
                    logDispatchStateLocked();
                    LOG(FATAL) << "Publishing " << motionEntry << " to "
                               << connection->getInputChannelName() << " failed with BAD_VALUE";
                }
                if (mTracer) {
                    ensureEventTraced(motionEntry);
                    mTracer->traceEventDispatch(*dispatchEntry, *motionEntry.traceTracker);
                }
                break;
            }

            case EventEntry::Type::FOCUS: {
                const FocusEntry& focusEntry = static_cast<const FocusEntry&>(eventEntry);
                status = connection->inputPublisher.publishFocusEvent(dispatchEntry->seq,
                                                                      focusEntry.id,
                                                                      focusEntry.hasFocus,
                                                                      focusEntry.direction);
                break;
            }

            case EventEntry::Type::TOUCH_MODE_CHANGED: {
                const TouchModeEntry& touchModeEntry =
                        static_cast<const TouchModeEntry&>(eventEntry);
                status = connection->inputPublisher
                                 .publishTouchModeEvent(dispatchEntry->seq, touchModeEntry.id,
                                                        touchModeEntry.inTouchMode);

                break;
            }

            case EventEntry::Type::POINTER_CAPTURE_CHANGED: {
                const auto& captureEntry =
                        static_cast<const PointerCaptureChangedEntry&>(eventEntry);
                status =
                        connection->inputPublisher
                                .publishCaptureEvent(dispatchEntry->seq, captureEntry.id,
                                                     captureEntry.pointerCaptureRequest.isEnable());
                break;
            }

            case EventEntry::Type::DRAG: {
                const DragEntry& dragEntry = static_cast<const DragEntry&>(eventEntry);
                status = connection->inputPublisher.publishDragEvent(dispatchEntry->seq,
                                                                     dragEntry.id, dragEntry.x,
                                                                     dragEntry.y,
                                                                     dragEntry.isExiting,
                                                                     dragEntry.source,
                                                                     dragEntry.metaState);
                break;
            }

            case EventEntry::Type::DEVICE_RESET:
            case EventEntry::Type::SENSOR: {
                LOG_ALWAYS_FATAL("Should never start dispatch cycles for %s events",
                                 ftl::enum_string(eventEntry.type).c_str());
                return;
            }
        }

        // Check the result.
        if (status) {
            if (status == WOULD_BLOCK) {
                if (connection->waitQueue.empty()) {
                    ALOGE("channel '%s' ~ Could not publish event because the pipe is full. "
                          "This is unexpected because the wait queue is empty, so the pipe "
                          "should be empty and we shouldn't have any problems writing an "
                          "event to it, status=%s(%d)",
                          connection->getInputChannelName().c_str(), statusToString(status).c_str(),
                          status);
                    abortBrokenDispatchCycleLocked(connection, /*notify=*/true);
                } else {
                    // Pipe is full and we are waiting for the app to finish process some events
                    // before sending more events to it.
                    LOG_IF(INFO, DEBUG_DISPATCH_CYCLE)
                            << "channel '" << connection->getInputChannelName()
                            << "' ~ Could not publish event because the pipe is full, waiting for "
                               "the application to catch up";
                }
            } else {
                ALOGE("channel '%s' ~ Could not publish event due to an unexpected error, "
                      "status=%s(%d)",
                      connection->getInputChannelName().c_str(), statusToString(status).c_str(),
                      status);
                abortBrokenDispatchCycleLocked(connection, /*notify=*/true);
            }
            return;
        }

        // Re-enqueue the event on the wait queue.
        const nsecs_t timeoutTime = dispatchEntry->timeoutTime;
        connection->waitQueue.emplace_back(std::move(dispatchEntry));
        connection->outboundQueue.erase(connection->outboundQueue.begin());
        traceOutboundQueueLength(*connection);
        if (connection->responsive) {
            const nsecs_t preAnrTime = timeoutTime - timeout.count() / 2;
            mAnrTracker.insert(timeoutTime, preAnrTime, connection->getToken());
        }
        traceWaitQueueLength(*connection);
    }
}

std::array<uint8_t, 32> InputDispatcher::sign(const VerifiedInputEvent& event) const {
    size_t size;
    switch (event.type) {
        case VerifiedInputEvent::Type::KEY: {
            size = sizeof(VerifiedKeyEvent);
            break;
        }
        case VerifiedInputEvent::Type::MOTION: {
            size = sizeof(VerifiedMotionEvent);
            break;
        }
    }
    const uint8_t* start = reinterpret_cast<const uint8_t*>(&event);
    return mHmacKeyManager.sign(start, size);
}

const std::array<uint8_t, 32> InputDispatcher::getSignature(
        const MotionEntry& motionEntry, const DispatchEntry& dispatchEntry) const {
    const int32_t actionMasked = MotionEvent::getActionMasked(motionEntry.action);
    if (actionMasked != AMOTION_EVENT_ACTION_UP && actionMasked != AMOTION_EVENT_ACTION_DOWN) {
        // Only sign events up and down events as the purely move events
        // are tied to their up/down counterparts so signing would be redundant.
        return INVALID_HMAC;
    }

    VerifiedMotionEvent verifiedEvent =
            verifiedMotionEventFromMotionEntry(motionEntry, dispatchEntry.rawTransform);
    verifiedEvent.actionMasked = actionMasked;
    verifiedEvent.flags = dispatchEntry.resolvedMotionFlags & VERIFIED_MOTION_EVENT_FLAGS;
    return sign(verifiedEvent);
}

const std::array<uint8_t, 32> InputDispatcher::getSignature(
        const KeyEntry& keyEntry, const DispatchEntry& dispatchEntry) const {
    VerifiedKeyEvent verifiedEvent = verifiedKeyEventFromKeyEntry(keyEntry);
    verifiedEvent.flags = keyEntry.flags & VERIFIED_KEY_EVENT_FLAGS;
    return sign(verifiedEvent);
}

void InputDispatcher::finishDispatchCycleLocked(nsecs_t currentTime,
                                                const std::shared_ptr<Connection>& connection,
                                                uint32_t seq, bool handled, nsecs_t consumeTime) {
    LOG_IF(INFO, DEBUG_DISPATCH_CYCLE)
            << "channel '" << connection->getInputChannelName()
            << "' ~ finishDispatchCycle - seq=" << seq << ", handled=" << toString(handled);

    if (connection->status != Connection::Status::NORMAL) {
        return;
    }

    // Notify other system components and prepare to start the next dispatch cycle.
    auto command = [this, currentTime, connection, seq, handled, consumeTime]() REQUIRES(mLock) {
        doDispatchCycleFinishedCommand(currentTime, connection, seq, handled, consumeTime);
    };
    postCommandLocked(std::move(command));
}

void InputDispatcher::abortBrokenDispatchCycleLocked(const std::shared_ptr<Connection>& connection,
                                                     bool notify) {
    LOG_IF(INFO, DEBUG_DISPATCH_CYCLE) << "channel '" << connection->getInputChannelName() << "'~ "
                                       << __func__ << " - notify=" << toString(notify);

    // Clear the dispatch queues.
    drainDispatchQueue(connection->outboundQueue);
    traceOutboundQueueLength(*connection);
    drainDispatchQueue(connection->waitQueue);
    traceWaitQueueLength(*connection);

    // The connection appears to be unrecoverably broken.
    // Ignore already broken or zombie connections.
    if (connection->status == Connection::Status::NORMAL) {
        connection->status = Connection::Status::BROKEN;

        if (notify) {
            // Notify other system components.
            ALOGE("channel '%s' ~ Channel is unrecoverably broken and will be disposed!",
                  connection->getInputChannelName().c_str());

            auto command = [this, connection]() REQUIRES(mLock) {
                scoped_unlock unlock(mLock);
                mPolicy.notifyInputChannelBroken(connection->getToken());
            };
            postCommandLocked(std::move(command));
        }
    }
}

void InputDispatcher::drainDispatchQueue(std::deque<std::unique_ptr<DispatchEntry>>& queue) {
    while (!queue.empty()) {
        releaseDispatchEntry(std::move(queue.front()));
        queue.pop_front();
    }
}

void InputDispatcher::releaseDispatchEntry(std::unique_ptr<DispatchEntry> dispatchEntry) {
    if (dispatchEntry->hasForegroundTarget()) {
        decrementPendingForegroundDispatches(*(dispatchEntry->eventEntry));
    }
}

int InputDispatcher::handleReceiveCallback(int events, sp<IBinder> connectionToken) {
    std::scoped_lock _l(mLock);
    std::shared_ptr<Connection> connection = mConnectionManager.getConnection(connectionToken);
    if (connection == nullptr) {
        ALOGW("Received looper callback for unknown input channel token %p.  events=0x%x",
              connectionToken.get(), events);
        return 0; // remove the callback
    }

    bool notify;
    if (!(events & (ALOOPER_EVENT_ERROR | ALOOPER_EVENT_HANGUP))) {
        if (!(events & ALOOPER_EVENT_INPUT)) {
            ALOGW("channel '%s' ~ Received spurious callback for unhandled poll event.  "
                  "events=0x%x",
                  connection->getInputChannelName().c_str(), events);
            return 1;
        }

        nsecs_t currentTime = now();
        bool gotOne = false;
        status_t status = OK;
        for (;;) {
            std::expected<InputPublisher::ConsumerResponse, status_t> result =
                    connection->inputPublisher.receiveConsumerResponse();
            if (!result.has_value()) {
                status = result.error();
                break;
            }

            if (std::holds_alternative<InputPublisher::Finished>(*result)) {
                const InputPublisher::Finished& finish =
                        std::get<InputPublisher::Finished>(*result);
                finishDispatchCycleLocked(currentTime, connection, finish.seq, finish.handled,
                                          finish.consumeTime);
            } else if (std::holds_alternative<InputPublisher::Timeline>(*result)) {
                if (shouldReportMetricsForConnection(*connection)) {
                    const InputPublisher::Timeline& timeline =
                            std::get<InputPublisher::Timeline>(*result);
                    mLatencyTracker.trackGraphicsLatency(timeline.inputEventId,
                                                         connection->getToken(),
                                                         std::move(timeline.graphicsTimeline));
                }
            }
            gotOne = true;
        }
        if (gotOne) {
            runCommandsLockedInterruptable();
            if (status == WOULD_BLOCK) {
                return 1;
            }
        }

        notify = status != DEAD_OBJECT || !connection->isFocusMonitor;
        if (notify) {
            ALOGE("channel '%s' ~ Failed to receive finished signal.  status=%s(%d)",
                  connection->getInputChannelName().c_str(), statusToString(status).c_str(),
                  status);
        }
    } else {
        // Monitor channels are never explicitly unregistered.
        // We do it automatically when the remote endpoint is closed so don't warn about them.
        const bool stillHaveWindowHandle =
                mWindowInfos.findWindowHandle(connection->getToken()) != nullptr;
        notify = !connection->isFocusMonitor && stillHaveWindowHandle;
        if (notify) {
            ALOGW("channel '%s' ~ Consumer closed input channel or an error occurred.  events=0x%x",
                  connection->getInputChannelName().c_str(), events);
        }
    }

    // Remove the channel.
    removeInputChannelLocked(connection, notify);
    return 0; // remove the callback
}

void InputDispatcher::synthesizeCancellationEventsForAllConnectionsLocked(
        CancellationOptions&& options) {
    // Cancel windows (i.e. non-monitors).
    // A channel must have at least one window to receive any input. If a window was removed, the
    // event streams directed to the window will already have been canceled during window removal.
    // So there is no need to generate cancellations for connections without any windows.
    const auto [cancelPointers, cancelNonPointers] = expandCancellationMode(options.mode);
    // Generate cancellations for touched windows first. This is to avoid generating cancellations
    // through a non-touched window if there are more than one window for an input channel.
    if (cancelPointers) {
        if (options.displayId.has_value()) {
            mTouchStates
                    .forAllTouchedWindowsOnDisplay(options.displayId.value(),
                                                   [&](const sp<gui::WindowInfoHandle>&
                                                               windowHandle) {
                                                       options.windowHandle = windowHandle;
                                                       base::ScopedLockAssertion assumeLocked(
                                                               mLock);
                                                       synthesizeCancellationEventsForWindowLocked(
                                                               options);
                                                   });
        } else {
            mTouchStates.forAllTouchedWindows([&](const sp<gui::WindowInfoHandle>& windowHandle) {
                options.windowHandle = windowHandle;
                base::ScopedLockAssertion assumeLocked(mLock);
                synthesizeCancellationEventsForWindowLocked(options);
            });
        }
    }
    // Follow up by generating cancellations for all windows, because we don't explicitly track
    // the windows that have an ongoing focus event stream.
    if (cancelNonPointers) {
        mWindowInfos.forEachWindowHandle(
                [&](const sp<android::gui::WindowInfoHandle>& windowHandle) {
                    options.windowHandle = windowHandle;
                    base::ScopedLockAssertion assumeLocked(mLock);
                    synthesizeCancellationEventsForWindowLocked(options);
                });
    }

    // Cancel monitors.
    synthesizeCancellationEventsForMonitorsLocked(options);
}

void InputDispatcher::synthesizeCancellationEventsForMonitorsLocked(
        const CancellationOptions& options) {
    mConnectionManager.forEachMonitorConnection([&](const std::shared_ptr<Connection>& connection) {
        base::ScopedLockAssertion assumeLocked(mLock);
        synthesizeCancellationEventsForConnectionLocked(connection, options, /*window=*/nullptr);
    });
}

void InputDispatcher::synthesizeCancellationEventsForWindowLocked(
        const CancellationOptions& options, const std::shared_ptr<Connection>& connection) {
    if (options.windowHandle == nullptr) {
        LOG(FATAL) << __func__ << ": Window handle must not be null";
    }
    if (connection) {
        // The connection can be optionally provided to avoid multiple lookups.
        if (options.windowHandle->getToken() != connection->getToken()) {
            LOG(FATAL) << __func__ << ": Wrong connection provided for window: "
                       << options.windowHandle->getName();
        }
    }

    std::shared_ptr<Connection> resolvedConnection = connection
            ? connection
            : mConnectionManager.getConnection(options.windowHandle->getToken());
    if (!resolvedConnection) {
        LOG(DEBUG) << __func__
                   << "No connection found for window: " << options.windowHandle->getName();
        return;
    }
    synthesizeCancellationEventsForConnectionLocked(resolvedConnection, options,
                                                   options.windowHandle);
}

void InputDispatcher::synthesizeCancellationEventsForConnectionLocked(
        const std::shared_ptr<Connection>& connection, const CancellationOptions& options,
        const sp<WindowInfoHandle>& window) {
    if (!connection->isFocusMonitor && window == nullptr) {
        LOG(FATAL) << __func__
                   << ": Cannot send event to non-monitor channel without a window - channel: "
                   << connection->getInputChannelName();
    }
    if (connection->status != Connection::Status::NORMAL) {
        return;
    }

    nsecs_t currentTime = now();

    std::vector<std::unique_ptr<EventEntry>> cancellationEvents =
            connection->inputState.synthesizeCancellationEvents(currentTime, options);

    if (cancellationEvents.empty()) {
        return;
    }

    LOG_IF(INFO, DEBUG_OUTBOUND_EVENT_DETAILS)
            << "channel '" << connection->getInputChannelName() << "' ~ Synthesized "
            << cancellationEvents.size()
            << " cancellation events to bring channel back in sync with reality: " << options.reason
            << ", mode=" << ftl::enum_string(options.mode) << ".";

    std::string reason = std::string("reason=").append(options.reason);
    android_log_event_list(LOGTAG_INPUT_CANCEL)
            << connection->getInputChannelName().c_str() << reason << LOG_ID_EVENTS;

    const bool wasEmpty = connection->outboundQueue.empty();
    // The target to use if we don't find a window associated with the channel.
    const InputTarget fallbackTarget{connection};
    const auto& token = connection->getToken();

    for (size_t i = 0; i < cancellationEvents.size(); i++) {
        std::unique_ptr<EventEntry> cancellationEventEntry = std::move(cancellationEvents[i]);
        std::vector<InputTarget> targets{};

        switch (cancellationEventEntry->type) {
            case EventEntry::Type::KEY: {
                if (mTracer) {
                    static_cast<KeyEntry&>(*cancellationEventEntry).traceTracker =
                            mTracer->traceDerivedEvent(*cancellationEventEntry,
                                                       *options.traceTracker);
                }
                const auto& keyEntry = static_cast<const KeyEntry&>(*cancellationEventEntry);
                if (window) {
                    addWindowTargetLocked(window, InputTarget::DispatchMode::AS_IS,
                                          /*targetFlags=*/{}, keyEntry.downTime, targets);
                } else {
                    targets.emplace_back(fallbackTarget);
                }
                logOutboundKeyDetails("cancel - ", keyEntry);
                break;
            }
            case EventEntry::Type::MOTION: {
                if (mTracer) {
                    static_cast<MotionEntry&>(*cancellationEventEntry).traceTracker =
                            mTracer->traceDerivedEvent(*cancellationEventEntry,
                                                       *options.traceTracker);
                }
                const auto& motionEntry = static_cast<const MotionEntry&>(*cancellationEventEntry);
                if (window) {
                    std::bitset<MAX_POINTER_ID + 1> pointerIds;
                    for (uint32_t pointerIndex = 0; pointerIndex < motionEntry.getPointerCount();
                         pointerIndex++) {
                        pointerIds.set(motionEntry.pointerProperties[pointerIndex].id);
                    }
                    if (mDragState && mDragState->dragWindow->getToken() == token &&
                        pointerIds.test(mDragState->pointerId)) {
                        LOG(INFO) << __func__
                                  << ": Canceling drag and drop because the pointers for the drag "
                                     "window are being canceled.";
                        sendDropWindowCommandLocked(nullptr, /*location=*/{0, 0},
                                                    /*rawLocation=*/{0, 0}, mDragState->metaState);
                        mDragState.reset();
                    }
                    mTouchStates
                            .addPointerWindowTarget(window, InputTarget::DispatchMode::AS_IS,
                                                    ftl::Flags<InputTarget::Flags>(), pointerIds,
                                                    motionEntry.downTime,
                                                    /*pointerDisplayId=*/std::nullopt,
                                                    std::bind_front(&InputDispatcher::
                                                                            logDispatchStateLocked,
                                                                    this, /*delay=*/1ms),
                                                    targets);
                } else {
                    targets.emplace_back(fallbackTarget);
                    // Since we don't have a window, use the display transform as the raw transform.
                    const ui::Transform displayTransform =
                            mWindowInfos.getDisplayTransform(motionEntry.displayId);
                    targets.back().rawTransform = displayTransform;
                    targets.back().setDefaultPointerTransform(displayTransform);
                }
                logOutboundMotionDetails("cancel - ", motionEntry);
                break;
            }
            case EventEntry::Type::FOCUS:
            case EventEntry::Type::TOUCH_MODE_CHANGED:
            case EventEntry::Type::POINTER_CAPTURE_CHANGED:
            case EventEntry::Type::DRAG: {
                LOG_ALWAYS_FATAL("Canceling %s events is not supported",
                                 ftl::enum_string(cancellationEventEntry->type).c_str());
                break;
            }
            case EventEntry::Type::DEVICE_RESET:
            case EventEntry::Type::SENSOR: {
                LOG_ALWAYS_FATAL("%s event should not be found inside Connections's queue",
                                 ftl::enum_string(cancellationEventEntry->type).c_str());
                break;
            }
        }

        if (targets.size() != 1) LOG(FATAL) << __func__ << ": InputTarget not created";
        if (mTracer) {
            mTracer->dispatchToTargetHint(*options.traceTracker, targets[0]);
        }
        enqueueDispatchEntryLocked(connection, std::move(cancellationEventEntry), targets[0]);
    }

    // If the outbound queue was previously empty, start the dispatch cycle going.
    if (wasEmpty && !connection->outboundQueue.empty()) {
        startDispatchCycleLocked(currentTime, connection);
    }
}

void InputDispatcher::synthesizePointerDownEventsForConnectionLocked(
        const nsecs_t downTime, const std::shared_ptr<Connection>& connection,
        ftl::Flags<InputTarget::Flags> targetFlags,
        const std::unique_ptr<trace::EventTrackerInterface>& traceTracker) {
    if (connection->status != Connection::Status::NORMAL) {
        return;
    }

    std::vector<std::unique_ptr<EventEntry>> downEvents =
            connection->inputState.synthesizePointerDownEvents(downTime);

    if (downEvents.empty()) {
        return;
    }

    LOG_IF(INFO, DEBUG_OUTBOUND_EVENT_DETAILS)
            << "channel '" << connection->getInputChannelName() << "' ~ Synthesized "
            << downEvents.size() << " down events to ensure consistent event stream.";

    const auto [windowHandle, displayId] =
            mTouchStates.findExistingTouchedWindowHandleAndDisplay(connection->getToken());

    const bool wasEmpty = connection->outboundQueue.empty();
    for (std::unique_ptr<EventEntry>& downEventEntry : downEvents) {
        std::vector<InputTarget> targets{};
        switch (downEventEntry->type) {
            case EventEntry::Type::MOTION: {
                if (mTracer) {
                    static_cast<MotionEntry&>(*downEventEntry).traceTracker =
                            mTracer->traceDerivedEvent(*downEventEntry, *traceTracker);
                }
                const auto& motionEntry = static_cast<const MotionEntry&>(*downEventEntry);
                if (windowHandle != nullptr) {
                    std::bitset<MAX_POINTER_ID + 1> pointerIds;
                    for (uint32_t pointerIndex = 0; pointerIndex < motionEntry.getPointerCount();
                         pointerIndex++) {
                        pointerIds.set(motionEntry.pointerProperties[pointerIndex].id);
                    }
                    mTouchStates
                            .addPointerWindowTarget(windowHandle, InputTarget::DispatchMode::AS_IS,
                                                    targetFlags, pointerIds, motionEntry.downTime,
                                                    /*pointerDisplayId=*/std::nullopt,
                                                    std::bind_front(&InputDispatcher::
                                                                            logDispatchStateLocked,
                                                                    this, /*delay=*/1ms),
                                                    targets);
                } else {
                    targets.emplace_back(connection, targetFlags);
                    // Since we don't have a window, use the display transform as the raw transform.
                    const ui::Transform displayTransform =
                            mWindowInfos.getDisplayTransform(motionEntry.displayId);
                    targets.back().rawTransform = displayTransform;
                    targets.back().setDefaultPointerTransform(displayTransform);
                }
                logOutboundMotionDetails("down - ", motionEntry);
                break;
            }

            case EventEntry::Type::KEY:
            case EventEntry::Type::FOCUS:
            case EventEntry::Type::TOUCH_MODE_CHANGED:
            case EventEntry::Type::DEVICE_RESET:
            case EventEntry::Type::POINTER_CAPTURE_CHANGED:
            case EventEntry::Type::SENSOR:
            case EventEntry::Type::DRAG: {
                LOG_ALWAYS_FATAL("%s event should not be found inside Connections's queue",
                                 ftl::enum_string(downEventEntry->type).c_str());
                break;
            }
        }

        if (targets.size() != 1) LOG(FATAL) << __func__ << ": InputTarget not created";
        if (mTracer) {
            mTracer->dispatchToTargetHint(*traceTracker, targets[0]);
        }
        enqueueDispatchEntryLocked(connection, std::move(downEventEntry), targets[0]);
    }

    // If the outbound queue was previously empty, start the dispatch cycle going.
    if (wasEmpty && !connection->outboundQueue.empty()) {
        startDispatchCycleLocked(downTime, connection);
    }
}

std::unique_ptr<MotionEntry> InputDispatcher::splitMotionEvent(
        const MotionEntry& originalMotionEntry, std::bitset<MAX_POINTER_ID + 1> pointerIds,
        nsecs_t splitDownTime) {
    const auto& result =
            MotionEvent::split(originalMotionEntry.action, originalMotionEntry.flags,
                               /*historySize=*/0, originalMotionEntry.pointerProperties,
                               originalMotionEntry.pointerCoords, pointerIds,
                               [&]() { return originalMotionEntry.getDescription(); });
    if (!result.has_value()) {
        logDispatchStateLocked();
        LOG(FATAL) << "Could not split motion: " << originalMotionEntry
                   << ", pointers: " << pointerIds << " : " << result.error();
        return nullptr;
    }
    const auto& [action, pointerProperties, pointerCoords] = *result;

    if (pointerIds.count() != pointerCoords.size()) {
        // TODO(b/329107108): Determine why some IDs in pointerIds were not in originalMotionEntry.
        // This is bad.  We are missing some of the pointers that we expected to deliver.
        // Most likely this indicates that we received an ACTION_MOVE events that has
        // different pointer ids than we expected based on the previous ACTION_DOWN
        // or ACTION_POINTER_DOWN events that caused us to decide to split the pointers
        // in this way.
        ALOGW("Dropping split motion event because the pointer count is %zu but "
              "we expected there to be %zu pointers.  This probably means we received "
              "a broken sequence of pointer ids from the input device: %s",
              pointerCoords.size(), pointerIds.count(),
              originalMotionEntry.getDescription().c_str());
        return nullptr;
    }

    // TODO(b/327503168): Move this check inside MotionEvent::split once all callers handle it
    //   correctly.
    if (action == AMOTION_EVENT_ACTION_DOWN && splitDownTime != originalMotionEntry.eventTime) {
        logDispatchStateLocked();
        LOG_ALWAYS_FATAL("Split motion event has mismatching downTime and eventTime for "
                         "ACTION_DOWN, motionEntry=%s, splitDownTime=%" PRId64 "ns",
                         originalMotionEntry.getDescription().c_str(), splitDownTime);
    }

    int32_t newId = mIdGenerator.nextId();
    ATRACE_NAME_IF(ATRACE_ENABLED(),
                   StringPrintf("Split MotionEvent(id=0x%" PRIx32 ") to MotionEvent(id=0x%" PRIx32
                                ").",
                                originalMotionEntry.id, newId));
    std::unique_ptr<MotionEntry> splitMotionEntry =
            std::make_unique<MotionEntry>(newId, originalMotionEntry.injectionState,
                                          originalMotionEntry.eventTime,
                                          originalMotionEntry.deviceId, originalMotionEntry.source,
                                          originalMotionEntry.displayId,
                                          originalMotionEntry.policyFlags, action,
                                          originalMotionEntry.actionButton,
                                          originalMotionEntry.flags, originalMotionEntry.metaState,
                                          originalMotionEntry.buttonState,
                                          originalMotionEntry.classification,
                                          originalMotionEntry.xPrecision,
                                          originalMotionEntry.yPrecision,
                                          originalMotionEntry.xCursorPosition,
                                          originalMotionEntry.yCursorPosition, splitDownTime,
                                          pointerProperties, pointerCoords);
    if (mTracer) {
        splitMotionEntry->traceTracker =
                mTracer->traceDerivedEvent(*splitMotionEntry, *originalMotionEntry.traceTracker);
    }

    return splitMotionEntry;
}

void InputDispatcher::notifyInputDevicesChanged(const NotifyInputDevicesChangedArgs& args) {
    std::scoped_lock _l(mLock);
    // Reset key repeating in case a keyboard device was added or removed or something.
    resetKeyRepeatLocked();
    mInputDevices = args.inputDeviceInfos;
}

void InputDispatcher::notifyWindowInfos(const NotifyWindowInfosArgs& args) {
    onWindowInfosChanged(args.update);
}

void InputDispatcher::notifyDisplayTopology(NotifyDisplayTopologyArgs&& args) {
    std::scoped_lock _l(mLock);

    if (input_flags::cancel_touches_on_topology_change()) {
        std::vector<ui::LogicalDisplayId> displaysToCancel = mWindowInfos.getDisplaysInTopology();
        ScopedSyntheticEventTracer traceContext(mTracer);
        for (ui::LogicalDisplayId displayId : displaysToCancel) {
            CancellationOptions options(CancellationOptions::Mode::CANCEL_POINTER_EVENTS,
                                        "display topology changed", traceContext.getTracker());
            options.displayId = displayId;
            synthesizeCancellationEventsForAllConnectionsLocked(std::move(options));
        }
        cancelDragOnDisplaysLocked(displaysToCancel);
    }

    mWindowInfos.setDisplayTopology(std::move(args.topologyGraph));
}

void InputDispatcher::notifyKey(const NotifyKeyArgs& args) {
    LOG_IF(INFO, debugInboundEventDetails())
            << "notifyKey - id=" << args.id << ", eventTime=" << args.eventTime
            << "ns, deviceId=" << args.deviceId
            << ", source=" << inputEventSourceToString(args.source)
            << ", displayId=" << args.displayId.toString()
            << ", policyFlags=" << args.policyFlags.string()
            << ", action=" << KeyEvent::actionToString(args.action) << ", flags=0x" << std::hex
            << args.flags << ", keyCode=" << KeyEvent::getLabelOrCode(args.keyCode)
            << ", scanCode=0x" << args.scanCode << ", metaState=0x" << args.metaState
            << ", downTime=" << std::dec << args.downTime << "ns";
    Result<void> keyCheck = validateKeyEvent(args.action);
    if (!keyCheck.has_value()) {
        LOG(ERROR) << "invalid key event: " << keyCheck.error();
        return;
    }

    ftl::Flags<PolicyFlag> policyFlags = args.policyFlags;
    int32_t flags = args.flags;
    int32_t metaState = args.metaState;
    // InputDispatcher tracks and generates key repeats on behalf of
    // whatever notifies it, so repeatCount should always be set to 0
    constexpr int32_t repeatCount = 0;
    if (policyFlags.test(PolicyFlag::VIRTUAL) || (flags & AKEY_EVENT_FLAG_VIRTUAL_HARD_KEY)) {
        policyFlags |= PolicyFlag::VIRTUAL;
        flags |= AKEY_EVENT_FLAG_VIRTUAL_HARD_KEY;
    }
    if (policyFlags.test(PolicyFlag::FUNCTION)) {
        metaState |= AMETA_FUNCTION_ON;
    }

    policyFlags |= PolicyFlag::TRUSTED;

    int32_t keyCode = args.keyCode;
    KeyEvent event;
    event.initialize(args.id, args.deviceId, args.source, args.displayId, INVALID_HMAC, args.action,
                     flags, keyCode, args.scanCode, metaState, repeatCount, args.downTime,
                     args.eventTime);

    uint32_t rawPolicyFlags = policyFlags.get();
    bool shouldIntercept =
            shouldAllowPolicyToInterceptKey(args.displayId, /*byref*/ rawPolicyFlags);
    if (shouldIntercept) {
        android::base::Timer t;
        mPolicy.interceptKeyBeforeQueueing(event, /*byref*/ rawPolicyFlags);
        if (t.duration() > SLOW_INTERCEPTION_THRESHOLD) {
            ALOGW("Excessive delay in interceptKeyBeforeQueueing; took %s ms",
                  std::to_string(t.duration().count()).c_str());
        }
    }
    policyFlags = ftl::Flags<PolicyFlag>(rawPolicyFlags);

    bool needWake = false;
    { // acquire lock
        mLock.lock();

        if (!mConfig.keyRepeatEnabled) {
            policyFlags |= PolicyFlag::DISABLE_KEY_REPEAT;
        }

        if (shouldSendKeyToInputFilterLocked(args)) {
            mLock.unlock();

            policyFlags |= PolicyFlag::FILTERED;
            if (!mPolicy.filterInputEvent(event, policyFlags.get())) {
                return; // event was consumed by the filter
            }

            mLock.lock();
        }

        std::unique_ptr<KeyEntry> newEntry =
                std::make_unique<KeyEntry>(args.id, /*injectionState=*/nullptr, args.eventTime,
                                           args.deviceId, args.source, args.displayId, policyFlags,
                                           args.action, flags, keyCode, args.scanCode, metaState,
                                           repeatCount, args.downTime);
        if (mTracer) {
            newEntry->traceTracker = mTracer->traceInboundEvent(*newEntry);
        }

        if (args.id != android::os::IInputConstants::INVALID_INPUT_EVENT_ID &&
            IdGenerator::getSource(args.id) == IdGenerator::Source::INPUT_READER &&
            !mInputFilterEnabled) {
            mLatencyTracker.trackListener(args);
        }

        needWake = enqueueInboundEventLocked(std::move(newEntry));
        mLock.unlock();
    } // release lock

    if (needWake) {
        mLooper->wake();
    }
}

bool InputDispatcher::shouldSendKeyToInputFilterLocked(const NotifyKeyArgs& args) {
    return mInputFilterEnabled;
}

void InputDispatcher::notifyMotion(const NotifyMotionArgs& args) {
    if (debugInboundEventDetails()) {
        ALOGD("notifyMotion - id=%" PRIx32 " eventTime=%" PRId64 "ns, deviceId=%d, source=%s, "
              "displayId=%s, policyFlags=%s, "
              "action=%s, actionButton=0x%x, flags=%s, metaState=0x%x, buttonState=0x%x, "
              "xCursorPosition=%f, yCursorPosition=%f, downTime=%" PRId64 "ns",
              args.id, args.eventTime, args.deviceId, inputEventSourceToString(args.source).c_str(),
              args.displayId.toString().c_str(), args.policyFlags.string().c_str(),
              MotionEvent::actionToString(args.action).c_str(), args.actionButton,
              args.flags.string().c_str(), args.metaState, args.buttonState, args.xCursorPosition,
              args.yCursorPosition, args.downTime);
        for (uint32_t i = 0; i < args.getPointerCount(); i++) {
            ALOGD("  Pointer %d: id=%d, toolType=%s, x=%f, y=%f, pressure=%f, size=%f, "
                  "touchMajor=%f, touchMinor=%f, toolMajor=%f, toolMinor=%f, orientation=%f",
                  i, args.pointerProperties[i].id,
                  ftl::enum_string(args.pointerProperties[i].toolType).c_str(),
                  args.pointerCoords[i].getAxisValue(AMOTION_EVENT_AXIS_X),
                  args.pointerCoords[i].getAxisValue(AMOTION_EVENT_AXIS_Y),
                  args.pointerCoords[i].getAxisValue(AMOTION_EVENT_AXIS_PRESSURE),
                  args.pointerCoords[i].getAxisValue(AMOTION_EVENT_AXIS_SIZE),
                  args.pointerCoords[i].getAxisValue(AMOTION_EVENT_AXIS_TOUCH_MAJOR),
                  args.pointerCoords[i].getAxisValue(AMOTION_EVENT_AXIS_TOUCH_MINOR),
                  args.pointerCoords[i].getAxisValue(AMOTION_EVENT_AXIS_TOOL_MAJOR),
                  args.pointerCoords[i].getAxisValue(AMOTION_EVENT_AXIS_TOOL_MINOR),
                  args.pointerCoords[i].getAxisValue(AMOTION_EVENT_AXIS_ORIENTATION));
        }
    }

    Result<void> motionCheck =
            validateMotionEvent(args.action, args.actionButton, args.getPointerCount(),
                                args.pointerProperties.data());
    if (!motionCheck.has_value()) {
        std::scoped_lock _l(mLock);
        logDispatchStateLocked();
        LOG(FATAL) << "Invalid event: " << args.dump() << "; reason: " << motionCheck.error();
        return;
    }

    if (DEBUG_VERIFY_EVENTS) {
        std::scoped_lock _l(mLock);
        ui::LogicalDisplayId resolvedDisplayId = args.displayId;
        if (isMouseOrTouchpad(args.source)) {
            resolvedDisplayId = mWindowInfos.getPrimaryDisplayId(args.displayId);
        }

        auto [it, _] = mVerifiersByDisplay.try_emplace(resolvedDisplayId,
                                                       "display " + resolvedDisplayId.toString());
        Result<bool> result =
                it->second.processMovement(args.deviceId, args.eventTime, args.source, args.action,
                                           args.actionButton, args.getPointerCount(),
                                           args.pointerProperties.data(), args.pointerCoords.data(),
                                           args.flags, args.buttonState, args.downTime);
        if (!result.has_value()) {
            logDispatchStateLocked();
            LOG(FATAL) << "Bad stream: " << result.error() << " caused by " << args.dump();
        } else if (*result) {
            // The verifier is empty. Remove it if the display is gone.
            // Unfortunately, we can't erase this unconditionally, because InputReader may still
            // generate an ACTION_CANCEL in response to a disconnected display. This ACTION_CANCEL
            // would need to be verified against the previous events from this display.
            if (!mWindowInfos.hasDisplay(resolvedDisplayId)) {
                mVerifiersByDisplay.erase(it);
            }
        }
    }

    ftl::Flags<PolicyFlag> policyFlags = args.policyFlags;
    policyFlags |= PolicyFlag::TRUSTED;

    uint32_t rawPolicyFlags = policyFlags.get();
    bool shouldIntercept =
            shouldAllowPolicyToInterceptMotion(args.displayId, /*byref*/ rawPolicyFlags);
    if (shouldIntercept) {
        android::base::Timer t;
        mPolicy.interceptMotionBeforeQueueing(args.displayId, args.source, args.action,
                                              args.eventTime, /*byref*/ rawPolicyFlags);
        if (t.duration() > SLOW_INTERCEPTION_THRESHOLD) {
            ALOGW("Excessive delay in interceptMotionBeforeQueueing; took %s ms",
                  std::to_string(t.duration().count()).c_str());
        }
    }
    policyFlags = ftl::Flags<PolicyFlag>(rawPolicyFlags);

    bool needWake = false;
    { // acquire lock
        mLock.lock();
        if (!policyFlags.test(PolicyFlag::PASS_TO_USER)) {
            // Set the flag anyway if we already have an ongoing gesture. That would allow us to
            // complete the processing of the current stroke.
            if (mTouchStates.hasTouchingOrHoveringPointers(args.displayId, args.deviceId)) {
                policyFlags |= PolicyFlag::PASS_TO_USER;
            }
        }

        if (shouldSendMotionToInputFilterLocked(args)) {
            ui::Transform displayTransform = mWindowInfos.getDisplayTransform(args.displayId);

            mLock.unlock();

            MotionEvent event;
            event.initialize(args.id, args.deviceId, args.source, args.displayId, INVALID_HMAC,
                             args.action, args.actionButton, args.flags,
                             AMOTION_EVENT_EDGE_FLAG_NONE, args.metaState, args.buttonState,
                             args.classification, displayTransform, args.xPrecision,
                             args.yPrecision, args.xCursorPosition, args.yCursorPosition,
                             displayTransform, args.downTime, args.eventTime,
                             args.getPointerCount(), args.pointerProperties.data(),
                             args.pointerCoords.data());

            policyFlags |= PolicyFlag::FILTERED;
            if (!mPolicy.filterInputEvent(event, policyFlags.get())) {
                return; // event was consumed by the filter
            }

            mLock.lock();
        }

        // Just enqueue a new motion event.
        std::unique_ptr<MotionEntry> newEntry =
                std::make_unique<MotionEntry>(args.id, /*injectionState=*/nullptr, args.eventTime,
                                              args.deviceId, args.source, args.displayId,
                                              policyFlags, args.action, args.actionButton,
                                              ftl::Flags<MotionFlag>(args.flags), args.metaState,
                                              args.buttonState, args.classification,
                                              args.xPrecision, args.yPrecision,
                                              args.xCursorPosition, args.yCursorPosition,
                                              args.downTime, args.pointerProperties,
                                              args.pointerCoords);
        if (mTracer) {
            newEntry->traceTracker = mTracer->traceInboundEvent(*newEntry);
        }

        if (args.id != android::os::IInputConstants::INVALID_INPUT_EVENT_ID &&
            IdGenerator::getSource(args.id) == IdGenerator::Source::INPUT_READER &&
            !mInputFilterEnabled) {
            mLatencyTracker.trackListener(args);
        }

        needWake = enqueueInboundEventLocked(std::move(newEntry));
        mLock.unlock();
    } // release lock

    if (needWake) {
        mLooper->wake();
    }
}

void InputDispatcher::notifySensor(const NotifySensorArgs& args) {
    LOG_IF(INFO, debugInboundEventDetails())
            << "notifySensor - id=" << args.id << " eventTime=" << args.eventTime
            << "ns, deviceId=" << args.deviceId << ", source=0x" << std::hex << args.source
            << std::dec << ", sensorType=" << ftl::enum_string(args.sensorType);

    bool needWake = false;
    { // acquire lock
        mLock.lock();

        // Just enqueue a new sensor event.
        std::unique_ptr<SensorEntry> newEntry =
                std::make_unique<SensorEntry>(args.id, args.eventTime, args.deviceId, args.source,
                                              ftl::Flags<PolicyFlag>{}, args.hwTimestamp,
                                              args.sensorType, args.accuracy, args.accuracyChanged,
                                              args.values);

        needWake = enqueueInboundEventLocked(std::move(newEntry));
        mLock.unlock();
    } // release lock

    if (needWake) {
        mLooper->wake();
    }
}

void InputDispatcher::notifyVibratorState(const NotifyVibratorStateArgs& args) {
    LOG_IF(INFO, debugInboundEventDetails())
            << "notifyVibratorState - eventTime=" << args.eventTime
            << "ns, deviceId=" << args.deviceId << ", isOn=" << args.isOn;
    mPolicy.notifyVibratorState(args.deviceId, args.isOn);
}

bool InputDispatcher::shouldSendMotionToInputFilterLocked(const NotifyMotionArgs& args) {
    return mInputFilterEnabled;
}

void InputDispatcher::notifySwitch(const NotifySwitchArgs& args) {
    LOG_IF(INFO, debugInboundEventDetails())
            << "notifySwitch - eventTime=" << args.eventTime
            << "ns, policyFlags=" << args.policyFlags.string() << ", switchValues=0x" << std::hex
            << std::setfill('0') << std::setw(8) << args.switchValues << ", switchMask=0x"
            << std::setw(8) << args.switchMask;

    ftl::Flags<PolicyFlag> policyFlags = args.policyFlags;
    policyFlags |= PolicyFlag::TRUSTED;
    mPolicy.notifySwitch(args.eventTime, args.switchValues, args.switchMask, policyFlags.get());
}

void InputDispatcher::notifyDeviceReset(const NotifyDeviceResetArgs& args) {
    // TODO(b/308677868) Remove device reset from the InputListener interface
    LOG_IF(INFO, debugInboundEventDetails())
            << "notifyDeviceReset - eventTime=" << args.eventTime
            << "ns, deviceId=" << args.deviceId;

    bool needWake = false;
    { // acquire lock
        std::scoped_lock _l(mLock);

        std::unique_ptr<DeviceResetEntry> newEntry =
                std::make_unique<DeviceResetEntry>(args.id, args.eventTime, args.deviceId);
        needWake = enqueueInboundEventLocked(std::move(newEntry));

        for (auto it = mVerifiersByDisplay.begin(); it != mVerifiersByDisplay.end(); ++it) {
            it->second.resetDevice(args.deviceId);
        }
    } // release lock

    if (needWake) {
        mLooper->wake();
    }
}

void InputDispatcher::notifyPointerCaptureChanged(const NotifyPointerCaptureChangedArgs& args) {
    LOG_IF(INFO, debugInboundEventDetails())
            << "notifyPointerCaptureChanged - eventTime=%" << args.eventTime
            << "ns, mode=" << ftl::enum_string(args.request.mode);

    bool needWake = false;
    { // acquire lock
        std::scoped_lock _l(mLock);
        auto entry =
                std::make_unique<PointerCaptureChangedEntry>(args.id, args.eventTime, args.request);
        needWake = enqueueInboundEventLocked(std::move(entry));
    } // release lock

    if (needWake) {
        mLooper->wake();
    }
}

bool InputDispatcher::shouldRejectInjectedMotionLocked(const MotionEvent& motionEvent,
                                                       DeviceId deviceId,
                                                       ui::LogicalDisplayId displayId,
                                                       std::optional<gui::Uid> targetUid,
                                                       ftl::Flags<MotionFlag> flags) {
    // Don't verify targeted injection, since it will only affect the caller's
    // window, and the windows are typically destroyed at the end of the test.
    if (targetUid.has_value()) {
        return false;
    }

    // Verify all other injected streams, whether the injection is coming from apps or from
    // input filter. Print an error if the stream becomes inconsistent with this event.
    // An inconsistent injected event sent could cause a crash in the later stages of
    // dispatching pipeline.
    ui::LogicalDisplayId resolvedDisplayId = displayId;
    if (isMouseOrTouchpad(motionEvent.getSource())) {
        resolvedDisplayId = mWindowInfos.getPrimaryDisplayId(displayId);
    }

    auto [it, _] = mInputFilterVerifiersByDisplay.try_emplace(resolvedDisplayId,
                                                              std::string("Injection on ") +
                                                                      resolvedDisplayId.toString());
    InputVerifier& verifier = it->second;

    Result<bool> result =
            verifier.processMovement(deviceId, motionEvent.getEventTime(), motionEvent.getSource(),
                                     motionEvent.getAction(), motionEvent.getActionButton(),
                                     motionEvent.getPointerCount(),
                                     motionEvent.getPointerProperties(),
                                     motionEvent.getSamplePointerCoords(), flags,
                                     motionEvent.getButtonState(), motionEvent.getDownTime());
    if (!result.has_value()) {
        logDispatchStateLocked(/*delay=*/0ms);
        LOG(ERROR) << "Inconsistent event: " << motionEvent << ", reason: " << result.error();
        return true;
    }
    return false;
}

InputEventInjectionResult InputDispatcher::injectInputEvent(const InputEvent* event,
                                                            std::optional<gui::Uid> targetUid,
                                                            InputEventInjectionSync syncMode,
                                                            std::chrono::milliseconds timeout,
                                                            uint32_t rawPolicyFlags) {
    Result<void> eventValidation = validateInputEvent(*event);
    if (!eventValidation.has_value()) {
        LOG(INFO) << "Injection failed: invalid event: " << eventValidation.error();
        return InputEventInjectionResult::FAILED;
    }

    ftl::Flags<PolicyFlag> policyFlags{rawPolicyFlags};

    LOG_IF(INFO, debugInboundEventDetails())
            << __func__ << ": targetUid=" << toString(targetUid, &uidString)
            << ", syncMode=" << ftl::enum_string(syncMode) << ", timeout=" << timeout.count()
            << "ms, policyFlags=" << policyFlags.string() << ", event=" << *event;
    nsecs_t endTime = now() + std::chrono::duration_cast<std::chrono::nanoseconds>(timeout).count();

    policyFlags |= PolicyFlag::INJECTED | PolicyFlag::TRUSTED;

    // For all injected events, set device id = VIRTUAL_KEYBOARD_ID. The only exception is events
    // that have gone through the InputFilter. If the event passed through the InputFilter, assign
    // the provided device id. If the InputFilter is accessibility, and it modifies or synthesizes
    // the injected event, it is responsible for setting POLICY_FLAG_INJECTED_FROM_ACCESSIBILITY.
    // For those events, we will set FLAG_IS_ACCESSIBILITY_EVENT to allow apps to distinguish them
    // from events that originate from actual hardware.
    DeviceId resolvedDeviceId = VIRTUAL_KEYBOARD_ID;
    if (policyFlags.test(PolicyFlag::FILTERED)) {
        resolvedDeviceId = event->getDeviceId();
    }

    const bool isAsync = syncMode == InputEventInjectionSync::NONE;
    auto injectionState = std::make_shared<InjectionState>(targetUid, isAsync);

    std::queue<std::unique_ptr<EventEntry>> injectedEntries;
    switch (event->getType()) {
        case InputEventType::KEY: {
            const KeyEvent& incomingKey = static_cast<const KeyEvent&>(*event);
            const int32_t action = incomingKey.getAction();
            int32_t flags = incomingKey.getFlags();
            if (policyFlags.test(PolicyFlag::INJECTED_FROM_ACCESSIBILITY)) {
                flags |= AKEY_EVENT_FLAG_IS_ACCESSIBILITY_EVENT;
            }
            int32_t keyCode = incomingKey.getKeyCode();
            int32_t metaState = incomingKey.getMetaState();
            KeyEvent keyEvent;
            keyEvent.initialize(incomingKey.getId(), resolvedDeviceId, incomingKey.getSource(),
                                incomingKey.getDisplayId(), INVALID_HMAC, action, flags, keyCode,
                                incomingKey.getScanCode(), metaState, incomingKey.getRepeatCount(),
                                incomingKey.getDownTime(), incomingKey.getEventTime());

            if (flags & AKEY_EVENT_FLAG_VIRTUAL_HARD_KEY) {
                policyFlags |= PolicyFlag::VIRTUAL;
            }

            if (!policyFlags.test(PolicyFlag::FILTERED)) {
                uint32_t rawPolicyFlagsToIntercept = policyFlags.get();
                bool shouldIntercept = shouldAllowPolicyToInterceptKey(incomingKey.getDisplayId(),
                                                                       rawPolicyFlagsToIntercept);

                if (shouldIntercept) {
                    android::base::Timer t;
                    mPolicy.interceptKeyBeforeQueueing(keyEvent,
                                                       /*byref*/ rawPolicyFlagsToIntercept);
                    if (t.duration() > SLOW_INTERCEPTION_THRESHOLD) {
                        ALOGW("Excessive delay in interceptKeyBeforeQueueing; took %s ms",
                              std::to_string(t.duration().count()).c_str());
                    }
                }
                policyFlags = ftl::Flags<PolicyFlag>(rawPolicyFlagsToIntercept);
            }

            mLock.lock();
            std::unique_ptr<KeyEntry> injectedEntry =
                    std::make_unique<KeyEntry>(incomingKey.getId(), injectionState,
                                               incomingKey.getEventTime(), resolvedDeviceId,
                                               incomingKey.getSource(), incomingKey.getDisplayId(),
                                               policyFlags, action, flags, keyCode,
                                               incomingKey.getScanCode(), metaState,
                                               incomingKey.getRepeatCount(),
                                               incomingKey.getDownTime());
            if (mTracer) {
                injectedEntry->traceTracker = mTracer->traceInboundEvent(*injectedEntry);
            }
            injectedEntries.push(std::move(injectedEntry));
            break;
        }

        case InputEventType::MOTION: {
            const MotionEvent& motionEvent = static_cast<const MotionEvent&>(*event);
            const bool isPointerEvent =
                    isFromSource(event->getSource(), AINPUT_SOURCE_CLASS_POINTER);
            // If a pointer event has no displayId specified, inject it to the default display.
            const ui::LogicalDisplayId displayId =
                    isPointerEvent && (event->getDisplayId() == ui::LogicalDisplayId::INVALID)
                    ? ui::LogicalDisplayId::DEFAULT
                    : event->getDisplayId();
            ftl::Flags<MotionFlag> flags = motionEvent.getFlags();

            if (!policyFlags.test(PolicyFlag::FILTERED)) {
                uint32_t rawPolicyFlagsToIntercept = policyFlags.get();
                bool shouldIntercept =
                        shouldAllowPolicyToInterceptMotion(displayId, rawPolicyFlagsToIntercept);

                if (shouldIntercept) {
                    nsecs_t eventTime = motionEvent.getEventTime();
                    android::base::Timer t;
                    mPolicy.interceptMotionBeforeQueueing(displayId, motionEvent.getSource(),
                                                          motionEvent.getAction(), eventTime,
                                                          /*byref*/ rawPolicyFlagsToIntercept);
                    if (t.duration() > SLOW_INTERCEPTION_THRESHOLD) {
                        ALOGW("Excessive delay in interceptMotionBeforeQueueing; took %s ms",
                              std::to_string(t.duration().count()).c_str());
                    }
                }
                policyFlags = ftl::Flags<PolicyFlag>(rawPolicyFlagsToIntercept);
            }

            if (policyFlags.test(PolicyFlag::INJECTED_FROM_ACCESSIBILITY)) {
                flags |= MotionFlag::IS_ACCESSIBILITY_EVENT;
            }

            if (policyFlags.test(PolicyFlag::INJECTED_FROM_ACCESSIBILITY_TOOL)) {
                flags |= MotionFlag::INJECTED_FROM_ACCESSIBILITY_TOOL;
            }

            mLock.lock();

            if (shouldRejectInjectedMotionLocked(motionEvent, resolvedDeviceId, displayId,
                                                 targetUid, flags)) {
                mLock.unlock();
                return InputEventInjectionResult::FAILED;
            }

            if (!policyFlags.test(PolicyFlag::PASS_TO_USER)) {
                // Set the flag anyway if we already have an ongoing motion gesture. That
                // would allow us to complete the processing of the current stroke.
                if (mTouchStates.hasTouchingOrHoveringPointers(displayId, resolvedDeviceId)) {
                    policyFlags |= PolicyFlag::PASS_TO_USER;
                }
            }

            const nsecs_t* sampleEventTimes = motionEvent.getSampleEventTimes();
            const size_t pointerCount = motionEvent.getPointerCount();
            const std::vector<PointerProperties>
                    pointerProperties(motionEvent.getPointerProperties(),
                                      motionEvent.getPointerProperties() + pointerCount);

            const PointerCoords* samplePointerCoords = motionEvent.getSamplePointerCoords();
            std::unique_ptr<MotionEntry> injectedEntry =
                    std::make_unique<MotionEntry>(motionEvent.getId(), injectionState,
                                                  *sampleEventTimes, resolvedDeviceId,
                                                  motionEvent.getSource(), displayId, policyFlags,
                                                  motionEvent.getAction(),
                                                  motionEvent.getActionButton(), flags,
                                                  motionEvent.getMetaState(),
                                                  motionEvent.getButtonState(),
                                                  motionEvent.getClassification(),
                                                  motionEvent.getXPrecision(),
                                                  motionEvent.getYPrecision(),
                                                  motionEvent.getRawXCursorPosition(),
                                                  motionEvent.getRawYCursorPosition(),
                                                  motionEvent.getDownTime(), pointerProperties,
                                                  std::vector<PointerCoords>(samplePointerCoords,
                                                                             samplePointerCoords +
                                                                                     pointerCount));
            transformMotionEntryForInjectionLocked(*injectedEntry, motionEvent.getTransform());
            if (mTracer) {
                injectedEntry->traceTracker = mTracer->traceInboundEvent(*injectedEntry);
            }
            injectedEntries.push(std::move(injectedEntry));
            for (size_t i = motionEvent.getHistorySize(); i > 0; i--) {
                sampleEventTimes += 1;
                samplePointerCoords += motionEvent.getPointerCount();
                std::unique_ptr<MotionEntry> nextInjectedEntry = std::make_unique<
                        MotionEntry>(motionEvent.getId(), injectionState, *sampleEventTimes,
                                     resolvedDeviceId, motionEvent.getSource(), displayId,
                                     policyFlags, motionEvent.getAction(),
                                     motionEvent.getActionButton(), flags,
                                     motionEvent.getMetaState(), motionEvent.getButtonState(),
                                     motionEvent.getClassification(), motionEvent.getXPrecision(),
                                     motionEvent.getYPrecision(),
                                     motionEvent.getRawXCursorPosition(),
                                     motionEvent.getRawYCursorPosition(), motionEvent.getDownTime(),
                                     pointerProperties,
                                     std::vector<PointerCoords>(samplePointerCoords,
                                                                samplePointerCoords +
                                                                        pointerCount));
                transformMotionEntryForInjectionLocked(*nextInjectedEntry,
                                                       motionEvent.getTransform());
                if (mTracer) {
                    nextInjectedEntry->traceTracker =
                            mTracer->traceInboundEvent(*nextInjectedEntry);
                }
                injectedEntries.push(std::move(nextInjectedEntry));
            }
            break;
        }

        default:
            LOG(WARNING) << "Cannot inject " << ftl::enum_string(event->getType()) << " events";
            return InputEventInjectionResult::FAILED;
    }

    bool needWake = false;
    while (!injectedEntries.empty()) {
        LOG_IF(INFO, DEBUG_INJECTION) << "Injecting " << injectedEntries.front()->getDescription();
        needWake |= enqueueInboundEventLocked(std::move(injectedEntries.front()));
        injectedEntries.pop();
    }

    mLock.unlock();

    if (needWake) {
        mLooper->wake();
    }

    InputEventInjectionResult injectionResult;
    { // acquire lock
        std::unique_lock _l(mLock);

        if (syncMode == InputEventInjectionSync::NONE) {
            injectionResult = InputEventInjectionResult::SUCCEEDED;
        } else {
            for (;;) {
                injectionResult = injectionState->injectionResult;
                if (injectionResult != InputEventInjectionResult::PENDING) {
                    break;
                }

                nsecs_t remainingTimeout = endTime - now();
                if (remainingTimeout <= 0) {
                    LOG_IF(INFO, DEBUG_INJECTION) << "injectInputEvent - Timed out waiting for "
                                                     "injection result to become available.";
                    injectionResult = InputEventInjectionResult::TIMED_OUT;
                    break;
                }

                mInjectionResultAvailable.wait_for(_l, std::chrono::nanoseconds(remainingTimeout));
            }

            if (injectionResult == InputEventInjectionResult::SUCCEEDED &&
                syncMode == InputEventInjectionSync::WAIT_FOR_FINISHED) {
                while (injectionState->pendingForegroundDispatches != 0) {
                    LOG_IF(INFO, DEBUG_INJECTION) << "injectInputEvent - Waiting for "
                                                  << injectionState->pendingForegroundDispatches
                                                  << " pending foreground dispatches.";
                    nsecs_t remainingTimeout = endTime - now();
                    if (remainingTimeout <= 0) {
                        LOG_IF(INFO, DEBUG_INJECTION)
                                << "injectInputEvent - Timed out waiting for pending foreground "
                                   "dispatches to finish.";
                        injectionResult = InputEventInjectionResult::TIMED_OUT;
                        break;
                    }

                    mInjectionSyncFinished.wait_for(_l, std::chrono::nanoseconds(remainingTimeout));
                }
            }
        }
    } // release lock

    LOG_IF(INFO, DEBUG_INJECTION) << "injectInputEvent - Finished with result "
                                  << ftl::enum_string(injectionResult);

    return injectionResult;
}

std::unique_ptr<VerifiedInputEvent> InputDispatcher::verifyInputEvent(const InputEvent& event) {
    std::array<uint8_t, 32> calculatedHmac;
    std::unique_ptr<VerifiedInputEvent> result;
    switch (event.getType()) {
        case InputEventType::KEY: {
            const KeyEvent& keyEvent = static_cast<const KeyEvent&>(event);
            VerifiedKeyEvent verifiedKeyEvent = verifiedKeyEventFromKeyEvent(keyEvent);
            result = std::make_unique<VerifiedKeyEvent>(verifiedKeyEvent);
            calculatedHmac = sign(verifiedKeyEvent);
            break;
        }
        case InputEventType::MOTION: {
            const MotionEvent& motionEvent = static_cast<const MotionEvent&>(event);
            VerifiedMotionEvent verifiedMotionEvent =
                    verifiedMotionEventFromMotionEvent(motionEvent);
            result = std::make_unique<VerifiedMotionEvent>(verifiedMotionEvent);
            calculatedHmac = sign(verifiedMotionEvent);
            break;
        }
        default: {
            LOG(ERROR) << "Cannot verify events of type " << ftl::enum_string(event.getType());
            return nullptr;
        }
    }
    if (calculatedHmac == INVALID_HMAC) {
        return nullptr;
    }
    if (0 != CRYPTO_memcmp(calculatedHmac.data(), event.getHmac().data(), calculatedHmac.size())) {
        return nullptr;
    }
    return result;
}

void InputDispatcher::setInjectionResult(const EventEntry& entry,
                                         InputEventInjectionResult injectionResult) {
    if (!entry.injectionState) {
        // Not an injected event.
        return;
    }

    InjectionState& injectionState = *entry.injectionState;
    LOG_IF(INFO, DEBUG_INJECTION) << "Setting input event injection result to "
                                  << ftl::enum_string(injectionResult);

    if (injectionState.injectionIsAsync && !(entry.policyFlags.test(PolicyFlag::FILTERED))) {
        // Log the outcome since the injector did not wait for the injection result.
        switch (injectionResult) {
            case InputEventInjectionResult::SUCCEEDED:
                ALOGV("Asynchronous input event injection succeeded.");
                break;
            case InputEventInjectionResult::TARGET_MISMATCH:
                ALOGV("Asynchronous input event injection target mismatch.");
                break;
            case InputEventInjectionResult::FAILED:
                ALOGW("Asynchronous input event injection failed.");
                break;
            case InputEventInjectionResult::TIMED_OUT:
                ALOGW("Asynchronous input event injection timed out.");
                break;
            case InputEventInjectionResult::PENDING:
                ALOGE("Setting result to 'PENDING' for asynchronous injection");
                break;
        }
    }

    injectionState.injectionResult = injectionResult;
    mInjectionResultAvailable.notify_all();
}

void InputDispatcher::transformMotionEntryForInjectionLocked(
        MotionEntry& entry, const ui::Transform& injectedTransform) const {
    // Input injection works in the logical display coordinate space, but the input pipeline works
    // display space, so we need to transform the injected events accordingly.
    const ui::Transform displayTransform = mWindowInfos.getDisplayTransform(entry.displayId);
    const auto& transformToDisplay = displayTransform.inverse() * injectedTransform;

    if (entry.xCursorPosition != AMOTION_EVENT_INVALID_CURSOR_POSITION &&
        entry.yCursorPosition != AMOTION_EVENT_INVALID_CURSOR_POSITION) {
        const vec2 cursor =
                MotionEvent::calculateTransformedXY(entry.source, transformToDisplay,
                                                    {entry.xCursorPosition, entry.yCursorPosition});
        entry.xCursorPosition = cursor.x;
        entry.yCursorPosition = cursor.y;
    }
    for (uint32_t i = 0; i < entry.getPointerCount(); i++) {
        entry.pointerCoords[i] =
                MotionEvent::calculateTransformedCoords(entry.source, entry.flags,
                                                        transformToDisplay, entry.pointerCoords[i]);
    }
}

void InputDispatcher::incrementPendingForegroundDispatches(const EventEntry& entry) {
    if (entry.injectionState) {
        entry.injectionState->pendingForegroundDispatches += 1;
    }
}

void InputDispatcher::decrementPendingForegroundDispatches(const EventEntry& entry) {
    if (entry.injectionState) {
        entry.injectionState->pendingForegroundDispatches -= 1;

        if (entry.injectionState->pendingForegroundDispatches == 0) {
            mInjectionSyncFinished.notify_all();
        }
    }
}

sp<WindowInfoHandle> InputDispatcher::DispatcherWindowInfo::findWindowHandle(
        const sp<IBinder>& windowHandleToken, std::optional<ui::LogicalDisplayId> displayId) const {
    if (windowHandleToken == nullptr) {
        return nullptr;
    }

    if (!displayId) {
        // Look through all displays.
        for (const auto& [_, windowHandles] : mWindowHandlesByDisplay) {
            for (const sp<WindowInfoHandle>& windowHandle : windowHandles) {
                if (windowHandle->getToken() == windowHandleToken) {
                    return windowHandle;
                }
            }
        }
        return nullptr;
    }

    // Only look through the requested display.
    return findWindowHandleOnDisplay(windowHandleToken, *displayId);
}

sp<WindowInfoHandle> InputDispatcher::DispatcherWindowInfo::findWindowHandleOnConnectedDisplays(
        const sp<IBinder>& windowHandleToken, ui::LogicalDisplayId displayId) const {
    if (windowHandleToken == nullptr) {
        return nullptr;
    }

    sp<WindowInfoHandle> windowHandle;
    for (ui::LogicalDisplayId connectedDisplayId : getConnectedDisplays(displayId)) {
        windowHandle = findWindowHandleOnDisplay(windowHandleToken, connectedDisplayId);
        if (windowHandle != nullptr) {
            return windowHandle;
        }
    }
    return nullptr;
}

bool InputDispatcher::DispatcherWindowInfo::isWindowPresent(
        const sp<WindowInfoHandle>& windowHandle) const {
    for (const auto& [displayId, windowHandles] : mWindowHandlesByDisplay) {
        for (const sp<WindowInfoHandle>& handle : windowHandles) {
            if (handle->getId() == windowHandle->getId() &&
                handle->getToken() == windowHandle->getToken()) {
                if (windowHandle->getInfo()->displayId != displayId) {
                    ALOGE("Found window %s in display %s"
                          ", but it should belong to display %s",
                          windowHandle->getName().c_str(), displayId.toString().c_str(),
                          windowHandle->getInfo()->displayId.toString().c_str());
                }
                return true;
            }
        }
    }
    return false;
}

sp<WindowInfoHandle> InputDispatcher::getFocusedWindowHandleLocked(
        ui::LogicalDisplayId displayId) const {
    sp<IBinder> focusedToken = mFocusResolver.getFocusedWindowToken(displayId);
    return mWindowInfos.findWindowHandle(focusedToken, displayId);
}

void InputDispatcher::DispatcherWindowInfo::setWindowHandlesForDisplay(
        ui::LogicalDisplayId displayId, std::vector<sp<WindowInfoHandle>>&& windowHandles) {
    // Insert or replace
    mWindowHandlesByDisplay[displayId] = std::move(windowHandles);
}

bool InputDispatcher::DispatcherWindowInfo::hasDisplay(ui::LogicalDisplayId displayId) const {
    return mDisplayInfos.find(displayId) != mDisplayInfos.end();
}

void InputDispatcher::DispatcherWindowInfo::setDisplayInfos(
        const std::vector<android::gui::DisplayInfo>& displayInfos) {
    mDisplayInfos.clear();
    for (const auto& displayInfo : displayInfos) {
        mDisplayInfos.emplace(displayInfo.displayId, displayInfo);
    }
}

void InputDispatcher::DispatcherWindowInfo::removeDisplay(ui::LogicalDisplayId displayId) {
    mWindowHandlesByDisplay.erase(displayId);
    mDisplayInfos.erase(displayId);
}

const std::vector<sp<android::gui::WindowInfoHandle>>&
InputDispatcher::DispatcherWindowInfo::getWindowHandlesForDisplay(
        ui::LogicalDisplayId displayId) const {
    static const std::vector<sp<WindowInfoHandle>> EMPTY_WINDOW_HANDLES;
    const auto it = mWindowHandlesByDisplay.find(displayId);
    return it != mWindowHandlesByDisplay.end() ? it->second : EMPTY_WINDOW_HANDLES;
}

void InputDispatcher::DispatcherWindowInfo::forEachWindowHandle(
        std::function<void(const sp<android::gui::WindowInfoHandle>&)> f) const {
    for (const auto& [_, windowHandles] : mWindowHandlesByDisplay) {
        for (const auto& windowHandle : windowHandles) {
            f(windowHandle);
        }
    }
}

void InputDispatcher::DispatcherWindowInfo::forEachDisplayId(
        std::function<void(ui::LogicalDisplayId)> f) const {
    for (const auto& [displayId, _] : mWindowHandlesByDisplay) {
        f(displayId);
    }
}

ui::Transform InputDispatcher::DispatcherWindowInfo::getDisplayTransform(
        ui::LogicalDisplayId displayId) const {
    auto displayInfoIt = mDisplayInfos.find(displayId);
    return displayInfoIt != mDisplayInfos.end() ? displayInfoIt->second.transform
                                                : kIdentityTransform;
}

ui::Transform InputDispatcher::DispatcherWindowInfo::getRawTransform(
        const android::gui::WindowInfo& windowInfo,
        std::optional<ui::LogicalDisplayId> pointerDisplayId) const {
    // TODO(b/383092013): Handle TOPOLOGY_AWARE window flag.
    // For now, we assume all windows are topology-aware and can handle cross-display streams.
    if (pointerDisplayId.has_value() && *pointerDisplayId != windowInfo.displayId) {
        // Sending pointer to a different display than the window. This is a
        // cross-display drag gesture, use the new display's transform if window is topology aware.
        // Otherwise use the window's display coordinate space.
        if (windowInfo.inputConfig.test(WindowInfo::InputConfig::DISPLAY_TOPOLOGY_AWARE)) {
            return getDisplayTransform(*pointerDisplayId);
        } else {
            // If the window is not topology aware it will receive event in its own display's
            // coordinate space.
            return getCrossDisplayTransform(/*sourceDisplay=*/pointerDisplayId.value(),
                                            /*destinationDisplay=*/windowInfo.displayId);
        }
    }
    // If the window has a cloneLayerStackTransform, always use it as the transform for the "getRaw"
    // APIs. If not, fall back to using the DisplayInfo transform of the window's display
    if (windowInfo.cloneLayerStackTransform) {
        return *windowInfo.cloneLayerStackTransform;
    }
    return getDisplayTransform(windowInfo.displayId);
}

bool InputDispatcher::DispatcherWindowInfo::windowAcceptsTouchAt(const gui::WindowInfo& windowInfo,
                                                                 ui::LogicalDisplayId displayId,
                                                                 float x, float y,
                                                                 bool isStylus) const {
    const auto inputConfig = windowInfo.inputConfig;
    if (windowInfo.displayId != displayId ||
        inputConfig.test(WindowInfo::InputConfig::NOT_VISIBLE)) {
        return false;
    }
    const bool windowCanInterceptTouch = isStylus && windowInfo.interceptsStylus();
    if (inputConfig.test(WindowInfo::InputConfig::NOT_TOUCHABLE) && !windowCanInterceptTouch) {
        return false;
    }

    // Window Manager works in the logical display coordinate space. When it specifies bounds for a
    // window as (l, t, r, b), the range of x in [l, r) and y in [t, b) are considered to be inside
    // the window. Points on the right and bottom edges should not be inside the window, so we need
    // to be careful about performing a hit test when the display is rotated, since the "right" and
    // "bottom" of the window will be different in the display (un-rotated) space compared to in the
    // logical display in which WM determined the bounds. Perform the hit test in the logical
    // display space to ensure these edges are considered correctly in all orientations.
    const ui::Transform& displayTransform = getDisplayTransform(windowInfo.displayId);
    const auto touchableRegion = displayTransform.transform(windowInfo.touchableRegion);
    const auto p = displayTransform.transform(x, y);
    if (!touchableRegion.contains(std::floor(p.x), std::floor(p.y))) {
        return false;
    }
    return true;
}

ui::Transform InputDispatcher::DispatcherWindowInfo::getCrossDisplayTransform(
        ui::LogicalDisplayId sourceDisplay, ui::LogicalDisplayId destinationDisplay) const {
    const ui::Transform sourceTransform = getDisplayTransform(sourceDisplay);
    return mTopology.globalDpToLocalPxTransform(destinationDisplay) *
            (mTopology.localPxToGlobalDpTransform(sourceDisplay) * sourceTransform);
}

ui::LogicalDisplayId InputDispatcher::DispatcherWindowInfo::getPrimaryDisplayId(
        ui::LogicalDisplayId displayId) const {
    if (mTopology.graph.contains(displayId)) {
        return mTopology.primaryDisplayId;
    }
    return displayId;
}

bool InputDispatcher::DispatcherWindowInfo::areDisplaysConnected(
        ui::LogicalDisplayId display1, ui::LogicalDisplayId display2) const {
    return display1 == display2 ||
            (mTopology.graph.contains(display1) && mTopology.graph.contains(display2));
}

std::string InputDispatcher::DispatcherWindowInfo::dumpDisplayAndWindowInfo() const {
    std::string dump;
    if (!mWindowHandlesByDisplay.empty()) {
        for (const auto& [displayId, windowHandles] : mWindowHandlesByDisplay) {
            dump += "Display: " + displayId.toString() + "\n";
            if (const auto& it = mDisplayInfos.find(displayId); it != mDisplayInfos.end()) {
                const auto& displayInfo = it->second;
                dump += StringPrintf(INDENT "logicalSize=%dx%d\n", displayInfo.logicalWidth,
                                     displayInfo.logicalHeight);
                displayInfo.transform.dump(dump, "transform", INDENT3);
            } else {
                dump += INDENT "No DisplayInfo found!\n";
            }

            if (!windowHandles.empty()) {
                dump += INDENT "Windows:\n";
                for (size_t i = 0; i < windowHandles.size(); i++) {
                    dump += StringPrintf(INDENT2 "%zu: %s", i,
                                         streamableToString(*windowHandles[i]).c_str());
                }
            } else {
                dump += INDENT "Windows: <none>\n";
            }
        }
    } else {
        dump += "Displays: <none>\n";
    }
    dump += StringPrintf("mMaximumObscuringOpacityForTouch: %f\n",
                         mMaximumObscuringOpacityForTouch);
    dump += "DisplayTopologyGraph:\n";
    dump += addLinePrefix(mTopology.dump(), INDENT);
    dump += "\n";
    return dump;
}

std::vector<ui::LogicalDisplayId> InputDispatcher::DispatcherWindowInfo::getConnectedDisplays(
        ui::LogicalDisplayId displayId) const {
    if (!mTopology.graph.contains(displayId)) {
        return {displayId};
    }

    std::vector<ui::LogicalDisplayId> connectedDisplays;
    for (auto it : mTopology.graph) {
        connectedDisplays.push_back(it.first);
    }
    return connectedDisplays;
}

sp<WindowInfoHandle> InputDispatcher::DispatcherWindowInfo::findWindowHandleOnDisplay(
        const sp<IBinder>& windowHandleToken, ui::LogicalDisplayId displayId) const {
    for (const sp<WindowInfoHandle>& windowHandle : getWindowHandlesForDisplay(displayId)) {
        if (windowHandle->getToken() == windowHandleToken) {
            return windowHandle;
        }
    }
    return nullptr;
}

bool InputDispatcher::DispatcherTouchState::canWindowReceiveMotion(
        const sp<android::gui::WindowInfoHandle>& window,
        const android::inputdispatcher::MotionEntry& motionEntry) const {
    const WindowInfo& info = *window->getInfo();

    if (info.touchOcclusionMode == TouchOcclusionMode::USE_OPACITY && info.alpha < 0.5f) {
        LOG(INFO) << "Not sending motion to " << window->getName() << ", window opacity="
            << info.alpha << " is below the threshold";
        return false;
    }

    // Skip spy window targets that are not valid for targeted injection.
    if (const auto err = verifyTargetedInjection(window, motionEntry); err) {
        return false;
    }

    if (info.inputConfig.test(WindowInfo::InputConfig::PAUSE_DISPATCHING)) {
        ALOGI("Not sending touch event to %s because it is paused", window->getName().c_str());
        return false;
    }

    if (info.inputConfig.test(WindowInfo::InputConfig::NO_INPUT_CHANNEL)) {
        ALOGW("Not sending touch gesture to %s because it has config NO_INPUT_CHANNEL",
              window->getName().c_str());
        return false;
    }

    std::shared_ptr<Connection> connection = mConnectionManager.getConnection(window->getToken());
    if (connection == nullptr) {
        ALOGW("Not sending touch to %s because there's no corresponding connection",
              window->getName().c_str());
        return false;
    }

    if (!connection->responsive) {
        ALOGW("Not sending touch to %s because it is not responsive", window->getName().c_str());
        return false;
    }

    // Drop events that can't be trusted due to occlusion
    const auto [x, y] = resolveTouchedPosition(motionEntry);
    DispatcherWindowInfo::TouchOcclusionInfo occlusionInfo =
            mWindowInfos.computeTouchOcclusionInfo(window, x, y);
    if (!mWindowInfos.isTouchTrusted(occlusionInfo)) {
        if (DEBUG_TOUCH_OCCLUSION) {
            ALOGD("Stack of obscuring windows during untrusted touch (%.1f, %.1f):", x, y);
            for (const auto& log : occlusionInfo.debugInfo) {
                ALOGD("%s", log.c_str());
            }
        }
        ALOGW("Dropping untrusted touch event due to %s/%s", occlusionInfo.obscuringPackage.c_str(),
              occlusionInfo.obscuringUid.toString().c_str());
        return false;
    }

    // Drop touch events if requested by input feature
    if (shouldDropInput(motionEntry, window, mWindowInfos)) {
        return false;
    }

    // Ignore touches if stylus is down anywhere on screen
    if (info.inputConfig.test(WindowInfo::InputConfig::GLOBAL_STYLUS_BLOCKS_TOUCH) &&
        isStylusActiveInDisplay(info.displayId)) {
        LOG(INFO) << "Dropping touch from " << window->getName() << " because stylus is active";
        return false;
    }

    return true;
}

void InputDispatcher::updateWindowHandlesForDisplayLocked(
        const std::vector<sp<WindowInfoHandle>>& windowInfoHandles,
        ui::LogicalDisplayId displayId) {
    if (windowInfoHandles.empty()) {
        // Remove all handles on a display if there are no windows left.
        mWindowInfos.removeDisplay(displayId);
        return;
    }

    // Since we compare the pointer of input window handles across window updates, we need
    // to make sure the handle object for the same window stays unchanged across updates.
    const std::vector<sp<WindowInfoHandle>>& oldHandles =
            mWindowInfos.getWindowHandlesForDisplay(displayId);
    std::unordered_map<int32_t /*id*/, sp<WindowInfoHandle>> oldHandlesById;
    for (const sp<WindowInfoHandle>& handle : oldHandles) {
        oldHandlesById[handle->getId()] = handle;
    }

    std::vector<sp<WindowInfoHandle>> newHandles;
    for (const sp<WindowInfoHandle>& handle : windowInfoHandles) {
        const WindowInfo* info = handle->getInfo();

        if (info->displayId != displayId) {
            ALOGE("Window %s updated by wrong display %s, should belong to display %s",
                  handle->getName().c_str(), displayId.toString().c_str(),
                  info->displayId.toString().c_str());
            continue;
        }

        if (auto it = oldHandlesById.find(handle->getId());
            it != oldHandlesById.end() && it->second->getToken() == handle->getToken()) {
            const sp<WindowInfoHandle>& oldHandle = it->second;
            oldHandle->updateFrom(handle);
            newHandles.push_back(oldHandle);
        } else {
            newHandles.push_back(handle);
        }
    }

    mWindowInfos.setWindowHandlesForDisplay(displayId, std::move(newHandles));
}

/**
 * Called from InputManagerService, with map consisting of window handle list by displayId that can
 * receive input. A window handle contains information about InputChannel, Touch Region, Types,
 * Focused, ...
 *
 * If sent an empty list for a display, removes all handles from the specific display.
 * For focused handle, check if need to change and send a cancel event to previous one.
 * For removed handle, check if need to send a cancel event if already in touch.
 *
 * Any existing displays missing from the map are excluded from the operation remain unchanged.
 */
void InputDispatcher::setInputWindowsLocked(
        const std::flat_map<ui::LogicalDisplayId, std::vector<sp<WindowInfoHandle>>>&
                handlesPerDisplay) {
    if (DEBUG_FOCUS) {
        for (const auto& [displayId, windowInfoHandles] : handlesPerDisplay) {
            std::string windowList;
            for (const sp<WindowInfoHandle>& iwh : windowInfoHandles) {
                windowList += iwh->getName() + " ";
            }
            LOG(INFO) << "setInputWindows displayId=" << displayId << " " << windowList;
        }
    }
    ScopedSyntheticEventTracer traceContext(mTracer);

    std::flat_map<ui::LogicalDisplayId, std::vector<sp<WindowInfoHandle>>> updatedWindowsByDisplay;
    std::vector<sp<WindowInfoHandle>> oldWindowHandles;
    std::flat_map<ui::LogicalDisplayId, sp<WindowInfoHandle>> oldFocusedWindows;

    // Phase 1: Update window handles and capture old focus states.
    for (const auto& [displayId, windowInfoHandles] : handlesPerDisplay) {
        oldFocusedWindows[displayId] = getFocusedWindowHandleLocked(displayId);

        // Copy old handles for release if they are no longer present.
        const std::vector<sp<WindowInfoHandle>> oldHandles =
                mWindowInfos.getWindowHandlesForDisplay(displayId);
        oldWindowHandles.insert(oldWindowHandles.end(), oldHandles.begin(), oldHandles.end());

        dispatchTouchModeToNewlyVisibleWindowsLocked(displayId, oldHandles, windowInfoHandles);
        updateWindowHandlesForDisplayLocked(windowInfoHandles, displayId);
        updatedWindowsByDisplay[displayId] = mWindowInfos.getWindowHandlesForDisplay(displayId);
    }

    // Phase 2: Update focus based on the new window configuration.
    std::vector<FocusResolver::FocusChanges> allChanges =
            mFocusResolver.setInputWindows(updatedWindowsByDisplay);
    for (const auto& change : allChanges) {
        sp<WindowInfoHandle> oldFocusedWindow = nullptr;
        if (auto it = oldFocusedWindows.find(change.displayId); it != oldFocusedWindows.end()) {
            oldFocusedWindow = it->second;
        }
        onFocusChangedLocked(change, traceContext.getTracker(), oldFocusedWindow);
    }

    // Phase 3: Update touch and drag states based on the window changes.
    for (const auto& [displayId, _] : handlesPerDisplay) {
        const std::vector<sp<WindowInfoHandle>>& windowHandles =
                mWindowInfos.getWindowHandlesForDisplay(displayId);
        const std::list<CancellationOptions> cancellations =
                mTouchStates.updateFromWindowInfo(displayId, traceContext.getTracker());
        for (const auto& cancellationOption : cancellations) {
            synthesizeCancellationEventsForWindowLocked(cancellationOption);
        }

        // If drag window is gone, it would receive a cancel event and broadcast the DRAG_END. We
        // could just clear the state here.
        if (mDragState && mDragState->dragWindow->getInfo()->displayId == displayId &&
            std::find(windowHandles.begin(), windowHandles.end(), mDragState->dragWindow) ==
                    windowHandles.end()) {
            ALOGI("Drag window went away: %s", mDragState->dragWindow->getName().c_str());
            sendDropWindowCommandLocked(nullptr, /*location=*/{0, 0}, /*rawLocation=*/{0, 0},
                                        mDragState->metaState);
            mDragState.reset();
        }
    }

    // Phase 4: Release channels for windows that are no longer present.
    // This ensures that unused input channels are released promptly.
    // Otherwise, they might stick around until the window handle is destroyed
    // which might not happen until the next GC.
    for (const sp<WindowInfoHandle>& oldWindowHandle : oldWindowHandles) {
        if (!mWindowInfos.isWindowPresent(oldWindowHandle)) {
            LOG_IF(INFO, DEBUG_FOCUS) << "Window went away: " << oldWindowHandle->getName();
            oldWindowHandle->releaseChannel();
        }
    }

    mWindowInfosCondition.notify_all();
}

std::list<CancellationOptions> InputDispatcher::DispatcherTouchState::updateFromWindowInfo(
        ui::LogicalDisplayId displayId,
        const std::unique_ptr<trace::EventTrackerInterface>& traceTracker) {
    std::list<CancellationOptions> cancellations;
    forTouchAndCursorStatesOnDisplay(displayId, [&](TouchState& state) {
        cancellations.splice(cancellations.end(),
                             eraseRemovedWindowsFromWindowInfo(state, displayId, traceTracker));
        cancellations.splice(cancellations.end(),
                             updateHoveringStateFromWindowInfo(state, displayId, traceTracker));
        return false;
    });
    return cancellations;
}

std::list<CancellationOptions>
InputDispatcher::DispatcherTouchState::eraseRemovedWindowsFromWindowInfo(
        TouchState& state, ui::LogicalDisplayId displayId,
        const std::unique_ptr<trace::EventTrackerInterface>& traceTracker) {
    std::list<CancellationOptions> cancellations;
    for (auto it = state.windows.begin(); it != state.windows.end();) {
        TouchedWindow& touchedWindow = *it;
        if (mWindowInfos.isWindowPresent(touchedWindow.windowHandle)) {
            it++;
            continue;
        }
        LOG(INFO) << "Touched window was removed: " << touchedWindow.windowHandle->getName()
                  << " in display #" << displayId;
        cancellations.emplace_back(CancellationOptions::Mode::CANCEL_POINTER_EVENTS,
                                   "touched window was removed", touchedWindow.windowHandle,
                                   traceTracker);
        // Since we are about to drop the touch, cancel the events for the wallpaper as well.
        if (touchedWindow.targetFlags.test(InputTarget::Flags::FOREGROUND) &&
            touchedWindow.windowHandle->getInfo()->inputConfig.test(
                    gui::WindowInfo::InputConfig::DUPLICATE_TOUCH_TO_WALLPAPER)) {
            for (const DeviceId deviceId : touchedWindow.getTouchingDeviceIds()) {
                if (const auto& ww = state.getWallpaperWindow(deviceId); ww != nullptr) {
                    cancellations.emplace_back(CancellationOptions::Mode::CANCEL_POINTER_EVENTS,
                                               "touched window was removed", ww, deviceId,
                                               traceTracker);
                }
            }
        }
        it = state.windows.erase(it);
    }
    return cancellations;
}

std::list<CancellationOptions>
InputDispatcher::DispatcherTouchState::updateHoveringStateFromWindowInfo(
        TouchState& state, ui::LogicalDisplayId displayId,
        const std::unique_ptr<trace::EventTrackerInterface>& traceTracker) {
    std::list<CancellationOptions> cancellations;
    // Check if the hovering should stop because the window is no longer eligible to receive it
    // (for example, if the touchable region changed)
    for (TouchedWindow& touchedWindow : state.windows) {
        const gui::WindowInfo& windowInfo = *touchedWindow.windowHandle->getInfo();
        std::vector<DeviceId> erasedDevices = touchedWindow.eraseHoveringPointersIf(
                [&](const PointerProperties& properties, float x, float y) {
                    const bool isStylus = properties.toolType == ToolType::STYLUS;
                    // The touchstate's displayId may be different from window's display on the
                    // connected-displays, for this reason we use use window's displayId here.
                    const bool stillAcceptsTouch =
                            mWindowInfos.windowAcceptsTouchAt(windowInfo, windowInfo.displayId, x,
                                                              y, isStylus);
                    return !stillAcceptsTouch;
                });

        for (DeviceId deviceId : erasedDevices) {
            cancellations.emplace_back(CancellationOptions::Mode::CANCEL_HOVER_EVENTS,
                                       "WindowInfo changed", touchedWindow.windowHandle, deviceId,
                                       traceTracker);
        }
    }
    return cancellations;
}

void InputDispatcher::setFocusedApplication(
        ui::LogicalDisplayId displayId,
        const std::shared_ptr<InputApplicationHandle>& inputApplicationHandle) {
    LOG_IF(INFO, DEBUG_FOCUS) << "setFocusedApplication displayId=" << displayId.toString() << " "
                              << (inputApplicationHandle ? inputApplicationHandle->getName()
                                                         : "<nullptr>");
    { // acquire lock
        std::scoped_lock _l(mLock);
        setFocusedApplicationLocked(displayId, inputApplicationHandle);
    } // release lock

    // Wake up poll loop since it may need to make new input dispatching choices.
    mLooper->wake();
}

void InputDispatcher::setFocusedApplicationLocked(
        ui::LogicalDisplayId displayId,
        const std::shared_ptr<InputApplicationHandle>& inputApplicationHandle) {
    std::shared_ptr<InputApplicationHandle> oldFocusedApplicationHandle =
            getValueByKey(mFocusedApplicationHandlesByDisplay, displayId);

    if (sharedPointersEqual(oldFocusedApplicationHandle, inputApplicationHandle)) {
        return; // This application is already focused. No need to wake up or change anything.
    }

    // Set the new application handle.
    if (inputApplicationHandle != nullptr) {
        mFocusedApplicationHandlesByDisplay[displayId] = inputApplicationHandle;
    } else {
        mFocusedApplicationHandlesByDisplay.erase(displayId);
    }

    // No matter what the old focused application was, stop waiting on it because it is
    // no longer focused.
    resetNoFocusedWindowTimeoutLocked();
}

void InputDispatcher::setMinTimeBetweenUserActivityPokes(std::chrono::milliseconds interval) {
    if (interval.count() < 0) {
        LOG_ALWAYS_FATAL("Minimum time between user activity pokes should be >= 0");
    }
    std::scoped_lock _l(mLock);
    mMinTimeBetweenUserActivityPokes = interval;
}

/**
 * Sets the focused display, which is responsible for receiving focus-dispatched input events where
 * the display not specified.
 *
 * We track any unreleased events for each window. If a window loses the ability to receive the
 * released event, we will send a cancel event to it. So when the focused display is changed, we
 * cancel all the unreleased display-unspecified events for the focused window on the old focused
 * display. The display-specified events won't be affected.
 */
void InputDispatcher::setFocusedDisplay(ui::LogicalDisplayId displayId) {
    { // acquire lock
        std::scoped_lock _l(mLock);
        ScopedSyntheticEventTracer traceContext(mTracer);

        if (mFocusedDisplayId != displayId) {
            std::string message = std::string("Focusing display ") + displayId.toString();
            android_log_event_list(LOGTAG_INPUT_FOCUS) << message << LOG_ID_EVENTS;
            PROTOLOG_I("INPUT_FOCUS", "%s", message.c_str());

            sp<IBinder> oldFocusedWindowToken =
                    mFocusResolver.getFocusedWindowToken(mFocusedDisplayId);
            if (oldFocusedWindowToken != nullptr) {
                const auto windowHandle =
                        mWindowInfos.findWindowHandle(oldFocusedWindowToken, mFocusedDisplayId);
                if (windowHandle == nullptr) {
                    LOG(FATAL) << __func__ << ": Previously focused token did not have a window";
                }
                CancellationOptions
                        options(CancellationOptions::Mode::CANCEL_NON_POINTER_EVENTS,
                                "The display which contains this window no longer has focus.",
                                windowHandle, traceContext.getTracker());
                options.displayId = ui::LogicalDisplayId::INVALID;
                synthesizeCancellationEventsForWindowLocked(options);
            }
            mFocusedDisplayId = displayId;
            // Enqueue a command to run outside the lock to tell the policy that the focused display
            // changed.
            auto command = [this]() REQUIRES(mLock) {
                scoped_unlock unlock(mLock);
                mPolicy.notifyFocusedDisplayChanged(mFocusedDisplayId);
            };
            postCommandLocked(std::move(command));

            // Only a window on the focused display can have Pointer Capture, so disable the active
            // Pointer Capture session if there is one, since the focused display changed.
            disablePointerCaptureForcedLocked();

            // Find new focused window and validate
            sp<IBinder> newFocusedWindowToken = mFocusResolver.getFocusedWindowToken(displayId);
            sendFocusChangedCommandLocked(oldFocusedWindowToken, newFocusedWindowToken);
        }
    } // release lock

    // Wake up poll loop since it may need to make new input dispatching choices.
    mLooper->wake();
}

void InputDispatcher::setInputDispatchMode(bool enabled, bool frozen) {
    LOG_IF(INFO, DEBUG_FOCUS) << "setInputDispatchMode: enabled=" << enabled
                              << ", frozen=" << frozen;

    bool changed;
    { // acquire lock
        std::scoped_lock _l(mLock);

        if (mDispatchEnabled != enabled || mDispatchFrozen != frozen) {
            if (mDispatchFrozen && !frozen) {
                resetNoFocusedWindowTimeoutLocked();
            }

            if (mDispatchEnabled && !enabled) {
                resetAndDropEverythingLocked("dispatcher is being disabled");
            }

            mDispatchEnabled = enabled;
            mDispatchFrozen = frozen;
            changed = true;
        } else {
            changed = false;
        }
    } // release lock

    if (changed) {
        // Wake up poll loop since it may need to make new input dispatching choices.
        mLooper->wake();
    }
}

void InputDispatcher::setInputFilterEnabled(bool enabled) {
    LOG_IF(INFO, DEBUG_FOCUS) << "setInputFilterEnabled: enabled=" << enabled;

    { // acquire lock
        std::scoped_lock _l(mLock);

        if (mInputFilterEnabled == enabled) {
            return;
        }

        mInputFilterEnabled = enabled;
        resetAndDropEverythingLocked("input filter is being enabled or disabled");
    } // release lock

    // Wake up poll loop since there might be work to do to drop everything.
    mLooper->wake();
}

bool InputDispatcher::setInTouchMode(bool inTouchMode, gui::Pid pid, gui::Uid uid,
                                     bool hasPermission, ui::LogicalDisplayId displayId) {
    bool needWake = false;
    {
        std::scoped_lock lock(mLock);
        LOG_IF(INFO, DEBUG_TOUCH_MODE)
                << "Request to change touch mode to " << toString(inTouchMode)
                << " (calling pid=" << pid.toString() << ", uid=" << uid.toString()
                << ", hasPermission=" << toString(hasPermission)
                << ", target displayId=" << displayId.toString()
                << ", mTouchModePerDisplay[displayId]="
                << (mTouchModePerDisplay.count(displayId) == 0
                            ? "not set"
                            : std::to_string(mTouchModePerDisplay[displayId]))
                << ")";

        auto touchModeIt = mTouchModePerDisplay.find(displayId);
        if (touchModeIt != mTouchModePerDisplay.end() && touchModeIt->second == inTouchMode) {
            return false;
        }
        if (!hasPermission) {
            if (!focusedWindowIsOwnedByLocked(pid, uid) &&
                !recentWindowsAreOwnedByLocked(displayId, pid, uid)) {
                ALOGD("Touch mode switch rejected, caller (pid=%s, uid=%s) doesn't own the focused "
                      "window nor none of the previously interacted window",
                      pid.toString().c_str(), uid.toString().c_str());
                return false;
            }
        }
        mTouchModePerDisplay[displayId] = inTouchMode;
        auto entry = std::make_unique<TouchModeEntry>(mIdGenerator.nextId(), now(), inTouchMode,
                                                      displayId);
        needWake = enqueueInboundEventLocked(std::move(entry));
    } // release lock

    if (needWake) {
        mLooper->wake();
    }
    return true;
}

bool InputDispatcher::focusedWindowIsOwnedByLocked(gui::Pid pid, gui::Uid uid) {
    const sp<IBinder> focusedToken = mFocusResolver.getFocusedWindowToken(mFocusedDisplayId);
    if (focusedToken == nullptr) {
        return false;
    }
    sp<WindowInfoHandle> windowHandle = mWindowInfos.findWindowHandle(focusedToken);
    return isWindowOwnedBy(windowHandle, pid, uid);
}

bool InputDispatcher::recentWindowsAreOwnedByLocked(ui::LogicalDisplayId displayId, gui::Pid pid,
                                                    gui::Uid uid) {
    const auto& it = mInteractionConnectionTokensByDisplay.find(displayId);
    if (it == mInteractionConnectionTokensByDisplay.end()) {
        return false;
    }
    const auto& interactionConnectionTokens = it->second;
    return std::find_if(interactionConnectionTokens.begin(), interactionConnectionTokens.end(),
                        [&](const sp<IBinder>& connectionToken) REQUIRES(mLock) {
                            const sp<WindowInfoHandle> windowHandle =
                                    mWindowInfos.findWindowHandle(connectionToken);
                            return isWindowOwnedBy(windowHandle, pid, uid);
                        }) != interactionConnectionTokens.end();
}

void InputDispatcher::setMaximumObscuringOpacityForTouch(float opacity) {
    std::scoped_lock lock(mLock);
    mWindowInfos.setMaximumObscuringOpacityForTouch(opacity);
}

bool InputDispatcher::transferTouchGesture(const sp<IBinder>& fromToken, const sp<IBinder>& toToken,
                                           bool isDragDrop, bool transferEntireGesture) {
    if (fromToken == toToken) {
        LOG_IF(INFO, DEBUG_FOCUS) << "Trivial transfer to same window.";
        return true;
    }

    { // acquire lock
        std::scoped_lock _l(mLock);

        ScopedSyntheticEventTracer traceContext(mTracer);
        auto&& result =
                mTouchStates.transferTouchGesture(fromToken, toToken, isDragDrop,
                                                  transferEntireGesture, traceContext.getTracker());
        if (!result.has_value()) {
            return false;
        }

        const auto& [toWindowHandle, deviceId, pointers, cancellations, pointerDowns] =
                result.value();

        for (const auto& cancellationOption : cancellations) {
            synthesizeCancellationEventsForWindowLocked(cancellationOption);
        }

        for (const auto& pointerDownArgs : pointerDowns) {
            synthesizePointerDownEventsForConnectionLocked(pointerDownArgs.downTimeInTarget,
                                                           pointerDownArgs.connection,
                                                           pointerDownArgs.targetFlags,
                                                           traceContext.getTracker());
        }

        // Store the dragging window.
        if (isDragDrop) {
            // Track the pointer id for drag window and generate the drag state.
            const size_t id = pointers.begin()->id;
            mDragState = std::make_unique<DragState>(toWindowHandle, deviceId, id);
        }
    } // release lock

    // Wake up poll loop since it may need to make new input dispatching choices.
    mLooper->wake();
    return true;
}

std::optional<std::tuple<sp<gui::WindowInfoHandle>, DeviceId, std::vector<PointerProperties>,
                         std::list<CancellationOptions>,
                         std::list<InputDispatcher::DispatcherTouchState::PointerDownArgs>>>
InputDispatcher::DispatcherTouchState::transferTouchGesture(
        const sp<android::IBinder>& fromToken, const sp<android::IBinder>& toToken, bool isDragDrop,
        bool transferEntireGesture,
        const std::unique_ptr<trace::EventTrackerInterface>& traceTracker) {
    // Find the target touch state and touched window by fromToken.
    auto touchStateWindowAndDisplay = findTouchStateWindowAndDisplay(fromToken);
    if (!touchStateWindowAndDisplay.has_value()) {
        LOG(INFO) << "Touch transfer failed because fromToken " << fromToken.get()
                  << " is not being touched. dump: " << dump();
        return std::nullopt;
    }

    auto [state, touchedWindow, displayId] = touchStateWindowAndDisplay.value();
    std::set<DeviceId> deviceIds = touchedWindow.getTouchingDeviceIds();
    if (deviceIds.size() != 1) {
        LOG(INFO) << "Can't transfer touch. Currently touching devices: "
                  << dumpContainer(deviceIds) << " for window: " << touchedWindow.dump();
        return std::nullopt;
    }
    const DeviceId deviceId = *deviceIds.begin();

    const sp<WindowInfoHandle> fromWindowHandle = touchedWindow.windowHandle;
    // TouchState displayId may not be same as window displayId, we need to lookup for toToken on
    // all connected displays.
    const sp<WindowInfoHandle> toWindowHandle =
            mWindowInfos.findWindowHandleOnConnectedDisplays(toToken, displayId);
    if (!toWindowHandle) {
        LOG(WARNING) << "Cannot transfer touch because the transfer target window " << toToken.get()
                     << " was not found. dump: " << dump();
        return std::nullopt;
    }

    // Erase old window.
    ftl::Flags<InputTarget::Flags> oldTargetFlags = touchedWindow.targetFlags;
    std::vector<PointerProperties> pointers = touchedWindow.getTouchingPointers(deviceId);

    if (isDragDrop && pointers.size() != 1) {
        LOG(WARNING) << "Drag and drop can only start when there is exactly 1 pointer. "
                     << "Actual pointer count: " << pointers.size() << " for "
                     << fromWindowHandle->getName();
        return std::nullopt;
    }

    state.removeWindowByToken(fromToken);

    LOG_IF(INFO, DEBUG_FOCUS) << __func__ << ": fromWindowHandle=" << fromWindowHandle->getName()
                              << ", toWindowHandle=" << toWindowHandle->getName();

    // Add new window.
    nsecs_t downTimeInTarget = now();
    ftl::Flags<InputTarget::Flags> newTargetFlags = oldTargetFlags & (InputTarget::Flags::SPLIT);
    if (canReceiveForegroundTouches(*toWindowHandle->getInfo())) {
        newTargetFlags |= InputTarget::Flags::FOREGROUND;
    }
    // Transferring touch focus using this API should not effect the focused window.
    newTargetFlags |= InputTarget::Flags::NO_FOCUS_CHANGE;
    sp<IBinder> forwardingWindowToken;
    if (transferEntireGesture) {
        forwardingWindowToken = fromToken;
    }
    state.addOrUpdateWindow(toWindowHandle, InputTarget::DispatchMode::AS_IS, newTargetFlags,
                            deviceId, pointers, downTimeInTarget, forwardingWindowToken);

    // Synthesize cancel for old window and down for new window.
    std::shared_ptr<Connection> fromConnection = mConnectionManager.getConnection(fromToken);
    std::shared_ptr<Connection> toConnection = mConnectionManager.getConnection(toToken);
    std::list<CancellationOptions> cancellations;
    std::list<PointerDownArgs> pointerDowns;
    if (fromConnection != nullptr && toConnection != nullptr) {
        fromConnection->inputState.mergePointerStateTo(toConnection->inputState);
        cancellations.emplace_back(CancellationOptions::Mode::CANCEL_POINTER_EVENTS,
                                   "transferring touch from this window to another window",
                                   fromWindowHandle, traceTracker);

        // Check if the wallpaper window should deliver the corresponding event.
        auto&& [wallpaperCancellations, wallpaperPointerDowns] =
                transferWallpaperTouch(fromWindowHandle, toWindowHandle, state, deviceId, pointers,
                                       oldTargetFlags, newTargetFlags, traceTracker);

        cancellations.splice(cancellations.end(), wallpaperCancellations);
        pointerDowns.splice(pointerDowns.end(), wallpaperPointerDowns);

        // Because new window may have a wallpaper window, it will merge input state from it
        // parent window, after this the firstNewPointerIdx in input state will be reset, then
        // it will cause new move event be thought inconsistent, so we should synthesize the
        // down event after it reset.
        pointerDowns.emplace_back(downTimeInTarget, toConnection, newTargetFlags);
    }

    return std::make_tuple(toWindowHandle, deviceId, pointers, std::move(cancellations),
                           pointerDowns);
}

/**
 * Get the touched foreground window on the given display.
 * Return null if there are no windows touched on that display, or if more than one foreground
 * window is being touched.
 */
sp<WindowInfoHandle> InputDispatcher::DispatcherTouchState::findTouchedForegroundWindow(
        ui::LogicalDisplayId displayId) const {
    sp<WindowInfoHandle> touchedForegroundWindow;
    forTouchAndCursorStatesOnDisplay(displayId, [&](const TouchState& state) {
        // If multiple foreground windows are touched, return nullptr
        for (const TouchedWindow& window : state.windows) {
            if (window.targetFlags.test(InputTarget::Flags::FOREGROUND)) {
                if (touchedForegroundWindow != nullptr) {
                    ALOGI("Two or more foreground windows: %s and %s",
                          touchedForegroundWindow->getName().c_str(),
                          window.windowHandle->getName().c_str());
                    touchedForegroundWindow = nullptr;
                    return true;
                }
                touchedForegroundWindow = window.windowHandle;
            }
        }
        return false;
    });
    ALOGI_IF(touchedForegroundWindow == nullptr,
             "No touch state or no touched foreground window on display %d", displayId.val());
    return touchedForegroundWindow;
}

// Binder call
bool InputDispatcher::transferTouchOnDisplay(const sp<IBinder>& destChannelToken,
                                             ui::LogicalDisplayId displayId) {
    sp<IBinder> fromToken;
    { // acquire lock
        std::scoped_lock _l(mLock);
        sp<WindowInfoHandle> toWindowHandle =
                mWindowInfos.findWindowHandle(destChannelToken, displayId);
        if (toWindowHandle == nullptr) {
            LOG(WARNING) << "Could not find window associated with token=" << destChannelToken.get()
                         << " on display " << displayId.toString();
            return false;
        }

        sp<WindowInfoHandle> from = mTouchStates.findTouchedForegroundWindow(displayId);
        if (from == nullptr) {
            ALOGE("Could not find a source window in %s for %p", __func__, destChannelToken.get());
            return false;
        }

        fromToken = from->getToken();
    } // release lock

    return transferTouchGesture(fromToken, destChannelToken, /*isDragDrop=*/false,
                                /*transferEntireGesture=*/false);
}

bool InputDispatcher::waitForWindow(const sp<IBinder>& windowToken,
                                    std::chrono::nanoseconds timeout) const {
    std::unique_lock _l(mLock);
    return mWindowInfosCondition.wait_for(_l, timeout, [&]() REQUIRES(mLock) {
        return mWindowInfos.findWindowHandle(windowToken) != nullptr;
    });
}

void InputDispatcher::resetAndDropEverythingLocked(const char* reason) {
    LOG_IF(INFO, DEBUG_FOCUS) << "Resetting and dropping all events (" << reason << ").";

    ScopedSyntheticEventTracer traceContext(mTracer);
    CancellationOptions options(CancellationOptions::Mode::CANCEL_ALL_EVENTS, reason,
                               traceContext.getTracker());
    synthesizeCancellationEventsForAllConnectionsLocked(std::move(options));

    resetKeyRepeatLocked();
    drainInboundQueueLocked();
    resetNoFocusedWindowTimeoutLocked();

    mAnrTracker.clear();
    mTouchStates.clear();
}

void InputDispatcher::logDispatchStateLocked(std::chrono::milliseconds delay) const {
    std::string dump;
    dumpDispatchStateLocked(dump);

    std::istringstream stream(dump);
    std::string line;

    while (std::getline(stream, line, '\n')) {
        // Add a small delay to avoid overwhelming the logcat fd buffer
        std::this_thread::sleep_for(delay);
        ALOGI("%s", line.c_str());
    }
}

std::string InputDispatcher::dumpPointerCaptureStateLocked() const {
    std::string dump;

    dump += INDENT "Pointer Capture Mode Requested: " +
            ftl::enum_string(mCurrentPointerCaptureRequest.mode) + "\n";

    std::string windowName = "None";
    if (mWindowTokenWithPointerCapture) {
        const sp<WindowInfoHandle> captureWindowHandle =
                mWindowInfos.findWindowHandle(mWindowTokenWithPointerCapture);
        windowName = captureWindowHandle ? captureWindowHandle->getName().c_str()
                                         : "token has capture without window";
    }
    dump += INDENT "Current Window with Pointer Capture: " + windowName + "\n";

    return dump;
}

void InputDispatcher::dumpDispatchStateLocked(std::string& dump) const {
    dump += INDENT "DispatchEnabled: " + constToString(mDispatchEnabled) + "\n";
    dump += INDENT "DispatchFrozen: " + constToString(mDispatchFrozen) + "\n";
    dump += INDENT "InputFilterEnabled: " + constToString(mInputFilterEnabled) + "\n";
    dump += INDENT "FocusedDisplayId: " + mFocusedDisplayId.toString() + "\n";

    if (!mFocusedApplicationHandlesByDisplay.empty()) {
        dump += StringPrintf(INDENT "FocusedApplications:\n");
        for (const auto& it : mFocusedApplicationHandlesByDisplay) {
            const ui::LogicalDisplayId displayId = it.first;
            const std::shared_ptr<InputApplicationHandle>& applicationHandle = it.second;
            const std::chrono::duration timeout =
                    applicationHandle->getDispatchingTimeout(DEFAULT_INPUT_DISPATCHING_TIMEOUT);
            dump += StringPrintf(INDENT2 "displayId=%s, name='%s', dispatchingTimeout=%" PRId64
                                         "ms\n",
                                 displayId.toString().c_str(), applicationHandle->getName().c_str(),
                                 millis(timeout));
        }
    } else {
        dump += INDENT "FocusedApplications: <none>\n";
    }

    dump += mFocusResolver.dump();
    dump += dumpPointerCaptureStateLocked();

    dump += addLinePrefix(mTouchStates.dump(), INDENT);

    if (mDragState) {
        dump += INDENT "DragState:\n";
        mDragState->dump(dump, INDENT2);
    }

    dump += addLinePrefix(mWindowInfos.dumpDisplayAndWindowInfo(), INDENT);

    const nsecs_t currentTime = now();

    dump += addLinePrefix(mConnectionManager.dump(currentTime), INDENT);
    for (const auto& [displayId, verifier] : mInputFilterVerifiersByDisplay) {
        dump += INDENT "Filter verifier on display " + displayId.toString() + ":\n";
        dump += addLinePrefix(verifier.dump(), INDENT2);
    }
    for (const auto& [displayId, verifier] : mVerifiersByDisplay) {
        dump += INDENT "Verifier on display " + displayId.toString() + ":\n";
        dump += addLinePrefix(verifier.dump(), INDENT2);
    }

    // Dump recently dispatched or dropped events from oldest to newest.
    if (!mRecentQueue.empty()) {
        dump += StringPrintf(INDENT "RecentQueue: length=%zu\n", mRecentQueue.size());
        for (const std::shared_ptr<const EventEntry>& entry : mRecentQueue) {
            dump += INDENT2;
            dump += entry->getDescription();
            dump += StringPrintf(", age=%" PRId64 "ms\n", ns2ms(currentTime - entry->eventTime));
        }
    } else {
        dump += INDENT "RecentQueue: <empty>\n";
    }

    // Dump inbound events from oldest to newest.
    if (!mInboundQueue.empty()) {
        dump += StringPrintf(INDENT "InboundQueue: length=%zu\n", mInboundQueue.size());
        for (const std::shared_ptr<const EventEntry>& entry : mInboundQueue) {
            dump += INDENT2;
            dump += entry->getDescription();
            dump += StringPrintf(", age=%" PRId64 "ms\n", ns2ms(currentTime - entry->eventTime));
        }
    } else {
        dump += INDENT "InboundQueue: <empty>\n";
    }

    if (!mCommandQueue.empty()) {
        dump += StringPrintf(INDENT "CommandQueue: size=%zu\n", mCommandQueue.size());
    } else {
        dump += INDENT "CommandQueue: <empty>\n";
    }

    if (!mTouchModePerDisplay.empty()) {
        dump += INDENT "TouchModePerDisplay:\n";
        for (const auto& [displayId, touchMode] : mTouchModePerDisplay) {
            dump += INDENT2 "Display: " + displayId.toString() +
                    " TouchMode: " + std::to_string(touchMode) + "\n";
        }
    } else {
        dump += INDENT "TouchModePerDisplay: <none>\n";
    }

    if (!mNonInteractiveDisplays.empty()) {
        dump += INDENT "NonInteractiveDisplays:\n";
        for (const auto& displayId : mNonInteractiveDisplays) {
            dump += INDENT2 + displayId.toString() + "\n";
        }
    } else {
        dump += INDENT "NonInteractiveDisplays: <none>\n";
    }

    dump += INDENT "Configuration:\n";
    dump += StringPrintf(INDENT2 "KeyRepeatDelay: %" PRId64 "ms\n", ns2ms(mConfig.keyRepeatDelay));
    dump += StringPrintf(INDENT2 "KeyRepeatTimeout: %" PRId64 "ms\n",
                         ns2ms(mConfig.keyRepeatTimeout));
    dump += mLatencyTracker.dump(INDENT2);
    dump += mInputEventTimelineProcessor->dump(INDENT2);
    dump += INDENT "InputTracer: ";
    dump += mTracer == nullptr ? "Disabled" : "Enabled";
}

class LooperEventCallback : public LooperCallback {
public:
    LooperEventCallback(std::function<int(int events)> callback) : mCallback(callback) {}
    int handleEvent(int /*fd*/, int events, void* /*data*/) override { return mCallback(events); }

private:
    std::function<int(int events)> mCallback;
};

Result<std::unique_ptr<InputChannel>> InputDispatcher::createInputChannel(const std::string& name) {
    LOG_IF(INFO, DEBUG_CHANNEL_CREATION) << "channel '" << name << "' ~ createInputChannel";

    std::unique_ptr<InputChannel> serverChannel;
    std::unique_ptr<InputChannel> clientChannel;
    status_t result = InputChannel::openInputChannelPair(name, serverChannel, clientChannel);

    if (result) {
        return base::Error(result) << "Failed to open input channel pair with name " << name;
    }

    { // acquire lock
        std::scoped_lock _l(mLock);
        const sp<IBinder>& token = serverChannel->getConnectionToken();
        std::function<int(int events)> callback = std::bind(&InputDispatcher::handleReceiveCallback,
                                                            this, std::placeholders::_1, token);

        mConnectionManager.createConnection(std::move(serverChannel), mIdGenerator, callback);
    } // release lock

    // Wake the looper because some connections have changed.
    mLooper->wake();
    return clientChannel;
}

Result<std::unique_ptr<InputChannel>> InputDispatcher::createFocusInputMonitor(
        ui::LogicalDisplayId displayId, const std::string& name, gui::Pid pid,
        std::chrono::nanoseconds timeout) {
    std::unique_ptr<InputChannel> serverChannel;
    std::unique_ptr<InputChannel> clientChannel;
    status_t result = InputChannel::openInputChannelPair(name, serverChannel, clientChannel);
    if (result) {
        return base::Error(result) << "Failed to open input channel pair with name " << name;
    }

    { // acquire lock
        std::scoped_lock _l(mLock);

        if (displayId < ui::LogicalDisplayId::DEFAULT) {
            return base::Error(BAD_VALUE) << "Attempted to create focus input monitor with name "
                                          << name << " without a specified display.";
        }

        const sp<IBinder>& token = serverChannel->getConnectionToken();
        std::function<int(int events)> callback = std::bind(&InputDispatcher::handleReceiveCallback,
                                                            this, std::placeholders::_1, token);

        mConnectionManager.createFocusInputMonitor(displayId, std::move(serverChannel),
                                                   mIdGenerator, pid, timeout, callback);
    }

    // Wake the looper because some connections have changed.
    mLooper->wake();
    return clientChannel;
}

status_t InputDispatcher::removeInputChannel(const sp<IBinder>& connectionToken) {
    { // acquire lock
        std::scoped_lock _l(mLock);
        std::shared_ptr<Connection> connection = mConnectionManager.getConnection(connectionToken);
        if (connection == nullptr) {
            // Connection can be removed via socket hang up or an explicit call to
            // 'removeInputChannel'
            return BAD_VALUE;
        }

        status_t status = removeInputChannelLocked(connection, /*notify=*/false);
        if (status) {
            return status;
        }
    } // release lock

    // Wake the poll loop because removing the connection may have changed the current
    // synchronization state.
    mLooper->wake();
    return OK;
}

status_t InputDispatcher::removeInputChannelLocked(const std::shared_ptr<Connection>& connection,
                                                   bool notify) {
    LOG_ALWAYS_FATAL_IF(connection == nullptr);
    abortBrokenDispatchCycleLocked(connection, notify);

    mAnrTracker.eraseToken(connection->getToken());
    mConnectionManager.removeConnection(connection);

    return OK;
}

void InputDispatcher::ConnectionManager::removeMonitorChannel(const sp<IBinder>& connectionToken) {
    for (auto it = mFocusInputMonitorsByDisplay.begin();
         it != mFocusInputMonitorsByDisplay.end();) {
        std::vector<Monitor>& monitors = it->second;
        std::erase_if(monitors, [connectionToken](const Monitor& monitor) {
            return monitor.connection->getToken() == connectionToken;
        });

        if (monitors.empty()) {
            it = mFocusInputMonitorsByDisplay.erase(it);
        } else {
            ++it;
        }
    }
}

status_t InputDispatcher::pilferPointers(const sp<IBinder>& token) {
    std::scoped_lock _l(mLock);
    return pilferPointersLocked(token);
}

status_t InputDispatcher::pilferPointersLocked(const sp<IBinder>& token) {
    const std::shared_ptr<Connection> requestingConnection =
            mConnectionManager.getConnection(token);
    if (!requestingConnection) {
        LOG(WARNING) << "Cannot pilfer pointers: could not find connection for token "
                     << token.get();
        return BAD_VALUE;
    }

    ScopedSyntheticEventTracer traceContext(mTracer);
    const auto result =
            mTouchStates.pilferPointers(token, *requestingConnection, traceContext.getTracker());
    if (!result.has_value()) {
        return result.error().code();
    }

    const auto& cancellations = *result;
    for (const auto& cancellationOptions : cancellations) {
        synthesizeCancellationEventsForWindowLocked(cancellationOptions);
    }
    return OK;
}

base::Result<std::list<CancellationOptions>, status_t>
InputDispatcher::DispatcherTouchState::pilferPointers(
        const sp<IBinder>& token, const Connection& requestingConnection,
        const std::unique_ptr<trace::EventTrackerInterface>& traceTracker) {
    auto touchStateWindowAndDisplay = findTouchStateWindowAndDisplay(token);
    if (!touchStateWindowAndDisplay.has_value()) {
        LOG(WARNING) << "Attempted to pilfer pointers from a channel without any on-going pointer "
                        "streams. Ignoring request from "
                     << requestingConnection.getInputChannelName() << ", token = " << token.get();
        return Error(BAD_VALUE);
    }

    auto [state, window, topologyDisplayId] = touchStateWindowAndDisplay.value();

    std::set<int32_t> deviceIds = window.getTouchingDeviceIds();
    if (deviceIds.empty()) {
        LOG(WARNING) << "Can't pilfer: no touching devices in window: " << window.dump();
        return Error(BAD_VALUE);
    }

    std::list<CancellationOptions> cancellations;
    for (const DeviceId deviceId : deviceIds) {
        // Send cancel events to all the input channels we're stealing from.
        std::vector<PointerProperties> pointers = window.getTouchingPointers(deviceId);
        std::bitset<MAX_POINTER_ID + 1> pointerIds = getPointerIds(pointers);
        std::string canceledWindows;
        for (const TouchedWindow& w : state.windows) {
            if (w.windowHandle->getToken() == token) {
                // Skip cancelling from pilfering window.
                continue;
            }
            if (w.windowHandle->getInfo()->inputConfig.test(
                        WindowInfo::InputConfig::DO_NOT_PILFER)) {
                // Skip cancelling from window with DO_NOT_PILFER flag.
                continue;
            }
            cancellations.emplace_back(CancellationOptions::Mode::CANCEL_POINTER_EVENTS,
                                       "input channel stole pointer stream", w.windowHandle,
                                       deviceId, w.windowHandle->getInfo()->displayId, pointerIds,
                                       traceTracker);
            canceledWindows += canceledWindows.empty() ? "[" : ", ";
            canceledWindows += w.windowHandle->getName();
        }
        canceledWindows += canceledWindows.empty() ? "[]" : "]";
        LOG(INFO) << "Channel " << requestingConnection.getInputChannelName()
                  << " is stealing input gesture for device " << deviceId << " from "
                  << canceledWindows;

        // Prevent the gesture from being sent to any other windows.
        // This only blocks relevant pointers to be sent to other windows
        window.addPilferingPointers(deviceId, pointerIds);

        state.cancelPointersForPilferingRequest(deviceId, pointerIds, token);
    }
    return cancellations;
}

void InputDispatcher::requestPointerCapture(const sp<IBinder>& windowToken,
                                            PointerCaptureMode mode) {
    { // acquire lock
        std::scoped_lock _l(mLock);
        if (DEBUG_FOCUS) {
            const sp<WindowInfoHandle> windowHandle = mWindowInfos.findWindowHandle(windowToken);
            LOG(INFO) << "Request to set pointer capture mode to " << ftl::enum_string(mode)
                      << " from: "
                      << (windowHandle != nullptr ? windowHandle->getName()
                                                  : "token without window");
        }

        const sp<IBinder> focusedToken = mFocusResolver.getFocusedWindowToken(mFocusedDisplayId);
        if (focusedToken != windowToken) {
            LOG(WARNING) << "Ignoring request to set pointer capture mode to "
                         << ftl::enum_string(mode) << ": window does not have focus.";
            return;
        }

        if (mode == mCurrentPointerCaptureRequest.mode) {
            LOG(WARNING) << "Ignoring request to set pointer capture mode to "
                         << ftl::enum_string(mode) << ": window is already in that mode.";
            return;
        }

        if (mode != PointerCaptureMode::UNCAPTURED &&
            std::ranges::contains(mIneligibleDisplaysForPointerCapture, mFocusedDisplayId)) {
            LOG(WARNING) << "Ignoring request to enable Pointer Capture: display is not "
                            "eligible";
            return;
        }

        setPointerCaptureLocked(mode,
                                mode != PointerCaptureMode::UNCAPTURED ? windowToken : nullptr);
    } // release lock

    // Wake the thread to process command entries.
    mLooper->wake();
}

void InputDispatcher::setDisplayEligibilityForPointerCapture(ui::LogicalDisplayId displayId,
                                                             bool isEligible) {
    { // acquire lock
        std::scoped_lock _l(mLock);
        std::erase(mIneligibleDisplaysForPointerCapture, displayId);
        if (!isEligible) {
            mIneligibleDisplaysForPointerCapture.push_back(displayId);
        }
    } // release lock
}

std::optional<gui::Pid> InputDispatcher::ConnectionManager::findMonitorPidByToken(
        const sp<IBinder>& token) const {
    for (const auto& [_, monitors] : mFocusInputMonitorsByDisplay) {
        for (const Monitor& monitor : monitors) {
            if (monitor.connection->getToken() == token) {
                return monitor.pid;
            }
        }
    }
    return std::nullopt;
}

std::optional<std::chrono::nanoseconds>
InputDispatcher::ConnectionManager::findMonitorTimeoutByToken(const sp<IBinder>& token) const {
    for (const auto& [_, monitors] : mFocusInputMonitorsByDisplay) {
        for (const Monitor& monitor : monitors) {
            if (monitor.connection->getToken() == token) {
                return monitor.timeout;
            }
        }
    }
    return std::nullopt;
}

std::shared_ptr<Connection> InputDispatcher::ConnectionManager::getConnection(
        const sp<IBinder>& inputConnectionToken) const {
    if (inputConnectionToken == nullptr) {
        return nullptr;
    }

    for (const auto& [token, connection] : mConnectionsByToken) {
        if (token == inputConnectionToken) {
            return connection;
        }
    }

    return nullptr;
}

void InputDispatcher::doDispatchCycleFinishedCommand(nsecs_t finishTime,
                                                     const std::shared_ptr<Connection>& connection,
                                                     uint32_t seq, bool handled,
                                                     nsecs_t consumeTime) {
    // Handle post-event policy actions.
    std::unique_ptr<const KeyEntry> fallbackKeyEntry;

    { // Start critical section
        auto dispatchEntryIt =
                std::find_if(connection->waitQueue.begin(), connection->waitQueue.end(),
                             [seq](auto& e) { return e->seq == seq; });
        if (dispatchEntryIt == connection->waitQueue.end()) {
            return;
        }

        DispatchEntry& dispatchEntry = **dispatchEntryIt;

        const nsecs_t eventDuration = finishTime - dispatchEntry.deliveryTime;
        if (eventDuration > SLOW_EVENT_PROCESSING_WARNING_TIMEOUT) {
            ALOGI("%s spent %" PRId64 "ms processing %s", connection->getInputChannelName().c_str(),
                  ns2ms(eventDuration), dispatchEntry.eventEntry->getDescription().c_str());
        }
        if (shouldReportFinishedEvent(dispatchEntry, *connection)) {
            mLatencyTracker.trackFinishedEvent(dispatchEntry.eventEntry->id, connection->getToken(),
                                               dispatchEntry.deliveryTime, consumeTime, finishTime);
        }

        if (dispatchEntry.eventEntry->type == EventEntry::Type::KEY) {
            fallbackKeyEntry =
                    afterKeyEventLockedInterruptable(connection, &dispatchEntry, handled);
        }
    } // End critical section: The -LockedInterruptable methods may have released the lock.

    // Dequeue the event and start the next cycle.
    // Because the lock might have been released, it is possible that the
    // contents of the wait queue to have been drained, so we need to double-check
    // a few things.
    auto entryIt = std::find_if(connection->waitQueue.begin(), connection->waitQueue.end(),
                                [seq](auto& e) { return e->seq == seq; });
    if (entryIt != connection->waitQueue.end()) {
        std::unique_ptr<DispatchEntry> dispatchEntry = std::move(*entryIt);
        connection->waitQueue.erase(entryIt);

        const sp<IBinder>& connectionToken = connection->getToken();
        mAnrTracker.erase(dispatchEntry->timeoutTime, connectionToken);
        if (!connection->responsive) {
            connection->responsive = isConnectionResponsive(*connection);
            if (connection->responsive) {
                // The connection was unresponsive, and now it's responsive.
                processConnectionResponsiveLocked(*connection);
            }
        }
        traceWaitQueueLength(*connection);
        if (fallbackKeyEntry && connection->status == Connection::Status::NORMAL) {
            const auto windowHandle = mWindowInfos.findWindowHandle(connection->getToken());
            // Only dispatch fallbacks if there is a window for the connection.
            if (windowHandle != nullptr) {
                nsecs_t downTime = fallbackKeyEntry->downTime;
                enqueueDispatchEntryLocked(connection, std::move(fallbackKeyEntry),
                                           createInputTarget(connection, windowHandle,
                                                             InputTarget::DispatchMode::AS_IS,
                                                             dispatchEntry->targetFlags,
                                                             mWindowInfos.getRawTransform(
                                                                     *windowHandle->getInfo()),
                                                             downTime));
            }
        }
        releaseDispatchEntry(std::move(dispatchEntry));
    }

    // Start the next dispatch cycle for this connection.
    startDispatchCycleLocked(now(), connection);
}

void InputDispatcher::sendFocusChangedCommandLocked(const sp<IBinder>& oldToken,
                                                    const sp<IBinder>& newToken) {
    auto command = [this, oldToken, newToken]() REQUIRES(mLock) {
        scoped_unlock unlock(mLock);
        mPolicy.notifyFocusChanged(oldToken, newToken);
    };
    postCommandLocked(std::move(command));
}

void InputDispatcher::sendDropWindowCommandLocked(const sp<IBinder>& token, vec2 location,
                                                  vec2 rawLocation, int32_t metaState) {
    auto command = [this, token, location, rawLocation, metaState]() REQUIRES(mLock) {
        scoped_unlock unlock(mLock);
        mPolicy.notifyDropWindow(token, location, rawLocation, metaState);
    };
    postCommandLocked(std::move(command));
}

void InputDispatcher::onAnrLocked(const std::shared_ptr<Connection>& connection) {
    if (connection == nullptr) {
        LOG_ALWAYS_FATAL("Caller must check for nullness");
    }
    // Since we are allowing the policy to extend the timeout, maybe the waitQueue
    // is already healthy again. Don't raise ANR in this situation
    if (connection->waitQueue.empty()) {
        ALOGI("Not raising ANR because the connection %s has recovered",
              connection->getInputChannelName().c_str());
        return;
    }
    /**
     * The "oldestEntry" is the entry that was first sent to the application. That entry, however,
     * may not be the one that caused the timeout to occur. One possibility is that window timeout
     * has changed. This could cause newer entries to time out before the already dispatched
     * entries. In that situation, the newest entries caused ANR. But in all likelihood, the app
     * processes the events linearly. So providing information about the oldest entry seems to be
     * most useful.
     */
    DispatchEntry& oldestEntry = *connection->waitQueue.front();
    ATRACE_NAME_IF(ATRACE_ENABLED(),
                   StringPrintf("onAnrLocked(inputChannel=%s, id=0x%" PRIx32 ")",
                                connection->getInputChannelName().c_str(),
                                oldestEntry.eventEntry->id));
    const nsecs_t currentWait = now() - oldestEntry.deliveryTime;
    std::string reason =
            android::base::StringPrintf("%s is not responding. Waited %" PRId64 "ms for %s",
                                        connection->getInputChannelName().c_str(),
                                        ns2ms(currentWait),
                                        oldestEntry.eventEntry->getDescription().c_str());
    sp<IBinder> connectionToken = connection->getToken();
    updateLastAnrStateLocked(mWindowInfos.findWindowHandle(connectionToken), reason);

    const int32_t eventId = oldestEntry.eventEntry->id;
    const nsecs_t eventTime = oldestEntry.eventEntry->eventTime;
    const std::chrono::milliseconds timeoutDuration = std::chrono::milliseconds(ns2ms(currentWait));
    processConnectionUnresponsiveLocked(*connection, std::move(reason), eventId, eventTime,
                                        timeoutDuration);

    // Stop waking up for events on this connection, it is already unresponsive
    cancelEventsForAnrLocked(connection);
}

void InputDispatcher::onAnrLocked(std::shared_ptr<InputApplicationHandle> application) {
    std::string reason = application->getName() + " does not have a focused window";
    updateLastAnrStateLocked(*application, reason);

    auto command = [this, app = std::move(application), eventId = mNoFocusedWindowAnrState->eventId,
                    eventTime = mNoFocusedWindowAnrState->eventTime,
                    duration = mNoFocusedWindowAnrState->timeoutDuration]() REQUIRES(mLock) {
        scoped_unlock unlock(mLock);
        mPolicy.notifyNoFocusedWindowAnr(app, eventId, eventTime, duration);
    };
    postCommandLocked(std::move(command));
}

void InputDispatcher::updateLastAnrStateLocked(const sp<WindowInfoHandle>& window,
                                               const std::string& reason) {
    const std::string windowLabel = getApplicationWindowLabel(nullptr, window);
    updateLastAnrStateLocked(windowLabel, reason);
}

void InputDispatcher::updateLastAnrStateLocked(const InputApplicationHandle& application,
                                               const std::string& reason) {
    const std::string windowLabel = getApplicationWindowLabel(&application, nullptr);
    updateLastAnrStateLocked(windowLabel, reason);
}

void InputDispatcher::updateLastAnrStateLocked(const std::string& windowLabel,
                                               const std::string& reason) {
    // Capture a record of the InputDispatcher state at the time of the ANR.
    time_t t = time(nullptr);
    struct tm tm;
    localtime_r(&t, &tm);
    char timestr[64];
    strftime(timestr, sizeof(timestr), "%F %T", &tm);
    mLastAnrState.clear();
    mLastAnrState += INDENT "ANR:\n";
    mLastAnrState += INDENT2 "Time: " + std::string(timestr) + "\n";
    mLastAnrState += INDENT2 "Reason: " + reason + "\n";
    mLastAnrState += INDENT2 "Window: " + windowLabel + "\n";
    dumpDispatchStateLocked(mLastAnrState);
}

void InputDispatcher::doInterceptKeyBeforeDispatchingCommand(const sp<IBinder>& focusedWindowToken,
                                                             const ui::LogicalDisplayId displayId,
                                                             const KeyEntry& entry) {
    KeyEvent event = createKeyEvent(entry);
    event.setDisplayId(displayId);
    std::variant<nsecs_t, KeyEntry::InterceptKeyResult> interceptResult;
    { // release lock
        scoped_unlock unlock(mLock);
        android::base::Timer t;
        interceptResult = mPolicy.interceptKeyBeforeDispatching(focusedWindowToken, event,
                                                                entry.policyFlags.get());
        if (t.duration() > SLOW_INTERCEPTION_THRESHOLD) {
            ALOGW("Excessive delay in interceptKeyBeforeDispatching; took %s ms",
                  std::to_string(t.duration().count()).c_str());
        }
    } // acquire lock

    if (std::holds_alternative<KeyEntry::InterceptKeyResult>(interceptResult)) {
        entry.interceptKeyResult = std::get<KeyEntry::InterceptKeyResult>(interceptResult);
        return;
    }

    if (std::holds_alternative<nsecs_t>(interceptResult)) {
        entry.interceptKeyResult = KeyEntry::InterceptKeyResult::TRY_AGAIN_LATER;
        entry.interceptKeyWakeupTime = now() + std::get<nsecs_t>(interceptResult);
    }
}

void InputDispatcher::sendWindowUnresponsiveCommandLocked(
        const sp<IBinder>& token, std::optional<gui::Pid> pid, std::string reason, int32_t eventId,
        nsecs_t eventTime, std::chrono::milliseconds timeoutDuration) {
    auto command = [this, token, pid, r = std::move(reason), eventId, eventTime,
                    timeoutDuration]() REQUIRES(mLock) {
        scoped_unlock unlock(mLock);
        mPolicy.notifyWindowUnresponsive(token, pid, r, eventId, eventTime, timeoutDuration);
    };
    postCommandLocked(std::move(command));
}

void InputDispatcher::sendWindowResponsiveCommandLocked(const sp<IBinder>& token,
                                                        std::optional<gui::Pid> pid) {
    auto command = [this, token, pid]() REQUIRES(mLock) {
        scoped_unlock unlock(mLock);
        mPolicy.notifyWindowResponsive(token, pid);
    };
    postCommandLocked(std::move(command));
}

/**
 * Tell the policy that a connection has become unresponsive so that it can start ANR.
 * Check whether the connection of interest is a monitor or a window, and add the corresponding
 * command entry to the command queue.
 */
void InputDispatcher::processConnectionUnresponsiveLocked(
        const Connection& connection, std::string reason, int32_t eventId, nsecs_t eventTime,
        std::chrono::milliseconds timeoutDuration) {
    const sp<IBinder>& connectionToken = connection.getToken();
    LOG(WARNING) << (connection.isFocusMonitor ? "Monitor " : "Window ")
                 << connection.getInputChannelName() << " is unresponsive: " << reason;

    const std::optional<gui::Pid> pid = getReportedPidLocked(connection);
    sendWindowUnresponsiveCommandLocked(connectionToken, pid, std::move(reason), eventId, eventTime,
                                        timeoutDuration);
}

/**
 * Tell the policy that a connection has become responsive so that it can stop ANR.
 */
void InputDispatcher::processConnectionResponsiveLocked(const Connection& connection) {
    const sp<IBinder>& connectionToken = connection.getToken();
    const std::optional<gui::Pid> pid = getReportedPidLocked(connection);
    sendWindowResponsiveCommandLocked(connectionToken, pid);
}

std::unique_ptr<const KeyEntry> InputDispatcher::afterKeyEventLockedInterruptable(
        const std::shared_ptr<Connection>& connection, DispatchEntry* dispatchEntry, bool handled) {
    // The dispatchEntry is currently valid, but it might point to a deleted object after we release
    // the lock. For simplicity, make copies of the data of interest here and assume that
    // 'dispatchEntry' is not valid after this section.
    // Hold a strong reference to the EventEntry to ensure it's valid for the duration of this
    // function, even if the DispatchEntry gets destroyed and releases its share of the ownership.
    std::shared_ptr<const EventEntry> eventEntry = dispatchEntry->eventEntry;
    const bool hasForegroundTarget = dispatchEntry->hasForegroundTarget();
    const KeyEntry& keyEntry = static_cast<const KeyEntry&>(*(eventEntry));
    // To prevent misuse, ensure dispatchEntry is no longer valid.
    dispatchEntry = nullptr;
    if (keyEntry.flags & AKEY_EVENT_FLAG_FALLBACK) {
        if (!handled) {
            // Report the key as unhandled, since the fallback was not handled.
            mReporter->reportUnhandledKey(keyEntry.id);
        }
        return {};
    }

    // Get the fallback key state.
    // Clear it out after dispatching the UP.
    int32_t originalKeyCode = keyEntry.keyCode;
    std::optional<int32_t> fallbackKeyCode = connection->inputState.getFallbackKey(originalKeyCode);
    if (keyEntry.action == AKEY_EVENT_ACTION_UP) {
        connection->inputState.removeFallbackKey(originalKeyCode);
    }

    if (handled || !hasForegroundTarget) {
        // If the application handles the original key for which we previously
        // generated a fallback or if the window is not a foreground window,
        // then cancel the associated fallback key, if any.
        if (fallbackKeyCode) {
            // Dispatch the unhandled key to the policy with the cancel flag.
            LOG_IF(INFO, DEBUG_OUTBOUND_EVENT_DETAILS)
                    << "Unhandled key event: Asking policy to cancel fallback action.  keyCode="
                    << keyEntry.keyCode << ", action=" << keyEntry.action
                    << ", repeatCount=" << keyEntry.repeatCount
                    << ", policyFlags=" << keyEntry.policyFlags.string();
            KeyEvent event = createKeyEvent(keyEntry);
            event.setFlags(event.getFlags() | AKEY_EVENT_FLAG_CANCELED);

            mLock.unlock();

            if (const auto unhandledKeyFallback =
                        mPolicy.dispatchUnhandledKey(connection->getToken(), event,
                                                     keyEntry.policyFlags.get());
                unhandledKeyFallback) {
                event = *unhandledKeyFallback;
            }

            mLock.lock();

            // Cancel the fallback key, but only if we still have a window for the channel.
            // It could have been removed during the policy call.
            if (*fallbackKeyCode != AKEYCODE_UNKNOWN) {
                const auto windowHandle = mWindowInfos.findWindowHandle(connection->getToken());
                if (windowHandle != nullptr) {
                    CancellationOptions options(CancellationOptions::Mode::CANCEL_FALLBACK_EVENTS,
                                               "application handled the original non-fallback key "
                                               "or is no longer a foreground target, "
                                               "canceling previously dispatched fallback key",
                                               windowHandle, keyEntry.traceTracker);
                    options.keyCode = *fallbackKeyCode;
                    synthesizeCancellationEventsForWindowLocked(options, connection);
                }
            }
            connection->inputState.removeFallbackKey(originalKeyCode);
        }
    } else {
        // If the application did not handle a non-fallback key, first check
        // that we are in a good state to perform unhandled key event processing
        // Then ask the policy what to do with it.
        bool initialDown = keyEntry.action == AKEY_EVENT_ACTION_DOWN && keyEntry.repeatCount == 0;
        if (!fallbackKeyCode && !initialDown) {
            LOG_IF(INFO, DEBUG_OUTBOUND_EVENT_DETAILS)
                    << "Unhandled key event: Skipping unhandled key event processing since this is "
                       "not an initial down.  keyCode="
                    << originalKeyCode << ", action=" << keyEntry.action
                    << ", repeatCount=" << keyEntry.repeatCount
                    << ", policyFlags=" << keyEntry.policyFlags.string();
            return {};
        }

        // Dispatch the unhandled key to the policy.
        LOG_IF(INFO, DEBUG_OUTBOUND_EVENT_DETAILS)
                << "Unhandled key event: Asking policy to perform fallback action.  keyCode="
                << keyEntry.keyCode << ", action=" << keyEntry.action
                << ", repeatCount=" << keyEntry.repeatCount
                << ", policyFlags=" << keyEntry.policyFlags.string();
        ;
        KeyEvent event = createKeyEvent(keyEntry);

        mLock.unlock();

        bool fallback = false;
        if (auto fb = mPolicy.dispatchUnhandledKey(connection->getToken(), event,
                                                   keyEntry.policyFlags.get());
            fb) {
            fallback = true;
            event = *fb;
        }

        mLock.lock();

        if (connection->status != Connection::Status::NORMAL) {
            connection->inputState.removeFallbackKey(originalKeyCode);
            return {};
        }

        // Latch the fallback keycode for this key on an initial down.
        // The fallback keycode cannot change at any other point in the lifecycle.
        if (initialDown) {
            if (fallback) {
                fallbackKeyCode = event.getKeyCode();
            } else {
                fallbackKeyCode = AKEYCODE_UNKNOWN;
            }
            connection->inputState.setFallbackKey(originalKeyCode, *fallbackKeyCode);
        }

        LOG_IF(FATAL, !fallbackKeyCode)
                << "fallbackKeyCode is not initialized. initialDown = " << initialDown;

        // Cancel the fallback key if the policy decides not to send it anymore.
        // We will continue to dispatch the key to the policy but we will no
        // longer dispatch a fallback key to the application.
        if (*fallbackKeyCode != AKEYCODE_UNKNOWN &&
            (!fallback || *fallbackKeyCode != event.getKeyCode())) {
            if (DEBUG_OUTBOUND_EVENT_DETAILS) {
                if (fallback) {
                    ALOGD("Unhandled key event: Policy requested to send key %d"
                          "as a fallback for %d, but on the DOWN it had requested "
                          "to send %d instead.  Fallback canceled.",
                          event.getKeyCode(), originalKeyCode, *fallbackKeyCode);
                } else {
                    ALOGD("Unhandled key event: Policy did not request fallback for %d, "
                          "but on the DOWN it had requested to send %d.  "
                          "Fallback canceled.",
                          originalKeyCode, *fallbackKeyCode);
                }
            }

            const auto windowHandle = mWindowInfos.findWindowHandle(connection->getToken());
            if (windowHandle != nullptr) {
                CancellationOptions options(CancellationOptions::Mode::CANCEL_FALLBACK_EVENTS,
                                           "canceling fallback, policy no longer desires it",
                                           windowHandle, keyEntry.traceTracker);
                options.keyCode = *fallbackKeyCode;
                synthesizeCancellationEventsForWindowLocked(options, connection);
            }

            fallback = false;
            *fallbackKeyCode = AKEYCODE_UNKNOWN;
            if (keyEntry.action != AKEY_EVENT_ACTION_UP) {
                connection->inputState.setFallbackKey(originalKeyCode, *fallbackKeyCode);
            }
        }

        if (DEBUG_OUTBOUND_EVENT_DETAILS) {
            {
                std::string msg;
                const std::map<int32_t, int32_t>& fallbackKeys =
                        connection->inputState.getFallbackKeys();
                for (const auto& [key, value] : fallbackKeys) {
                    msg += StringPrintf(", %d->%d", key, value);
                }
                ALOGD("Unhandled key event: %zu currently tracked fallback keys%s.",
                      fallbackKeys.size(), msg.c_str());
            }
        }

        if (fallback) {
            // Return the fallback key that we want dispatched to the channel.
            std::unique_ptr<KeyEntry> newEntry =
                    std::make_unique<KeyEntry>(mIdGenerator.nextId(), keyEntry.injectionState,
                                               event.getEventTime(), event.getDeviceId(),
                                               event.getSource(), event.getDisplayId(),
                                               keyEntry.policyFlags, keyEntry.action,
                                               event.getFlags() | AKEY_EVENT_FLAG_FALLBACK,
                                               *fallbackKeyCode, event.getScanCode(),
                                               event.getMetaState(), event.getRepeatCount(),
                                               event.getDownTime());
            if (mTracer) {
                newEntry->traceTracker =
                        mTracer->traceDerivedEvent(*newEntry, *keyEntry.traceTracker);
            }
            LOG_IF(INFO, DEBUG_OUTBOUND_EVENT_DETAILS)
                    << "Unhandled key event: Dispatching fallback key.  originalKeyCode="
                    << originalKeyCode << ", fallbackKeyCode=" << *fallbackKeyCode
                    << ", fallbackMetaState=0x" << std::hex << keyEntry.metaState;
            return newEntry;
        } else {
            LOG_IF(INFO, DEBUG_OUTBOUND_EVENT_DETAILS) << "Unhandled key event: No fallback key.";

            // Report the key as unhandled, since there is no fallback key.
            mReporter->reportUnhandledKey(keyEntry.id);
        }
    }
    return {};
}

void InputDispatcher::traceInboundQueueLengthLocked() {
    if (ATRACE_ENABLED()) {
        ATRACE_INT("iq", mInboundQueue.size());
    }
}

void InputDispatcher::traceOutboundQueueLength(const Connection& connection) {
    if (ATRACE_ENABLED()) {
        char counterName[40];
        snprintf(counterName, sizeof(counterName), "oq:%s",
                 connection.getInputChannelName().c_str());
        ATRACE_INT(counterName, connection.outboundQueue.size());
    }
}

void InputDispatcher::traceWaitQueueLength(const Connection& connection) {
    if (ATRACE_ENABLED()) {
        char counterName[40];
        snprintf(counterName, sizeof(counterName), "wq:%s",
                 connection.getInputChannelName().c_str());
        ATRACE_INT(counterName, connection.waitQueue.size());
    }
}

void InputDispatcher::dump(std::string& dump) const {
    std::scoped_lock _l(mLock);

    dump += "Input Dispatcher State:\n";
    dumpDispatchStateLocked(dump);

    if (!mLastAnrState.empty()) {
        dump += "\nInput Dispatcher State at time of last ANR:\n";
        dump += mLastAnrState;
    }
}

void InputDispatcher::monitor() {
    // Acquire and release the lock to ensure that the dispatcher has not deadlocked.
    std::unique_lock _l(mLock);
    mLooper->wake();
    mDispatcherIsAlive.wait(_l);
}

/**
 * Wake up the dispatcher and wait until it processes all events and commands.
 * The notification of mDispatcherEnteredIdle is guaranteed to happen after wake(), so
 * this method can be safely called from any thread, as long as you've ensured that
 * the work you are interested in completing has already been queued.
 */
bool InputDispatcher::waitForIdle() const {
    /**
     * Timeout should represent the longest possible time that a device might spend processing
     * events and commands.
     */
    constexpr std::chrono::duration TIMEOUT = 100ms;
    std::unique_lock lock(mLock);
    mLooper->wake();
    std::cv_status result = mDispatcherEnteredIdle.wait_for(lock, TIMEOUT);
    return result == std::cv_status::no_timeout;
}

/**
 * Sets focus to the window identified by the token. This must be called
 * after updating any input window handles.
 *
 * Params:
 *  request.token - input channel token used to identify the window that should gain focus.
 *  request.focusedToken - the token that the caller expects currently to be focused. If the
 *  specified token does not match the currently focused window, this request will be dropped.
 *  If the specified focused token matches the currently focused window, the call will succeed.
 *  Set this to "null" if this call should succeed no matter what the currently focused token is.
 *  request.timestamp - SYSTEM_TIME_MONOTONIC timestamp in nanos set by the client (wm)
 *  when requesting the focus change. This determines which request gets
 *  precedence if there is a focus change request from another source such as pointer down.
 */
void InputDispatcher::setFocusedWindow(const FocusRequest& request) {
    { // acquire lock
        std::scoped_lock _l(mLock);
        std::vector<FocusResolver::FocusChanges> allChanges =
                mFocusResolver.setFocusedWindow(request,
                                                mWindowInfos.getWindowHandlesForDisplay(
                                                        ui::LogicalDisplayId{request.displayId}));
        ScopedSyntheticEventTracer traceContext(mTracer);
        for (const auto& changes : allChanges) {
            onFocusChangedLocked(changes, traceContext.getTracker());
        }
    } // release lock
    // Wake up poll loop since it may need to make new input dispatching choices.
    mLooper->wake();
}

void InputDispatcher::onFocusChangedLocked(
        const FocusResolver::FocusChanges& changes,
        const std::unique_ptr<trace::EventTrackerInterface>& traceTracker,
        const sp<WindowInfoHandle> removedFocusedWindowHandle) {
    if (changes.oldFocus) {
        const auto resolvedWindow = removedFocusedWindowHandle != nullptr
                ? removedFocusedWindowHandle
                : mWindowInfos.findWindowHandle(changes.oldFocus, changes.displayId);
        if (resolvedWindow == nullptr) {
            LOG(FATAL) << __func__ << ": Previously focused token did not have a window";
        }
        CancellationOptions options(CancellationOptions::Mode::CANCEL_NON_POINTER_EVENTS,
                                   "focus left window", resolvedWindow, traceTracker);
        synthesizeCancellationEventsForWindowLocked(options);
        enqueueFocusEventLocked(changes.oldFocus, /*hasFocus=*/false, changes.reason,
                                changes.direction);
    }
    if (changes.newFocus) {
        resetNoFocusedWindowTimeoutLocked();
        enqueueFocusEventLocked(changes.newFocus, /*hasFocus=*/true, changes.reason,
                                changes.direction);
    }

    if (mFocusedDisplayId == changes.displayId) {
        // If a window has pointer capture, then it must have focus and must be on the top-focused
        // display. We need to ensure that this contract is upheld when pointer capture is being
        // disabled due to a loss of window focus. If the window loses focus before it loses pointer
        // capture, then the window can be in a state where it has pointer capture but not focus,
        // violating the contract. Therefore we must dispatch the pointer capture event before the
        // focus event. Since focus events are added to the front of the queue (above), we add the
        // pointer capture event to the front of the queue after the focus events are added. This
        // ensures the pointer capture event ends up at the front.
        disablePointerCaptureForcedLocked();

        sendFocusChangedCommandLocked(changes.oldFocus, changes.newFocus);
    }
}

void InputDispatcher::disablePointerCaptureForcedLocked() {
    if (!mCurrentPointerCaptureRequest.isEnable() && !mWindowTokenWithPointerCapture) {
        return;
    }

    LOG_IF(INFO, DEBUG_FOCUS) << "Disabling Pointer Capture because the window lost focus.";

    clearPointerCaptureLocked();

    if (!mWindowTokenWithPointerCapture) {
        // No need to send capture changes because no window has capture.
        return;
    }

    auto entry = std::make_unique<PointerCaptureChangedEntry>(mIdGenerator.nextId(), now(),
                                                              mCurrentPointerCaptureRequest);
    mInboundQueue.push_front(std::move(entry));
}

void InputDispatcher::setPointerCaptureLocked(PointerCaptureMode mode,
                                              const sp<IBinder>& windowToken) {
    LOG_ALWAYS_FATAL_IF(mode != PointerCaptureMode::UNCAPTURED && windowToken == nullptr);
    mCurrentPointerCaptureRequest.mode = mode;
    mCurrentPointerCaptureRequest.window = windowToken;
    mCurrentPointerCaptureRequest.seq++;
    auto command = [this, request = mCurrentPointerCaptureRequest]() REQUIRES(mLock) {
        scoped_unlock unlock(mLock);
        mPolicy.setPointerCapture(request);
    };
    postCommandLocked(std::move(command));
}

void InputDispatcher::clearPointerCaptureLocked() {
    if (mCurrentPointerCaptureRequest.isEnable()) {
        setPointerCaptureLocked(PointerCaptureMode::UNCAPTURED, nullptr);
    }
}

void InputDispatcher::displayRemoved(ui::LogicalDisplayId displayId) {
    { // acquire lock
        std::scoped_lock _l(mLock);
        // Set an empty list to remove all handles from the specific display.
        setInputWindowsLocked({{displayId, {}}});
        setFocusedApplicationLocked(displayId, nullptr);
        // Call focus resolver to clean up stale requests. This must be called after input windows
        // have been removed for the removed display.
        mFocusResolver.displayRemoved(displayId);
        // Reset pointer capture eligibility, regardless of previous state.
        std::erase(mIneligibleDisplaysForPointerCapture, displayId);
        // Remove the associated touch mode state.
        mTouchModePerDisplay.erase(displayId);
        // When windows are removed they will receive hover exit events if applicable.
        // At this point its safe to clear out the last hover events for the display.
        mLastHoverEvents.erase(displayId);
        if (auto it = mVerifiersByDisplay.find(displayId); it != mVerifiersByDisplay.end()) {
            if (it->second.isEmpty()) {
                mVerifiersByDisplay.erase(it);
            } else {
                LOG(INFO) << "Not erasing InputVerifier on display " << displayId
                          << ", it still has active input";
            }
        }
        mInputFilterVerifiersByDisplay.erase(displayId);
        mInteractionConnectionTokensByDisplay.erase(displayId);
    } // release lock

    // Wake up poll loop since it may need to make new input dispatching choices.
    mLooper->wake();
}

void InputDispatcher::onWindowInfosChanged(const gui::WindowInfosUpdate& update) {
    if (auto result = validateWindowInfosUpdate(update); !result.has_value()) {
        {
            // acquire lock
            std::scoped_lock _l(mLock);
            logDispatchStateLocked();
        }
        LOG_ALWAYS_FATAL("Incorrect WindowInfosUpdate provided: %s",
                         result.error().message().c_str());
    };
    // The listener sends the windows as a flattened array. Separate the windows by display for
    // more convenient parsing.
    std::flat_map<ui::LogicalDisplayId, std::vector<sp<WindowInfoHandle>>> handlesPerDisplay;
    for (const auto& info : update.windowInfos) {
        handlesPerDisplay[info.displayId].push_back(sp<WindowInfoHandle>::make(info));
    }

    // Check preconditions for new input windows
    checkInputWindowPreconditions(handlesPerDisplay);

    { // acquire lock
        std::scoped_lock _l(mLock);

        // Ensure that we have an entry created for all existing displays so that if a displayId has
        // no windows, we can tell that the windows were removed from the display.
        mWindowInfos.forEachDisplayId(
                [&](ui::LogicalDisplayId displayId) { handlesPerDisplay[displayId]; });

        mWindowInfos.setDisplayInfos(update.displayInfos);

        setInputWindowsLocked(handlesPerDisplay);

        mWindowInfosVsyncId = update.vsyncId;

        // Re-enqueue a synthetic HOVER_MOVE event to trigger re-evaluation of hover states
        // (HOVER_ENTER/HOVER_EXIT) for windows that might have changed under the cursor.
        requeueHoverEventsLocked(handlesPerDisplay.keys());
    }
    // Wake up poll loop since it may need to make new input dispatching choices.
    mLooper->wake();
}

bool InputDispatcher::shouldDropInput(const EventEntry& entry,
                                      const sp<WindowInfoHandle>& windowHandle,
                                      const DispatcherWindowInfo& windowInfos) {
    if (windowHandle->getInfo()->inputConfig.test(WindowInfo::InputConfig::DROP_INPUT) ||
        (windowHandle->getInfo()->inputConfig.test(
                 WindowInfo::InputConfig::DROP_INPUT_IF_OBSCURED) &&
         windowInfos.isWindowObscured(windowHandle))) {
        ALOGW("Dropping %s event targeting %s as requested by the input configuration {%s} on "
              "display %s.",
              ftl::enum_string(entry.type).c_str(), windowHandle->getName().c_str(),
              windowHandle->getInfo()->inputConfig.string().c_str(),
              windowHandle->getInfo()->displayId.toString().c_str());
        return true;
    }
    return false;
}

void InputDispatcher::cancelCurrentTouch() {
    {
        std::scoped_lock _l(mLock);
        ScopedSyntheticEventTracer traceContext(mTracer);
        ALOGD("Canceling all ongoing pointer gestures on all displays.");
        CancellationOptions options(CancellationOptions::Mode::CANCEL_POINTER_EVENTS,
                                   "cancel current touch", traceContext.getTracker());
        synthesizeCancellationEventsForAllConnectionsLocked(std::move(options));

        mTouchStates.clear();
    }
    // Wake up poll loop since there might be work to do.
    mLooper->wake();
}

void InputDispatcher::cancelDragOnDisplaysLocked(
        const std::vector<ui::LogicalDisplayId>& displays) {
    if (!mDragState || !mDragState->dragWindow) {
        return;
    }
    ui::LogicalDisplayId dragDisplayId = mDragState->dragWindow->getInfo()->displayId;
    if (std::ranges::contains(displays, dragDisplayId)) {
        LOG(INFO) << "Canceling drag gesture on display " << dragDisplayId.toString()
                  << " due to topology change";
        sendDropWindowCommandLocked(nullptr, /*location=*/{0, 0}, /*rawLocation=*/{0, 0},
                                    mDragState->metaState);
        mDragState.reset();
    }
}

void InputDispatcher::DispatcherTouchState::slipWallpaperTouch(
        ftl::Flags<InputTarget::Flags> targetFlags, const sp<WindowInfoHandle>& oldWindowHandle,
        const sp<WindowInfoHandle>& newWindowHandle, TouchState& state, const MotionEntry& entry,
        std::vector<InputTarget>& targets, std::function<void()> dump) {
    LOG_IF(FATAL, entry.getPointerCount() != 1) << "Entry not eligible for slip: " << entry;
    const DeviceId deviceId = entry.deviceId;
    const PointerProperties& pointerProperties = entry.pointerProperties[0];
    std::vector<PointerProperties> pointers{pointerProperties};
    const bool oldHasWallpaper = oldWindowHandle->getInfo()->inputConfig.test(
            gui::WindowInfo::InputConfig::DUPLICATE_TOUCH_TO_WALLPAPER);
    const bool newHasWallpaper = targetFlags.test(InputTarget::Flags::FOREGROUND) &&
            newWindowHandle->getInfo()->inputConfig.test(
                    gui::WindowInfo::InputConfig::DUPLICATE_TOUCH_TO_WALLPAPER);
    const sp<WindowInfoHandle> oldWallpaper =
            oldHasWallpaper ? state.getWallpaperWindow(deviceId) : nullptr;
    const sp<WindowInfoHandle> newWallpaper =
            newHasWallpaper ? mWindowInfos.findWallpaperWindowBelow(newWindowHandle) : nullptr;
    if (oldWallpaper == newWallpaper) {
        return;
    }

    if (oldWallpaper != nullptr) {
        const TouchedWindow& oldTouchedWindow = state.getTouchedWindow(oldWallpaper);
        addPointerWindowTarget(oldWallpaper, InputTarget::DispatchMode::SLIPPERY_EXIT,
                               oldTouchedWindow.targetFlags, getPointerIds(pointers),
                               oldTouchedWindow.getDownTimeInTarget(deviceId),
                               /*pointerDisplayId=*/std::nullopt, dump, targets);
        state.removeTouchingPointerFromWindow(deviceId, pointerProperties.id, oldWallpaper);
    }

    if (newWallpaper != nullptr) {
        state.addOrUpdateWindow(newWallpaper, InputTarget::DispatchMode::SLIPPERY_ENTER,
                                InputTarget::Flags::WINDOW_IS_OBSCURED |
                                        InputTarget::Flags::WINDOW_IS_PARTIALLY_OBSCURED,
                                deviceId, pointers, entry.eventTime,
                                /*forwardingWindowToken=*/nullptr);
    }
}

std::pair<std::list<CancellationOptions>,
          std::list<InputDispatcher::DispatcherTouchState::PointerDownArgs>>
InputDispatcher::DispatcherTouchState::transferWallpaperTouch(
        const sp<gui::WindowInfoHandle> fromWindowHandle,
        const sp<gui::WindowInfoHandle> toWindowHandle, TouchState& state,
        android::DeviceId deviceId, const std::vector<PointerProperties>& pointers,
        ftl::Flags<InputTarget::Flags> oldTargetFlags,
        ftl::Flags<InputTarget::Flags> newTargetFlags,
        const std::unique_ptr<trace::EventTrackerInterface>& traceTracker) {
    const bool oldHasWallpaper = oldTargetFlags.test(InputTarget::Flags::FOREGROUND) &&
            fromWindowHandle->getInfo()->inputConfig.test(
                    gui::WindowInfo::InputConfig::DUPLICATE_TOUCH_TO_WALLPAPER);
    const bool newHasWallpaper = newTargetFlags.test(InputTarget::Flags::FOREGROUND) &&
            toWindowHandle->getInfo()->inputConfig.test(
                    gui::WindowInfo::InputConfig::DUPLICATE_TOUCH_TO_WALLPAPER);

    const sp<WindowInfoHandle> oldWallpaper =
            oldHasWallpaper ? state.getWallpaperWindow(deviceId) : nullptr;
    const sp<WindowInfoHandle> newWallpaper =
            newHasWallpaper ? mWindowInfos.findWallpaperWindowBelow(toWindowHandle) : nullptr;
    if (oldWallpaper == newWallpaper) {
        return {};
    }

    std::list<CancellationOptions> cancellations;
    std::list<PointerDownArgs> pointerDowns;
    if (oldWallpaper != nullptr) {
        state.removeWindowByToken(oldWallpaper->getToken());
        cancellations.emplace_back(CancellationOptions::Mode::CANCEL_POINTER_EVENTS,
                                   "transferring touch from this window to another window",
                                   oldWallpaper, traceTracker);
    }

    if (newWallpaper != nullptr) {
        nsecs_t downTimeInTarget = now();
        ftl::Flags<InputTarget::Flags> wallpaperFlags = newTargetFlags;
        wallpaperFlags |= oldTargetFlags & InputTarget::Flags::SPLIT;
        wallpaperFlags |= InputTarget::Flags::WINDOW_IS_OBSCURED |
                InputTarget::Flags::WINDOW_IS_PARTIALLY_OBSCURED;
        state.addOrUpdateWindow(newWallpaper, InputTarget::DispatchMode::AS_IS, wallpaperFlags,
                                deviceId, pointers, downTimeInTarget,
                                /*forwardingWindowToken=*/nullptr);
        std::shared_ptr<Connection> wallpaperConnection =
                mConnectionManager.getConnection(newWallpaper->getToken());
        if (wallpaperConnection != nullptr) {
            std::shared_ptr<Connection> toConnection =
                    mConnectionManager.getConnection(toWindowHandle->getToken());
            toConnection->inputState.mergePointerStateTo(wallpaperConnection->inputState);
            pointerDowns.emplace_back(downTimeInTarget, wallpaperConnection, wallpaperFlags);
        }
        pointerDowns.emplace_back(downTimeInTarget, wallpaperConnection, wallpaperFlags);
    }
    return {std::move(cancellations), pointerDowns};
}

sp<WindowInfoHandle> InputDispatcher::DispatcherWindowInfo::findWallpaperWindowBelow(
        const sp<WindowInfoHandle>& windowHandle) const {
    const std::vector<sp<WindowInfoHandle>>& windowHandles =
            getWindowHandlesForDisplay(windowHandle->getInfo()->displayId);
    bool foundWindow = false;
    for (const sp<WindowInfoHandle>& otherHandle : windowHandles) {
        if (!foundWindow && otherHandle != windowHandle) {
            continue;
        }
        if (windowHandle == otherHandle) {
            foundWindow = true;
            continue;
        }

        if (otherHandle->getInfo()->inputConfig.test(WindowInfo::InputConfig::IS_WALLPAPER)) {
            return otherHandle;
        }
    }
    return nullptr;
}

void InputDispatcher::setKeyRepeatConfiguration(std::chrono::nanoseconds timeout,
                                                std::chrono::nanoseconds delay,
                                                bool keyRepeatEnabled) {
    std::scoped_lock _l(mLock);

    mConfig.keyRepeatTimeout = timeout.count();
    mConfig.keyRepeatDelay = delay.count();
    mConfig.keyRepeatEnabled = keyRepeatEnabled;
}

bool InputDispatcher::isPointerInWindow(const sp<android::IBinder>& token,
                                        ui::LogicalDisplayId displayId, DeviceId deviceId,
                                        int32_t pointerId) {
    std::scoped_lock _l(mLock);
    return mTouchStates.isPointerInWindow(token, displayId, deviceId, pointerId);
}

void InputDispatcher::setInputMethodConnectionIsActive(bool isActive) {
    std::scoped_lock _l(mLock);
    if (mTracer) {
        mTracer->setInputMethodConnectionIsActive(isActive);
    }
}

InputDispatcher::ConnectionManager::ConnectionManager(const sp<android::Looper>& looper)
      : mLooper(looper) {}

// This destructor is required to ensure cleanup of each input connection, so that the fd is
// removed from the looper.
InputDispatcher::ConnectionManager::~ConnectionManager() {
    while (!mConnectionsByToken.empty()) {
        std::shared_ptr<Connection> connection = mConnectionsByToken.begin()->second;
        removeConnection(connection);
    }
}

void InputDispatcher::ConnectionManager::forEachMonitorConnection(
        std::function<void(const std::shared_ptr<Connection>&)> f) const {
    for (const auto& [_, monitors] : mFocusInputMonitorsByDisplay) {
        for (const Monitor& monitor : monitors) {
            f(monitor.connection);
        }
    }
}

void InputDispatcher::ConnectionManager::forEachMonitorConnection(
        ui::LogicalDisplayId displayId,
        std::function<void(const std::shared_ptr<Connection>&)> f) const {
    auto monitorsIt = mFocusInputMonitorsByDisplay.find(displayId);
    if (monitorsIt == mFocusInputMonitorsByDisplay.end()) return;

    for (const Monitor& monitor : monitorsIt->second) {
        f(monitor.connection);
    }
}

void InputDispatcher::ConnectionManager::createFocusInputMonitor(
        ui::LogicalDisplayId displayId, std::unique_ptr<InputChannel>&& inputChannel,
        const android::IdGenerator& idGenerator, gui::Pid pid, std::chrono::nanoseconds timeout,
        std::function<int(int)> callback) {
    const int fd = inputChannel->getFd();
    std::shared_ptr<Connection> connection =
            std::make_shared<Connection>(std::move(inputChannel), /*isFocusMonitor=*/true,
                                         idGenerator);
    sp<IBinder> token = connection->getToken();
    auto [_, inserted] = mConnectionsByToken.try_emplace(token, connection);
    if (!inserted) {
        ALOGE("Created a new connection, but the token %p is already known", token.get());
    }
    mFocusInputMonitorsByDisplay[displayId].emplace_back(connection, pid, timeout);

    mLooper->addFd(fd, 0, ALOOPER_EVENT_INPUT, sp<LooperEventCallback>::make(callback), nullptr);
}

void InputDispatcher::ConnectionManager::createConnection(
        std::unique_ptr<InputChannel>&& inputChannel, const android::IdGenerator& idGenerator,
        std::function<int(int)> callback) {
    const int fd = inputChannel->getFd();
    std::shared_ptr<Connection> connection =
            std::make_shared<Connection>(std::move(inputChannel), /*isFocusMonitor=*/false,
                                         idGenerator);
    sp<IBinder> token = connection->getToken();
    auto [_, inserted] = mConnectionsByToken.try_emplace(token, connection);
    if (!inserted) {
        ALOGE("Created a new connection, but the token %p is already known", token.get());
    }

    mLooper->addFd(fd, 0, ALOOPER_EVENT_INPUT, sp<LooperEventCallback>::make(callback), nullptr);
}

status_t InputDispatcher::ConnectionManager::removeConnection(
        const std::shared_ptr<Connection>& connection) {
    mConnectionsByToken.erase(connection->getToken());

    if (connection->isFocusMonitor) {
        removeMonitorChannel(connection->getToken());
    }

    mLooper->removeFd(connection->inputPublisher.getChannel().getFd());

    connection->status = Connection::Status::ZOMBIE;
    return OK;
}

std::string InputDispatcher::ConnectionManager::dump(nsecs_t currentTime) const {
    std::string dump;
    if (!mFocusInputMonitorsByDisplay.empty()) {
        for (const auto& [displayId, monitors] : mFocusInputMonitorsByDisplay) {
            dump += "Focus monitors on display " + displayId.toString() + ":\n";
            const size_t numMonitors = monitors.size();
            for (size_t i = 0; i < numMonitors; i++) {
                const Monitor& monitor = monitors[i];
                const std::shared_ptr<Connection>& connection = monitor.connection;
                dump += StringPrintf(INDENT "%zu: '%s', ", i,
                                     connection->getInputChannelName().c_str());
                dump += "\n";
            }
        }
    } else {
        dump += "Focus Monitors: <none>\n";
    }

    if (!mConnectionsByToken.empty()) {
        dump += "Connections:\n";
        for (const auto& [token, connection] : mConnectionsByToken) {
            dump += StringPrintf(INDENT "%i: channelName='%s', "
                                        "status=%s, isFocusMonitor=%s, responsive=%s\n",
                                 connection->inputPublisher.getChannel().getFd(),
                                 connection->getInputChannelName().c_str(),
                                 ftl::enum_string(connection->status).c_str(),
                                 toString(connection->isFocusMonitor),
                                 toString(connection->responsive));

            if (!connection->outboundQueue.empty()) {
                dump += StringPrintf(INDENT2 "OutboundQueue: length=%zu\n",
                                     connection->outboundQueue.size());
                dump += dumpQueue(connection->outboundQueue, currentTime);
            }

            if (!connection->waitQueue.empty()) {
                dump += StringPrintf(INDENT2 "WaitQueue: length=%zu\n",
                                     connection->waitQueue.size());
                dump += dumpQueue(connection->waitQueue, currentTime);
            }
            std::string inputStateDump = streamableToString(connection->inputState);
            if (!inputStateDump.empty()) {
                dump += INDENT2 "InputState: ";
                dump += inputStateDump + "\n";
            }
        }
    } else {
        dump += "Connections: <none>\n";
    }
    return dump;
}

void InputDispatcher::DispatcherWindowInfo::setMaximumObscuringOpacityForTouch(float opacity) {
    if (opacity < 0 || opacity > 1) {
        LOG_ALWAYS_FATAL("Maximum obscuring opacity for touch should be >= 0 and <= 1");
    }
    mMaximumObscuringOpacityForTouch = opacity;
}

void InputDispatcher::DispatcherWindowInfo::setDisplayTopology(
        const DisplayTopologyGraph& displayTopologyGraph) {
    mTopology = displayTopologyGraph;
}

std::vector<ui::LogicalDisplayId> InputDispatcher::DispatcherWindowInfo::getDisplaysInTopology()
        const {
    std::vector<ui::LogicalDisplayId> displays;
    for (const auto& [displayId, _] : mTopology.graph) {
        displays.push_back(displayId);
    }
    return displays;
}

InputDispatcher::DispatcherTouchState::DispatcherTouchState(const DispatcherWindowInfo& windowInfos,
                                                            const ConnectionManager& connections)
      : mWindowInfos(windowInfos), mConnectionManager(connections) {}

ftl::Flags<InputTarget::Flags> InputDispatcher::DispatcherTouchState::getTargetFlags(
        const sp<WindowInfoHandle>& targetWindow, vec2 targetPosition, bool isSplit) {
    ftl::Flags<InputTarget::Flags> targetFlags;
    if (canReceiveForegroundTouches(*targetWindow->getInfo())) {
        // There should only be one touched window that can be "foreground" for the pointer.
        targetFlags |= InputTarget::Flags::FOREGROUND;
    }
    if (isSplit) {
        targetFlags |= InputTarget::Flags::SPLIT;
    }
    if (mWindowInfos.isWindowObscuredAtPoint(targetWindow, targetPosition.x, targetPosition.y)) {
        targetFlags |= InputTarget::Flags::WINDOW_IS_OBSCURED;
    } else if (mWindowInfos.isWindowObscured(targetWindow)) {
        targetFlags |= InputTarget::Flags::WINDOW_IS_PARTIALLY_OBSCURED;
    }
    return targetFlags;
}

bool InputDispatcher::DispatcherTouchState::hasTouchingOrHoveringPointers(
        ui::LogicalDisplayId displayId, DeviceId deviceId) const {
    bool hasTouchingOrHoveringPointers = false;
    forTouchAndCursorStatesOnDisplay(displayId, [&](const TouchState& state) {
        hasTouchingOrHoveringPointers =
                state.hasTouchingPointers(deviceId) || state.hasHoveringPointers(deviceId);
        return hasTouchingOrHoveringPointers;
    });
    return hasTouchingOrHoveringPointers;
}

bool InputDispatcher::DispatcherTouchState::isPointerInWindow(const sp<android::IBinder>& token,
                                                              ui::LogicalDisplayId displayId,
                                                              android::DeviceId deviceId,
                                                              int32_t pointerId) const {
    bool isPointerInWindow = false;
    forTouchAndCursorStatesOnDisplay(displayId, [&](const TouchState& state) {
        for (const TouchedWindow& window : state.windows) {
            if (window.windowHandle->getToken() == token &&
                (window.hasTouchingPointer(deviceId, pointerId) ||
                 window.hasHoveringPointer(deviceId, pointerId))) {
                isPointerInWindow = true;
                return true;
            }
        }
        return false;
    });
    return isPointerInWindow;
}

std::tuple<const sp<gui::WindowInfoHandle>&, ui::LogicalDisplayId>
InputDispatcher::DispatcherTouchState::findExistingTouchedWindowHandleAndDisplay(
        const sp<android::IBinder>& token) const {
    std::optional<std::tuple<const sp<gui::WindowInfoHandle>&, ui::LogicalDisplayId>>
            touchedWindowHandleAndDisplay;
    forAllTouchAndCursorStates([&](ui::LogicalDisplayId displayId, const TouchState& state) {
        for (const TouchedWindow& w : state.windows) {
            if (w.windowHandle->getToken() == token) {
                touchedWindowHandleAndDisplay.emplace(std::ref(w.windowHandle), displayId);
                return true;
            }
        }
        return false;
    });
    LOG_ALWAYS_FATAL_IF(!touchedWindowHandleAndDisplay.has_value(),
                        "%s : Touch state is out of sync: No touched window for token", __func__);
    return touchedWindowHandleAndDisplay.value();
}

void InputDispatcher::DispatcherTouchState::forAllTouchedWindows(
        std::function<void(const sp<gui::WindowInfoHandle>&)> f) const {
    forAllTouchAndCursorStates([&](ui::LogicalDisplayId displayId, const TouchState& state) {
        for (const TouchedWindow& window : state.windows) {
            f(window.windowHandle);
        }
        return false;
    });
}

void InputDispatcher::DispatcherTouchState::forAllTouchedWindowsOnDisplay(
        ui::LogicalDisplayId displayId,
        std::function<void(const sp<gui::WindowInfoHandle>&)> f) const {
    forTouchAndCursorStatesOnDisplay(displayId, [&](const TouchState& state) {
        for (const TouchedWindow& window : state.windows) {
            f(window.windowHandle);
        }
        return false;
    });
}

std::string InputDispatcher::DispatcherTouchState::dump() const {
    std::string dump;
    if (mTouchStatesByDisplay.empty()) {
        dump += "TouchStatesByDisplay: <no displays touched>\n";
    } else {
        dump += "TouchStatesByDisplay:\n";
        for (const auto& [displayId, state] : mTouchStatesByDisplay) {
            dump += addLinePrefix("LogicalDisplayId " + displayId.toString() + ":\n", INDENT);
            dump += addLinePrefix(state.dump(), INDENT2);
        }
    }
    if (mCursorStateByDisplay.empty()) {
        dump += "CursorStatesByDisplay: <no displays touched by cursor>\n";
    } else {
        dump += "CursorStatesByDisplay:\n";
        for (const auto& [displayId, state] : mCursorStateByDisplay) {
            dump += addLinePrefix("LogicalDisplayId " + displayId.toString() + ":\n", INDENT);
            dump += addLinePrefix(state.dump(), INDENT2);
        }
    }
    return dump;
}

void InputDispatcher::DispatcherTouchState::removeAllPointersForDevice(android::DeviceId deviceId) {
    forAllTouchAndCursorStates([&](ui::LogicalDisplayId displayId, TouchState& state) {
        state.removeAllPointersForDevice(deviceId);
        return false;
    });
}

void InputDispatcher::DispatcherTouchState::clear() {
    mTouchStatesByDisplay.clear();
    mCursorStateByDisplay.clear();
}

void InputDispatcher::DispatcherTouchState::saveTouchStateForMotionEntry(
        const android::inputdispatcher::MotionEntry& entry,
        android::inputdispatcher::TouchState&& touchState) {
    if (touchState.windows.empty()) {
        eraseTouchStateForMotionEntry(entry);
        return;
    }

    if (isMouseOrTouchpad(entry.source)) {
        mCursorStateByDisplay[mWindowInfos.getPrimaryDisplayId(entry.displayId)] =
                std::move(touchState);
    } else {
        mTouchStatesByDisplay[entry.displayId] = std::move(touchState);
    }
}

void InputDispatcher::DispatcherTouchState::eraseTouchStateForMotionEntry(
        const android::inputdispatcher::MotionEntry& entry) {
    if (isMouseOrTouchpad(entry.source)) {
        mCursorStateByDisplay.erase(mWindowInfos.getPrimaryDisplayId(entry.displayId));
    } else {
        mTouchStatesByDisplay.erase(entry.displayId);
    }
}

const TouchState* InputDispatcher::DispatcherTouchState::getTouchStateForMotionEntry(
        const android::inputdispatcher::MotionEntry& entry) const {
    if (isMouseOrTouchpad(entry.source)) {
        auto touchStateIt =
                mCursorStateByDisplay.find(mWindowInfos.getPrimaryDisplayId(entry.displayId));
        if (touchStateIt != mCursorStateByDisplay.end()) {
            return &touchStateIt->second;
        }
    } else {
        auto touchStateIt = mTouchStatesByDisplay.find(entry.displayId);
        if (touchStateIt != mTouchStatesByDisplay.end()) {
            return &touchStateIt->second;
        }
    }
    return nullptr;
}

void InputDispatcher::DispatcherTouchState::forTouchAndCursorStatesOnDisplay(
        ui::LogicalDisplayId displayId, std::function<bool(const TouchState&)> f) const {
    const auto touchStateIt = mTouchStatesByDisplay.find(displayId);
    if (touchStateIt != mTouchStatesByDisplay.end() && f(touchStateIt->second)) {
        return;
    }

    // DisplayId for the Cursor state may not be same as supplied displayId if display is part of
    // topology. Instead we should to check from the topology's primary display.
    const auto cursorStateIt =
            mCursorStateByDisplay.find(mWindowInfos.getPrimaryDisplayId(displayId));
    if (cursorStateIt != mCursorStateByDisplay.end()) {
        f(cursorStateIt->second);
    }
}

void InputDispatcher::DispatcherTouchState::forTouchAndCursorStatesOnDisplay(
        ui::LogicalDisplayId displayId, std::function<bool(TouchState&)> f) {
    const_cast<const DispatcherTouchState&>(*this)
            .forTouchAndCursorStatesOnDisplay(displayId, [&](const TouchState& state) {
                return f(const_cast<TouchState&>(state));
            });
}

void InputDispatcher::DispatcherTouchState::forAllTouchAndCursorStates(
        std::function<bool(ui::LogicalDisplayId, const TouchState&)> f) const {
    for (const auto& [displayId, state] : mTouchStatesByDisplay) {
        if (f(displayId, state)) {
            return;
        }
    }
    for (const auto& [displayId, state] : mCursorStateByDisplay) {
        if (f(displayId, state)) {
            return;
        }
    }
}

void InputDispatcher::DispatcherTouchState::forAllTouchAndCursorStates(
        std::function<bool(ui::LogicalDisplayId, TouchState&)> f) {
    const_cast<const DispatcherTouchState&>(*this).forAllTouchAndCursorStates(
            [&](ui::LogicalDisplayId displayId, const TouchState& constState) {
                return f(displayId, const_cast<TouchState&>(constState));
            });
}

std::optional<std::tuple<TouchState&, TouchedWindow&, ui::LogicalDisplayId>>
InputDispatcher::DispatcherTouchState::findTouchStateWindowAndDisplay(
        const sp<android::IBinder>& token) {
    std::optional<std::tuple<TouchState&, TouchedWindow&, ui::LogicalDisplayId>>
            touchStateWindowAndDisplay;
    forAllTouchAndCursorStates([&](ui::LogicalDisplayId displayId, TouchState& state) {
        for (TouchedWindow& w : state.windows) {
            if (w.windowHandle->getToken() == token) {
                touchStateWindowAndDisplay.emplace(std::ref(state), std::ref(w), displayId);
                return true;
            }
        }
        return false;
    });
    return touchStateWindowAndDisplay;
}

bool InputDispatcher::DispatcherTouchState::isStylusActiveInDisplay(
        ui::LogicalDisplayId displayId) const {
    const auto it = mTouchStatesByDisplay.find(displayId);
    if (it == mTouchStatesByDisplay.end()) {
        return false;
    }
    const TouchState& state = it->second;
    return state.hasActiveStylus();
}

void InputDispatcher::setNonInteractiveDisplays(
        const std::flat_set<ui::LogicalDisplayId>& displayIds) {
    std::scoped_lock _l(mLock);
    mNonInteractiveDisplays = displayIds;
}

bool InputDispatcher::isDisplayInteractiveLocked(ui::LogicalDisplayId displayId) const {
    if (displayId == ui::LogicalDisplayId::INVALID) {
        displayId = ui::LogicalDisplayId::DEFAULT;
    }

    auto it = mNonInteractiveDisplays.find(displayId);
    if (it != mNonInteractiveDisplays.end()) {
        return false;
    }

    return true;
}

bool InputDispatcher::shouldAllowPolicyToInterceptKey(ui::LogicalDisplayId displayId,
                                                      uint32_t& policyFlags) const {
    std::scoped_lock _l(mLock);
    const bool interactive = isDisplayInteractiveLocked(displayId);
    // Policy:
    // - Ignore untrusted events and pass them along.
    // - Ask the window manager what to do with normal events and trusted injected events.
    // - Set flag for policy to deal with normal events wake and brighten the screen if currently
    // off or dim, which happens higher in the stack.
    if (interactive) {
        policyFlags |= POLICY_FLAG_INTERACTIVE;
    }

    if ((policyFlags & POLICY_FLAG_TRUSTED) == 0) {
        if (interactive) {
            policyFlags |= POLICY_FLAG_PASS_TO_USER;
        }
        return false;
    }
    return true;
}

bool InputDispatcher::shouldAllowPolicyToInterceptMotion(ui::LogicalDisplayId displayId,
                                                         uint32_t& policyFlags) const {
    std::scoped_lock _l(mLock);
    const bool interactive = isDisplayInteractiveLocked(displayId);
    // Policy:
    // - Ignore untrusted events and pass them along.
    // - No special filtering for injected events required at this time.
    // - Filter normal events based on screen state.
    // - Set flag for policy to deal with normal events wake and brighten the screen if currently
    // off or dim, which happens higher in the stack.
    if (interactive) {
        policyFlags |= POLICY_FLAG_INTERACTIVE;
    }

    if ((policyFlags & POLICY_FLAG_TRUSTED) == 0 || (policyFlags & POLICY_FLAG_INJECTED)) {
        if (interactive) {
            policyFlags |= POLICY_FLAG_PASS_TO_USER;
        }
        return false;
    } else if (policyFlags & POLICY_FLAG_INTERACTIVE) {
        policyFlags |= POLICY_FLAG_PASS_TO_USER;
        return false;
    }
    return true;
}

} // namespace android::inputdispatcher
