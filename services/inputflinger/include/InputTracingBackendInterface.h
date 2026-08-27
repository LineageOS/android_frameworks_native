/*
 * Copyright 2024 The Android Open Source Project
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

#include <ftl/flags.h>
#include <gui/PidUid.h>
#include <input/Input.h>
#include <ui/Transform.h>

#include <array>
#include <flat_set>
#include <functional>
#include <map>
#include <memory>
#include <variant>
#include <vector>

#include "input/InputDevice.h"
#include "reader/include/RawAbsoluteAxisInfo.h"
#include "reader/include/RawEvent.h"

namespace android::input_trace {

/**
 * Describes the type of this event being traced, with respect to InputDispatcher.
 */
enum class EventType {
    // This is an event that was reported through the InputListener interface or was injected.
    INBOUND,
    // This is an event that was synthesized within InputDispatcher; either being derived
    // from an inbound event (e.g. a split motion event), or synthesized completely
    // (e.g. a CANCEL event generated when the inbound stream is not canceled).
    SYNTHESIZED,

    ftl_last = SYNTHESIZED,
};

/**
 * A representation of an Android KeyEvent used by the tracing backend.
 */
struct TracedKeyEvent {
    int32_t id;
    nsecs_t eventTime;
    ftl::Flags<PolicyFlag> policyFlags;
    DeviceId deviceId;
    uint32_t source;
    ui::LogicalDisplayId displayId = ui::LogicalDisplayId::INVALID;
    int32_t action;
    int32_t keyCode;
    int32_t scanCode;
    int32_t metaState;
    nsecs_t downTime;
    int32_t flags;
    int32_t repeatCount;
    EventType eventType;
};

/**
 * A representation of an Android MotionEvent used by the tracing backend.
 */
struct TracedMotionEvent {
    int32_t id;
    nsecs_t eventTime;
    ftl::Flags<PolicyFlag> policyFlags;
    DeviceId deviceId;
    uint32_t source;
    ui::LogicalDisplayId displayId = ui::LogicalDisplayId::INVALID;
    int32_t action;
    int32_t actionButton;
    ftl::Flags<MotionFlag> flags;
    int32_t metaState;
    int32_t buttonState;
    MotionClassification classification;
    float xPrecision;
    float yPrecision;
    float xCursorPosition;
    float yCursorPosition;
    nsecs_t downTime;
    std::vector<PointerProperties> pointerProperties;
    std::vector<PointerCoords> pointerCoords;
    EventType eventType;
};

/** A representation of a traced input event. */
using TracedEvent = std::variant<TracedKeyEvent, TracedMotionEvent>;

/** Additional information about an input event being traced. */
struct TracedEventMetadata {
    // True if the event is targeting at least one secure window.
    bool isSecure;
    // The list of possible UIDs that this event could be targeting.
    std::flat_set<gui::Uid> targets;
    // True if the there was an active input method connection while this event was processed.
    bool isImeConnectionActive;
    // The timestamp for when the dispatching decisions were made for the event by the system.
    nsecs_t processingTimestamp;
};

/** Additional information about an input event being dispatched to a window. */
struct WindowDispatchArgs {
    TracedEvent eventEntry;
    nsecs_t deliveryTime;
    ftl::Flags<MotionFlag> resolvedMotionFlags;
    gui::Uid targetUid = gui::Uid::INVALID;
    int64_t vsyncId;
    int32_t windowId;
    ui::Transform transform;
    ui::Transform rawTransform;
    std::array<uint8_t, 32> hmac;
    int32_t resolvedKeyRepeatCount;
};

/** Information about an evdev device. */
struct TracedEvdevDevice {
    RawDeviceId eventHubId;
    // The number of the device's /dev/input/event<X> node.
    uint32_t evdevNodeNumber;
    InputDeviceIdentifier identifier;

    std::vector<uint32_t> evBitmask;
    std::vector<uint32_t> propBitmask;
    std::map<uint32_t /* axisType */, std::vector<uint32_t>> eventTypeBitmasks;
    std::map<uint32_t /* axis */, RawAbsoluteAxisInfo> absInfos;
    // The current values of each of the device's axes. If a supported axis is not present, assume
    // its value is 0.
    std::map<uint32_t /* axisType */, std::map<uint32_t /* axis */, int32_t /* value */>>
            axisStates;
    std::map<uint32_t /* axis */, std::vector<int32_t>> absMtStates;
};

/**
 * An interface for the tracing backend, used for setting a custom backend for testing.
 */
class InputTracingBackendInterface {
public:
    virtual ~InputTracingBackendInterface() = default;

    /** Trace a KeyEvent. */
    virtual void traceKeyEvent(const TracedKeyEvent&, const TracedEventMetadata&) = 0;

    /** Trace a MotionEvent. */
    virtual void traceMotionEvent(const TracedMotionEvent&, const TracedEventMetadata&) = 0;

    /** Trace an event being sent to a window. */
    virtual void traceWindowDispatch(const WindowDispatchArgs&, const TracedEventMetadata&) = 0;

    /** Trace a raw event being received. */
    virtual void traceRawEvent(const RawEvent& event, const TracedEventMetadata& metadata) = 0;

    /** Trace an evdev device being registered with the system. */
    virtual void traceEvdevDeviceAddition(const TracedEvdevDevice& device,
                                          const TracedEventMetadata& metadata) = 0;

    /** Trace an evdev device being removed from the system. */
    virtual void traceEvdevDeviceRemoval(RawDeviceId deviceId,
                                         const TracedEventMetadata& metadata) = 0;

    /** Trace a snapshot of all evdev devices currently connected. */
    virtual void traceEvdevDevicesSnapshot(
            std::unique_ptr<const std::vector<TracedEvdevDevice>> devices,
            const TracedEventMetadata& metadata) = 0;

    /** Callback type for when the backend's incremental state is cleared. */
    using IncrementalStateClearedCallback = std::function<void()>;

    /**
     * Register a callback to be called whenever the backend's incremental state is cleared.
     *
     * When this happens, any data that's needed to correctly interpret subsequent traced events
     * (such as descriptions of evdev devices, which are important context for raw events) should be
     * retraced.
     *
     * The callbacks are run on a Perfetto background thread while holding an internal lock in the
     * backend. To avoid deadlocks:
     * - The callback must not call registerIncrementalStateClearedCallback or
     *   deregisterIncrementalStateClearedCallback.
     * - The callback must not acquire any locks that are held by callers of
     *   deregisterIncrementalStateClearedCallback.
     *
     * @param owner A pointer to the object owning the callback, used to identify it for
     * deregistration.
     */
    virtual void registerIncrementalStateClearedCallback(
            void* owner, IncrementalStateClearedCallback callback) = 0;

    /** Deregister a previously registered callback. */
    virtual void deregisterIncrementalStateClearedCallback(void* owner) = 0;
};

} // namespace android::input_trace
