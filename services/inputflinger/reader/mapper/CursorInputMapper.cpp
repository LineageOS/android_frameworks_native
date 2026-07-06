/*
 * Copyright (C) 2019 The Android Open Source Project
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

// clang-format off
#include "../Macros.h"
// clang-format on

#include "CursorInputMapper.h"

#include <optional>

#include <android-base/logging.h>
#include <com_android_input_flags.h>
#include <ftl/enum.h>
#include <input/AccelerationCurve.h>
#include <input/Input.h>
#include <utils/Timers.h>

#include "CursorButtonAccumulator.h"
#include "CursorScrollAccumulator.h"
#include "TouchCursorInputMapperCommon.h"

#include "input/PrintTools.h"

namespace input_flags = com::android::input::flags;

namespace android {

namespace {

/** Max density value supported by input. */
const int32_t ACONFIGURATION_MAX_SUPPORTED_DENSITY = ACONFIGURATION_DENSITY_ANY;

// TODO(b/408170793): We use ACONFIGURATION_DENSITY_XHIGH as baseline for scale due to
// legacy reasons, this need to be tuned with further UX testing.
const float SCALING_BASELINE_DENSITY = static_cast<float>(ACONFIGURATION_DENSITY_XHIGH);

// Density values in range (0, ACONFIGURATION_MAX_SUPPORTED_DENSITY] are supported for cursor
// moves scaling. Other density values e.g. ACONFIGURATION_DENSITY_DEFAULT,
// ACONFIGURATION_DENSITY_NONE etc. are ignored.
inline bool isDensityValueSupportedForScaling(float density) {
    if (density > 0 && density <= ACONFIGURATION_MAX_SUPPORTED_DENSITY) {
        return true;
    }
    ALOGE("Unexpected display density value %f, cursor move scaling will be disabled.", density);
    return false;
}

} // namespace

// The default velocity control parameters that has no effect.
static const VelocityControlParameters FLAT_VELOCITY_CONTROL_PARAMS{};

// --- CursorMotionAccumulator ---

CursorMotionAccumulator::CursorMotionAccumulator() {
    clearRelativeAxes();
}

void CursorMotionAccumulator::reset(InputDeviceContext& deviceContext) {
    clearRelativeAxes();
}

void CursorMotionAccumulator::clearRelativeAxes() {
    mRelX = 0;
    mRelY = 0;
}

void CursorMotionAccumulator::process(const RawEvent& rawEvent) {
    if (rawEvent.type == EV_REL) {
        switch (rawEvent.code) {
            case REL_X:
                mRelX = rawEvent.value;
                break;
            case REL_Y:
                mRelY = rawEvent.value;
                break;
        }
    }
}

void CursorMotionAccumulator::finishSync() {
    clearRelativeAxes();
}

// --- CursorInputMapper ---

CursorInputMapper::CursorInputMapper(InputDeviceContext& deviceContext,
                                     const InputReaderConfiguration& readerConfig)
      : InputMapper(deviceContext, readerConfig),
        mLastEventTime(std::numeric_limits<nsecs_t>::min()) {}

uint32_t CursorInputMapper::getSources() const {
    return mSource;
}

void CursorInputMapper::populateDeviceInfo(InputDeviceInfo& info) {
    InputMapper::populateDeviceInfo(info);

    if (mParameters.mode == Parameters::Mode::POINTER) {
        if (!mBoundsInLogicalDisplay.isEmpty()) {
            info.addMotionRange(AMOTION_EVENT_AXIS_X, mSource, mBoundsInLogicalDisplay.left,
                                mBoundsInLogicalDisplay.right, 0.0f, 0.0f, 0.0f);
            info.addMotionRange(AMOTION_EVENT_AXIS_Y, mSource, mBoundsInLogicalDisplay.top,
                                mBoundsInLogicalDisplay.bottom, 0.0f, 0.0f, 0.0f);
        }
    } else {
        info.addMotionRange(AMOTION_EVENT_AXIS_X, mSource, -1.0f, 1.0f, 0.0f, mXScale, 0.0f);
        info.addMotionRange(AMOTION_EVENT_AXIS_Y, mSource, -1.0f, 1.0f, 0.0f, mYScale, 0.0f);
        info.addMotionRange(AMOTION_EVENT_AXIS_RELATIVE_X, mSource, -1.0f, 1.0f, 0.0f, mXScale,
                            0.0f);
        info.addMotionRange(AMOTION_EVENT_AXIS_RELATIVE_Y, mSource, -1.0f, 1.0f, 0.0f, mYScale,
                            0.0f);
    }
    info.addMotionRange(AMOTION_EVENT_AXIS_PRESSURE, mSource, 0.0f, 1.0f, 0.0f, 0.0f, 0.0f);

    if (mCursorScrollAccumulator.haveRelativeVWheel()) {
        info.addMotionRange(AMOTION_EVENT_AXIS_VSCROLL, mSource, -1.0f, 1.0f, 0.0f, 0.0f, 0.0f);
    }
    if (mCursorScrollAccumulator.haveRelativeHWheel()) {
        info.addMotionRange(AMOTION_EVENT_AXIS_HSCROLL, mSource, -1.0f, 1.0f, 0.0f, 0.0f, 0.0f);
    }
}

void CursorInputMapper::dump(std::string& dump) {
    dump += INDENT2 "Cursor Input Mapper:\n";
    dumpParameters(dump);
    dump += StringPrintf(INDENT3 "XScale: %0.3f\n", mXScale);
    dump += StringPrintf(INDENT3 "YScale: %0.3f\n", mYScale);
    dump += StringPrintf(INDENT3 "XPrecision: %0.3f\n", mXPrecision);
    dump += StringPrintf(INDENT3 "YPrecision: %0.3f\n", mYPrecision);
    dump += StringPrintf(INDENT3 "HaveVWheel: %s\n",
                         toString(mCursorScrollAccumulator.haveRelativeVWheel()));
    dump += StringPrintf(INDENT3 "HaveHWheel: %s\n",
                         toString(mCursorScrollAccumulator.haveRelativeHWheel()));
    dump += StringPrintf(INDENT3 "WheelYVelocityControlParameters: %s",
                         mWheelYVelocityControl.getParameters().dump().c_str());
    dump += StringPrintf(INDENT3 "WheelXVelocityControlParameters: %s",
                         mWheelXVelocityControl.getParameters().dump().c_str());
    dump += StringPrintf(INDENT3 "VWheelScale: %0.3f\n", mVWheelScale);
    dump += StringPrintf(INDENT3 "HWheelScale: %0.3f\n", mHWheelScale);
    dump += StringPrintf(INDENT3 "DisplayId: %s\n",
                         toString(mDisplayId, streamableToString).c_str());
    dump += StringPrintf(INDENT3 "Orientation: %s\n", ftl::enum_string(mOrientation).c_str());
    dump += StringPrintf(INDENT3 "ViewportDensityDpi: %d\n", mViewportDensityDpi);
    dump += StringPrintf(INDENT3 "ViewportXDpi: %f\n", mViewportXDpi);
    dump += StringPrintf(INDENT3 "ViewportYDpi: %f\n", mViewportYDpi);
    dump += StringPrintf(INDENT3 "ButtonState: 0x%08x\n", mButtonState);
    dump += StringPrintf(INDENT3 "Down: %s\n", toString(isPointerDown(mButtonState)));
    dump += StringPrintf(INDENT3 "DownTime: %" PRId64 "\n", mDownTime);
}

std::list<NotifyArgs> CursorInputMapper::reconfigure(nsecs_t when,
                                                     const InputReaderConfiguration& readerConfig,
                                                     ConfigurationChanges changes) {
    std::list<NotifyArgs> out = InputMapper::reconfigure(when, readerConfig, changes);

    if (!changes.any()) { // first time only
        configureBasicParams();
    }

    const bool configurePointerCapture = !changes.any() ||
            (mParameters.mode != Parameters::Mode::NAVIGATION &&
             changes.test(InputReaderConfiguration::Change::POINTER_CAPTURE));
    if (configurePointerCapture) {
        out += configureOnPointerCapture(when, readerConfig, /*logModeMismatch=*/changes.any());
    }

    std::optional<ui::LogicalDisplayId> previousDisplayId = mDisplayId;

    if (!changes.any() || changes.test(InputReaderConfiguration::Change::DISPLAY_INFO) ||
        configurePointerCapture) {
        configureOnChangeDisplayInfo(readerConfig);
    }

    if (changes.any() && previousDisplayId != mDisplayId &&
        input_flags::fix_mouse_pointer_capture_consistency()) {
        // Cursors should be aborted using the previous display id so the stream is consistent.
        out += reset(when, previousDisplayId);
    }

    // Pointer speed settings depend on display settings.
    if (!changes.any() || changes.test(InputReaderConfiguration::Change::POINTER_SPEED) ||
        changes.test(InputReaderConfiguration::Change::DISPLAY_INFO) || configurePointerCapture) {
        configureOnChangePointerSpeed(readerConfig);
    }

    if (!changes.any() || changes.test(InputReaderConfiguration::Change::MOUSE_SETTINGS)) {
        configureOnChangeMouseSettings(readerConfig);
    }
    return out;
}

CursorInputMapper::Parameters CursorInputMapper::computeParameters(
        const InputDeviceContext& deviceContext) {
    Parameters parameters;
    parameters.mode = Parameters::Mode::POINTER;
    const PropertyMap& config = deviceContext.getConfiguration();
    std::optional<std::string> cursorModeString = config.getString("cursor.mode");
    if (cursorModeString.has_value()) {
        if (*cursorModeString == "navigation") {
            parameters.mode = Parameters::Mode::NAVIGATION;
        } else if (*cursorModeString != "pointer" && *cursorModeString != "default") {
            ALOGW("Invalid value for cursor.mode: '%s'", cursorModeString->c_str());
        }
    }

    parameters.orientationAware = config.getBool("cursor.orientationAware").value_or(false);

    parameters.hasAssociatedDisplay = false;
    if (parameters.mode == Parameters::Mode::POINTER || parameters.orientationAware) {
        parameters.hasAssociatedDisplay = true;
    }
    return parameters;
}

void CursorInputMapper::dumpParameters(std::string& dump) {
    dump += INDENT3 "Parameters:\n";
    dump += StringPrintf(INDENT4 "HasAssociatedDisplay: %s\n",
                         toString(mParameters.hasAssociatedDisplay));
    dump += StringPrintf(INDENT4 "Mode: %s\n", ftl::enum_string(mParameters.mode).c_str());
    dump += StringPrintf(INDENT4 "OrientationAware: %s\n", toString(mParameters.orientationAware));
}

std::list<NotifyArgs> CursorInputMapper::reset(nsecs_t when) {
    return reset(when, mDisplayId);
}

std::list<NotifyArgs> CursorInputMapper::reset(nsecs_t when,
                                               std::optional<ui::LogicalDisplayId> displayId) {
    std::list<NotifyArgs> out;
    if (input_flags::fix_mouse_pointer_capture_consistency() && displayId.has_value()) {
        out += produceButtonEvents(when, when, *displayId, /*policyFlags=*/{}, mButtonState,
                                   /*currentButtonState=*/0, mDownTime,
                                   /*isCancellation=*/true, /*synthesizeKeyUps=*/true);
    }
    mButtonState = 0;
    mDownTime = 0;
    mLastEventTime = std::numeric_limits<nsecs_t>::min();

    mPointerVelocityControl.reset();
    mWheelXVelocityControl.reset();
    mWheelYVelocityControl.reset();

    mCursorButtonAccumulator.reset(getDeviceContext());
    mCursorMotionAccumulator.reset(getDeviceContext());
    mCursorScrollAccumulator.reset(getDeviceContext());

    // The accumulator just successfully queried the hardware via ioctl to restore its physical
    // state. However, if the physical buttons are currently held down during a reset, we must
    // intentionally discard that physical state (by forcefully clearing the accumulator). This
    // ensures that we do not synthesize a spurious ACTION_DOWN in the new stream, and instead
    // require the user to physically release and click again to start a new stream.
    if (input_flags::fix_mouse_pointer_capture_consistency()) {
        const std::flat_set<CursorButton> clearedButtons = mCursorButtonAccumulator.clearButtons();
        if (!clearedButtons.empty()) {
            // The buttons must be released before the next click can be processed.
            LOG(WARNING) << "Clearing active buttons due to reset: "
                         << dumpContainer(clearedButtons, ftl::enum_string);
        }
    }

    out += InputMapper::reset(when);
    return out;
}

std::list<NotifyArgs> CursorInputMapper::process(const RawEvent& rawEvent) {
    std::list<NotifyArgs> out;
    mCursorButtonAccumulator.process(rawEvent);
    mCursorMotionAccumulator.process(rawEvent);
    mCursorScrollAccumulator.process(rawEvent);

    if (rawEvent.type == EV_SYN && rawEvent.code == SYN_REPORT) {
        const auto [eventTime, readTime] =
                applyBluetoothTimestampSmoothening(getDeviceContext().getDeviceIdentifier(),
                                                   rawEvent.when, rawEvent.readTime,
                                                   mLastEventTime);
        out += sync(eventTime, readTime);
        mLastEventTime = eventTime;
    }
    return out;
}

std::list<NotifyArgs> CursorInputMapper::sync(nsecs_t when, nsecs_t readTime) {
    std::list<NotifyArgs> out;
    if (!mDisplayId) {
        // Ignore events when there is no target display configured.
        return out;
    }

    int32_t lastButtonState = mButtonState;
    int32_t currentButtonState = mCursorButtonAccumulator.getButtonState();
    mButtonState = currentButtonState;

    bool wasDown = isPointerDown(lastButtonState);
    bool down = isPointerDown(currentButtonState);
    bool downChanged;
    if (!wasDown && down) {
        mDownTime = when;
        downChanged = true;
    } else if (wasDown && !down) {
        downChanged = true;
    } else {
        downChanged = false;
    }
    nsecs_t downTime = mDownTime;
    bool buttonsChanged = currentButtonState != lastButtonState;

    float deltaX = mCursorMotionAccumulator.getRelativeX() * mXScale;
    float deltaY = mCursorMotionAccumulator.getRelativeY() * mYScale;
    bool moved = deltaX != 0 || deltaY != 0;

    // Rotate delta according to orientation.
    rotateDelta(mOrientation, &deltaX, &deltaY);

    // Move the pointer.

    // A negative value represents inverted scrolling direction.
    // Applies only if the source is a mouse.
    const bool isMouse =
            (mSource == AINPUT_SOURCE_MOUSE) || (mSource == AINPUT_SOURCE_MOUSE_RELATIVE);
    const int scrollingDirection = (mMouseReverseVerticalScrolling && isMouse) ? -1 : 1;
    float vscroll = scrollingDirection * mCursorScrollAccumulator.getRelativeVWheel();
    float hscroll = mCursorScrollAccumulator.getRelativeHWheel();
    bool scrolled = vscroll != 0 || hscroll != 0;

    mWheelYVelocityControl.move(when, nullptr, &vscroll);
    mWheelXVelocityControl.move(when, &hscroll, nullptr);

    mPointerVelocityControl.move(when, &deltaX, &deltaY);

    // Moving an external trackball or mouse should wake the device.
    // We don't do this for internal cursor devices to prevent them from waking up
    // the device in your pocket.
    // TODO: Use the input device configuration to control this behavior more finely.
    ftl::Flags<PolicyFlag> policyFlags = {};
    int32_t buttonsPressed = currentButtonState & ~lastButtonState;
    if ((buttonsPressed || moved || scrolled) && getDeviceContext().isExternal()) {
        policyFlags |= PolicyFlag::WAKE;
    }

    const int32_t metaState = getContext()->getGlobalMetaState();
    // Send an event for the cursor motion.
    // TODO(b/407018146): we currently need to send a zero-delta HOVER_MOVE before scrolls so that
    //  InputDispatcher generates a HOVER_ENTER event if necessary. (The VirtualMouseTest in CTS
    //  depends on this.) Fix this issue then remove `|| scrolled` here.
    if (moved || scrolled) {
        int32_t action = wasDown || mSource != AINPUT_SOURCE_MOUSE
                ? AMOTION_EVENT_ACTION_MOVE
                : AMOTION_EVENT_ACTION_HOVER_MOVE;

        PointerCoords moveCoords;
        moveCoords.clear();
        moveCoords.setAxisValue(AMOTION_EVENT_AXIS_RELATIVE_X, deltaX);
        moveCoords.setAxisValue(AMOTION_EVENT_AXIS_RELATIVE_Y, deltaY);
        if (mSource != AINPUT_SOURCE_MOUSE) {
            // Pointer capture and navigation modes
            moveCoords.setAxisValue(AMOTION_EVENT_AXIS_X, deltaX);
            moveCoords.setAxisValue(AMOTION_EVENT_AXIS_Y, deltaY);
        }

        moveCoords.setAxisValue(AMOTION_EVENT_AXIS_PRESSURE, wasDown ? 1.0f : 0.0f);

        out.push_back(makeMotionArgs(when, readTime, *mDisplayId, policyFlags, action,
                                     /*actionButton=*/0, metaState, lastButtonState, moveCoords,
                                     downTime, /*flags=*/{}));
    }

    // Send motion events for buttons and scrolling.
    out += produceButtonEvents(when, readTime, *mDisplayId, policyFlags, lastButtonState,
                               currentButtonState, downTime, /*isCancellation=*/false,
                               /*synthesizeKeyUps=*/
                               input_flags::fix_mouse_pointer_capture_consistency());

    if (downChanged || scrolled || buttonsChanged) {
        PointerCoords pointerCoords;
        pointerCoords.clear();
        pointerCoords.setAxisValue(AMOTION_EVENT_AXIS_PRESSURE, down ? 1.0f : 0.0f);

        // Send hover move after UP to tell the application that the mouse is hovering now.
        if (downChanged && !down && (mSource == AINPUT_SOURCE_MOUSE)) {
            out.push_back(makeMotionArgs(when, readTime, *mDisplayId, policyFlags,
                                         AMOTION_EVENT_ACTION_HOVER_MOVE, /*actionButton=*/0,
                                         metaState, currentButtonState, pointerCoords, downTime,
                                         /*flags=*/{}));
        }

        // Send scroll events.
        if (scrolled) {
            pointerCoords.setAxisValue(AMOTION_EVENT_AXIS_VSCROLL, vscroll);
            pointerCoords.setAxisValue(AMOTION_EVENT_AXIS_HSCROLL, hscroll);

            out.push_back(makeMotionArgs(when, readTime, *mDisplayId, policyFlags,
                                         AMOTION_EVENT_ACTION_SCROLL,
                                         /*actionButton=*/0, metaState, currentButtonState,
                                         pointerCoords, downTime, /*flags=*/{}));
        }
    }

    if (!input_flags::fix_mouse_pointer_capture_consistency()) {
        // Synthesize key up from buttons if needed.
        out += synthesizeButtonKeyEvents(getContext(), AKEY_EVENT_ACTION_UP, when, readTime,
                                         getDeviceId(), mSource, *mDisplayId, policyFlags,
                                         /*flags=*/0, lastButtonState, currentButtonState);
    }

    mCursorMotionAccumulator.finishSync();
    mCursorScrollAccumulator.finishSync();
    return out;
}

std::list<NotifyArgs> CursorInputMapper::produceButtonEvents(
        nsecs_t when, nsecs_t readTime, ui::LogicalDisplayId displayId,
        ftl::Flags<PolicyFlag> policyFlags, int32_t lastButtonState, int32_t currentButtonState,
        nsecs_t downTime, bool isCancellation, bool synthesizeKeyUps) {
    std::list<NotifyArgs> out;
    if (lastButtonState == currentButtonState) {
        return out;
    }

    // For compatibility, synthesize key events as well as motion events for certain mouse buttons.
    out += synthesizeButtonKeyEvents(getContext(), AKEY_EVENT_ACTION_DOWN, when, readTime,
                                     getDeviceId(), mSource, displayId, policyFlags,
                                     /*flags=*/0, lastButtonState, currentButtonState);

    const int32_t metaState = getContext()->getGlobalMetaState();

    const bool down = isPointerDown(currentButtonState);
    const bool downChanged = isPointerDown(lastButtonState) != down;

    const int32_t buttonsReleased = lastButtonState & ~currentButtonState;
    const int32_t buttonsPressed = currentButtonState & ~lastButtonState;

    int32_t buttonState = lastButtonState;

    PointerCoords pointerCoords;
    pointerCoords.clear();
    pointerCoords.setAxisValue(AMOTION_EVENT_AXIS_PRESSURE, down ? 1.0f : 0.0f);

    if (buttonsReleased) {
        BitSet32 released(buttonsReleased);
        ftl::Flags<MotionFlag> flags =
                isCancellation ? MotionFlag::CANCELED : ftl::Flags<MotionFlag>{};
        while (!released.isEmpty()) {
            int32_t actionButton = BitSet32::valueForBit(released.clearFirstMarkedBit());
            buttonState &= ~actionButton;
            out.push_back(makeMotionArgs(when, readTime, displayId, policyFlags,
                                         AMOTION_EVENT_ACTION_BUTTON_RELEASE, actionButton,
                                         metaState, buttonState, pointerCoords, downTime, flags));
        }
    }

    if (downChanged) {
        int32_t action;
        if (down) {
            action = AMOTION_EVENT_ACTION_DOWN;
        } else {
            action = isCancellation ? AMOTION_EVENT_ACTION_CANCEL : AMOTION_EVENT_ACTION_UP;
        }
        out.push_back(makeMotionArgs(when, readTime, displayId, policyFlags, action,
                                     /*actionButton=*/0, metaState, currentButtonState,
                                     pointerCoords, downTime, /*flags=*/{}));
    }

    if (buttonsPressed) {
        BitSet32 pressed(buttonsPressed);
        while (!pressed.isEmpty()) {
            int32_t actionButton = BitSet32::valueForBit(pressed.clearFirstMarkedBit());
            buttonState |= actionButton;
            out.push_back(makeMotionArgs(when, readTime, displayId, policyFlags,
                                         AMOTION_EVENT_ACTION_BUTTON_PRESS, actionButton, metaState,
                                         buttonState, pointerCoords, downTime, /*flags=*/{}));
        }
    }

    if (synthesizeKeyUps) {
        // Synthesize key up from buttons if needed.
        out += synthesizeButtonKeyEvents(getContext(), AKEY_EVENT_ACTION_UP, when, readTime,
                                         getDeviceId(), mSource, displayId, policyFlags,
                                         isCancellation ? AKEY_EVENT_FLAG_CANCELED : 0,
                                         lastButtonState, currentButtonState);
    }

    ALOG_ASSERT(buttonState == currentButtonState);
    return out;
}

NotifyMotionArgs CursorInputMapper::makeMotionArgs(nsecs_t when, nsecs_t readTime,
                                                   ui::LogicalDisplayId displayId,
                                                   ftl::Flags<PolicyFlag> policyFlags,
                                                   int32_t action, int32_t actionButton,
                                                   int32_t metaState, int32_t buttonState,
                                                   const PointerCoords& pointerCoords,
                                                   nsecs_t downTime, ftl::Flags<MotionFlag> flags) {
    if (action == AMOTION_EVENT_ACTION_CANCEL) {
        flags |= MotionFlag::CANCELED;
    }
    return NotifyMotionArgs(getContext()->getNextId(), when, readTime, getDeviceId(), mSource,
                            displayId, policyFlags, action, actionButton, flags, metaState,
                            buttonState, MotionClassification::NONE, /*pointerCount=*/1,
                            &kPointerProperties, &pointerCoords, mXPrecision, mYPrecision,
                            AMOTION_EVENT_INVALID_CURSOR_POSITION,
                            AMOTION_EVENT_INVALID_CURSOR_POSITION, downTime,
                            /*videoFrames=*/{});
}

int32_t CursorInputMapper::getScanCodeState(uint32_t sourceMask, int32_t scanCode) {
    if (scanCode >= BTN_MOUSE && scanCode < BTN_JOYSTICK) {
        return getDeviceContext().getScanCodeState(scanCode);
    } else {
        return AKEY_STATE_UNKNOWN;
    }
}

std::optional<ui::LogicalDisplayId> CursorInputMapper::getAssociatedDisplayId() const {
    return mDisplayId;
}

void CursorInputMapper::configureBasicParams() {
    mCursorScrollAccumulator.configure(getDeviceContext());

    // Configure basic parameters.
    mParameters = computeParameters(getDeviceContext());

    // Configure device mode.
    switch (mParameters.mode) {
        case Parameters::Mode::POINTER_RELATIVE:
            // Should not happen during first time configuration.
            ALOGE("Cannot start a device in MODE_POINTER_RELATIVE, starting in MODE_POINTER");
            mParameters.mode = Parameters::Mode::POINTER;
            [[fallthrough]];
        case Parameters::Mode::POINTER:
            mSource = AINPUT_SOURCE_MOUSE;
            mXPrecision = 1.0f;
            mYPrecision = 1.0f;
            mXScale = 1.0f;
            mYScale = 1.0f;
            break;
        case Parameters::Mode::NAVIGATION:
            mSource = AINPUT_SOURCE_TRACKBALL;
            mXPrecision = TRACKBALL_MOVEMENT_THRESHOLD;
            mYPrecision = TRACKBALL_MOVEMENT_THRESHOLD;
            mXScale = 1.0f / TRACKBALL_MOVEMENT_THRESHOLD;
            mYScale = 1.0f / TRACKBALL_MOVEMENT_THRESHOLD;
            break;
    }

    mVWheelScale = 1.0f;
    mHWheelScale = 1.0f;
}

std::list<NotifyArgs> CursorInputMapper::configureOnPointerCapture(
        nsecs_t when, const InputReaderConfiguration& config, bool logModeMismatch) {
    Parameters::Mode newMode = mParameters.mode;
    int32_t newSource = mSource;
    if (config.pointerCaptureRequest.isEnable()) {
        if (mParameters.mode == Parameters::Mode::POINTER) {
            newMode = Parameters::Mode::POINTER_RELATIVE;
            newSource = AINPUT_SOURCE_MOUSE_RELATIVE;
        } else {
            LOG_IF(ERROR, logModeMismatch)
                    << "Cannot request pointer capture; device " << getDeviceId() << " is in mode "
                    << ftl::enum_string(mParameters.mode) << ", not POINTER";
        }
    } else {
        if (mParameters.mode == Parameters::Mode::POINTER_RELATIVE) {
            newMode = Parameters::Mode::POINTER;
            newSource = AINPUT_SOURCE_MOUSE;
        } else {
            LOG_IF(ERROR, logModeMismatch)
                    << "Cannot release pointer capture; device " << getDeviceId() << " is in mode "
                    << ftl::enum_string(mParameters.mode) << ", not POINTER_RELATIVE";
        }
    }
    if (!input_flags::fix_mouse_pointer_capture_consistency()) {
        mParameters.mode = newMode;
        mSource = newSource;
        bumpGeneration();
        return {NotifyDeviceResetArgs(getContext()->getNextId(), when, getDeviceId())};
    }
    if (mParameters.mode != newMode || mSource != newSource) {
        std::list<NotifyArgs> out;
        out += reset(when);
        mParameters.mode = newMode;
        mSource = newSource;
        bumpGeneration();
        out.push_back(NotifyDeviceResetArgs(getContext()->getNextId(), when, getDeviceId()));
        return out;
    } else {
        return {};
    }
}

void CursorInputMapper::configureOnChangePointerSpeed(const InputReaderConfiguration& config) {
    if (mParameters.mode == Parameters::Mode::POINTER_RELATIVE) {
        // Disable any acceleration or scaling for the pointer when Pointer Capture is enabled.
        mPointerVelocityControl.setAccelerationEnabled(false);
        mWheelXVelocityControl.setParameters(FLAT_VELOCITY_CONTROL_PARAMS);
        mWheelYVelocityControl.setParameters(FLAT_VELOCITY_CONTROL_PARAMS);
        mXScale = mYScale = 1.0;
        return;
    }

    bool disableAllScaling = config.displaysWithMouseScalingDisabled.count(
                                     mDisplayId.value_or(ui::LogicalDisplayId::INVALID)) != 0;

    if (mParameters.mode == Parameters::Mode::POINTER) {
        if (!disableAllScaling && isDensityValueSupportedForScaling(mViewportDensityDpi)) {
            mXScale = mYScale = static_cast<float>(mViewportDensityDpi) / SCALING_BASELINE_DENSITY;
        } else {
            mXScale = mYScale = 1.0f;
        }
    }
    mPointerVelocityControl.setAccelerationEnabled(!disableAllScaling);

    mPointerVelocityControl.setCurve(
            config.mousePointerAccelerationEnabled
                    ? createAccelerationCurveForPointerSensitivity(config.mousePointerSpeed)
                    : createFlatAccelerationCurve(config.mousePointerSpeed));

    mWheelXVelocityControl.setParameters(config.wheelVelocityControlParameters);
    mWheelYVelocityControl.setParameters(config.wheelVelocityControlParameters);
}

void CursorInputMapper::configureOnChangeDisplayInfo(const InputReaderConfiguration& config) {
    const bool isPointer = mParameters.mode == Parameters::Mode::POINTER;

    mDisplayId = ui::LogicalDisplayId::INVALID;
    std::optional<DisplayViewport> resolvedViewport;
    if (auto assocViewport = mDeviceContext.getAssociatedViewport(); assocViewport) {
        // This InputDevice is associated with a viewport.
        // Only generate events for the associated display.
        mDisplayId = assocViewport->displayId;
        resolvedViewport = *assocViewport;
    } else if (isPointer) {
        // The InputDevice is not associated with a viewport, but it controls the mouse pointer.
        // Always use DISPLAY_ID_NONE for mouse events.
        // PointerChoreographer will make it target the correct the displayId later.
        resolvedViewport = getContext()->getPolicy()->getPointerViewportForAssociatedDisplay();
        mDisplayId =
                resolvedViewport ? std::make_optional(ui::LogicalDisplayId::INVALID) : std::nullopt;
    }

    mOrientation = (mParameters.orientationAware && mParameters.hasAssociatedDisplay) ||
                    mParameters.mode == Parameters::Mode::POINTER_RELATIVE || !resolvedViewport
            ? ui::ROTATION_0
            : getInverseRotation(resolvedViewport->orientation);

    mBoundsInLogicalDisplay = resolvedViewport
            ? FloatRect{static_cast<float>(resolvedViewport->logicalLeft),
                        static_cast<float>(resolvedViewport->logicalTop),
                        static_cast<float>(resolvedViewport->logicalRight - 1),
                        static_cast<float>(resolvedViewport->logicalBottom - 1)}
            : FloatRect{0, 0, 0, 0};

    if (resolvedViewport) {
        mViewportDensityDpi = resolvedViewport->densityDpi;
        mViewportXDpi = resolvedViewport->xDpi;
        mViewportYDpi = resolvedViewport->yDpi;
    } else {
        // we use SCALING_BASELINE_DENSITY if density information is not available,
        // this will set scaling to 1.0f.
        mViewportDensityDpi = mViewportXDpi = mViewportYDpi = SCALING_BASELINE_DENSITY;
    }

    bumpGeneration();
}

void CursorInputMapper::configureOnChangeMouseSettings(const InputReaderConfiguration& config) {
    mMouseReverseVerticalScrolling = config.mouseReverseVerticalScrollingEnabled;
    mCursorButtonAccumulator.setSwapLeftRightButtons(config.mouseSwapPrimaryButtonEnabled);
}

} // namespace android
