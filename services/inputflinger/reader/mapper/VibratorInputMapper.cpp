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

#include "../Macros.h"

#include "VibratorInputMapper.h"

#include <input/PrintTools.h>

namespace android {

VibratorInputMapper::VibratorInputMapper(InputDeviceContext& deviceContext,
                                         const InputReaderConfiguration& readerConfig)
      : InputMapper(deviceContext, readerConfig), mVibrating(false), mSequence(0) {}

VibratorInputMapper::~VibratorInputMapper() {}

uint32_t VibratorInputMapper::getSources() const {
    return 0;
}

void VibratorInputMapper::populateDeviceInfo(InputDeviceInfo& info) {
    InputMapper::populateDeviceInfo(info);

    info.setVibrator(true);
}

std::list<NotifyArgs> VibratorInputMapper::process(const RawEvent& rawEvent) {
    // TODO: Handle FF_STATUS, although it does not seem to be widely supported.
    return {};
}

bool VibratorInputMapper::registerHapticWaveform(VibrationElement::Primitive primitive,
                                                 uint16_t intensity) {
    int32_t hidUsage = 0;
    if (primitive == VibrationElement::Primitive::PRESS) {
        hidUsage = VibrationElement::WAVEFORM_PRESS;
    } else if (primitive == VibrationElement::Primitive::RELEASE) {
        hidUsage = VibrationElement::WAVEFORM_RELEASE;
    }

    if (hidUsage == 0) {
        return false;
    }

    auto effectId = getDeviceContext().uploadHapticWaveform(hidUsage, intensity);
    if (effectId.has_value()) {
        mCachedEffectIds[primitive] = effectId.value();
        return true;
    }
    return false;
}

std::list<NotifyArgs> VibratorInputMapper::vibrate(const VibrationSequence& sequence,
                                                   ssize_t repeat, int32_t token) {
    ALOGD_IF(DEBUG_VIBRATOR, "vibrate: deviceId=%d, pattern=[%s], repeat=%zd, token=%d",
             getDeviceId(), sequence.toString().c_str(), repeat, token);
    std::list<NotifyArgs> out;

    mVibrating = true;
    mSequence = sequence;
    mRepeat = repeat;
    mToken = token;
    mIndex = -1;

    if (mSequence.pattern.size() == 1 && mSequence.pattern[0].isHapticPrimitive()) {
        VibrationElement::Primitive primitive = mSequence.pattern[0].primitive;
        if (mCachedEffectIds.find(primitive) != mCachedEffectIds.end()) {
            mSequence.pattern[0].effectId = mCachedEffectIds[primitive];
        }
    }

    // Request InputReader to notify InputManagerService for vibration started.
    out.push_back(
            NotifyVibratorStateArgs(getContext()->getNextId(), systemTime(), getDeviceId(), true));
    out += nextStep();
    return out;
}

std::list<NotifyArgs> VibratorInputMapper::cancelVibrate(int32_t token) {
    ALOGD_IF(DEBUG_VIBRATOR, "cancelVibrate: deviceId=%d, token=%d", getDeviceId(), token);
    std::list<NotifyArgs> out;

    if (mVibrating && mToken == token) {
        out.push_back(stopVibrating());
    }
    return out;
}

bool VibratorInputMapper::isVibrating() {
    return mVibrating;
}

std::vector<int32_t> VibratorInputMapper::getVibratorIds() {
    return getDeviceContext().getVibratorIds();
}

std::list<NotifyArgs> VibratorInputMapper::timeoutExpired(nsecs_t when) {
    std::list<NotifyArgs> out;
    if (mVibrating) {
        if (when >= mNextStepTime) {
            out += nextStep();
        } else {
            getContext()->requestTimeoutAtTime(mNextStepTime);
        }
    }
    return out;
}

std::list<NotifyArgs> VibratorInputMapper::nextStep() {
    ALOGD_IF(DEBUG_VIBRATOR, "nextStep: index=%d, vibrate deviceId=%d", (int)mIndex, getDeviceId());
    std::list<NotifyArgs> out;
    mIndex += 1;
    if (size_t(mIndex) >= mSequence.pattern.size()) {
        if (mRepeat < 0) {
            // We are done.
            out.push_back(stopVibrating());
            return out;
        }
        mIndex = mRepeat;
    }

    const VibrationElement& element = mSequence.pattern[mIndex];
    if (element.isOn()) {
        ALOGD_IF(DEBUG_VIBRATOR, "nextStep: sending vibrate deviceId=%d, element=%s", getDeviceId(),
                 element.toString().c_str());
        getDeviceContext().vibrate(element);
    } else {
        ALOGD_IF(DEBUG_VIBRATOR, "nextStep: sending cancel vibrate deviceId=%d", getDeviceId());
        getDeviceContext().cancelVibrate();
    }
    nsecs_t now = systemTime(SYSTEM_TIME_MONOTONIC);
    std::chrono::nanoseconds duration =
            std::chrono::duration_cast<std::chrono::nanoseconds>(element.duration);
    mNextStepTime = now + duration.count();
    getContext()->requestTimeoutAtTime(mNextStepTime);
    ALOGD_IF(DEBUG_VIBRATOR, "nextStep: scheduled timeout in %lldms", element.duration.count());
    return out;
}

NotifyVibratorStateArgs VibratorInputMapper::stopVibrating() {
    mVibrating = false;
    ALOGD_IF(DEBUG_VIBRATOR, "stopVibrating: sending cancel vibrate deviceId=%d", getDeviceId());
    getDeviceContext().cancelVibrate();

    // Request InputReader to notify InputManagerService for vibration complete.
    return NotifyVibratorStateArgs(getContext()->getNextId(), systemTime(), getDeviceId(), false);
}

void VibratorInputMapper::dump(std::string& dump) {
    dump += INDENT2 "Vibrator Input Mapper:\n";
    dump += INDENT3 "Vibrating: " + constToString(mVibrating) + "\n";
    if (mVibrating) {
        dump += INDENT3 "Pattern: ";
        dump += mSequence.toString();
        dump += "\n";
        dump += StringPrintf(INDENT3 "Repeat Index: %zd\n", mRepeat);
    }
}

} // namespace android
