/*
 * Copyright 2026 The Android Open Source Project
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

#include <android/gui/IDisplayEventListener.h>
#include <common/trace.h>

#include "BackgroundExecutor.h"
#include "DisplayEventListenerInvoker.h"

#undef ATRACE_TAG
#define ATRACE_TAG ATRACE_TAG_GRAPHICS

namespace android {

using gui::IDisplayEventListener;

void DisplayEventListenerInvoker::addDisplayEventListener(sp<IDisplayEventListener> listener) {
    BackgroundExecutor::getInstance().sendCallbacks(
            {[this, self = sp<DisplayEventListenerInvoker>::fromExisting(this),
              listener = std::move(listener)]() {
        SFTRACE_NAME("DisplayEventListenerInvoker::addDisplayEventListener");
        sp<IBinder> asBinder = IInterface::asBinder(listener);
        asBinder->linkToDeath(sp<DeathRecipient>::fromExisting(this));
        mDisplayEventListeners.try_emplace(asBinder, listener);
    }});
}

void DisplayEventListenerInvoker::removeDisplayEventListener(
        const sp<IDisplayEventListener>& listener) {
    BackgroundExecutor::getInstance().sendCallbacks(
            {[this, self = sp<DisplayEventListenerInvoker>::fromExisting(this), listener]() {
        SFTRACE_NAME("DisplayEventListenerInvoker::removeDisplayEventListener");
        sp<IBinder> asBinder = IInterface::asBinder(listener);
        asBinder->unlinkToDeath(sp<DeathRecipient>::fromExisting(this));
        mDisplayEventListeners.erase(asBinder);
    }});
}

void DisplayEventListenerInvoker::onDisplayModeChange(
        const sp<IBinder>& displaySyncToken, gui::IDisplayEventListener::ModeChangeResult result) {
    BackgroundExecutor::getInstance().sendCallbacks(
            {[displaySyncToken, this, self = sp<DisplayEventListenerInvoker>::fromExisting(this),
              result]() mutable {
        SFTRACE_NAME("DisplayEventListenerInvoker::onDisplayModeChange");
        for (const auto& [_, listener] : mDisplayEventListeners) {
            listener->onDisplayModeChange(displaySyncToken, result);
        }
    }});
}

void DisplayEventListenerInvoker::binderDied(const wp<IBinder>& binder) {
    BackgroundExecutor::getInstance().sendCallbacks(
            {[this, self = sp<DisplayEventListenerInvoker>::fromExisting(this), binder]() {
        SFTRACE_NAME("DisplayEventListenerInvoker::binderDied");
        mDisplayEventListeners.erase(binder);
    }});
}

} // namespace android
