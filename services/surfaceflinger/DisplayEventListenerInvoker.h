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

#pragma once

#include <optional>

#include <binder/IBinder.h>
#include <ftl/small_map.h>

#include "scheduler/VsyncId.h"

namespace android {

namespace gui {
class IDisplayEventListener;

} // namespace gui

// Keeps track of all the display event listeners and ensure calls are properly propagated in order.
// The serialization is handled by dispatching all access to the listeners to the background
// executor.
class DisplayEventListenerInvoker : public IBinder::DeathRecipient {
public:
    void addDisplayEventListener(sp<gui::IDisplayEventListener>);
    void removeDisplayEventListener(const sp<gui::IDisplayEventListener>&);
    void onDisplayModeChange(const sp<IBinder>& /*displaySyncToken*/,
                             gui::IDisplayEventListener::ModeChangeResult);

protected:
    void binderDied(const wp<IBinder>& who) override;

private:
    static constexpr size_t kStaticCapacity = 3;
    // To be accessed on background executor thread only.
    ftl::SmallMap<wp<IBinder>, sp<gui::IDisplayEventListener>, kStaticCapacity>
            mDisplayEventListeners;
};

} // namespace android
