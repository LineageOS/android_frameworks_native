/*
 * Copyright (C) 2026 The Android Open Source Project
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

#include <android/gui/WindowInfosUpdate.h>
#include <android/os/FocusDirection.h>
#include <gui/WindowInfo.h>
#include <utils/RefBase.h>
#include <vector>

namespace android {

class FocusNavigator : public RefBase {
public:
    FocusNavigator();

    ~FocusNavigator();

    // Safe to call from any thread. Dispatches to BackgroundExecutor.
    void onWindowInfosChanged(const gui::WindowInfosUpdate& update);

    // Safe to call from any thread. Dispatches to BackgroundExecutor.
    void traverseFocusGroup(android::os::FocusDirection direction);

private:
    void onWindowInfosChangedInternal(const gui::WindowInfosUpdate& update);
    void traverseFocusGroupInternal(android::os::FocusDirection direction);

    // Used internally by FocusNavigator to request focus transfer to the selected window.
    void requestFocus(const gui::WindowInfo& window);
};

} // namespace android
