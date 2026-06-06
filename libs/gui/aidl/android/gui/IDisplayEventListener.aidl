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

package android.gui;

/** @hide */
oneway interface IDisplayEventListener {

    enum ModeChangeResult {
        SUCCESS = 0,
        REJECTED = 1,
        FAILURE = 2,
    }

    /**
     * Called when a display mode update request with a sync token has been processed.
     *
     * @param applyToken The display sync token
     * @param result the outcome for the corresponding modeset
     */
    void onDisplayModeChange(IBinder applyToken, ModeChangeResult result);
}