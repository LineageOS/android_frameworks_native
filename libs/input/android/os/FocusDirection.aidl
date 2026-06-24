/**
 * Copyright (c) 2026, The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package android.os;

/** @hide */
@Backing(type="int")
enum FocusDirection {
    UNDEFINED = 0x00000000,
    BACKWARD = 0x00000001,
    FORWARD = 0x00000002,
    LEFT = 0x00000011,
    UP = 0x00000021,
    RIGHT = 0x00000042,
    DOWN = 0x00000082,
}
