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

 package android.gui;

 /** @hide */
parcelable JankData {
  /**
   * The presentation time is unknown.
   *
   * This value must be kept in sync with
   * SurfaceControl.JankData.PRESENTATION_TIME_UNKNOWN.
   */
  const long PRESENTATION_TIME_UNKNOWN = -1;

  /**
   * Identifier for the frame submitted with Transaction.setFrameTimelineVsyncId
   */
  long frameVsyncId;

  /**
   * Bitmask of jank types that occurred using legacy classification.
   */
  int jankTypeLegacy;

  /**
   * Bitmask of jank types that occurred using experimental classification.
   */
  int jankTypeExperimental;

  /**
   * Time between frames in nanoseconds.
   */
  long frameIntervalNs;

  /**
   * Time allocated to the application to render this frame.
   */
  long scheduledAppFrameTimeNs;

  /**
   * Time taken by the application to render this frame.
   */
  long actualAppFrameTimeNs;

  /**
   * Delta between expected and actual present time.
   */
  long presentDelayNs;

  /**
   * Time between actual present time of this frame and actual present time of the previous frame.
   */
  long actualPresentDeltaNs;

  /**
   * Jank severity score.
   */
  double jankScore;

  /**
   * The time that the frame was intended to be presented.
   */
  long desiredPresentTimeNs;

  /**
   * The time that the frame was actually presented.
   */
  long presentTimeNs;
}
