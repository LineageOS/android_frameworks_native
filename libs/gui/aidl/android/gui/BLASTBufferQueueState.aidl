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

package android.gui;

import android.gui.ITransactionHangCallback;
import android.gui.ITransactionReadyCallback;
import android.gui.Size;
import android.view.SurfaceControl;
import android.view.SurfaceControl.Transaction;

/** @hide */
parcelable BLASTBufferQueueState {
  String name;

  SurfaceControl surfaceControl;

  // A value used to identify if a producer has been changed for the same
  // SurfaceControl. This is needed to know when the frame number has been reset
  // to make sure we don't latch stale buffers and that we don't wait on
  // barriers from an old producer.
  int producerId;

  Size size;
  Size requestedSize;
  int format;

  // Buffers may reach SurfaceFlinger out of order. Buffer barriers are used to
  // ensure that a buffer with a given frame number is only applied in
  // SurfaceFlinger once a previous buffer with a lower frame number is applied.
  // Transactions that are not applied by BLASTBufferQueue always wait on the
  // last buffer applied by BLASTBufferQueue using these barriers. Barriers are
  // set on a layer, and are not shared across layers. This means if the layer
  // backing this BLASTBufferQueue changes, the barrier will be invalid. This
  // flag is used to track when the layer is changed so the barrier can be
  // skipped.
  boolean setBufferHasBarrier = false;

  int transformHint;

  @nullable ITransactionReadyCallback transactionReadyCallback;
  @nullable Transaction syncTransaction;

  // Queues up transactions using this token in SurfaceFlinger. This prevents
  // queued up transactions from other parts of the client from blocking this
  // transaction.
  @nullable IBinder applyToken;

  // Flag to determine if syncTransaction should only acquire a single buffer
  // and then clear or continue to acquire buffers until explicitly cleared
  boolean acquireSingleBuffer;

  // True if BBQ will update the destination frame used to scale the buffer to
  // the requested size. If false, the caller is responsible for updating the
  // destination frame on the BBQ SurfaceControl. This is useful if the caller
  // wants to synchronize the buffer scale with additional scales in the
  // hierarchy.
  boolean updateDestinationFrame = true;

  @nullable ITransactionHangCallback transactionHangCallback;
}