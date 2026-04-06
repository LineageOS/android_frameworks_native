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

import android.view.SurfaceControl.Transaction;

/*
 * This is used by BLASTBufferQueue to notify clients when a transaction
 * is ready after starting a transaction synchronization sequence with
 * syncNextTransaction, either upon a buffer acquisition in single buffer mode,
 * or when stopContinuousSyncTransactions is called.
 *
 * The transaction passed into the callback may contain a buffer, so the callee
 * must apply it immediately to prevent the client from stalling. After passing
 * a transaction to the callback, BLASTBufferQueue will not hold on to the
 * transaction any longer.
 */

/** @hide */
@RequiresNoPermission
interface ITransactionReadyCallback {
    void onTransactionReady(in Transaction transaction);
}
