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

import android.gui.BLASTBufferQueueState;
import android.gui.ITransactionReadyCallback;
import android.view.Surface;
import android.view.SurfaceControl;
import android.view.SurfaceControl.Transaction;

/*
 * This interface exposes a limited subset of the BLASTBufferQueue public API
 * for use across process boundaries.
 *
 * For more information about the individual methods, see
 * BLASTBufferQueue.{h, cpp}.
 */

/** @hide */
@RequiresNoPermission
interface IBLASTBufferQueue {
    // Exposed methods of the BLASTBufferQueue public API
    boolean syncNextTransaction(boolean acquireSingleBuffer,
                                in ITransactionReadyCallback callback);
    void stopContinuousSyncTransaction();
    void mergeWithNextTransaction(inout Transaction t);
    void update(in SurfaceControl surfaceControl, int width, int height,
                int format);

    /**
     * Sets a remote IBLASTBufferQueue. While a remote BBQ is set, all of the
     * public API methods exposed by this interface will be forwarded to the
     * remote BBQ.
     *
     * @param remote The remote IBLASTBufferQueue to set.
     * @return The current state of the BLASTBufferQueue. This is returned so
     *     that the remote BBQ can atomically synchronize its state with the
     *     host BBQ at the time of the handoff.
     */
    BLASTBufferQueueState setRemote(in IBLASTBufferQueue remoteBBQ);

    /**
     * Clears the remote IBLASTBufferQueue. After this call, all of the public
     * API methods exposed by this interface will be handled by the host BBQ.
     *
     * @param state The state of the remote BLASTBufferQueue. This is used to
     *     synchronize the host BBQ's state with the remote BBQ's state at the
     *     time of the handoff.
     */
    void clearRemote(in BLASTBufferQueueState state);

    /**
     * Returns a Surface that can be used to copy images from the BufferQueue
     * owned by this specific BLASTBufferQueue instance.
     *
     * This is necessary because the host BBQ generally does not have access to
     * the BufferQueue in the remote BBQ, but still may need occasional access
     * to it to retrieve the last queued frame.
     */
    Surface getSurfaceForPixelCopy();
}
