/*
 * Copyright (C) 2024 The Android Open Source Project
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

#include <android-base/unique_fd.h>
#include <log/log.h>

#include <gui/LocklessTripleBuffer.h>
#include <gui/RenderCommandBuffer.h>

#include <binder/Parcel.h>
#include <binder/Parcelable.h>

namespace android {
class RenderCommandBufferConsumer {
public:
    RenderCommandBufferConsumer();
    virtual ~RenderCommandBufferConsumer();

    void adoptFdCommandBuffer(int fd);

    static status_t readFromParcel(const Parcel& parcel, RenderCommandBufferConsumer* consumer);

    // Avoid linking skia to libgui, so awkward void types
    void setContext(void* context, std::function<void(void*)> contextFreeCallback);
    void* getContext() { return mContext; }

    IpcRenderRegion* getRenderRegion() { return mRenderRegion; }

    void getFrameSize(uint64_t targetFrameId, int& width, int& height) {
        width = 0;
        height = 0;
        if (!mRenderRegion) return;
        for (auto it = mRenderRegion->mCmds.begin(); it.get(); it.next()) {
            auto* frame = static_cast<IPCRenderCommandFrame*>(it.get());
            if (targetFrameId < frame->frameId) {
                break;
            }
            if (frame->frameId == targetFrameId) {
                width = frame->mWidth;
                height = frame->mHeight;
                return;
            }
        }
    }

private:
    int mAshmemFdRenderRegion = -1;
    IpcRenderRegion* mRenderRegion = nullptr;

    std::function<void(void*)> mContextFreeCallback;
    void* mContext = nullptr;
};

} // namespace android
