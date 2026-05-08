/*
 * Copyright (C) 2025 The Android Open Source Project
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

#include <android/ipcrenderbuffer/RenderBufferOps.h>
#include <binder/IBinder.h>
#include <gui/LocklessQueue.h>
#include <map>

namespace android {

namespace gui {
struct GraphicBuffersRegisterInfo;
} // namespace gui

class OoprServer : public IBinder::DeathRecipient {
public:
    OoprServer();
    ~OoprServer() override;

    void queueRegisterGraphicBuffers(const gui::GraphicBuffersRegisterInfo& info);

    void processPendingOperations();

    std::shared_ptr<OoprServerCache> getCache(const sp<IBinder>& token);

private:
    std::shared_ptr<OoprServerCache> createCache(const sp<IBinder>& token);
    void binderDied(const wp<IBinder>& binder) override;

    std::map<wp<IBinder>, std::shared_ptr<OoprServerCache>> mCaches;
    LocklessQueue<std::function<void()>> mPendingOps;
};

struct OoprLayer {
    std::shared_ptr<OoprServerCache> cache;
    std::shared_ptr<RenderCommandBufferConsumer> consumer;
    uint64_t targetFrameId;
};

void drainOoprLayers(const std::vector<OoprLayer>& layers,
                     std::function<bool(OoprNode& node)> setNodeBufferTexture);

} // namespace android
