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

#define LOG_TAG "OoprServer OOPR"

#include <android/ipcrenderbuffer/OoprServer.h>

#include <android/ipcrenderbuffer/RenderBufferOps.h>
#include <gui/GraphicBuffersRegisterInfo.h>
#include <gui/TraceUtils.h>

namespace android {

OoprServer::OoprServer() = default;

OoprServer::~OoprServer() = default;

void OoprServer::queueRegisterGraphicBuffers(const gui::GraphicBuffersRegisterInfo& info) {
    ATRACE_CALL();

    if (!info.renderResourceToken) {
        ALOGE("%s: Graphic Buffer registration requested without a valid token", __func__);
        return;
    }

    sp<IBinder> token = info.renderResourceToken;
    sp<DeathRecipient> recipient = sp<DeathRecipient>::fromExisting(this);
    status_t status = token->linkToDeath(recipient);
    if (status != NO_ERROR) {
        ALOGE("%s: Remote render client unexpectedly exited, error: %d", __func__, status);
        // Client is likely already dead, do not queue.
        return;
    }

    mPendingOps.push([this, info]() {
        std::shared_ptr<OoprServerCache> cache = getCache(info.renderResourceToken);

        for (const auto& buffer : info.buffers) {
            ATRACE_FORMAT("OOPR_register_buffer %" PRIu64, buffer->getId());

            ALOGI("OOPR_register_buffer %" PRIu64, buffer->getId());

            cache->graphicBuffers[buffer->getId()] = buffer;
        }
    });
}

void OoprServer::processPendingOperations() {
    ATRACE_CALL();

    while (!mPendingOps.isEmpty()) {
        if (auto f = mPendingOps.pop()) {
            (*f)();
        }
    }
}

std::shared_ptr<OoprServerCache> OoprServer::getCache(const sp<IBinder>& token) {
    ATRACE_CALL();

    auto it = mCaches.find(token);
    if (it != mCaches.end()) {
        return it->second;
    }
    // Create new cache entry if not found, to ensure shared_ptr is stable for LayerSnapshotBuilder.
    // LayerSnapshotBuilder might query getCache() before the registration command arrives.
    // By returning a valid shared_ptr, we allow LayerSnapshot to hold a reference that will
    // be populated later, avoiding the need for LayerSnapshotBuilder to re-query getCache().
    std::shared_ptr<OoprServerCache>& cache = mCaches[token];
    cache = std::make_shared<OoprServerCache>();

    sp<DeathRecipient> recipient = sp<DeathRecipient>::fromExisting(this);
    token->linkToDeath(recipient);

    return cache;
}

void OoprServer::binderDied(const wp<IBinder>& binder) {
    mPendingOps.push([this, binder]() { mCaches.erase(binder); });
}

void drainOoprLayers(const std::vector<OoprLayer>& layers,
                     std::function<bool(OoprNode& node)> setNodeBufferTexture) {
    for (const auto& layer : layers) {
        if (!layer.cache) {
            ALOGE("Layer is missing OOPR cache!");
            continue;
        }

        // Make sure nodes backed by GraphicBuffer have SkImage
        for (auto&& [handle, node] : layer.cache->nodes) {
            if (!node.buffer) {
                continue;
            }
            if (node.textureRef) {
                continue;
            }

            if (!setNodeBufferTexture(node)) {
                ALOGE("setNodeBufferTexture failed");
            }
        }

        drainRenderCommandBuffer(layer.cache.get(), layer.consumer.get(), layer.targetFrameId);
    }
}

} // namespace android
