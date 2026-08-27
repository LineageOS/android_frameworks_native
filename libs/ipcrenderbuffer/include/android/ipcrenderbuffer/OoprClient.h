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

namespace android {

struct OoprFilterResult {
    sk_sp<SkImage> snapshot;
    SkIRect outSubset = SkIRect::MakeEmpty();
    SkIPoint outOffset = SkIPoint::Make(0, 0);
};

class OoprClient : public OoprClientCache {
public:
    static OoprClient* getInstance();
    static void enableOutOfProcessRendering();
    bool isEnabled() const;
    sp<IBinder> getDefaultRenderResourceToken();

    // Bitmap convenience methods
    void createBitmap(uint64_t bitmapId);
    void destroyBitmap(uint64_t bitmapId);
    void registerHardwareBitmap(uint64_t bitmapId, const sk_sp<SkImage>& image,
                                const sp<GraphicBuffer>& buffer);
    sk_sp<SkImage> registerHeapBitmap(uint64_t bitmapId, const SkBitmap& skBitmap);

    // Node convenience methods
    void createNode(uint64_t nodeId);
    void destroyNode(uint64_t nodeId);
    void bindNodeSurface(uint64_t nodeId, SkSurface* layerSurface);
    OoprFilterResult setNodeFilter(uint64_t nodeId, SkSurface* layerSurface,
                                   const SkImageFilter* filter,
                                   const SkIRect& subset,
                                   const SkIRect& clipBounds);

private:
    static bool sEnableOOPR;
    OoprClient();
    virtual ~OoprClient();
};
} // namespace android
