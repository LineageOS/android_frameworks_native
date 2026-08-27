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

#include <gui/ISurfaceComposer.h>
#include <gui/Surface.h>
#include <gui/SurfaceComposerClient.h>
#include <ui/DisplayMode.h>
#include <ui/DisplayState.h>

#include <cstdlib>
#include <iostream>

#include "tests/BufferGenerator.h"

using namespace android;

int main() {
    sp<SurfaceComposerClient> client = sp<SurfaceComposerClient>::make();
    if (client->initCheck() != NO_ERROR) {
        std::cerr << "Failed to initialize SurfaceComposerClient\n";
        return EXIT_FAILURE;
    }

    const std::vector<PhysicalDisplayId> ids = SurfaceComposerClient::getPhysicalDisplayIds();
    if (ids.empty()) {
        std::cerr << "Failed to get displays\n";
        return EXIT_FAILURE;
    }

    const sp<IBinder> displayToken = SurfaceComposerClient::getPhysicalDisplayToken(ids.front());
    if (displayToken == nullptr) {
        std::cerr << "Failed to get display token\n";
        return EXIT_FAILURE;
    }

    ui::DisplayMode displayMode;
    if (SurfaceComposerClient::getActiveDisplayMode(displayToken, &displayMode) != NO_ERROR) {
        std::cerr << "Failed to get display mode\n";
        return EXIT_FAILURE;
    }

    const int32_t layerZ = std::numeric_limits<int32_t>::max() - 10000;

    sp<SurfaceControl> parent = client->createSurface(String8("Workload_Parent"), /*w=*/1000,
                                                      /*h=*/1000, PIXEL_FORMAT_RGBA_8888,
                                                      ISurfaceComposerClient::eFXSurfaceContainer);

    sp<SurfaceControl> child = client->createSurface(String8("Workload_Child"), /*w=*/200,
                                                     /*h=*/200, PIXEL_FORMAT_RGBA_8888,
                                                     ISurfaceComposerClient::eFXSurfaceBufferState);

    sp<SurfaceControl> sibling =
            client->createSurface(String8("Workload_Sibling"), /*w=*/150, /*h=*/150,
                                  PIXEL_FORMAT_RGBA_8888,
                                  ISurfaceComposerClient::eFXSurfaceBufferState);

    sp<SurfaceControl> colorLayer =
            client->createSurface(String8("Workload_Color"), /*w=*/100, /*h=*/100,
                                  PIXEL_FORMAT_RGBA_8888, ISurfaceComposerClient::eFXSurfaceEffect);

    if (parent == nullptr || child == nullptr || sibling == nullptr || colorLayer == nullptr) {
        std::cerr << "Failed to create surfaces\n";
        return EXIT_FAILURE;
    }

    SurfaceComposerClient::Transaction{}
            .setLayer(parent, layerZ)
            .show(parent)
            .reparent(child, parent)
            .setLayer(child, 1)
            .show(child)
            .reparent(sibling, parent)
            .setLayer(sibling, 2)
            .show(sibling)
            .reparent(colorLayer, parent)
            .setLayer(colorLayer, 3)
            .show(colorLayer)
            .apply(true);

    BufferGenerator gen;
    sp<GraphicBuffer> buf;
    sp<Fence> fence;
    gen.get(&buf, &fence);
    if (fence != nullptr && fence->isValid()) {
        fence->waitForever("Workload");
    }

    SurfaceComposerClient::Transaction{}.setBuffer(child, buf).setBuffer(sibling, buf).apply(true);

    SurfaceComposerClient::Transaction{}.setPosition(child, 50.0f, 50.0f).apply(true);
    SurfaceComposerClient::Transaction{}.setCrop(child, Rect(10, 10, 190, 190)).apply(true);
    SurfaceComposerClient::Transaction{}.setAlpha(child, 0.5f).apply(true);
    SurfaceComposerClient::Transaction{}.setMatrix(parent, 0.0f, -1.0f, 0.0f, 1.0f).apply(true);
    SurfaceComposerClient::Transaction{}.reparent(sibling, child).apply(true);
    SurfaceComposerClient::Transaction{}.setLayer(sibling, -5).apply(true);
    SurfaceComposerClient::Transaction{}
            .setDestinationFrame(child, Rect(0, 0, 300, 300))
            .apply(true);
    SurfaceComposerClient::Transaction{}
            .setColor(colorLayer, half3(0.1f, 0.2f, 0.3f))
            .setDestinationFrame(colorLayer, Rect(0, 0, 100, 100))
            .apply(true);
    SurfaceComposerClient::Transaction{}
            .setCrop(parent, Rect(0, 0, 1000, 1000))
            .setCornerRadius(parent, 15.0f)
            .apply(true);
    SurfaceComposerClient::Transaction{}.setShadowRadius(child, 25.0f).apply(true);
    SurfaceComposerClient::Transaction{}.hide(child).apply(true);

    return EXIT_SUCCESS;
}
