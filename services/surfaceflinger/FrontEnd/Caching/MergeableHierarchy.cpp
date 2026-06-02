/*
 * Copyright 2025 The Android Open Source Project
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

#include <FrontEnd/LayerHierarchy.h>
#include <utils/Log.h>
#include <iterator>
#include <optional>
#include "FrontEnd/LayerSnapshot.h"
#include "Layer.h"
#include "LayerFE.h"
#include "ScreenCaptureOutput.h"
#include "renderengine/impl/ExternalTexture.h"

#include "MergeableHierarchy.h"

namespace android::surfaceflinger::frontend::caching {

void MergeableHierarchy::constructSnapshot(LayerSnapshotBuilder& builder,
                                           const LayerSnapshotBuilder::Args& args,
                                           compositionengine::CompositionEngine& compositionEngine,
                                           std::unordered_map<uint32_t, sp<Layer>>& legacyLayers,
                                           TexturePool& texturePool) {
    SFTRACE_CALL();

    if (mSnapshot) {
        return;
    }

    if (!mRoot.hierarchy || !mRoot.hierarchy->getLayer()) {
        return;
    }

    auto layer = mRoot.hierarchy->getLayer();

    auto localArgs = args;
    localArgs.forceUpdate = LayerSnapshotBuilder::ForceUpdateFlags::ALL;
    localArgs.root = *mRoot.hierarchy;
    auto cropRect = Rect(layer->getCroppedBufferSize(layer->getBufferSize(0)));

    auto bounds = Rect(cropRect).offsetToOrigin();

    if (!bounds.isEmpty()) {
        localArgs.parentCrop = bounds.toFloatRect();
    } else {
        localArgs.parentCrop = std::nullopt;
    }

    builder.update(localArgs);

    frontend::LayerSnapshot* rootSnapshot = builder.getSnapshot(layer->id);

    auto transform = rootSnapshot->localTransform.inverse();
    std::vector<std::pair<Layer*, sp<LayerFE>>> layers;

    auto debugName = std::format("flattenedHierarchy{}", getId());
    Rect snapshotBounds;
    builder.forEachVisibleSnapshot([&](std::unique_ptr<frontend::LayerSnapshot>& snapshot) {
        if (!snapshot->hasSomethingToDraw()) {
            return;
        }

        if (bounds.isEmpty() && !snapshot->croppedBufferSize.get().isEmpty()) {
            if (!snapshotBounds.isValid()) {
                snapshotBounds = Rect(snapshot->transformedBounds.get());
            } else {
                snapshotBounds.left =
                        std::min(snapshotBounds.left,
                                 static_cast<int32_t>(snapshot->transformedBounds.get().left));
                snapshotBounds.top =
                        std::min(snapshotBounds.top,
                                 static_cast<int32_t>(snapshot->transformedBounds.get().top));
                snapshotBounds.right =
                        std::max(snapshotBounds.right,
                                 static_cast<int32_t>(snapshot->transformedBounds.get().right));
                snapshotBounds.bottom =
                        std::max(snapshotBounds.bottom,
                                 static_cast<int32_t>(snapshot->transformedBounds.get().bottom));
            }
        }

        auto it = legacyLayers.find(static_cast<uint32_t>(snapshot->sequence.get()));
        Layer* legacyLayer = (it == legacyLayers.end()) ? nullptr : it->second.get();
        sp<LayerFE> layerFE = sp<LayerFE>::make(snapshot->name);
        layerFE->mSnapshot = std::make_unique<frontend::LayerSnapshot>(*snapshot);
        layerFE->mSnapshot->geomLayerTransform =
                transform * layerFE->mSnapshot->geomLayerTransform.get();
        layerFE->mSnapshot->geomInverseLayerTransform =
                layerFE->mSnapshot->geomLayerTransform.get().inverse();
        layers.emplace_back(legacyLayer, std::move(layerFE));
    });

    if (layers.empty()) {
        mSnapshot = nullptr;
        return;
    }

    for (auto& [layer, layerFE] : layers) {
        if (!layer) {
            continue;
        }

        if (layer->hasBuffer()) {
            ftl::Future<FenceResult> futureFence = layerFE->createReleaseFenceFuture();
            layer->prepareReleaseCallbacks(std::move(futureFence), ui::UNASSIGNED_LAYER_STACK);
        }
        layer->onPresented(ui::UNASSIGNED_LAYER_STACK);
    }

    if (!bounds.isEmpty()) {
        snapshotBounds = bounds;
    }

    if (snapshotBounds.getWidth() <= 0 || snapshotBounds.getHeight() <= 0) {
        mSnapshot = nullptr;
        return;
    }

    auto width = static_cast<uint32_t>(snapshotBounds.getWidth());
    auto height = static_cast<uint32_t>(snapshotBounds.getHeight());

    // Use texturePool instead of direct allocation
    texturePool.setDisplaySize({width, height});
    mTexture = texturePool.borrowTexture();
    LOG_ALWAYS_FATAL_IF(mTexture->get()->getBuffer()->initCheck() != OK,
                        "Failed to initialize texture buffer");

    auto layerStack = layers.front().second->mSnapshot->outputFilter.get().layerStack;

    std::shared_ptr<ScreenCaptureOutput> output = createScreenCaptureOutput(
            ScreenCaptureOutputArgs{.compositionEngine = compositionEngine,
                                    .colorProfile = {},
                                    .layerStack = layerStack,
                                    .sourceCrop = snapshotBounds,
                                    .buffer = mTexture->get(), // Use mTexture->get()
                                    .displayIdVariant = std::nullopt,
                                    .reqBufferSize = ui::Size(width, height),
                                    .sdrWhitePointNits = -1,
                                    .displayBrightnessNits = -1,
                                    .targetBrightness = -1,
                                    .layerAlpha = 0.0f,
                                    .disableBlur = false,
                                    .treat170mAsSrgb = false,
                                    .dimInGammaSpaceForEnhancedScreenshots = false,
                                    .isSecure = true,
                                    .enableLocalTonemapping = false,
                                    .debugName = debugName});

    std::vector<sp<compositionengine::LayerFE>> layerFes;
    layerFes.reserve(layers.size());
    for (auto& [layer, layerFE] : layers) {
        layerFes.emplace_back(layerFE);
    }

    compositionengine::CompositionRefreshArgs refreshArgs{
            .outputs = {output},
            .layers = std::move(layerFes),
            .updatingOutputGeometryThisFrame = true,
            .updatingGeometryThisFrame = true,
    };
    compositionEngine.present(refreshArgs);

    mSnapshot = std::make_unique<LayerSnapshot>(*rootSnapshot);
    mSnapshot->externalTexture = mTexture->get();
    mSnapshot->acquireFence = output->getRenderSurface()->getClientTargetAcquireFence();
    mSnapshot->buffer = mTexture->get()->getBuffer();
    mSnapshot->name.append(" (flattened)");
    mSnapshot->debugName.append(" (flattened)");

    const Rect bufferBounds(width, height);
    mSnapshot->bufferSize = bufferBounds;
    mSnapshot->geomBufferSize = bufferBounds;
    mSnapshot->croppedBufferSize = bufferBounds.toFloatRect();
    mSnapshot->geomContentCrop = bufferBounds;
    mSnapshot->geomCrop = bufferBounds.toFloatRect();
    mSnapshot->transparentRegionHint = Region();
    // Reset buffer transform flags inherited from the original layer,
    // which would otherwise cause the compositor to rotate twice
    mSnapshot->geomBufferTransform = 0;
    mSnapshot->geomBufferUsesDisplayInverseTransform = false;
}

ui::LayerStack MergeableHierarchy::getLayerStack() const {
    if (mRoot.hierarchy && mRoot.hierarchy->getLayer()) {
        return mRoot.hierarchy->getLayer()->layerStack;
    }
    return ui::UNASSIGNED_LAYER_STACK;
}

void MergeableHierarchy::dump(std::ostream& out) const {
    out << "{id = " << getId() << ", hasSnapshot=" << (mSnapshot != nullptr) << ", Last updated: "
        << std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::nanoseconds(systemTime() - mRoot.lastUpdateTime))
                    .count()
        << " ms Ago}";
}

} // namespace android::surfaceflinger::frontend::caching
