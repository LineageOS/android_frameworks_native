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
#include <android-base/properties.h>
#include <common/FlagManager.h>
#include <ui/HdrRenderTypeUtils.h>
#include "FrontEnd/Caching/MergeableHierarchy.h"

#include "MergeableHierarchyManager.h"

namespace android::surfaceflinger::frontend::caching {
namespace {

MergeableHierarchyManager::Tunables buildTuneables() {
    const auto activeLayerTimeout = std::chrono::milliseconds(
            base::GetIntProperty<
                    int32_t>(std::string("debug.sf.layer_caching_active_layer_timeout_ms"),
                             MergeableHierarchyManager::Tunables::kDefaultActiveLayerTimeout
                                     .count()));
    return MergeableHierarchyManager::Tunables{
            .mActiveLayerTimeout = activeLayerTimeout,
    };
}

} // namespace

MergeableHierarchyManager::MergeableHierarchyManager(
        compositionengine::CompositionEngine& compositionEngine)
      : mCompositionEngine(compositionEngine), mTunables(buildTuneables()) {}

namespace {
bool isHdrOrColorShift(const RequestedLayerState* layer) {
    auto dataspace = layer->dataspace;

    ftl::Flags<HdrMetadataOptions> hdrOptions;
    if (layer->hdrMetadata.validTypes != 0) {
        hdrOptions |= HdrMetadataOptions::HasHdrMetadata;
    }

    if (layer->externalTexture) {
        std::optional<std::vector<uint8_t>> smpte2094_50;
        if (layer->externalTexture->getBuffer()->getSmpte2094_50(&smpte2094_50) == OK &&
            smpte2094_50) {
            hdrOptions |= HdrMetadataOptions::HasSmpte2094_50;
        }
    }

    std::optional<ui::PixelFormat> pixelFormat = std::nullopt;
    if (layer->externalTexture) {
        pixelFormat = static_cast<ui::PixelFormat>(layer->externalTexture->getPixelFormat());
    }

    const auto hdrType =
            getHdrRenderType(dataspace, pixelFormat, layer->currentHdrSdrRatio, hdrOptions);
    if (hdrType != HdrRenderType::SDR) {
        return true;
    }

    if (!layer->dimmingEnabled) {
        return true;
    }

    if ((dataspace & HAL_DATASPACE_STANDARD_MASK) == HAL_DATASPACE_STANDARD_BT601_625) {
        return true;
    }

    return false;
}
} // namespace

void MergeableHierarchyManager::update(const LayerHierarchy& hierarchy) {
    std::vector<HierarchyEntry> topHierarchies;
    std::vector<HierarchyEntry> dependentHierarchies;
    auto payload = update(&hierarchy, topHierarchies, dependentHierarchies);
    mMergeableHierarchies.clear();
    if (payload.containsProtected &&
        !FlagManager::getInstance().layer_caching_allow_excluded_protected_layers()) {
        return;
    }
    mMergeableHierarchies.insert(mMergeableHierarchies.end(),
                                 std::make_move_iterator(topHierarchies.begin()),
                                 std::make_move_iterator(topHierarchies.end()));
    mMergeableHierarchies.insert(mMergeableHierarchies.end(),
                                 std::make_move_iterator(dependentHierarchies.begin()),
                                 std::make_move_iterator(dependentHierarchies.end()));
}

MergeableHierarchyManager::UpdatePayload MergeableHierarchyManager::update(
        const LayerHierarchy* hierarchy, std::vector<HierarchyEntry>& topHierarchies,
        std::vector<HierarchyEntry>& dependentHierarchies) {
    nsecs_t lastUpdateTime = 0;
    int32_t numInterestingChildren = 0;
    bool childrenContainCursor = false;
    bool childrenContainProtected = false;
    bool childrenContainHdr = false;
    std::vector<HierarchyEntry> descendentHierarchies;
    for (auto& [childHierarchy, childVariant] : hierarchy->mChildren) {
        if (childVariant == LayerHierarchy::Variant::Detached) {
            continue;
        }
        auto updatePayload = update(childHierarchy, descendentHierarchies, dependentHierarchies);

        if (updatePayload.containsMergedHierarchy) {
            numInterestingChildren++;
        }
        if (updatePayload.containsCursor) {
            childrenContainCursor = true;
        }
        if (updatePayload.containsProtected) {
            childrenContainProtected = true;
        }
        if (updatePayload.containsHdr) {
            childrenContainHdr = true;
        }

        lastUpdateTime = std::max(lastUpdateTime, updatePayload.lastUpdateTimeIncludingChilderen);
    }

    bool isCursor = false;
    bool isProtected = false;
    bool isHdr = false;
    if (hierarchy->getLayer() != nullptr) {
        lastUpdateTime = std::max(lastUpdateTime, hierarchy->getLayer()->lastUpdateTime);
        isCursor = hierarchy->getLayer()->getCompositionType() ==
                aidl::android::hardware::graphics::composer3::Composition::CURSOR;
        isProtected = hierarchy->getLayer()->isProtected();
        isHdr = isHdrOrColorShift(hierarchy->getLayer());
    }

    const bool containsCursor = childrenContainCursor || isCursor;
    const bool containsProtected = childrenContainProtected || isProtected;
    const bool containsHdr = childrenContainHdr || isHdr;

    if (lastUpdateTime > 0 && !containsCursor && !containsProtected && !containsHdr &&
        canAddNode(hierarchy, lastUpdateTime)) {
        // Don't generate equivalent hierarchies that aren't interesting.
        // So check that the root node actually has stuff to draw, or that there's multiple children
        // that also can be updated.
        if (hierarchy->getLayer()->hasSomethingToDraw() || numInterestingChildren > 1) {
            auto newHierarchy =
                    createOrReuseHierarchy({hierarchy->getLayer()->id, hierarchy, lastUpdateTime});

            for (auto& descendentHierarchy : descendentHierarchies) {
                descendentHierarchy.isTop = false;
            }

            dependentHierarchies.insert(dependentHierarchies.end(),
                                        std::make_move_iterator(descendentHierarchies.begin()),
                                        std::make_move_iterator(descendentHierarchies.end()));

            topHierarchies.emplace_back(HierarchyEntry{std::move(newHierarchy), true});
            return {lastUpdateTime, true, containsCursor, containsProtected, containsHdr};
        }
    }

    topHierarchies.insert(topHierarchies.end(),
                          std::make_move_iterator(descendentHierarchies.begin()),
                          std::make_move_iterator(descendentHierarchies.end()));

    return {lastUpdateTime, false, containsCursor, containsProtected, containsHdr};
}

TexturePool& MergeableHierarchyManager::getTexturePool(ui::LayerStack layerStack) {
    auto& pool = mTexturePools[layerStack];
    if (!pool) {
        pool = std::make_unique<TexturePool>(mCompositionEngine.getRenderEngine());
        pool->setEnabled(true);
    }
    return *pool;
}

void MergeableHierarchyManager::constructSnapshots(
        LayerSnapshotBuilder& builder, const LayerSnapshotBuilder::Args& args,
        std::unordered_map<uint32_t, sp<Layer>>& legacyLayers) {
    for (auto& hierarchy : mMergeableHierarchies) {
        auto layerStack = hierarchy.hierarchy.getLayerStack();
        if (layerStack == ui::UNASSIGNED_LAYER_STACK) {
            continue;
        }
        auto& pool = getTexturePool(layerStack);
        hierarchy.hierarchy.constructSnapshot(builder, args, mCompositionEngine, legacyLayers,
                                              pool);
    }

    // Cleanup inactive pools
    for (auto it = mTexturePools.begin(); it != mTexturePools.end();) {
        auto layerStack = it->first;
        bool active = false;
        for (const auto& [displayLayerStack, _] : args.displays) {
            if (displayLayerStack == layerStack) {
                active = true;
                break;
            }
        }
        if (!active) {
            it = mTexturePools.erase(it);
        } else {
            it++;
        }
    }
}

} // namespace android::surfaceflinger::frontend::caching
