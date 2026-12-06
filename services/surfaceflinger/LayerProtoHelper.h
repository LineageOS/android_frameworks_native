/*
 * Copyright (C) 2017 The Android Open Source Project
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

#include <layerproto/LayerProtoHeader.h>
#include <renderengine/ExternalTexture.h>

#include <Layer.h>
#include <gui/WindowInfo.h>
#include <math/vec4.h>
#include <ui/BlurRegion.h>
#include <ui/GraphicBuffer.h>
#include <ui/Rect.h>
#include <ui/Region.h>
#include <ui/Transform.h>
#include <cstdint>

#include "FrontEnd/DisplayInfo.h"
#include "FrontEnd/LayerHierarchy.h"
#include "FrontEnd/LayerSnapshot.h"

namespace compositionengine {
class Display;
}

namespace android {
namespace surfaceflinger {
class LayerProtoHelper {
public:
    static void writeCornerRadiiToProto(
            float tl, float tr, float bl, float br,
            const std::function<com::android::internal::CornerRadiiProto*()>& getCornerRadiiProto);
    static void writePositionToProto(
            const float x, const float y,
            std::function<com::android::internal::PositionProto*()> getPositionProto);
    static void writeSizeToProto(const uint32_t w, const uint32_t h,
                                 std::function<com::android::internal::SizeProto*()> getSizeProto);
    static void writeToProto(const Rect& rect,
                             std::function<com::android::internal::RectProto*()> getRectProto);
    static void writeToProto(const Rect& rect, com::android::internal::RectProto* rectProto);
    static void readFromProto(const com::android::internal::RectProto& proto, Rect& outRect);
    static void readFromProto(const com::android::internal::RectProto& proto, FloatRect& outRect);
    static void writeToProto(
            const FloatRect& rect,
            std::function<com::android::internal::FloatRectProto*()> getFloatRectProto);
    static void writeToProto(const Region& region,
                             std::function<com::android::internal::RegionProto*()> getRegionProto);
    static void writeToProto(const Region& region,
                             com::android::internal::RegionProto* regionProto);
    static void readFromProto(const com::android::internal::RegionProto& regionProto,
                              Region& outRegion);
    static void writeToProto(const half4 color,
                             std::function<com::android::internal::ColorProto*()> getColorProto);
    // This writeToProto for transform is incorrect, but due to backwards compatibility, we can't
    // update Layers to use it. Use writeTransformToProto for any new transform proto data.
    static void writeToProtoDeprecated(const ui::Transform& transform,
                                       com::android::internal::TransformProto* transformProto);
    static void writeTransformToProto(const ui::Transform& transform,
                                      com::android::internal::TransformProto* transformProto);
    static void writeToProto(
            const renderengine::ExternalTexture& buffer,
            std::function<com::android::internal::ActiveBufferProto*()> getActiveBufferProto);
    static void writeToProto(
            const gui::WindowInfo& inputInfo,
            std::function<com::android::internal::InputWindowInfoProto*()> getInputWindowInfoProto);
    static void writeToProto(const mat4 matrix,
                             com::android::internal::ColorTransformProto* colorTransformProto);
    static void readFromProto(
            const com::android::internal::ColorTransformProto& colorTransformProto, mat4& matrix);
    static void writeToProto(const android::BlurRegion& region,
                             com::android::internal::BlurRegion*);
    static void readFromProto(const com::android::internal::BlurRegion& proto,
                              android::BlurRegion& outRegion);
    static void writeSnapshotToProto(com::android::internal::LayerProto* outProto,
                                     const frontend::RequestedLayerState& requestedState,
                                     const frontend::LayerSnapshot& snapshot, uint32_t traceFlags);
    static google::protobuf::RepeatedPtrField<com::android::internal::DisplayProto>
    writeDisplayInfoToProto(const frontend::DisplayInfos&);
};

class LayerProtoFromSnapshotGenerator {
public:
    LayerProtoFromSnapshotGenerator(
            const frontend::LayerSnapshotBuilder& snapshotBuilder,
            const frontend::DisplayInfos& displayInfos,
            const std::unordered_map<uint32_t, sp<Layer>>& legacyLayers,
            const std::unordered_map<ui::LayerStack, const compositionengine::Display*>& displays,
            uint32_t traceFlags)
          : mSnapshotBuilder(snapshotBuilder),
            mLegacyLayers(legacyLayers),
            mDisplays(displays),
            mDisplayInfos(displayInfos),
            mTraceFlags(traceFlags) {}
    LayerProtoFromSnapshotGenerator& with(const frontend::LayerHierarchy& root);
    // Creates a fake root and adds all offscreen layers from the passed in hierarchy to the fake
    // root
    LayerProtoFromSnapshotGenerator& withOffscreenLayers(
            const frontend::LayerHierarchy& offscreenRoot);
    com::android::internal::LayersProto generate() { return mLayersProto; };

private:
    void writeHierarchyToProto(const frontend::LayerHierarchy& root,
                               const frontend::LayerHierarchy::TraversalPath& path);
    frontend::LayerSnapshot* getSnapshot(const frontend::LayerHierarchy::TraversalPath& path,
                                         const frontend::RequestedLayerState& layer);

    const frontend::LayerSnapshotBuilder& mSnapshotBuilder;
    const std::unordered_map<uint32_t, sp<Layer>>& mLegacyLayers;
    const std::unordered_map<ui::LayerStack, const compositionengine::Display*>& mDisplays;
    const frontend::DisplayInfos& mDisplayInfos;
    uint32_t mTraceFlags;
    com::android::internal::LayersProto mLayersProto;
    std::unordered_set<uint32_t> mVisitedLayers;

    // winscope expects all the layers, so provide a snapshot even if it not currently drawing
    std::unordered_map<frontend::LayerHierarchy::TraversalPath, frontend::LayerSnapshot,
                       frontend::LayerHierarchy::TraversalPathHash>
            mDefaultSnapshots;
    std::unordered_map<uint32_t /* child unique seq*/, uint32_t /* relative parent unique seq*/>
            mChildToRelativeParent;
    std::unordered_map<uint32_t /* child unique seq*/, uint32_t /* parent unique seq*/>
            mChildToParent;
};

} // namespace surfaceflinger
} // namespace android
