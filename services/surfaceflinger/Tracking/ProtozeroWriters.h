/*
 * Copyright 2026 The Android Open Source Project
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

#include <android/tracing/winscope/common/corner_radii.pbzero.h>
#include <android/tracing/winscope/common/rect.pbzero.h>
#include <android/tracing/winscope/surfaceflinger_common.pbzero.h>
#include <gui/CornerRadii.h>
#include <gui/LayerMetadata.h>
#include <layerproto/LayerProtoHeader.h>
#include <renderengine/ExternalTexture.h>
#include <ui/DebugUtils.h>
#include <ui/Rect.h>
#include <ui/Region.h>
#include <ui/Transform.h>
#include "FrontEnd/LayerSnapshot.h"
#include "FrontEnd/RequestedLayerState.h"
#include "Tracing/LayerTracing.h"

namespace android::surfaceflinger::frontend {

inline void writeTransformProto(com::android::internal::pbzero::TransformProto* sub,
                                const ui::Transform& transform) {
    const uint32_t type = transform.getType() | (transform.getOrientation() << 8);
    sub->set_type(static_cast<int32_t>(type));
    if (type & (ui::Transform::SCALE | ui::Transform::UNKNOWN)) {
        sub->set_dsdx(transform.dsdx());
        sub->set_dtdx(transform.dtdx());
        sub->set_dsdy(transform.dsdy());
        sub->set_dtdy(transform.dtdy());
    }
}

inline void writePositionProto(com::android::internal::pbzero::PositionProto* sub,
                               const ui::Transform& transform) {
    sub->set_x(transform.tx());
    sub->set_y(transform.ty());
}

template <typename ProtoType, typename RectType>
inline void writeRectProto(ProtoType* sub, const RectType& rect) {
    sub->set_left(rect.left);
    sub->set_top(rect.top);
    sub->set_right(rect.right);
    sub->set_bottom(rect.bottom);
}

inline void writeRegionProto(com::android::internal::pbzero::RegionProto* sub,
                             const Region& region) {
    for (const auto& rect : region) {
        auto* rectMsg = sub->add_rect();
        writeRectProto(rectMsg, rect);
    }
}

inline void writeColorProto(com::android::internal::pbzero::ColorProto* sub, float r, float g,
                            float b, float a) {
    sub->set_r(r);
    sub->set_g(g);
    sub->set_b(b);
    sub->set_a(a);
}

inline void writeCornerRadiiProto(com::android::internal::pbzero::CornerRadiiProto* sub,
                                  const gui::CornerRadii& radii) {
    sub->set_tl(radii.topLeft.x);
    sub->set_tr(radii.topRight.x);
    sub->set_bl(radii.bottomLeft.x);
    sub->set_br(radii.bottomRight.x);
}

inline void writeMetadataProto(com::android::internal::pbzero::LayerProto* msg,
                               const gui::LayerMetadata& metadata) {
    for (const auto& entry : metadata.mMap) {
        auto* entryMsg = msg->BeginNestedMessage<protozero::Message>(
                com::android::internal::pbzero::LayerProto::kMetadataFieldNumber);
        entryMsg->AppendVarInt(/*key=*/1, entry.first);
        entryMsg->AppendBytes(/*value=*/2, entry.second.data(), entry.second.size());
    }
}

inline void writeActiveBufferProto(com::android::internal::pbzero::ActiveBufferProto* sub,
                                   const renderengine::ExternalTexture& buffer) {
    sub->set_width(buffer.getWidth());
    sub->set_height(buffer.getHeight());
    sub->set_stride(buffer.getBuffer()->getStride());
    sub->set_format(buffer.getPixelFormat());
}

inline void writeSnapshotToPatch(com::android::internal::pbzero::LayersPatchProto* root,
                                 const LayerSnapshot& snapshot,
                                 const RequestedLayerState& requested, uint32_t traceFlags) {
    auto* msg = root->add_layers();
    msg->set_id(static_cast<int32_t>(snapshot.uniqueSequence));

    // Write snapshot fields
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kType))) {
        msg->set_type("Layer");
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kSequence))) {
        msg->set_original_id(static_cast<uint32_t>(snapshot.sequence.get()));
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kOwnerUid))) {
        msg->set_owner_uid(static_cast<uint32_t>(snapshot.uid.get()));
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kIsOpaque))) {
        msg->set_is_opaque(snapshot.contentOpaque.get());
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kTrustedOverlay))) {
        msg->set_trusted_overlay(static_cast<com::android::internal::pbzero::TrustedOverlay>(
                snapshot.trustedOverlay.get()));
        msg->set_is_trusted_overlay(snapshot.trustedOverlay.get() == gui::TrustedOverlay::ENABLED);
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kInvalidate))) {
        msg->set_invalidate(snapshot.contentDirty.get());
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kBackgroundBlurRadius))) {
        msg->set_background_blur_radius(snapshot.backgroundBlurRadius.get());
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kIsProtected))) {
        msg->set_is_protected(snapshot.hasProtectedContent.get());
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kDataspace))) {
        msg->set_dataspace(
                dataspaceDetails(static_cast<android_dataspace>(snapshot.dataspace.get())));
    }

    // Write requested fields
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kName))) {
        if (!snapshot.path.isClone()) {
            msg->set_name(requested.name);
        } else {
            msg->set_name(requested.name + "(Mirror)");
        }
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kZ))) {
        msg->set_z(requested.z);
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kFlags))) {
        msg->set_flags(requested.flags);
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kRequestedColor))) {
        auto* colorMsg = msg->BeginNestedMessage<com::android::internal::pbzero::ColorProto>(
                com::android::internal::pbzero::LayerProto::kRequestedColorFieldNumber);
        writeColorProto(colorMsg, requested.color.r, requested.color.g, requested.color.b,
                        requested.color.a);
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kRequestedTransform))) {
        auto* transformMsg =
                msg->BeginNestedMessage<com::android::internal::pbzero::TransformProto>(
                        com::android::internal::pbzero::LayerProto::kRequestedTransformFieldNumber);
        writeTransformProto(transformMsg, requested.getTransform(0));
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kRequestedPosition))) {
        auto* posMsg = msg->BeginNestedMessage<com::android::internal::pbzero::PositionProto>(
                com::android::internal::pbzero::LayerProto::kRequestedPositionFieldNumber);
        writePositionProto(posMsg, requested.getTransform(0));
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kCrop))) {
        auto* cropMsg = msg->BeginNestedMessage<com::android::internal::pbzero::RectProto>(
                com::android::internal::pbzero::LayerProto::kCropFieldNumber);
        writeRectProto(cropMsg, Rect(requested.crop));
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kDestinationFrame))) {
        auto* dfMsg = msg->BeginNestedMessage<com::android::internal::pbzero::RectProto>(
                com::android::internal::pbzero::LayerProto::kDestinationFrameFieldNumber);
        writeRectProto(dfMsg, requested.destinationFrame);
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kRequestedCornerRadii))) {
        auto* radiiMsg = msg->BeginNestedMessage<com::android::internal::pbzero::CornerRadiiProto>(
                com::android::internal::pbzero::LayerProto::kRequestedCornerRadiiFieldNumber);
        writeCornerRadiiProto(radiiMsg, snapshot.roundedCorner.requestedRadii);
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kIsRelativeOf))) {
        msg->set_is_relative_of(requested.isRelativeOf);
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kMetadata)) &&
        (traceFlags & LayerTracing::TRACE_EXTRA)) {
        writeMetadataProto(msg, requested.metadata);
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kTransparentRegion))) {
        auto* regionMsg = msg->BeginNestedMessage<com::android::internal::pbzero::RegionProto>(
                com::android::internal::pbzero::LayerProto::kTransparentRegionFieldNumber);
        writeRegionProto(regionMsg, requested.getTransparentRegion());
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kBuffer)) &&
        requested.externalTexture) {
        msg->set_pixel_format(decodePixelFormat(requested.externalTexture->getPixelFormat()));
        msg->set_curr_frame(requested.bufferData ? requested.bufferData->frameNumber : 0);

        auto* activeBufferMsg =
                msg->BeginNestedMessage<com::android::internal::pbzero::ActiveBufferProto>(
                        com::android::internal::pbzero::LayerProto::kActiveBufferFieldNumber);
        writeActiveBufferProto(activeBufferMsg, *requested.externalTexture);

        auto* transformMsg =
                msg->BeginNestedMessage<com::android::internal::pbzero::TransformProto>(
                        com::android::internal::pbzero::LayerProto::kBufferTransformFieldNumber);
        writeTransformProto(transformMsg, ui::Transform(requested.bufferTransform));
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kSystemContentPriority))) {
        msg->set_system_content_priority(requested.systemContentPriority);
    }
}

} // namespace android::surfaceflinger::frontend
