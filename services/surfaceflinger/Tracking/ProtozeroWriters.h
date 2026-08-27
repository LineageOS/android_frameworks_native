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

#include <gui/CornerRadii.h>
#include <gui/LayerMetadata.h>
#include <gui/WindowInfo.h>
#include <layerproto/LayerProtoHeader.h>
#include <math/mat4.h>
#include <renderengine/ExternalTexture.h>
#include <ui/DebugUtils.h>
#include <ui/DisplayMap.h>
#include <ui/Rect.h>
#include <ui/Region.h>
#include <ui/Transform.h>
#include "DisplayDevice.h"
#include "FrontEnd/LayerSnapshot.h"
#include "FrontEnd/RequestedLayerState.h"
#include "Tracing/LayerTracing.h"

namespace android::surfaceflinger::frontend {

inline void writeTransformProto(com::android::internal::pbzero::TransformProto* sub,
                                const ui::Transform& transform) {
    const uint32_t type = transform.getType() | (transform.getOrientation() << 8);
    sub->set_type(static_cast<int32_t>(type));
    if (type & (ui::Transform::SCALE | ui::Transform::UNKNOWN)) {
        // matches LayerProtoHelper implementation
        sub->set_dsdx(transform.dsdx());
        sub->set_dtdx(transform.dtdy());
        sub->set_dsdy(transform.dtdx());
        sub->set_dtdy(transform.dsdy());
    } else {
        sub->set_dsdx(0.0f);
        sub->set_dtdx(0.0f);
        sub->set_dsdy(0.0f);
        sub->set_dtdy(0.0f);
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
    if (region.isEmpty()) {
        return;
    }
    for (const auto& rect : region) {
        auto* rectMsg = sub->add_rect();
        writeRectProto(rectMsg, rect);
    }
}

inline void writeColorProto(com::android::internal::pbzero::ColorProto* sub, const half4& color) {
    sub->set_r(color.rgb.r);
    sub->set_g(color.rgb.g);
    sub->set_b(color.rgb.b);
    sub->set_a(color.a);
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
    sub->set_stride(static_cast<uint32_t>(buffer.getUsage()));
    sub->set_format(buffer.getPixelFormat());
}

inline void writeColorTransformProto(com::android::internal::pbzero::ColorTransformProto* sub,
                                     const mat4& colorTransform) {
    sub->AppendBytes(com::android::internal::pbzero::ColorTransformProto::kValFieldNumber,
                     &colorTransform[0][0], sizeof(float) * 16);
}

inline void writeInputWindowProto(com::android::internal::pbzero::InputWindowInfoProto* sub,
                                  const gui::WindowInfo& info) {
    sub->set_layout_params_flags(info.layoutParamsFlags.get());
    sub->set_layout_params_type(static_cast<int32_t>(info.layoutParamsType));
    auto* region = sub->BeginNestedMessage<com::android::internal::pbzero::RectProto>(
            com::android::internal::pbzero::InputWindowInfoProto::kFrameFieldNumber);
    writeRectProto(region, info.frame);
    auto* touchableRegion = sub->BeginNestedMessage<com::android::internal::pbzero::RegionProto>(
            com::android::internal::pbzero::InputWindowInfoProto::kTouchableRegionFieldNumber);
    writeRegionProto(touchableRegion, info.touchableRegion);
    sub->set_surface_inset(info.surfaceInset);
    sub->set_global_scale_factor(info.globalScaleFactor);
    sub->set_replace_touchable_region_with_crop(info.replaceTouchableRegionWithCrop);
    auto* trans = sub->BeginNestedMessage<com::android::internal::pbzero::TransformProto>(
            com::android::internal::pbzero::InputWindowInfoProto::kTransformFieldNumber);
    writeTransformProto(trans, info.transform);
    sub->set_input_config(info.inputConfig.get());
    sub->set_visible(!info.inputConfig.test(gui::WindowInfo::InputConfig::NOT_VISIBLE));
    sub->set_focusable(!info.inputConfig.test(gui::WindowInfo::InputConfig::NOT_FOCUSABLE));
    sub->set_has_wallpaper(
            info.inputConfig.test(gui::WindowInfo::InputConfig::DUPLICATE_TOUCH_TO_WALLPAPER));
}

inline void writeDisplaysToProto(
        com::android::internal::pbzero::LayersPatchProto* msg,
        const ui::DisplayMap<wp<IBinder>, const sp<DisplayDevice>>& displays) {
    for (const auto& [_, display] : displays) {
        auto* displayProto = msg->add_displays();
        displayProto->set_id(display->getId().value);
        displayProto->set_name(display->getDisplayName());
        displayProto->set_layer_stack(display->getLayerStack().id);

        auto* sizeProto =
                displayProto->BeginNestedMessage<com::android::internal::pbzero::SizeProto>(
                        com::android::internal::pbzero::DisplayProto::kSizeFieldNumber);
        sizeProto->set_w(display->getWidth());
        sizeProto->set_h(display->getHeight());

        auto* rectProto = displayProto->BeginNestedMessage<
                com::android::internal::pbzero::RectProto>(
                com::android::internal::pbzero::DisplayProto::kLayerStackSpaceRectFieldNumber);
        writeRectProto(rectProto, display->getLayerStackSpaceRect());

        auto* transformProto =
                displayProto->BeginNestedMessage<com::android::internal::pbzero::TransformProto>(
                        com::android::internal::pbzero::DisplayProto::kTransformFieldNumber);
        writeTransformProto(transformProto, display->getTransform());

        displayProto->set_is_virtual(display->isVirtual());
        if (!display->isVirtual()) {
            const auto dpi = display->refreshRateSelector().getActiveMode().modePtr->getDpi();
            displayProto->set_dpi_x(static_cast<double>(dpi.x));
            displayProto->set_dpi_y(static_cast<double>(dpi.y));
        }
    }
}

inline void writeSnapshotToPatch(com::android::internal::pbzero::LayersPatchProto* root,
                                 const LayerSnapshot& snapshot,
                                 const RequestedLayerState& requested, int32_t parentId,
                                 int32_t relativeParentId, uint32_t traceFlags) {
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
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kSourceBounds))) {
        auto* sbMsg = msg->BeginNestedMessage<com::android::internal::pbzero::FloatRectProto>(
                com::android::internal::pbzero::LayerProto::kSourceBoundsFieldNumber);
        writeRectProto(sbMsg, snapshot.croppedBufferSize.get());
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kScreenBounds))) {
        auto* sbMsg = msg->BeginNestedMessage<com::android::internal::pbzero::FloatRectProto>(
                com::android::internal::pbzero::LayerProto::kScreenBoundsFieldNumber);
        writeRectProto(sbMsg, snapshot.transformedBounds.get());
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kBounds))) {
        auto* boundsMsg = msg->BeginNestedMessage<com::android::internal::pbzero::FloatRectProto>(
                com::android::internal::pbzero::LayerProto::kBoundsFieldNumber);
        writeRectProto(boundsMsg, snapshot.geomLayerBounds.toFloatRect());
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kCornerRadiusCrop))) {
        auto* crCropMsg = msg->BeginNestedMessage<com::android::internal::pbzero::FloatRectProto>(
                com::android::internal::pbzero::LayerProto::kCornerRadiusCropFieldNumber);
        writeRectProto(crCropMsg, snapshot.roundedCorner.cropRect.get());
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kLayerStack))) {
        msg->set_layer_stack(snapshot.outputFilter.get().layerStack.id);
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kParent))) {
        msg->set_parent(parentId);
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kZOrderRelativeOf))) {
        msg->set_z_order_relative_of(relativeParentId);
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kCornerRadii))) {
        auto* crMsg = msg->BeginNestedMessage<com::android::internal::pbzero::CornerRadiiProto>(
                com::android::internal::pbzero::LayerProto::kCornerRadiiFieldNumber);
        writeCornerRadiiProto(crMsg, snapshot.roundedCorner.sfDrawnRadii.get());
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kClientDrawnCornerRadii))) {
        auto* crMsg = msg->BeginNestedMessage<com::android::internal::pbzero::CornerRadiiProto>(
                com::android::internal::pbzero::LayerProto::kClientDrawnCornerRadiiFieldNumber);
        writeCornerRadiiProto(crMsg, snapshot.roundedCorner.clientDrawnRadii.get());
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kEffectiveRadii))) {
        auto* crMsg = msg->BeginNestedMessage<com::android::internal::pbzero::CornerRadiiProto>(
                com::android::internal::pbzero::LayerProto::kEffectiveRadiiFieldNumber);
        writeCornerRadiiProto(crMsg, snapshot.roundedCorner.effectiveRadii.get());
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kColorTransform))) {
        if (requested.hasColorTransform) {
            auto* ctMsg =
                    msg->BeginNestedMessage<com::android::internal::pbzero::ColorTransformProto>(
                            com::android::internal::pbzero::LayerProto::kColorTransformFieldNumber);
            writeColorTransformProto(ctMsg, snapshot.colorTransform.get());
        }
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kPosition))) {
        auto* posMsg = msg->BeginNestedMessage<com::android::internal::pbzero::PositionProto>(
                com::android::internal::pbzero::LayerProto::kPositionFieldNumber);
        writePositionProto(posMsg, snapshot.geomLayerTransform.get());
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kTransform))) {
        auto* transMsg = msg->BeginNestedMessage<com::android::internal::pbzero::TransformProto>(
                com::android::internal::pbzero::LayerProto::kTransformFieldNumber);
        writeTransformProto(transMsg, snapshot.geomLayerTransform.get());
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kColor))) {
        auto* colorMsg = msg->BeginNestedMessage<com::android::internal::pbzero::ColorProto>(
                com::android::internal::pbzero::LayerProto::kColorFieldNumber);
        writeColorProto(colorMsg, snapshot.color.get());
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kDamageRegion))) {
        auto* damageMsg = msg->BeginNestedMessage<com::android::internal::pbzero::RegionProto>(
                com::android::internal::pbzero::LayerProto::kDamageRegionFieldNumber);
        writeRegionProto(damageMsg, snapshot.surfaceDamage.get());
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kInputWindowInfo)) &&
        (traceFlags & LayerTracing::TRACE_INPUT)) {
        auto* sub = msg->BeginNestedMessage<com::android::internal::pbzero::InputWindowInfoProto>(
                com::android::internal::pbzero::LayerProto::kInputWindowInfoFieldNumber);
        if (snapshot.hasInputInfo()) {
            writeInputWindowProto(sub, snapshot.inputInfo.get());
        }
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
        writeColorProto(colorMsg, requested.color);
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
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kBuffer))) {
        if (requested.externalTexture) {
            msg->set_pixel_format(decodePixelFormat(requested.externalTexture->getPixelFormat()));
            msg->set_curr_frame(requested.bufferData ? requested.bufferData->frameNumber : 0);

            auto* activeBufferMsg =
                    msg->BeginNestedMessage<com::android::internal::pbzero::ActiveBufferProto>(
                            com::android::internal::pbzero::LayerProto::kActiveBufferFieldNumber);
            writeActiveBufferProto(activeBufferMsg, *requested.externalTexture);

            auto* transformMsg = msg->BeginNestedMessage<
                    com::android::internal::pbzero::TransformProto>(
                    com::android::internal::pbzero::LayerProto::kBufferTransformFieldNumber);
            writeTransformProto(transformMsg, ui::Transform(requested.bufferTransform));
        } else {
            msg->set_pixel_format("");
            msg->BeginNestedMessage<com::android::internal::pbzero::ActiveBufferProto>(
                    com::android::internal::pbzero::LayerProto::kActiveBufferFieldNumber);
            msg->BeginNestedMessage<com::android::internal::pbzero::TransformProto>(
                    com::android::internal::pbzero::LayerProto::kBufferTransformFieldNumber);
        }
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kSystemContentPriority))) {
        msg->set_system_content_priority(requested.systemContentPriority);
    }
    if (snapshot.dirtyMask.test(static_cast<size_t>(TrackedField::kShadowRadius))) {
        msg->set_shadow_radius(requested.shadowRadius);
    }
}

} // namespace android::surfaceflinger::frontend
