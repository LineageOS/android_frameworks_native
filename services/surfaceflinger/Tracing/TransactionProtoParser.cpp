/*
 * Copyright (C) 2021 The Android Open Source Project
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

#include <android/gui/TransactionBarrier.h>
#include <gui/SurfaceComposerClient.h>
#include <ui/Fence.h>
#include <ui/Rect.h>

#include "FrontEnd/LayerCreationArgs.h"
#include "LayerProtoHelper.h"
#include "QueuedTransactionState.h"
#include "TransactionProtoParser.h"

namespace android::surfaceflinger {

class FakeExternalTexture : public renderengine::ExternalTexture {
    const sp<GraphicBuffer> mEmptyBuffer = nullptr;
    uint32_t mWidth;
    uint32_t mHeight;
    uint64_t mId;
    PixelFormat mPixelFormat;
    uint64_t mUsage;

public:
    FakeExternalTexture(uint32_t width, uint32_t height, uint64_t id, PixelFormat pixelFormat,
                        uint64_t usage)
          : mWidth(width), mHeight(height), mId(id), mPixelFormat(pixelFormat), mUsage(usage) {}
    const sp<GraphicBuffer>& getBuffer() const { return mEmptyBuffer; }
    bool hasSameBuffer(const renderengine::ExternalTexture& other) const override {
        return getId() == other.getId();
    }
    uint32_t getWidth() const override { return mWidth; }
    uint32_t getHeight() const override { return mHeight; }
    uint64_t getId() const override { return mId; }
    PixelFormat getPixelFormat() const override { return mPixelFormat; }
    uint64_t getUsage() const override { return mUsage; }
    void remapBuffer() override {}
    ~FakeExternalTexture() = default;
};

com::android::internal::TransactionState TransactionProtoParser::toProto(
        const QueuedTransactionState& t) {
    com::android::internal::TransactionState proto;
    proto.set_pid(t.originPid);
    proto.set_uid(t.originUid);
    proto.set_vsync_id(t.frameTimelineInfo.vsyncId);
    proto.set_input_event_id(t.frameTimelineInfo.inputEventId);
    proto.set_post_time(t.postTime);
    proto.set_transaction_id(t.id);

    proto.mutable_layer_changes()->Reserve(static_cast<int32_t>(t.states.size()));
    for (auto& layerState : t.states) {
        proto.mutable_layer_changes()->Add(toProto(layerState));
    }

    proto.mutable_display_changes()->Reserve(static_cast<int32_t>(t.displays.size()));
    for (auto& displayState : t.displays) {
        proto.mutable_display_changes()->Add(toProto(displayState));
    }

    proto.mutable_merged_transaction_ids()->Reserve(
            static_cast<int32_t>(t.mergedTransactionIds.size()));
    for (auto& mergedTransactionId : t.mergedTransactionIds) {
        proto.mutable_merged_transaction_ids()->Add(mergedTransactionId);
    }
    proto.set_apply_token(reinterpret_cast<uint64_t>(t.applyToken.get()));

    proto.mutable_transaction_barriers()->Reserve(
            static_cast<int32_t>(t.transactionBarriers.size()));
    for (auto& transactionBarrier : t.transactionBarriers) {
        proto.mutable_transaction_barriers()->Add(toProto(transactionBarrier));
    }

    return proto;
}

com::android::internal::TransactionState TransactionProtoParser::toProto(
        const std::map<uint32_t /* layerId */, TracingLayerState>& states) {
    com::android::internal::TransactionState proto;
    proto.mutable_layer_changes()->Reserve(static_cast<int32_t>(states.size()));
    for (auto& [layerId, state] : states) {
        com::android::internal::LayerState layerProto = toProto(state);
        layerProto.set_has_sideband_stream(state.hasSidebandStream);
        proto.mutable_layer_changes()->Add(std::move(layerProto));
    }
    return proto;
}

com::android::internal::LayerState TransactionProtoParser::toProto(
        const ResolvedComposerState& resolvedComposerState) {
    com::android::internal::LayerState proto;
    auto& layer = resolvedComposerState.state;
    proto.set_layer_id(resolvedComposerState.layerId);
    // TODO: Fix the proto maybe eventually someday
    proto.set_what(*reinterpret_cast<const uint64_t*>(layer.what.data()));

    if (layer.what & layer_state_t::ePositionChanged) {
        proto.set_x(layer.x);
        proto.set_y(layer.y);
    }
    if (layer.what & layer_state_t::eLayerChanged) {
        proto.set_z(layer.z);
    }

    if (layer.what & layer_state_t::eLayerStackChanged) {
        proto.set_layer_stack(layer.layerStack.id);
    }
    if (layer.what & layer_state_t::eFlagsChanged) {
        proto.set_flags(layer.flags);
        proto.set_mask(layer.mask);
    }
    if (layer.what & layer_state_t::eMatrixChanged) {
        com::android::internal::LayerState_Matrix22* matrixProto = proto.mutable_matrix();
        matrixProto->set_dsdx(layer.matrix.dsdx);
        matrixProto->set_dsdy(layer.matrix.dsdy);
        matrixProto->set_dtdx(layer.matrix.dtdx);
        matrixProto->set_dtdy(layer.matrix.dtdy);
    }
    if (layer.what & layer_state_t::eCornerRadiusChanged) {
        com::android::internal::LayerState_CornerRadii* radiiProto = proto.mutable_corner_radii();
        radiiProto->set_tl(layer.cornerRadii.topLeft.x);
        radiiProto->set_tr(layer.cornerRadii.topRight.x);
        radiiProto->set_bl(layer.cornerRadii.bottomLeft.x);
        radiiProto->set_br(layer.cornerRadii.bottomRight.x);
    }
    if (layer.what & layer_state_t::eClientDrawnCornerRadiusChanged) {
        com::android::internal::LayerState_CornerRadii* radiiProto =
                proto.mutable_client_drawn_corner_radii();
        radiiProto->set_tl(layer.clientDrawnCornerRadii.topLeft.x);
        radiiProto->set_tr(layer.clientDrawnCornerRadii.topRight.x);
        radiiProto->set_bl(layer.clientDrawnCornerRadii.bottomLeft.x);
        radiiProto->set_br(layer.clientDrawnCornerRadii.bottomRight.x);
    }
    if (layer.what & layer_state_t::eBackgroundBlurRadiusChanged) {
        proto.set_background_blur_radius(layer.backgroundBlurRadius);
    }
    if (layer.what & layer_state_t::eBackgroundBlurScaleChanged) {
        proto.set_background_blur_scale(layer.backgroundBlurScale);
    }

    if (layer.what & layer_state_t::eAlphaChanged) {
        proto.set_alpha(layer.color.a);
    }

    if (layer.what & layer_state_t::eColorChanged) {
        com::android::internal::LayerState_Color3* colorProto = proto.mutable_color();
        colorProto->set_r(layer.color.r);
        colorProto->set_g(layer.color.g);
        colorProto->set_b(layer.color.b);
    }
    if (layer.what & layer_state_t::eTransparentRegionChanged) {
        LayerProtoHelper::writeToProto(layer.getTransparentRegion(),
                                       proto.mutable_transparent_region());
    }
    if (layer.what & layer_state_t::eBufferTransformChanged) {
        proto.set_transform(layer.bufferTransform);
    }
    if (layer.what & layer_state_t::eTransformToDisplayInverseChanged) {
        proto.set_transform_to_display_inverse(layer.transformToDisplayInverse);
    }
    if (layer.what & layer_state_t::eCropChanged) {
        LayerProtoHelper::writeToProto(Rect(layer.crop), proto.mutable_crop());
    }
    if (layer.what & layer_state_t::eBufferChanged) {
        com::android::internal::LayerState_BufferData* bufferProto = proto.mutable_buffer_data();
        if (resolvedComposerState.externalTexture) {
            bufferProto->set_buffer_id(resolvedComposerState.externalTexture->getId());
            bufferProto->set_width(resolvedComposerState.externalTexture->getWidth());
            bufferProto->set_height(resolvedComposerState.externalTexture->getHeight());
            bufferProto->set_pixel_format(
                    static_cast<com::android::internal::LayerState_BufferData_PixelFormat>(
                            resolvedComposerState.externalTexture->getPixelFormat()));
            bufferProto->set_usage(resolvedComposerState.externalTexture->getUsage());
        }
        bufferProto->set_frame_number(layer.bufferData->frameNumber);
        bufferProto->set_flags(layer.bufferData->flags.get());
        bufferProto->set_cached_buffer_id(layer.bufferData->cachedBuffer.id);
    }
    if (layer.what & layer_state_t::eSidebandStreamChanged) {
        proto.set_has_sideband_stream(layer.sidebandStream != nullptr);
    }

    if (layer.what & layer_state_t::eApiChanged) {
        proto.set_api(layer.api);
    }

    if (layer.what & layer_state_t::eColorTransformChanged) {
        LayerProtoHelper::writeToProto(layer.colorTransform, proto.mutable_color_transform());
    }
    if (layer.what & layer_state_t::eBlurRegionsChanged) {
        for (auto& region : layer.blurRegions) {
            LayerProtoHelper::writeToProto(region, proto.add_blur_regions());
        }
    }

    if (layer.what & layer_state_t::eReparent) {
        proto.set_parent_id(resolvedComposerState.parentId);
    }
    if (layer.what & layer_state_t::eRelativeLayerChanged) {
        proto.set_relative_parent_id(resolvedComposerState.relativeParentId);
        proto.set_z(layer.z);
    }

    if (layer.what & layer_state_t::eInputInfoChanged) {
        const gui::WindowInfo* inputInfo = &layer.getWindowInfo();
        com::android::internal::LayerState_WindowInfo* windowInfoProto =
                proto.mutable_window_info_handle();
        windowInfoProto->set_layout_params_flags(inputInfo->layoutParamsFlags.get());
        windowInfoProto->set_layout_params_type(static_cast<int32_t>(inputInfo->layoutParamsType));
        windowInfoProto->set_input_config(inputInfo->inputConfig.get());
        LayerProtoHelper::writeToProto(inputInfo->touchableRegion,
                                       windowInfoProto->mutable_touchable_region());
        windowInfoProto->set_surface_inset(inputInfo->surfaceInset);
        windowInfoProto->set_focusable(
                !inputInfo->inputConfig.test(gui::WindowInfo::InputConfig::NOT_FOCUSABLE));
        windowInfoProto->set_has_wallpaper(inputInfo->inputConfig.test(
                gui::WindowInfo::InputConfig::DUPLICATE_TOUCH_TO_WALLPAPER));
        windowInfoProto->set_global_scale_factor(inputInfo->globalScaleFactor);
        com::android::internal::Transform* transformProto = windowInfoProto->mutable_transform();
        transformProto->set_dsdx(inputInfo->transform.dsdx());
        transformProto->set_dtdx(inputInfo->transform.dtdx());
        transformProto->set_dtdy(inputInfo->transform.dtdy());
        transformProto->set_dsdy(inputInfo->transform.dsdy());
        transformProto->set_tx(inputInfo->transform.tx());
        transformProto->set_ty(inputInfo->transform.ty());
        windowInfoProto->set_replace_touchable_region_with_crop(
                inputInfo->replaceTouchableRegionWithCrop);
        windowInfoProto->set_crop_layer_id(resolvedComposerState.touchCropId);
    }
    if (layer.what & layer_state_t::eBackgroundColorChanged) {
        proto.set_bg_color_alpha(layer.bgColor.a);
        proto.set_bg_color_dataspace(static_cast<int32_t>(layer.bgColorDataspace));
        com::android::internal::LayerState_Color3* colorProto = proto.mutable_color();
        colorProto->set_r(layer.bgColor.r);
        colorProto->set_g(layer.bgColor.g);
        colorProto->set_b(layer.bgColor.b);
    }
    if (layer.what & layer_state_t::eColorSpaceAgnosticChanged) {
        proto.set_color_space_agnostic(layer.colorSpaceAgnostic);
    }
    if (layer.what & layer_state_t::eShadowRadiusChanged) {
        proto.set_shadow_radius(layer.shadowRadius);
    }
    if (layer.what & layer_state_t::eFrameRateSelectionPriority) {
        proto.set_frame_rate_selection_priority(layer.frameRateSelectionPriority);
    }
    if (layer.what & layer_state_t::eFrameRateChanged) {
        proto.set_frame_rate(layer.frameRate);
        proto.set_frame_rate_compatibility(layer.frameRateCompatibility);
        proto.set_change_frame_rate_strategy(layer.changeFrameRateStrategy);
    }
    if (layer.what & layer_state_t::eFixedTransformHintChanged) {
        proto.set_fixed_transform_hint(layer.fixedTransformHint);
    }
    if (layer.what & layer_state_t::eAutoRefreshChanged) {
        proto.set_auto_refresh(layer.autoRefresh);
    }
    if (layer.what & layer_state_t::eTrustedOverlayChanged) {
        proto.set_is_trusted_overlay(layer.trustedOverlay == gui::TrustedOverlay::ENABLED);
        // TODO(b/339701674) update protos
    }
    if (layer.what & layer_state_t::eBufferCropChanged) {
        LayerProtoHelper::writeToProto(layer.bufferCrop, proto.mutable_buffer_crop());
    }
    if (layer.what & layer_state_t::eDestinationFrameChanged) {
        LayerProtoHelper::writeToProto(layer.destinationFrame, proto.mutable_destination_frame());
    }
    if (layer.what & layer_state_t::eDropInputModeChanged) {
        proto.set_drop_input_mode(
                static_cast<com::android::internal::LayerState_DropInputMode>(layer.dropInputMode));
    }
    if (layer.what & layer_state_t::eSystemContentPriorityChanged) {
        proto.set_system_content_priority(layer.systemContentPriority);
    }
    if (layer.what & layer_state_t::eBoxShadowSettingsChanged) {
        com::android::internal::BoxShadowSettings* protoSettings =
                proto.mutable_box_shadow_settings();
        for (const auto& boxShadow : layer.boxShadowSettings.boxShadows) {
            com::android::internal::BoxShadowSettings_BoxShadowParams* protoParams =
                    protoSettings->add_box_shadows();
            protoParams->set_blur_radius(boxShadow.blurRadius);
            protoParams->set_spread_radius(boxShadow.spreadRadius);
            protoParams->set_color(boxShadow.color);
            protoParams->set_offset_x(boxShadow.offsetX);
            protoParams->set_offset_y(boxShadow.offsetY);
        }
    }
    if (layer.what & layer_state_t::eBorderSettingsChanged) {
        com::android::internal::BorderSettings* protoSettings = proto.mutable_border_settings();
        protoSettings->set_stroke_width(layer.borderSettings.strokeWidth);
        protoSettings->set_color(layer.borderSettings.color);
    }
    return proto;
}

com::android::internal::TransactionBarrier TransactionProtoParser::toProto(
        const gui::TransactionBarrier& transactionBarrier) {
    com::android::internal::TransactionBarrier proto;
    proto.set_kind(static_cast<uint32_t>(transactionBarrier.kind));
    android::String8 barrierToken(transactionBarrier.barrierToken);
    proto.mutable_barrier_token()->assign(barrierToken.c_str(), barrierToken.size());
    return proto;
}

gui::TransactionBarrier TransactionProtoParser::fromProto(
        const com::android::internal::TransactionBarrier& proto) {
    gui::TransactionBarrier barrier;
    auto kind = static_cast<gui::TransactionBarrier::BarrierKind>(proto.kind());
    switch (kind) {
        case gui::TransactionBarrier::BarrierKind::KIND_SIGNAL:
        case gui::TransactionBarrier::BarrierKind::KIND_WAIT:
            barrier.kind = kind;
            break;
        default:
            barrier.kind = gui::TransactionBarrier::BarrierKind::KIND_INVALID;
            break;
    }

    String8 barrierTokenUTF8(proto.barrier_token().data(), proto.barrier_token().size());
    String16 barrierTokenUTF16(barrierTokenUTF8);
    barrier.barrierToken = barrierTokenUTF16;

    return barrier;
}

com::android::internal::DisplayState TransactionProtoParser::toProto(const DisplayState& display) {
    com::android::internal::DisplayState proto;
    proto.set_what(display.what);
    proto.set_id(mMapper->getDisplayId(display.token));

    if (display.what & DisplayState::eLayerStackChanged) {
        proto.set_layer_stack(display.layerStack.id);
    }
    if (display.what & DisplayState::eDisplayProjectionChanged) {
        proto.set_orientation(static_cast<uint32_t>(display.orientation));
        LayerProtoHelper::writeToProto(display.orientedDisplaySpaceRect,
                                       proto.mutable_oriented_display_space_rect());
        LayerProtoHelper::writeToProto(display.layerStackSpaceRect,
                                       proto.mutable_layer_stack_space_rect());
    }
    if (display.what & DisplayState::eDisplaySizeChanged) {
        proto.set_width(display.width);
        proto.set_height(display.height);
    }
    if (display.what & DisplayState::eFlagsChanged) {
        proto.set_flags(display.flags);
    }
    return proto;
}

com::android::internal::LayerCreationArgs TransactionProtoParser::toProto(
        const LayerCreationArgs& args) {
    com::android::internal::LayerCreationArgs proto;
    proto.set_layer_id(args.sequence);
    proto.set_name(args.name);
    proto.set_flags(args.flags);
    proto.set_parent_id(args.parentId);
    proto.set_mirror_from_id(args.layerIdToMirror);
    proto.set_add_to_root(args.addToRoot);
    proto.set_layer_stack_to_mirror(args.layerStackToMirror.id);
    return proto;
}

QueuedTransactionState TransactionProtoParser::fromProto(
        const com::android::internal::TransactionState& proto) {
    QueuedTransactionState t;
    t.originPid = proto.pid();
    t.originUid = proto.uid();
    t.frameTimelineInfo.vsyncId = proto.vsync_id();
    t.frameTimelineInfo.inputEventId = proto.input_event_id();
    t.postTime = proto.post_time();
    t.id = proto.transaction_id();

    int32_t layerCount = proto.layer_changes_size();
    t.states.reserve(static_cast<size_t>(layerCount));
    for (int i = 0; i < layerCount; i++) {
        ResolvedComposerState s;
        s.state.what.reset();
        fromProto(proto.layer_changes(i), s);
        t.states.emplace_back(s);
    }

    int32_t displayCount = proto.display_changes_size();
    t.displays.reserve(static_cast<size_t>(displayCount));
    for (int i = 0; i < displayCount; i++) {
        t.displays.emplace_back(fromProto(proto.display_changes(i)));
    }

    int32_t barrierCount = proto.transaction_barriers_size();
    t.transactionBarriers.reserve(static_cast<size_t>(barrierCount));
    for (int i = 0; i < barrierCount; i++) {
        t.transactionBarriers.emplace_back(fromProto(proto.transaction_barriers(i)));
    }

    return t;
}

void TransactionProtoParser::fromProto(const com::android::internal::LayerCreationArgs& proto,
                                       LayerCreationArgs& outArgs) {
    outArgs.sequence = proto.layer_id();

    outArgs.name = proto.name();
    outArgs.flags = proto.flags();
    outArgs.parentId = proto.parent_id();
    outArgs.layerIdToMirror = proto.mirror_from_id();
    outArgs.addToRoot = proto.add_to_root();
    outArgs.layerStackToMirror.id = proto.layer_stack_to_mirror();
}

void TransactionProtoParser::mergeFromProto(const com::android::internal::LayerState& proto,
                                            TracingLayerState& outState) {
    ResolvedComposerState resolvedComposerState;
    fromProto(proto, resolvedComposerState);
    layer_state_t& state = resolvedComposerState.state;
    outState.state.merge(state);
    outState.layerId = resolvedComposerState.layerId;

    if (state.what & layer_state_t::eReparent) {
        outState.parentId = resolvedComposerState.parentId;
    }
    if (state.what & layer_state_t::eRelativeLayerChanged) {
        outState.relativeParentId = resolvedComposerState.relativeParentId;
    }
    if (state.what & layer_state_t::eInputInfoChanged) {
        outState.touchCropId = resolvedComposerState.touchCropId;
    }
    if (state.what & layer_state_t::eBufferChanged) {
        outState.externalTexture = resolvedComposerState.externalTexture;
    }
    if (state.what & layer_state_t::eSidebandStreamChanged) {
        outState.hasSidebandStream = proto.has_sideband_stream();
    }
}

void TransactionProtoParser::fromProto(const com::android::internal::LayerState& proto,
                                       ResolvedComposerState& resolvedComposerState) {
    auto& layer = resolvedComposerState.state;
    resolvedComposerState.layerId = proto.layer_id();
    layer_state_t::LayerChangedSet protoWhat;
    uint64_t protoValue = proto.what();
    memcpy(protoWhat.data(), &protoValue, sizeof(uint64_t));
    layer.what |= protoWhat;

    if (protoWhat & layer_state_t::ePositionChanged) {
        layer.x = proto.x();
        layer.y = proto.y();
    }
    if (protoWhat & layer_state_t::eLayerChanged) {
        layer.z = proto.z();
    }
    if (protoWhat & layer_state_t::eLayerStackChanged) {
        layer.layerStack.id = proto.layer_stack();
    }
    if (protoWhat & layer_state_t::eFlagsChanged) {
        layer.flags = proto.flags();
        layer.mask = proto.mask();
    }
    if (protoWhat & layer_state_t::eMatrixChanged) {
        const com::android::internal::LayerState_Matrix22& matrixProto = proto.matrix();
        layer.matrix.dsdx = matrixProto.dsdx();
        layer.matrix.dsdy = matrixProto.dsdy();
        layer.matrix.dtdx = matrixProto.dtdx();
        layer.matrix.dtdy = matrixProto.dtdy();
    }
    if (protoWhat & layer_state_t::eCornerRadiusChanged) {
        const com::android::internal::LayerState_CornerRadii& radiiProto = proto.corner_radii();
        layer.cornerRadii.topLeft.x = radiiProto.tl();
        layer.cornerRadii.topLeft.y = radiiProto.tl();
        layer.cornerRadii.topRight.x = radiiProto.tr();
        layer.cornerRadii.topRight.y = radiiProto.tr();
        layer.cornerRadii.bottomLeft.x = radiiProto.bl();
        layer.cornerRadii.bottomLeft.y = radiiProto.bl();
        layer.cornerRadii.bottomRight.x = radiiProto.br();
        layer.cornerRadii.bottomRight.y = radiiProto.br();
    }
    if (protoWhat & layer_state_t::eClientDrawnCornerRadiusChanged) {
        const com::android::internal::LayerState_CornerRadii& radiiProto =
                proto.client_drawn_corner_radii();
        layer.clientDrawnCornerRadii.topLeft.x = radiiProto.tl();
        layer.clientDrawnCornerRadii.topLeft.y = radiiProto.tl();
        layer.clientDrawnCornerRadii.topRight.x = radiiProto.tr();
        layer.clientDrawnCornerRadii.topRight.y = radiiProto.tr();
        layer.clientDrawnCornerRadii.bottomLeft.x = radiiProto.bl();
        layer.clientDrawnCornerRadii.bottomLeft.y = radiiProto.bl();
        layer.clientDrawnCornerRadii.bottomRight.x = radiiProto.br();
        layer.clientDrawnCornerRadii.bottomRight.y = radiiProto.br();
    }
    if (protoWhat & layer_state_t::eBackgroundBlurRadiusChanged) {
        layer.backgroundBlurRadius = proto.background_blur_radius();
    }
    if (protoWhat & layer_state_t::eBackgroundBlurScaleChanged) {
        layer.backgroundBlurScale = proto.background_blur_radius();
    }

    if (protoWhat & layer_state_t::eAlphaChanged) {
        layer.color.a = proto.alpha();
    }

    if (protoWhat & layer_state_t::eColorChanged) {
        const com::android::internal::LayerState_Color3& colorProto = proto.color();
        layer.color.r = colorProto.r();
        layer.color.g = colorProto.g();
        layer.color.b = colorProto.b();
    }
    if (protoWhat & layer_state_t::eTransparentRegionChanged) {
        Region transparentRegion;
        LayerProtoHelper::readFromProto(proto.transparent_region(), transparentRegion);
        layer.updateTransparentRegion(transparentRegion);
    }
    if (protoWhat & layer_state_t::eBufferTransformChanged) {
        layer.bufferTransform = proto.transform();
    }
    if (protoWhat & layer_state_t::eTransformToDisplayInverseChanged) {
        layer.transformToDisplayInverse = proto.transform_to_display_inverse();
    }
    if (protoWhat & layer_state_t::eCropChanged) {
        LayerProtoHelper::readFromProto(proto.crop(), layer.crop);
    }
    if (protoWhat & layer_state_t::eBufferChanged) {
        const com::android::internal::LayerState_BufferData& bufferProto = proto.buffer_data();
        layer.bufferData =
                std::make_shared<fake::BufferData>(bufferProto.buffer_id(), bufferProto.width(),
                                                   bufferProto.height(), bufferProto.pixel_format(),
                                                   bufferProto.usage());
        resolvedComposerState.externalTexture =
                std::make_shared<FakeExternalTexture>(layer.bufferData->getWidth(),
                                                      layer.bufferData->getHeight(),
                                                      layer.bufferData->getId(),
                                                      layer.bufferData->getPixelFormat(),
                                                      layer.bufferData->getUsage());
        layer.bufferData->frameNumber = bufferProto.frame_number();
        layer.bufferData->flags = ftl::Flags<BufferData::BufferDataChange>(bufferProto.flags());
        layer.bufferData->cachedBuffer.id = bufferProto.cached_buffer_id();
        layer.bufferData->acquireFence = Fence::NO_FENCE;
        layer.bufferData->dequeueTime = -1;
    }

    if (protoWhat & layer_state_t::eApiChanged) {
        layer.api = proto.api();
    }

    if (protoWhat & layer_state_t::eColorTransformChanged) {
        LayerProtoHelper::readFromProto(proto.color_transform(), layer.colorTransform);
    }
    if (protoWhat & layer_state_t::eBlurRegionsChanged) {
        layer.blurRegions.reserve(static_cast<size_t>(proto.blur_regions_size()));
        for (int i = 0; i < proto.blur_regions_size(); i++) {
            android::BlurRegion region;
            LayerProtoHelper::readFromProto(proto.blur_regions(i), region);
            layer.blurRegions.push_back(region);
        }
    }

    if (protoWhat & layer_state_t::eReparent) {
        resolvedComposerState.parentId = proto.parent_id();
    }
    if (protoWhat & layer_state_t::eRelativeLayerChanged) {
        resolvedComposerState.relativeParentId = proto.relative_parent_id();
        layer.z = proto.z();
    }

    if ((protoWhat & layer_state_t::eInputInfoChanged) && proto.has_window_info_handle()) {
        gui::WindowInfo inputInfo;
        const com::android::internal::LayerState_WindowInfo& windowInfoProto =
                proto.window_info_handle();

        inputInfo.layoutParamsFlags =
                static_cast<gui::WindowInfo::Flag>(windowInfoProto.layout_params_flags());
        inputInfo.layoutParamsType =
                static_cast<gui::WindowInfo::Type>(windowInfoProto.layout_params_type());
        LayerProtoHelper::readFromProto(windowInfoProto.touchable_region(),
                                        inputInfo.touchableRegion);
        inputInfo.inputConfig =
                ftl::Flags<gui::WindowInfo::InputConfig>(windowInfoProto.input_config());
        inputInfo.surfaceInset = windowInfoProto.surface_inset();
        inputInfo.globalScaleFactor = windowInfoProto.global_scale_factor();
        const com::android::internal::Transform& transformProto = windowInfoProto.transform();
        inputInfo.transform.set(transformProto.dsdx(), transformProto.dtdx(), transformProto.dtdy(),
                                transformProto.dsdy());
        inputInfo.transform.set(transformProto.tx(), transformProto.ty());
        inputInfo.replaceTouchableRegionWithCrop =
                windowInfoProto.replace_touchable_region_with_crop();
        resolvedComposerState.touchCropId = windowInfoProto.crop_layer_id();

        *layer.editWindowInfo() = inputInfo;
    }
    if (protoWhat & layer_state_t::eBackgroundColorChanged) {
        layer.bgColor.a = proto.bg_color_alpha();
        layer.bgColorDataspace = static_cast<ui::Dataspace>(proto.bg_color_dataspace());
        const com::android::internal::LayerState_Color3& colorProto = proto.color();
        layer.bgColor.r = colorProto.r();
        layer.bgColor.g = colorProto.g();
        layer.bgColor.b = colorProto.b();
    }
    if (protoWhat & layer_state_t::eColorSpaceAgnosticChanged) {
        layer.colorSpaceAgnostic = proto.color_space_agnostic();
    }
    if (protoWhat & layer_state_t::eShadowRadiusChanged) {
        layer.shadowRadius = proto.shadow_radius();
    }
    if (protoWhat & layer_state_t::eFrameRateSelectionPriority) {
        layer.frameRateSelectionPriority = proto.frame_rate_selection_priority();
    }
    if (protoWhat & layer_state_t::eFrameRateChanged) {
        layer.frameRate = proto.frame_rate();
        layer.frameRateCompatibility = static_cast<int8_t>(proto.frame_rate_compatibility());
        layer.changeFrameRateStrategy = static_cast<int8_t>(proto.change_frame_rate_strategy());
    }
    if (protoWhat & layer_state_t::eFixedTransformHintChanged) {
        layer.fixedTransformHint =
                static_cast<ui::Transform::RotationFlags>(proto.fixed_transform_hint());
    }
    if (protoWhat & layer_state_t::eAutoRefreshChanged) {
        layer.autoRefresh = proto.auto_refresh();
    }
    if (protoWhat & layer_state_t::eTrustedOverlayChanged) {
        layer.trustedOverlay = proto.is_trusted_overlay() ? gui::TrustedOverlay::ENABLED
                                                          : gui::TrustedOverlay::UNSET;
    }
    if (protoWhat & layer_state_t::eBufferCropChanged) {
        LayerProtoHelper::readFromProto(proto.buffer_crop(), layer.bufferCrop);
    }
    if (protoWhat & layer_state_t::eDestinationFrameChanged) {
        LayerProtoHelper::readFromProto(proto.destination_frame(), layer.destinationFrame);
    }
    if (protoWhat & layer_state_t::eDropInputModeChanged) {
        layer.dropInputMode = static_cast<gui::DropInputMode>(proto.drop_input_mode());
    }
    if (protoWhat & layer_state_t::eSystemContentPriorityChanged) {
        layer.systemContentPriority = proto.system_content_priority();
    }
    if ((protoWhat & layer_state_t::eBoxShadowSettingsChanged) && proto.has_box_shadow_settings()) {
        const auto& protoSettings = proto.box_shadow_settings();
        for (int i = 0; i < protoSettings.box_shadows_size(); i++) {
            const auto& protoParams = protoSettings.box_shadows(i);
            android::gui::BoxShadowSettings::BoxShadowParams params;
            params.blurRadius = protoParams.blur_radius();
            params.spreadRadius = protoParams.spread_radius();
            params.color = protoParams.color();
            params.offsetX = protoParams.offset_x();
            params.offsetY = protoParams.offset_y();
            layer.boxShadowSettings.boxShadows.push_back(params);
        }
    }
    if ((protoWhat & layer_state_t::eBorderSettingsChanged) && proto.has_border_settings()) {
        const auto& protoSettings = proto.border_settings();
        layer.borderSettings.strokeWidth = protoSettings.stroke_width();
        layer.borderSettings.color = protoSettings.color();
    }
}

DisplayState TransactionProtoParser::fromProto(const com::android::internal::DisplayState& proto) {
    DisplayState display;
    display.what = proto.what();
    display.token = mMapper->getDisplayHandle(proto.id());

    if (display.what & DisplayState::eLayerStackChanged) {
        display.layerStack.id = proto.layer_stack();
    }
    if (display.what & DisplayState::eDisplayProjectionChanged) {
        display.orientation = static_cast<ui::Rotation>(proto.orientation());
        LayerProtoHelper::readFromProto(proto.oriented_display_space_rect(),
                                        display.orientedDisplaySpaceRect);
        LayerProtoHelper::readFromProto(proto.layer_stack_space_rect(),
                                        display.layerStackSpaceRect);
    }
    if (display.what & DisplayState::eDisplaySizeChanged) {
        display.width = proto.width();
        display.height = proto.height();
    }
    if (display.what & DisplayState::eFlagsChanged) {
        display.flags = proto.flags();
    }
    return display;
}

void asProto(com::android::internal::Transform* proto, const ui::Transform& transform) {
    proto->set_dsdx(transform.dsdx());
    proto->set_dtdx(transform.dtdx());
    proto->set_dtdy(transform.dtdy());
    proto->set_dsdy(transform.dsdy());
    proto->set_tx(transform.tx());
    proto->set_ty(transform.ty());
}

com::android::internal::DisplayInfo TransactionProtoParser::toProto(
        const frontend::DisplayInfo& displayInfo, uint32_t layerStack) {
    com::android::internal::DisplayInfo proto;
    proto.set_layer_stack(layerStack);
    proto.set_display_id(displayInfo.info.displayId.val());
    proto.set_logical_width(displayInfo.info.logicalWidth);
    proto.set_logical_height(displayInfo.info.logicalHeight);
    asProto(proto.mutable_transform_inverse(), displayInfo.info.transform);
    asProto(proto.mutable_transform(), displayInfo.transform);
    proto.set_receives_input(displayInfo.receivesInput);
    proto.set_is_secure(displayInfo.isSecure);
    proto.set_is_primary(displayInfo.isPrimary);
    proto.set_is_virtual(displayInfo.isVirtual);
    proto.set_rotation_flags((int)displayInfo.rotationFlags);
    proto.set_transform_hint((int)displayInfo.transformHint);
    return proto;
}

void fromProto2(ui::Transform& outTransform, const com::android::internal::Transform& proto) {
    outTransform.set(proto.dsdx(), proto.dtdx(), proto.dtdy(), proto.dsdy());
    outTransform.set(proto.tx(), proto.ty());
}

frontend::DisplayInfo TransactionProtoParser::fromProto(
        const com::android::internal::DisplayInfo& proto) {
    frontend::DisplayInfo displayInfo;
    displayInfo.info.displayId = ui::LogicalDisplayId{proto.display_id()};
    displayInfo.info.logicalWidth = proto.logical_width();
    displayInfo.info.logicalHeight = proto.logical_height();
    fromProto2(displayInfo.info.transform, proto.transform_inverse());
    fromProto2(displayInfo.transform, proto.transform());
    displayInfo.receivesInput = proto.receives_input();
    displayInfo.isSecure = proto.is_secure();
    displayInfo.isPrimary = proto.is_primary();
    displayInfo.isVirtual = proto.is_virtual();
    displayInfo.rotationFlags = (ui::Transform::RotationFlags)proto.rotation_flags();
    displayInfo.transformHint = (ui::Transform::RotationFlags)proto.transform_hint();
    return displayInfo;
}

void TransactionProtoParser::fromProto(
        const google::protobuf::RepeatedPtrField<com::android::internal::DisplayInfo>& proto,
        frontend::DisplayInfos& outDisplayInfos) {
    outDisplayInfos.clear();
    for (const com::android::internal::DisplayInfo& displayInfo : proto) {
        outDisplayInfos.emplace_or_replace(ui::LayerStack::fromValue(displayInfo.layer_stack()),
                                           fromProto(displayInfo));
    }
}

} // namespace android::surfaceflinger
