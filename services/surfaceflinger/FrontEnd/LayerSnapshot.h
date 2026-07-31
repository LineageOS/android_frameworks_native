/*
 * Copyright 2022 The Android Open Source Project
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

#include <PowerAdvisor/Workload.h>
#include <SkRuntimeEffect.h>
#include <android/gui/ISystemContentPriorityConstants.h>
#include <compositionengine/LayerFECompositionState.h>
#include <gui/CornerRadii.h>
#include <layerproto/LayerProtoHeader.h>
#include <renderengine/LayerSettings.h>
#include "DisplayHardware/ComposerHal.h"
#include "LayerHierarchy.h"
#include "RequestedLayerState.h"
#include "Scheduler/LayerInfo.h"
#include "Tracking/Trackers.h"
#include "compositionengine/LayerFE.h"

#include <bitset>
#include <cstdint>
#include <optional>

struct RenderCommandBuffer;
struct RenderCommandBufferConsumer;

namespace android::surfaceflinger {
class ShaderRegistry;
}

namespace android::surfaceflinger::frontend {

struct RoundedCornerState {
    RoundedCornerState() = default;

    // Rounded rectangle in local layer coordinate space.
    TrackedPrimitive<FloatRect, TrackedField::kCornerRadiusCrop> cropRect{FloatRect()};
    // Radius of the rounded rectangle drawn by SurfaceFlinger during composition.
    TrackedCornerRadii<TrackedField::kCornerRadii> sfDrawnRadii;
    // Radius of the rounded rectangle as requested by the client.
    gui::CornerRadii requestedRadii;
    // Radius of the rounded rectangle drawn by the client into the buffer.
    TrackedCornerRadii<TrackedField::kClientDrawnCornerRadii> clientDrawnRadii;
    // Radius of the rounded rectangle reported to client, which may be clipped.
    gui::CornerRadii reportedRadii;
    // The radius used as the source for children to inherit from.
    TrackedCornerRadii<TrackedField::kEffectiveRadii> effectiveRadii;

    bool disableClientDrawnRadii = false;
    bool wouldBeOpaque = false;

    bool hasClientDrawnRadius() const { return !clientDrawnRadii.get().isEmpty(); }
    bool hasRequestedRadius() const { return !requestedRadii.isEmpty(); }
    bool hasSfDrawnRadius() const { return !sfDrawnRadii.get().isEmpty(); }
    bool hasEffectiveRadii() const { return !effectiveRadii.get().isEmpty(); }

    bool operator==(const RoundedCornerState&) const = default;
};

// LayerSnapshot stores Layer state used by CompositionEngine and RenderEngine. Composition
// Engine uses a pointer to LayerSnapshot (as LayerFECompositionState*) and the LayerSettings
// passed to Render Engine are created using properties stored on this struct.
struct LayerSnapshot : public compositionengine::LayerFECompositionState {
    LayerSnapshot() = default;
    LayerSnapshot(const RequestedLayerState&, const LayerHierarchy::TraversalPath&);

    LayerHierarchy::TraversalPath path;
    size_t globalZ = std::numeric_limits<ssize_t>::max();
    bool invalidTransform = false;
    bool isHiddenByPolicyFromParent = false;
    bool isHiddenByPolicyFromRelativeParent = false;
    ftl::Flags<RequestedLayerState::Changes> changes;
    std::bitset<64> dirtyMask;
    layer_state_t::LayerChangedSet clientChanges;
    std::vector<ResolvedTransparencyVerificationRequest> layerIdsToVerifyTransparency;
    // Some consumers of this snapshot (input, layer traces) rely on each snapshot to be unique.
    // For mirrored layers, snapshots will have the same sequence so this unique id provides
    // an alternative identifier when needed.
    uint32_t uniqueSequence;
    // Layer id used to create this snapshot. Multiple snapshots will have the same sequence if they
    // generated from the same layer, for example when mirroring.
    TrackedPrimitive<int32_t, TrackedField::kSequence> sequence;
    std::string name;
    std::string debugName;
    TrackedPrimitive<bool, TrackedField::kIsOpaque> contentOpaque;
    bool layerOpaqueFlagSet;
    RoundedCornerState roundedCorner;
    // roundedCorner of the parent but in local space.
    RoundedCornerState parentRoundedCorner;
    // geomLayerCrop of the parent but in local space.
    FloatRect parentGeomLayerCrop;

    TrackedPrimitive<FloatRect, TrackedField::kScreenBounds> transformedBounds;
    Rect transformedBoundsWithoutTransparentRegion;
    bool premultipliedAlpha;
    ui::Transform parentTransform;
    Rect bufferSize;
    TrackedPrimitive<FloatRect, TrackedField::kSourceBounds> croppedBufferSize;
    std::shared_ptr<renderengine::ExternalTexture> externalTexture;
    gui::LayerMetadata layerMetadata;
    gui::LayerMetadata relativeLayerMetadata;
    bool hasReadyFrame; // used in post composition to check if there is another frame ready
    bool autoRefresh;
    ui::Transform localTransformInverse;
    TrackedWindowInfo<TrackedField::kInputWindowInfo> inputInfo;
    ui::Transform localTransform;
    // set to true if this snapshot will ignore local transforms. Used when the snapshot
    // is a mirror root
    bool ignoreLocalTransform;
    gui::DropInputMode dropInputMode;
    TrackedPrimitive<gui::TrustedOverlay, TrackedField::kTrustedOverlay> trustedOverlay;
    gui::GameMode gameMode;
    scheduler::LayerInfo::FrameRate frameRate;
    scheduler::LayerInfo::FrameRate inheritedFrameRate;
    scheduler::LayerInfo::FrameRateSelectionStrategy frameRateSelectionStrategy;
    scheduler::FrameRateCompatibility defaultFrameRateCompatibility =
            scheduler::FrameRateCompatibility::Default;
    ui::Transform::RotationFlags fixedTransformHint;
    std::optional<ui::Transform::RotationFlags> transformHint;
    bool handleSkipScreenshotFlag = false;
    int32_t blurThrottlingTargetFps = 0;
    int32_t frameRateSelectionPriority = -1;
    float maxDesiredHdrSdrRatio = 0.f;
    LayerHierarchy::TraversalPath mirrorRootPath;
    uint32_t stopLayerId = UNASSIGNED_LAYER_ID;
    uint32_t touchCropId;
    TrackedPrimitive<gui::Uid, TrackedField::kOwnerUid> uid{gui::Uid::INVALID};
    gui::Pid pid = gui::Pid::INVALID;
    int32_t systemContentPriority = gui::ISystemContentPriorityConstants::Unset;
    std::optional<FloatRect> mirrorCrop;
    enum class Reachability : uint32_t {
        // Can traverse the hierarchy from a root node and reach this snapshot
        Reachable,
        // Cannot traverse the hierarchy from a root node and reach this snapshot
        Unreachable,
        // Can only reach this node from a relative parent. This means the nodes parents are
        // not reachable.
        // See example scenario:
        // ROOT
        // ├── 1
        // │   ├── 11
        // │   │   └── 111
        // │   ├── 12
        // │   │   └ - 111 (relative)
        // │   ├── 13
        // │   └── 14
        // │       └ * 12 (mirroring)
        // └── 2
        // 111 will create two snapshots, first when visited from 1 -> 12 or 1 -> 11 and the
        // second when visited from 1 -> 14 -> 12. Because its parent 11 doesn't exist in the
        // mirrored hierarchy, the second snapshot will be marked as ReachableByRelativeParent.
        // This snapshot doesn't have any valid properties because it cannot inherit from its
        // parent. Therefore, snapshots that are not reachable will be ignored for composition
        // and input.
        ReachableByRelativeParent
    };
    Reachability reachability;
    // True when the surfaceDamage is recognized as a small area update.
    bool isSmallDirty = false;

    std::shared_ptr<RenderCommandBufferConsumer> renderCommandBufferConsumer;
    sp<IBinder> renderResourceToken;
    // Populated when renderResourceToken changes.
    std::shared_ptr<OoprServerCache> ooprCache;

    sp<IBinder> postProcessShader;
    std::shared_ptr<std::vector<uint8_t>> postProcessUniforms;
    layer_state_t::SampleTarget postProcessTarget;
    sk_sp<SkRuntimeEffect> postProcessEffect;

    static bool isOpaqueFormat(PixelFormat format);
    static bool isTransformValid(const ui::Transform& t);

    bool canReceiveInput() const;
    bool drawShadows() const;
    bool fillsColor() const;
    bool getIsVisible() const;
    bool hasBlur() const;
    bool hasBufferOrSidebandStream() const;
    bool hasEffect() const;
    bool hasBoxShadowSettings() const;
    bool hasBorderSettings() const;
    bool hasSomethingToDraw() const;
    bool isContentOpaque() const;
    Region getOpaqueRegion() const override;
    bool isHiddenByPolicy() const;
    std::string getDebugString() const;
    std::string getIsVisibleReason() const;
    bool hasInputInfo() const;
    FloatRect sourceBounds() const;
    bool isFrontBuffered() const;
    Hwc2::IComposerClient::BlendMode getBlendMode(const RequestedLayerState& requested) const;
    friend std::ostream& operator<<(std::ostream& os, const LayerSnapshot& obj);
    void merge(const RequestedLayerState& requested, bool forceUpdate, bool displayChanges,
               bool forceFullDamage, uint32_t displayRotationFlags,
               ShaderRegistry* shaderRegistry = nullptr);
    // Returns a char summarizing the composition request
    // This function tries to maintain parity with planner::Plan chars.
    char classifyCompositionForDebug(
            const compositionengine::LayerFE::HwcLayerDebugState& hwcState) const;
    bool hasPreviousBuffer = false;
};

} // namespace android::surfaceflinger::frontend
