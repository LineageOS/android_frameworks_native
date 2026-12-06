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

#include <bitset>
#include <cstddef>

namespace android {

enum class TrackedField : size_t {
    kSequence,
    kName,
    kType,
    kOwnerUid,
    kIsOpaque,
    kTrustedOverlay,
    kInvalidate,
    kDataspace,
    kBackgroundBlurRadius,
    kIsProtected,
    kZ,
    kFlags,
    kRequestedColor,
    kRequestedTransform,
    kRequestedPosition,
    kCrop,
    kDestinationFrame,
    kRequestedCornerRadii,
    kIsRelativeOf,
    kMetadata,
    kBuffer, // For PixelFormat, ActiveBuffer, BufferTransform, CurrFrame
    kTransparentRegion,
    kSystemContentPriority,
    kSourceBounds,
    kScreenBounds,
    kBounds,
    kCornerRadiusCrop,
    kShadowRadius,
    kLayerStack,
    kCornerRadii,
    kClientDrawnCornerRadii,
    kEffectiveRadii,
    kParent,
    kZOrderRelativeOf,
    kColorTransform,
    kPosition,
    kTransform,
    kColor,
    kDamageRegion,
    kInputWindowInfo,
};

/**
 * Marks a field as dirty in the current active DirtyScope (setting the
 * corresponding bit in the active mask). Any calls to mark() within the
 * lifetime of an active DirtyScope will set the corresponding bit in its mask.
 * This is a thread-safe operation using thread-local storage.
 *
 * @param bit The field to mark as dirty.
 * @return true if there is an active DirtyScope and the field was marked,
 *         false if there is no active DirtyScope in the current thread.
 */
bool mark(TrackedField bit);

/**
 * DirtyScope is a RAII helper to track dirty fields within a scope.
 * It registers a bitset mask as the active dirty mask for the current thread.
 *
 * DirtyScopes can be nested across block scopes, behaving like a stack where the
 * most recently created DirtyScope is active, and restores the previous active
 * scope upon destruction.
 *
 * Only one DirtyScope is expected per block scope. If multiple DirtyScopes are
 * defined in the same block scope, the newer scope shadows the previous one,
 * making the previous one inactive and unable to receive mark() calls until
 * the newer one is destroyed.
 */
class DirtyScope {
public:
    explicit DirtyScope(std::bitset<64>& mask, bool& globalDirtyFlag) noexcept;
    ~DirtyScope() noexcept;
    DirtyScope(const DirtyScope&) = delete;
    DirtyScope& operator=(const DirtyScope&) = delete;
    DirtyScope(DirtyScope&&) = delete;
    DirtyScope& operator=(DirtyScope&&) = delete;

private:
    std::bitset<64>& mMask;
    std::bitset<64>* mPreviousActiveMask;
    bool& mGlobalDirtyFlag;
};

} // namespace android
