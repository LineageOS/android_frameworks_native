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

#include <common/FlagManager.h>
#include <gui/PidUid.h>
#include <ui/LayerStack.h>

namespace android {

// A LayerFilter determines if a layer is included for output to a display.
struct LayerFilter {
    ui::LayerStack layerStack;

    // True if the layer is only output to internal displays, i.e. excluded from screenshots, screen
    // recordings, and mirroring to virtual or external displays. Used for display cutout overlays.
    bool toInternalDisplay = false;

    // When true for Output LayerFilters, this indicates the Output respects the skipScreenshot
    // flag (i.e. the Output is used to take a screenshot). When true for Layer LayerFilters, it
    // means the layer has requested to be skipped in screenshots.
    bool skipScreenshot = false;

    // Bitwise filter that is used by both layers and outputs to exclude certain layers. For layers,
    // this is set by layer's compositionFilterFlag. For outputs, this is set by the exclusionMask
    // that is set when the display is created.
    uint32_t filterMask = 0;

    // When filterUid is set, only the layers from the same uid get included in the output.
    gui::Uid filterUid = gui::Uid::INVALID;

    // Returns true if a layer with the given filter can be rendered on the output
    // (display, screenshot, etc.) described by this filter.
    bool includes(LayerFilter other) const {
        // The layer stacks must match.
        if (other.layerStack == ui::UNASSIGNED_LAYER_STACK || other.layerStack != layerStack) {
            return false;
        }
        // Exclude the layer if any of its exclusion flags match the output's exclusion mask.
        if ((filterMask & other.filterMask) != 0) {
            return false;
        }

        if (FlagManager::getInstance().virtual_display_content_filtering() &&
            filterUid != gui::Uid::INVALID && other.filterUid != gui::Uid::INVALID &&
            other.filterUid != filterUid) {
            return false;
        }
        return !(skipScreenshot && other.skipScreenshot);
    }
};

inline bool operator==(LayerFilter lhs, LayerFilter rhs) {
    if (FlagManager::getInstance().virtual_display_content_filtering()) {
        return lhs.layerStack == rhs.layerStack && lhs.toInternalDisplay == rhs.toInternalDisplay &&
                lhs.filterMask == rhs.filterMask && lhs.filterUid == rhs.filterUid;
    } else {
        return lhs.layerStack == rhs.layerStack && lhs.toInternalDisplay == rhs.toInternalDisplay &&
                lhs.filterMask == rhs.filterMask;
    }
}

} // namespace android
