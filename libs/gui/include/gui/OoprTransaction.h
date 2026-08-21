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

#pragma once

#include <binder/IBinder.h>
#include <binder/Parcelable.h>
#include <ui/GraphicBuffer.h>
#include <utils/RefBase.h>
#include <vector>

namespace android::gui {

struct OoprTransaction : public Parcelable {
    struct HardwareBitmapBinding {
        uint64_t id = 0;
        sp<GraphicBuffer> buffer;

        status_t writeToParcel(Parcel* parcel) const;
        status_t readFromParcel(const Parcel* parcel);

        bool operator==(const HardwareBitmapBinding& rhs) const {
            return id == rhs.id && buffer == rhs.buffer;
        }
        bool operator!=(const HardwareBitmapBinding& rhs) const { return !(*this == rhs); }
    };

    sp<IBinder> renderResourceToken;
    std::vector<HardwareBitmapBinding> bitmapBindings;

    bool empty() const { return renderResourceToken == nullptr && bitmapBindings.empty(); }

    // Clears the transaction unless the caller (described by the transaction
    // permission bitmask) holds the ACCESS_OUT_OF_PROCESS_RENDERING permission.
    void sanitize(uint32_t permissions);

    status_t writeToParcel(Parcel* parcel) const override;
    status_t readFromParcel(const Parcel* parcel) override;

    bool operator==(const OoprTransaction& rhs) const {
        return renderResourceToken == rhs.renderResourceToken &&
                bitmapBindings == rhs.bitmapBindings;
    }
    bool operator!=(const OoprTransaction& rhs) const { return !(*this == rhs); }
};

} // namespace android::gui
