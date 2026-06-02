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

#include <concepts>
#include <cstddef>
#include <type_traits>
#include <utility>

#include <common/LayerFilter.h>
#include <gui/CornerRadii.h>
#include <gui/WindowInfo.h>
#include <layerproto/LayerProtoHeader.h>
#include <ui/FloatRect.h>
#include <ui/Region.h>
#include <ui/ShadowSettings.h>

#include "Tracking/DirtyScope.h"

namespace android {

/**
 * TrackedPrimitive is a wrapper around a value of type T that automatically
 * tracks changes to it. When the value is modified (via assignment or bitwise
 * operations), if the new value is different from the old one, the associated
 * TrackedField Bit is marked as dirty in the current thread's active DirtyScope.
 */
template <typename T, TrackedField Bit>
    requires std::equality_comparable<T> && std::is_trivially_copy_assignable_v<T> &&
        (sizeof(T) <= 64)
class TrackedPrimitive {
public:
    TrackedPrimitive() = default;
    explicit TrackedPrimitive(T v) : mValue(std::move(v)) {}
    TrackedPrimitive(const TrackedPrimitive&) = default;
    TrackedPrimitive(TrackedPrimitive&&) = default;
    ~TrackedPrimitive() = default;

    TrackedPrimitive& operator=(const TrackedPrimitive& other) {
        if (this != &other) {
            update(other.mValue);
        }
        return *this;
    }

    TrackedPrimitive& operator=(TrackedPrimitive&& other) {
        if (this != &other) {
            update(std::move(other.mValue));
        }
        return *this;
    }

    TrackedPrimitive& operator=(T v) { return update(std::move(v)); }
    TrackedPrimitive& operator|=(T v) { return update(mValue | v); }
    TrackedPrimitive& operator&=(T v) { return update(mValue & v); }
    T get() const { return mValue; }
    bool operator==(const T& other) const { return mValue == other; }
    bool operator==(const TrackedPrimitive& other) const { return mValue == other.mValue; }

private:
    TrackedPrimitive& update(T v) {
        if (mValue != v) {
            mValue = std::move(v);
            mark(Bit);
        }
        return *this;
    }

    T mValue{};
};

/**
 * TrackedLayerFilter wraps LayerFilter and tracks changes to the layer stack.
 * If the layer stack changes, the associated TrackedField Bit is marked as dirty
 * in the active DirtyScope. Other properties do not trigger dirty tracking.
 */
template <TrackedField Bit>
class TrackedLayerFilter {
public:
    TrackedLayerFilter() = default;
    explicit TrackedLayerFilter(LayerFilter filter) : mFilter(std::move(filter)) {}
    TrackedLayerFilter(const TrackedLayerFilter&) = default;
    TrackedLayerFilter(TrackedLayerFilter&&) = default;
    ~TrackedLayerFilter() = default;

    TrackedLayerFilter& operator=(const TrackedLayerFilter& other) {
        if (this != &other) {
            *this = other.mFilter;
        }
        return *this;
    }

    TrackedLayerFilter& operator=(TrackedLayerFilter&& other) {
        if (this != &other) {
            *this = std::move(other.mFilter);
        }
        return *this;
    }

    TrackedLayerFilter& operator=(const LayerFilter& other) {
        mFilter = other;
        if (mFilter.layerStack != other.layerStack) {
            mark(Bit);
        }
        return *this;
    }

    TrackedLayerFilter& operator=(LayerFilter&& other) {
        mFilter = std::move(other);
        if (mFilter.layerStack != other.layerStack) {
            mark(Bit);
        }
        return *this;
    }

    void setLayerStack(ui::LayerStack stack) {
        if (stack != mFilter.layerStack) {
            mFilter.layerStack = stack;
            mark(Bit);
        }
    }

    void setToInternalDisplay(bool b) { mFilter.toInternalDisplay = b; }
    void setSkipScreenshot(bool b) { mFilter.skipScreenshot = b; }
    void setFilterMask(uint32_t mask) { mFilter.filterMask = mask; }
    void setFilterUid(gui::Uid uid) { mFilter.filterUid = uid; }

    const LayerFilter& get() const { return mFilter; }
    bool operator==(const LayerFilter& other) const { return mFilter == other; }

private:
    LayerFilter mFilter{};
};

/**
 * TrackedRegion wraps Region and tracks modifications. If the region's rectangles
 * change, the associated TrackedField Bit is marked as dirty in the active DirtyScope.
 */
template <TrackedField Bit>
class TrackedRegion {
public:
    TrackedRegion() = default;
    explicit TrackedRegion(Region r) : mRegion(std::move(r)) {}
    TrackedRegion(const TrackedRegion&) = default;
    TrackedRegion(TrackedRegion&&) = default;
    ~TrackedRegion() = default;

    TrackedRegion& operator=(const Region& other) {
        if (!mRegion.hasSameRects(other)) {
            mRegion = other;
            mark(Bit);
        }
        return *this;
    }
    TrackedRegion& operator=(Region&& other) {
        if (!mRegion.hasSameRects(other)) {
            mRegion = std::move(other);
            mark(Bit);
        }
        return *this;
    }

    TrackedRegion& operator=(const TrackedRegion& other) {
        if (this != &other) {
            *this = other.mRegion;
        }
        return *this;
    }

    TrackedRegion& operator=(TrackedRegion&& other) {
        if (this != &other) {
            *this = std::move(other.mRegion);
        }
        return *this;
    }

    const Region& get() const { return mRegion; }
    bool operator==(const Region& other) const { return mRegion.hasSameRects(other); }

    void clear() {
        if (!mRegion.isEmpty()) {
            mRegion.clear();
            mark(Bit);
        }
    }

private:
    Region mRegion{};
};

/**
 * TrackedCornerRadii wraps gui::CornerRadii and tracks modifications. If the corner
 * radii values change, the associated TrackedField Bit is marked as dirty.
 */
template <TrackedField Bit>
class TrackedCornerRadii {
public:
    TrackedCornerRadii() = default;
    explicit TrackedCornerRadii(gui::CornerRadii r) : mRadii(std::move(r)) {}
    TrackedCornerRadii(const TrackedCornerRadii&) = default;
    TrackedCornerRadii(TrackedCornerRadii&&) = default;
    ~TrackedCornerRadii() = default;

    TrackedCornerRadii& operator=(const gui::CornerRadii& other) {
        if (mRadii != other) {
            mRadii = other;
            mark(Bit);
        }
        return *this;
    }

    TrackedCornerRadii& operator=(gui::CornerRadii&& other) {
        if (mRadii != other) {
            mRadii = std::move(other);
            mark(Bit);
        }
        return *this;
    }

    TrackedCornerRadii& operator=(const TrackedCornerRadii& other) {
        if (this != &other) {
            *this = other.mRadii;
        }
        return *this;
    }

    TrackedCornerRadii& operator=(TrackedCornerRadii&& other) {
        if (this != &other) {
            *this = std::move(other.mRadii);
        }
        return *this;
    }

    const gui::CornerRadii& get() const { return mRadii; }
    bool operator==(const gui::CornerRadii& other) const { return mRadii == other; }
    bool operator==(const TrackedCornerRadii& other) const { return mRadii == other.mRadii; }

    void transform(const ui::Transform& t) {
        mRadii.transform(t);
        mark(Bit);
    }

private:
    gui::CornerRadii mRadii{};
};

/**
 * TrackedTransform wraps ui::Transform and tracks modifications.
 * It detects position changes (marking PosBit dirty) and matrix transform changes
 * (marking TransBit dirty) independently.
 */
template <TrackedField PosBit, TrackedField TransBit>
class TrackedTransform {
public:
    TrackedTransform() = default;
    explicit TrackedTransform(ui::Transform initial) : mTransform(std::move(initial)) {}
    TrackedTransform(const TrackedTransform&) = default;
    TrackedTransform(TrackedTransform&&) = default;
    ~TrackedTransform() = default;

    TrackedTransform& operator=(const ui::Transform& other) {
        if (mTransform == other) {
            return *this;
        }
        mTransform = other;
        if (isPositionChanged(other)) {
            mark(PosBit);
        }
        if (isTransformChanged(other)) {
            mark(TransBit);
        }
        return *this;
    }

    TrackedTransform& operator=(ui::Transform&& other) {
        if (mTransform == other) {
            return *this;
        }
        mTransform = std::move(other);
        if (isPositionChanged(other)) {
            mark(PosBit);
        }
        if (isTransformChanged(other)) {
            mark(TransBit);
        }
        return *this;
    }

    TrackedTransform& operator=(const TrackedTransform& other) {
        if (this != &other) {
            *this = other.mTransform;
        }
        return *this;
    }

    TrackedTransform& operator=(TrackedTransform&& other) {
        if (this != &other) {
            *this = std::move(other.mTransform);
        }
        return *this;
    }

    const ui::Transform& get() const { return mTransform; }
    bool operator==(const ui::Transform& other) const { return mTransform == other; }

    status_t set(uint32_t flags, float w, float h) {
        ui::Transform temp(mTransform);
        status_t result = temp.set(flags, w, h);
        if (mTransform == temp) {
            return result;
        }
        mTransform = temp;
        if (isPositionChanged(temp)) {
            mark(PosBit);
        }
        if (isTransformChanged(temp)) {
            mark(TransBit);
        }
        return result;
    }

    void reset() {
        if (mTransform.getType() == ui::Transform::IDENTITY) {
            return;
        }
        mTransform.reset();
        mark(PosBit);
        mark(TransBit);
    }

private:
    bool isPositionChanged(const ui::Transform& other) const {
        return mTransform.tx() != other.tx() || mTransform.ty() != other.ty();
    }
    bool isTransformChanged(const ui::Transform& other) const {
        return mTransform.dsdx() != other.dsdx() || mTransform.dtdx() != other.dtdx() ||
                mTransform.dtdy() != other.dtdy() || mTransform.dsdy() != other.dsdy();
    }

    ui::Transform mTransform{};
};

/**
 * TrackedColor wraps half4 (representing a color) and tracks modifications.
 * If the color values change (rgb or alpha), the associated TrackedField Bit
 * is marked as dirty.
 */
template <TrackedField Bit>
class TrackedColor {
public:
    TrackedColor() = default;
    explicit TrackedColor(half4 color) : mColor(std::move(color)) {}
    TrackedColor(const TrackedColor&) = default;
    TrackedColor(TrackedColor&&) = default;
    ~TrackedColor() = default;

    TrackedColor& operator=(const half4& other) {
        if (mColor != other) {
            mColor = other;
            mark(Bit);
        }
        return *this;
    }

    TrackedColor& operator=(half4&& other) {
        if (mColor != other) {
            mColor = std::move(other);
            mark(Bit);
        }
        return *this;
    }

    TrackedColor& operator=(const TrackedColor& other) {
        if (this != &other) {
            *this = other.mColor;
        }
        return *this;
    }

    TrackedColor& operator=(TrackedColor&& other) {
        if (this != &other) {
            *this = std::move(other.mColor);
        }
        return *this;
    }

    const half4& get() const { return mColor; }
    bool operator==(const half4& other) const { return mColor == other; }

    void setA(float a) {
        if (mColor.a != a) {
            mColor.a = a;
            mark(Bit);
        }
    }

    void setRgb(const half3& rgb) {
        if (mColor.rgb != rgb) {
            mColor.rgb = rgb;
            mark(Bit);
        }
    }

private:
    half4 mColor{};
};

} // namespace android
