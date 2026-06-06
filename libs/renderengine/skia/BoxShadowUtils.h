#pragma once

#include <android/gui/BoxShadowSettings.h>
#include <include/core/SkCanvas.h>
#include "filters/RuntimeEffectManager.h"

namespace android::renderengine::skia {

class BoxShadowUtils {
public:
    explicit BoxShadowUtils(RuntimeEffectManager& manager);
    void drawBoxShadows(SkCanvas* canvas, const SkRect& rect, float cornerRadius,
                        const android::gui::BoxShadowSettings& settings, bool supportsFpk,
                        bool isInteriorOccluded, const sk_sp<SkColorFilter>& colorTransform);
    void drawBorder(SkCanvas* canvas, const SkRect& rect, float cornerRadius,
                    const SkColor4f& color, float borderWidth,
                    const sk_sp<SkColorFilter>& colorTransform);

private:
    sk_sp<SkImage> mBlurLUT;
    RuntimeEffectManager& mManager;
};

} // namespace android::renderengine::skia
