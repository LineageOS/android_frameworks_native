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

#define LOG_TAG "OoprClient OOPR"

#include <android/ipcrenderbuffer/OoprClient.h>

#include <com_android_graphics_libgui_flags.h>
#include <gui/GraphicBuffersRegisterInfo.h>
#include <gui/ISurfaceComposer.h>
#include <gui/TraceUtils.h>
#include <inttypes.h>
#include <log/log.h>
#include <private/gui/ComposerService.h>

namespace android {

OoprClient* OoprClient::getInstance() {
    static OoprClient sInstance;
    return &sInstance;
}

OoprClient::OoprClient() : mToken(sp<BBinder>::make()) {}

OoprClient::~OoprClient() = default;

void OoprClient::enableOutOfProcessRendering() {
    if (com_android_graphics_libgui_flags_out_of_process_rendering()) {
        mEnableOOPR = true;
        ALOGI("Enabled OOPR");
    } else {
        LOG_ALWAYS_FATAL("Flag com.android.graphics.libgui.flags.out_of_process_rendering "
                         "is disabled!");
    }
}

sp<BBinder> OoprClient::getDefaultRenderResourceToken() {
    return mToken;
}

bool OoprClient::isEnabled() {
    return mEnableOOPR;
}

void OoprClient::updateNodes(IPCRecordingCanvas* canvas) {
    ATRACE_CALL();

    std::vector<sp<GraphicBuffer>> buffers = flushToCanvas(canvas);

    if (!buffers.empty()) {
        gui::GraphicBuffersRegisterInfo registerInfo;
        registerInfo.renderResourceToken = mToken;
        registerInfo.buffers = std::move(buffers);
        ComposerService::getComposerService()->registerGraphicBuffers(registerInfo);
    }
}
} // namespace android
