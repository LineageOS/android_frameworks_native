/*
 * Copyright (C) 2005 The Android Open Source Project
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
#define LOG_TAG "libbinder.TextOutput"

#include <binder/TextOutput.h>

#include "Debug.h"

#include <utils/String8.h>
#include <utils/String16.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace android {

// ---------------------------------------------------------------------------

TextOutput::TextOutput() {
}

TextOutput::~TextOutput() {
}

// ---------------------------------------------------------------------------

static void appendString(void* cookie, const char* txt) {
    ((std::string*)cookie)->append(txt);
}

std::string TypeCode::toString() const {
    std::string res;
    printTypeCode(mCode, appendString, &res);
    return res;
}

HexDump::HexDump(const void *buf, size_t size, size_t bytesPerLine)
    : mBuffer(buf)
    , mSize(size)
    , mBytesPerLine(bytesPerLine)
    , mSingleLineCutoff(16)
    , mAlignment(4)
    , mCArrayStyle(false)
{
    if (bytesPerLine >= 16) mAlignment = 4;
    else if (bytesPerLine >= 8) mAlignment = 2;
    else mAlignment = 1;
}

std::string HexDump::toString() const {
    std::string res;
    printHexData(0, mBuffer, mSize, mBytesPerLine, mSingleLineCutoff, mAlignment, mCArrayStyle,
                 appendString, &res);
    return res;
}

} // namespace android
