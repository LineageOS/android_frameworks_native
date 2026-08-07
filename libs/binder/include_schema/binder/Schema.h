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

namespace android::binder::schema {

// Transaction meta-markers
inline constexpr char kOnewayPrefix = '!';
inline constexpr char kOutputSeparator = ':';

// Primitives
inline constexpr char kTypeVoid = 'V';
inline constexpr char kTypeBoolean = 'Z';
inline constexpr char kTypeByte = 'B';
inline constexpr char kTypeChar = 'C';
inline constexpr char kTypeInt = 'I';
inline constexpr char kTypeLong = 'J';
inline constexpr char kTypeFloat = 'F';
inline constexpr char kTypeDouble = 'D';

// Strings
inline constexpr char kTypeString = 'S';
inline constexpr char kTypeCString = '$';

// Objects
inline constexpr char kTypeBinder = '@';
inline constexpr char kTypeFileDescriptor = '#';
inline constexpr char kTypeParcelFileDescriptor = '&';

// Containers & Modifiers
inline constexpr char kTypeNullablePrefix = '?';
inline constexpr char kTypeArrayPrefix = '[';
inline constexpr char kTypeBundle = 'M';

// User defined structures
inline constexpr char kTypeEnumPrefix = 'E';
inline constexpr char kTypeParcelablePrefix = 'P';
inline constexpr char kTypeParcelableStart = '{';
inline constexpr char kTypeParcelableEnd = '}';

// Unions
inline constexpr char kTypeUnionPrefix = 'U';
inline constexpr char kTypeUnionStart = '(';
inline constexpr char kTypeUnionEnd = ')';
inline constexpr char kTypeUnionSeparator = '|';

} // namespace android::binder::schema
