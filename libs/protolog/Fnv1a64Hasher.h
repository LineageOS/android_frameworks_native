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

#ifndef ANDROID_INTERNAL_FNV1A64HASHER_H
#define ANDROID_INTERNAL_FNV1A64HASHER_H

#include <cstdint>
#include <string_view>

namespace android {
namespace protolog {

inline constexpr uint64_t FNV_OFFSET_BASIS = 0xcbf29ce484222325;
inline constexpr uint64_t FNV_PRIME = 0x100000001b3;

class Fnv1a64Hasher {
public:
    Fnv1a64Hasher() : hash_(FNV_OFFSET_BASIS) {}

    void Update(std::string_view str) {
        for (char c : str) {
            hash_ ^= static_cast<uint8_t>(c);
            hash_ *= FNV_PRIME;
        }
    }

    void Update(uint64_t value) {
        for (int i = 0; i < 8; ++i) {
            auto byte = static_cast<uint8_t>((value >> (i * 8)) & 0xFF);
            hash_ ^= byte;
            hash_ *= FNV_PRIME;
        }
    }

    [[nodiscard]] auto digest() const { return hash_; }

private:
    uint64_t hash_;
};

} // namespace protolog
} // namespace android

#endif // ANDROID_INTERNAL_FNV1A64HASHER_H
