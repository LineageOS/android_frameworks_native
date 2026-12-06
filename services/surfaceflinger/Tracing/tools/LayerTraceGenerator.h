/*
 * Copyright (C) 2022 The Android Open Source Project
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

#include <Tracing/TransactionTracing.h>
#include <frameworks/native/tracing/winscope/layertracegenerator_trace.pb.h>

#include <functional>
#include <optional>
#include <ostream>
#include <string>
#include <string_view>

namespace android {

class LayerTraceGenerator {
public:
    bool generateLayersFromTransactionProto(
            const com::android::internal::TransactionTraceFile&, std::uint32_t traceFlags,
            std::function<void(com::android::internal::LayersSnapshotProto&&)> callback,
            bool onlyLastEntry = false);
    bool parseTransactionTraceFromFile(std::string_view tracePath,
                                       com::android::internal::TransactionTraceFile& outTraceFile);
    bool generateFromFile(std::string_view tracePath, std::uint32_t traceFlags, bool onlyLastEntry,
                          std::ostream& outStream);
};
} // namespace android
