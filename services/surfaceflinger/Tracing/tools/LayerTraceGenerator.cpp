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

//#define LOG_NDEBUG 0

#include <Tracing/TransactionProtoParser.h>
#include <gui/LayerState.h>
#include <log/log.h>
#include <renderengine/ExternalTexture.h>
#include <utils/String16.h>
#include <utils/Timers.h>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <ios>
#include <string>
#include <string_view>
#include <vector>
#include "FrontEnd/LayerCreationArgs.h"
#include "FrontEnd/RequestedLayerState.h"
#include "LayerProtoHelper.h"
#include "QueuedTransactionState.h"
#include "Tracing/LayerTracing.h"
#include "cutils/properties.h"

#include <perfetto/trace/trace.pb.h>
#include "LayerTraceGenerator.h"

namespace android {
using namespace ftl::flag_operators;

namespace {
class ScopedTraceDisabler {
public:
    ScopedTraceDisabler() { TransactionTraceWriter::getInstance().disable(); }
    ~ScopedTraceDisabler() { TransactionTraceWriter::getInstance().enable(); }
};
} // namespace

bool LayerTraceGenerator::generateLayersFromTransactionProto(
        const perfetto::protos::TransactionTraceFile& traceFile, std::uint32_t traceFlags,
        std::function<void(perfetto::protos::LayersSnapshotProto&&)> callback, bool onlyLastEntry) {
    // We are generating the layers trace by replaying back a set of transactions. If the
    // transactions have unexpected states, we may generate a transaction trace to debug
    // the unexpected state. This is silly. So we disable it by poking the
    // TransactionTraceWriter. This is really a hack since we should manage our depenecies a
    // little better.
    ScopedTraceDisabler fatalErrorTraceDisabler;

    if (traceFile.entry_size() == 0) {
        ALOGD("Trace file is empty");
        return false;
    }

    TransactionProtoParser parser(std::make_unique<TransactionProtoParser::FlingerDataMapper>());

    // frontend
    frontend::LayerLifecycleManager lifecycleManager;
    frontend::LayerHierarchyBuilder hierarchyBuilder;
    frontend::LayerSnapshotBuilder snapshotBuilder;
    ui::DisplayMap<ui::LayerStack, frontend::DisplayInfo> displayInfos;

    ShadowSettings globalShadowSettings{.ambientColor = {1, 1, 1, 1}};
    char value[PROPERTY_VALUE_MAX];
    property_get("ro.surface_flinger.supports_background_blur", value, "0");
    bool supportsBlur = atoi(value);

    ALOGD("Generating %d transactions...", traceFile.entry_size());
    for (int i = 0; i < traceFile.entry_size(); i++) {
        // parse proto
        perfetto::protos::TransactionTraceEntry entry = traceFile.entry(i);
        ALOGV("    Entry %04d/%04d for time=%" PRId64 " vsyncid=%" PRId64
              " layers +%d -%d handles -%d transactions=%d",
              i, traceFile.entry_size(), entry.elapsed_realtime_nanos(), entry.vsync_id(),
              entry.added_layers_size(), entry.destroyed_layers_size(),
              entry.destroyed_layer_handles_size(), entry.transactions_size());

        std::vector<std::unique_ptr<frontend::RequestedLayerState>> addedLayers;
        addedLayers.reserve((size_t)entry.added_layers_size());
        for (int j = 0; j < entry.added_layers_size(); j++) {
            LayerCreationArgs args;
            parser.fromProto(entry.added_layers(j), args);
            ALOGV("       %s", args.getDebugString().c_str());
            addedLayers.emplace_back(std::make_unique<frontend::RequestedLayerState>(args));
        }

        std::vector<QueuedTransactionState> transactions;
        transactions.reserve((size_t)entry.transactions_size());
        for (int j = 0; j < entry.transactions_size(); j++) {
            // apply transactions
            QueuedTransactionState transaction = parser.fromProto(entry.transactions(j));
            for (auto& resolvedComposerState : transaction.states) {
                if (resolvedComposerState.state.what & layer_state_t::eInputInfoChanged) {
                    if (!resolvedComposerState.state.getWindowInfo().inputConfig.test(
                                gui::WindowInfo::InputConfig::NO_INPUT_CHANNEL)) {
                        // create a fake token since the FE expects a valid token
                        resolvedComposerState.state.editWindowInfo()->token = sp<BBinder>::make();
                    }
                }
            }
            transactions.emplace_back(std::move(transaction));
        }

        for (int j = 0; j < entry.destroyed_layers_size(); j++) {
            ALOGV("       destroyedHandles=%d", entry.destroyed_layers(j));
        }

        std::vector<std::pair<uint32_t, std::string>> destroyedHandles;
        destroyedHandles.reserve((size_t)entry.destroyed_layer_handles_size());
        for (int j = 0; j < entry.destroyed_layer_handles_size(); j++) {
            ALOGV("       destroyedHandles=%d", entry.destroyed_layer_handles(j));
            destroyedHandles.push_back({entry.destroyed_layer_handles(j), ""});
        }

        bool displayChanged = entry.displays_changed();
        if (displayChanged) {
            parser.fromProto(entry.displays(), displayInfos);
        }

        // apply updates
        lifecycleManager.addLayers(std::move(addedLayers));
        lifecycleManager.applyTransactions(transactions, /*ignoreUnknownHandles=*/true);
        lifecycleManager.onHandlesDestroyed(destroyedHandles, /*ignoreUnknownHandles=*/true);

        // update hierarchy
        hierarchyBuilder.update(lifecycleManager);

        // update snapshots
        frontend::LayerSnapshotBuilder::Args args{.root = hierarchyBuilder.getHierarchy(),
                                                  .layerLifecycleManager = lifecycleManager,
                                                  .displays = displayInfos,
                                                  .displayChanges = displayChanged,
                                                  .globalShadowSettings = globalShadowSettings,
                                                  .supportsBlur = supportsBlur,
                                                  .forceFullDamage = false,
                                                  .supportedLayerGenericMetadata = {},
                                                  .genericLayerMetadataKeyMap = {}};
        snapshotBuilder.update(args);

        bool visibleRegionsDirty = lifecycleManager.getGlobalChanges().any(
                frontend::RequestedLayerState::Changes::VisibleRegion |
                frontend::RequestedLayerState::Changes::Hierarchy |
                frontend::RequestedLayerState::Changes::Visibility);

        ALOGV("    layers:%04zu snapshots:%04zu changes:%s", lifecycleManager.getLayers().size(),
              snapshotBuilder.getSnapshots().size(),
              lifecycleManager.getGlobalChanges().string().c_str());

        lifecycleManager.commitChanges();

        auto layersProto =
                LayerProtoFromSnapshotGenerator(snapshotBuilder, displayInfos, {}, traceFlags)
                        .with(hierarchyBuilder.getHierarchy())
                        .withOffscreenLayers(hierarchyBuilder.getOffscreenHierarchy())
                        .generate();

        auto displayProtos = LayerProtoHelper::writeDisplayInfoToProto(displayInfos);
        if (!onlyLastEntry || (i == traceFile.entry_size() - 1)) {
            perfetto::protos::LayersSnapshotProto snapshotProto{};
            snapshotProto.set_vsync_id(entry.vsync_id());
            snapshotProto.set_elapsed_realtime_nanos(entry.elapsed_realtime_nanos());
            snapshotProto.set_where(visibleRegionsDirty ? "visibleRegionsDirty" : "bufferLatched");
            *snapshotProto.mutable_layers() = std::move(layersProto);
            if ((traceFlags & LayerTracing::TRACE_COMPOSITION) == 0) {
                snapshotProto.set_excludes_composition_state(true);
            }
            *snapshotProto.mutable_displays() = std::move(displayProtos);

            callback(std::move(snapshotProto));
        }
    }

    int framesGenerated = onlyLastEntry ? 1 : traceFile.entry_size();
    std::chrono::nanoseconds oldest(traceFile.entry(0).elapsed_realtime_nanos());
    std::chrono::nanoseconds newest(
            traceFile.entry(traceFile.entry_size() - 1).elapsed_realtime_nanos());
    auto elapsed = newest - oldest;
    auto elapsedSeconds = std::chrono::duration_cast<std::chrono::duration<double>>(elapsed);

    ALOGD("Generated %d frames. Elapsed time between oldest and newest entry:%3.3f s",
          framesGenerated, elapsedSeconds.count());

    ALOGD("End of generating trace file");
    return true;
}

bool LayerTraceGenerator::parseTransactionTraceFromFile(
        std::string_view tracePath, perfetto::protos::TransactionTraceFile& traceFile) {
    const std::string pathStr(tracePath);
    std::fstream input(pathStr, std::ios::in | std::ios::binary);
    if (!input) {
        ALOGE("Could not open %s", pathStr.c_str());
        return false;
    }

    // Try to parse as legacy TransactionTraceFile
    char magic[9];
    input.read(magic, 9);
    if (input.gcount() == 9 && std::string(magic, 9) == "\x09TNXTRACE") {
        ALOGD("Detected legacy TransactionTraceFile magic number");
        input.seekg(0, std::ios::beg);
        if (traceFile.ParseFromIstream(&input)) {
            ALOGD("Parsed as legacy TransactionTraceFile");
            return true;
        }
    }

    // Try to parse as Perfetto trace if not already parsed
    input.clear();
    input.seekg(0, std::ios::beg);
    perfetto::protos::Trace trace;
    if (trace.ParseFromIstream(&input)) {
        ALOGD("Parsed as Perfetto trace");
        for (const auto& packet : trace.packet()) {
            if (packet.has_surfaceflinger_transactions()) {
                for (const auto& packet : trace.packet()) {
                    if (packet.has_surfaceflinger_transactions()) {
                        *traceFile.add_entry() = packet.surfaceflinger_transactions();
                    }
                }
                return true;
            }
        }
    }

    ALOGE("Failed to parse %s in any supported format", pathStr.c_str());
    return false;
}

bool LayerTraceGenerator::generateFromFile(std::string_view tracePath, std::uint32_t traceFlags,
                                           bool onlyLastEntry, std::ostream& outStream) {
    perfetto::protos::TransactionTraceFile traceFile;
    if (!parseTransactionTraceFromFile(tracePath, traceFile)) {
        return false;
    }

    if (traceFile.entry_size() == 0) {
        ALOGD("Trace file is empty");
        return false;
    }

    // Write clock packet
    perfetto::protos::Trace initialTrace;
    auto* clockPacket = initialTrace.add_packet();
    auto* clockSnapshot = clockPacket->mutable_clock_snapshot();
    clockSnapshot->set_primary_trace_clock(perfetto::protos::BUILTIN_CLOCK_MONOTONIC);

    uint64_t firstTimestamp = static_cast<uint64_t>(traceFile.entry(0).elapsed_realtime_nanos());

    auto* clockMonotonic = clockSnapshot->add_clocks();
    clockMonotonic->set_clock_id(3); // MONOTONIC
    clockMonotonic->set_timestamp(firstTimestamp);

    auto* clockRealtime = clockSnapshot->add_clocks();
    clockRealtime->set_clock_id(1); // REALTIME
    // Recover the accurate device recording offset from the file proto header
    uint64_t offset = traceFile.real_to_elapsed_time_offset_nanos();
    if (offset == 0) {
        ALOGW("real_to_elapsed_time_offset_nanos is missing/zero in trace header.");
        offset = static_cast<uint64_t>(systemTime(SYSTEM_TIME_REALTIME) -
                                       systemTime(SYSTEM_TIME_MONOTONIC));
    }
    clockRealtime->set_timestamp(firstTimestamp + offset);

    initialTrace.SerializeToOstream(&outStream);

    // Pass a callback that serializes to outStream
    auto fileCallback = [&](perfetto::protos::LayersSnapshotProto&& snapshot) {
        ALOGD("fileCallback called for snapshot vsync_id=%" PRId64, snapshot.vsync_id());
        perfetto::protos::Trace tempTrace;
        auto* packet = tempTrace.add_packet();
        packet->set_timestamp(static_cast<uint64_t>(snapshot.elapsed_realtime_nanos()));
        packet->set_timestamp_clock_id(3); // MONOTONIC
        packet->set_trusted_packet_sequence_id(1);
        *packet->mutable_surfaceflinger_layers_snapshot() = std::move(snapshot);
        tempTrace.SerializeToOstream(&outStream);
    };

    ALOGD("generateFromFile: traceFile.entry_size()=%d onlyLastEntry=%d", traceFile.entry_size(),
          onlyLastEntry);
    return generateLayersFromTransactionProto(traceFile, traceFlags, fileCallback, onlyLastEntry);
}

} // namespace android
