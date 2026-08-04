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

// #define LOG_NDEBUG 0

#include <Tracing/TransactionProtoParser.h>
#include <android-base/logging.h>
#include <android-base/unique_fd.h>
#include <fcntl.h>
#include <gui/LayerState.h>
#include <log/log.h>
#include <sys/mman.h>
#include <unistd.h>
#include <utils/Timers.h>
#include <zlib.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <fstream>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include "FrontEnd/LayerCreationArgs.h"
#include "FrontEnd/RequestedLayerState.h"
#include "LayerProtoHelper.h"
#include "QueuedTransactionState.h"
#include "Tracing/LayerTracing.h"
#include "cutils/properties.h"

#include <android/tracing/winscope/frameworks_native_winscope.pbzero.h>
#include <frameworks/native/tracing/winscope/layertracegenerator_trace.pb.h>
#include <google/protobuf/io/coded_stream.h>
#include <perfetto/protozero/scattered_heap_buffer.h>
#include <perfetto/trace/clock_snapshot.pbzero.h>
#include <perfetto/trace/trace.pbzero.h>
#include <perfetto/trace/trace_packet.pbzero.h>
#include "LayerTraceGenerator.h"

namespace android {
using namespace ftl::flag_operators;
using namespace perfetto;

namespace {
class ScopedTraceDisabler {
public:
    ScopedTraceDisabler() { TransactionTraceWriter::getInstance().disable(); }
    ~ScopedTraceDisabler() { TransactionTraceWriter::getInstance().enable(); }
};

class MappedFile {
public:
    static std::optional<MappedFile> map(std::string_view pathStr) {
        std::filesystem::path path(pathStr);
        std::error_code ec;

        size_t size = static_cast<size_t>(std::filesystem::file_size(path, ec));
        if (ec) {
            LOG(ERROR) << "Failed to get file size for " << pathStr << ": " << ec.message();
            return std::nullopt;
        }
        if (size == 0) {
            LOG(DEBUG) << "Trace file is empty";
            return std::nullopt;
        }

        base::unique_fd fd(open(path.c_str(), O_RDONLY | O_CLOEXEC));
        if (fd < 0) {
            LOG(ERROR) << "Could not open " << pathStr;
            return std::nullopt;
        }

        void* addr = mmap(nullptr, size, PROT_READ, MAP_PRIVATE, fd.get(), 0 /* offset */);
        if (addr == MAP_FAILED) {
            LOG(ERROR) << "Failed to mmap " << pathStr;
            return std::nullopt;
        }

        return MappedFile(addr, size);
    }

    ~MappedFile() {
        if (mAddr) {
            munmap(mAddr, mSize);
        }
    }

    MappedFile(const MappedFile&) = delete;
    MappedFile& operator=(const MappedFile&) = delete;

    MappedFile(MappedFile&& other) noexcept : mAddr(other.mAddr), mSize(other.mSize) {
        other.mAddr = nullptr;
        other.mSize = 0;
    }

    MappedFile& operator=(MappedFile&& other) noexcept {
        if (this != &other) {
            if (mAddr) {
                munmap(mAddr, mSize);
            }
            mAddr = other.mAddr;
            mSize = other.mSize;
            other.mAddr = nullptr;
            other.mSize = 0;
        }
        return *this;
    }

    const void* data() const { return mAddr; }
    size_t size() const { return mSize; }

private:
    explicit MappedFile(void* addr, size_t size) : mAddr(addr), mSize(size) {}

    void* mAddr = nullptr;
    size_t mSize = 0;
};

// Manually serialize each TracePacket to the output stream.
// In the protobuf binary format, a repeated field (like `repeated TracePacket packet = 1;`)
// is encoded as a sequence of the individual serialized items, each prefixed by a tag and
// a varint representing its length.
void writePacket(std::ostream& outStream, std::string_view packetData) {
    // Field number for 'packet' is 1. Wire type for length-delimited is 2.
    // Tag = (field_number << 3) | wire_type = (1 << 3) | 2
    constexpr uint8_t kTag = (1 << 3) | 2;
    outStream.write(reinterpret_cast<const char*>(&kTag), 1);

    // Encode the size of the payload as a base-128 varint and write it.
    size_t size = packetData.size();
    std::array<uint8_t, 10> varint;
    size_t varintLen = 0;
    while (size >= 0x80) {
        varint[varintLen++] = (size & 0x7f) | 0x80;
        size >>= 7;
    }
    varint[varintLen++] = size & 0x7f;

    outStream.write(reinterpret_cast<const char*>(varint.data()),
                    static_cast<std::streamsize>(varintLen));

    // Write the actual serialized TracePacket payload.
    outStream.write(packetData.data(), static_cast<std::streamsize>(packetData.size()));
}

constexpr size_t kMaxDecompressedSize = 2000 * 1024 * 1024; // 2000 MB

std::expected<std::vector<Bytef>, std::string> decompressZlib(std::span<const Bytef> compressed) {
    if (compressed.empty()) return std::unexpected("compressed data is empty");

    z_stream stream{};
    stream.next_in = const_cast<Bytef*>(compressed.data());
    stream.avail_in = static_cast<uInt>(compressed.size());

    // 32 + MAX_WBITS enables zlib or gzip header detection automatically
    if (inflateInit2(&stream, 32 + MAX_WBITS) != Z_OK) {
        return std::unexpected("inflateInit2 failed");
    }

    std::vector<Bytef> decompressed;
    decompressed.reserve(compressed.size() * 4);

    int status = Z_OK;
    while (status == Z_OK) {
        size_t currentSize = decompressed.size();
        if (currentSize >= kMaxDecompressedSize) {
            status = Z_MEM_ERROR;
            break;
        }

        constexpr size_t kChunkSize = 8192;
        decompressed.resize(currentSize + kChunkSize);
        stream.next_out = decompressed.data() + currentSize;
        stream.avail_out = static_cast<uInt>(kChunkSize);

        status = inflate(&stream, Z_NO_FLUSH);

        size_t bytesWritten = kChunkSize - stream.avail_out;
        decompressed.resize(currentSize + bytesWritten);
    }

    inflateEnd(&stream);

    if (status != Z_STREAM_END) {
        return std::unexpected(std::string("inflate failed with status: ") +
                               std::to_string(status));
    }
    return decompressed;
}

bool parsePerfettoTraceBuffer(std::span<const uint8_t> buffer,
                              com::android::internal::TransactionTraceFile& traceFile,
                              bool isNested = false) {
    android::surfaceflinger::layertracegenerator::Trace perfettoTrace;
    google::protobuf::io::CodedInputStream codedInput(buffer.data(),
                                                      static_cast<int>(buffer.size()));
    codedInput.SetTotalBytesLimit(static_cast<int>(kMaxDecompressedSize));
    if (!perfettoTrace.ParseFromCodedStream(&codedInput)) {
        return false;
    }

    bool parsedAny = false;
    for (auto& packet : *perfettoTrace.mutable_packet()) {
        if (packet.has_clock_snapshot()) {
            uint64_t realtimeTs = 0;
            uint64_t monotonicTs = 0;
            uint64_t boottimeTs = 0;
            for (const auto& clock : packet.clock_snapshot().clocks()) {
                switch (clock.clock_id()) {
                    case 1:
                        realtimeTs = clock.timestamp();
                        break; /* REALTIME */
                    case 3:
                        monotonicTs = clock.timestamp();
                        break; /* MONOTONIC */
                    case 6:
                        boottimeTs = clock.timestamp();
                        break; /* BOOTTIME */
                }
            }
            const uint64_t elapsedTs = boottimeTs ? boottimeTs : monotonicTs;
            if (elapsedTs > 0 && realtimeTs > elapsedTs) {
                traceFile.set_real_to_elapsed_time_offset_nanos(realtimeTs - elapsedTs);
            }
        }

        if (packet.has_surfaceflinger_transactions()) {
            auto entry = std::move(*packet.mutable_surfaceflinger_transactions());
            if (entry.elapsed_realtime_nanos() == 0 && packet.has_timestamp()) {
                entry.set_elapsed_realtime_nanos(static_cast<int64_t>(packet.timestamp()));
            }
            *traceFile.add_entry() = std::move(entry);
            parsedAny = true;
        } else if (!isNested && packet.has_compressed_packets()) {
            const auto& compressedPackets = packet.compressed_packets();
            std::span<const Bytef> compressedData(reinterpret_cast<const Bytef*>(
                                                          compressedPackets.data()),
                                                  compressedPackets.size());
            auto decompressed = decompressZlib(compressedData);
            if (!decompressed.has_value()) {
                ALOGE("Failed to decompress compressed packets: %s", decompressed.error().c_str());
                return false;
            }

            std::span<const uint8_t> decompressedData(reinterpret_cast<const uint8_t*>(
                                                              decompressed->data()),
                                                      decompressed->size());
            if (parsePerfettoTraceBuffer(decompressedData, traceFile, /*isNested=*/true)) {
                parsedAny = true;
            }
        }
    }
    return parsedAny;
}
} // namespace

bool LayerTraceGenerator::generateLayersFromTransactionProto(
        const com::android::internal::TransactionTraceFile& traceFile, std::uint32_t traceFlags,
        std::function<void(com::android::internal::LayersSnapshotProto&&)> callback,
        bool onlyLastEntry) {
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
        com::android::internal::TransactionTraceEntry entry = traceFile.entry(i);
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
                LayerProtoFromSnapshotGenerator(snapshotBuilder, displayInfos, {}, {}, traceFlags)
                        .with(hierarchyBuilder.getHierarchy())
                        .withOffscreenLayers(hierarchyBuilder.getOffscreenHierarchy())
                        .generate();

        auto displayProtos = LayerProtoHelper::writeDisplayInfoToProto(displayInfos);
        if (!onlyLastEntry || (i == traceFile.entry_size() - 1)) {
            com::android::internal::LayersSnapshotProto snapshotProto{};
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
        std::string_view tracePath, com::android::internal::TransactionTraceFile& traceFile) {
    const std::optional<MappedFile> mappedFileOpt = MappedFile::map(tracePath);
    if (!mappedFileOpt) {
        return false;
    }
    const std::string_view fileView(reinterpret_cast<const char*>(mappedFileOpt->data()),
                                    mappedFileOpt->size());

    // Try to parse as legacy TransactionTraceFile
    if (fileView.starts_with("\x09TNXTRACE")) {
        ALOGD("Detected legacy TransactionTraceFile magic number");
        if (traceFile.ParseFromArray(mappedFileOpt->data(),
                                     static_cast<int>(mappedFileOpt->size()))) {
            ALOGD("Parsed as legacy TransactionTraceFile");
            return true;
        }
    }

    // Try to parse as Perfetto trace (uncompressed or compressed packets)
    std::span<const uint8_t> fileSpan(reinterpret_cast<const uint8_t*>(mappedFileOpt->data()),
                                      mappedFileOpt->size());
    if (parsePerfettoTraceBuffer(fileSpan, traceFile)) {
        return true;
    }

    LOG(ERROR) << "Failed to parse " << tracePath << " in any supported format";
    return false;
}

bool LayerTraceGenerator::generateFromFile(std::string_view tracePath, std::uint32_t traceFlags,
                                           bool onlyLastEntry, std::ostream& outStream) {
    com::android::internal::TransactionTraceFile traceFile;
    if (!parseTransactionTraceFromFile(tracePath, traceFile)) {
        return false;
    }

    if (traceFile.entry_size() == 0) {
        ALOGD("Trace file is empty");
        return false;
    }

    uint64_t firstTimestamp = static_cast<uint64_t>(traceFile.entry(0).elapsed_realtime_nanos());
    uint64_t offset = traceFile.real_to_elapsed_time_offset_nanos();
    if (offset == 0) {
        ALOGW("real_to_elapsed_time_offset_nanos is missing/zero in trace header.");
        offset = static_cast<uint64_t>(systemTime(SYSTEM_TIME_REALTIME) -
                                       systemTime(SYSTEM_TIME_MONOTONIC));
    }

    // Manually serialize each TracePacket to the file to avoid memory spikes.
    // Since LayersSnapshotProto can be huge, accumulating thousands of them into a single
    // Trace object before serializing will cause Out-Of-Memory (OOM) crashes.
    // Instead, we stream the packets. In the protobuf binary format, a repeated field
    // (like `repeated TracePacket packet = 1;`) is encoded as a sequence of the individual
    // serialized items, each prefixed by a tag and a varint representing its length.

    {
        protozero::HeapBuffered<protos::pbzero::TracePacket> packetWriter;

        auto* clockSnapshot = packetWriter->set_clock_snapshot();
        clockSnapshot->set_primary_trace_clock(protos::pbzero::BUILTIN_CLOCK_MONOTONIC);

        auto* clock1 = clockSnapshot->add_clocks();
        clock1->set_clock_id(3); // MONOTONIC
        clock1->set_timestamp(firstTimestamp);

        auto* clock2 = clockSnapshot->add_clocks();
        clock2->set_clock_id(1); // REALTIME
        clock2->set_timestamp(firstTimestamp + offset);

        writePacket(outStream, packetWriter.SerializeAsString());
    }

    // Pass a callback that serializes to outStream
    auto fileCallback = [&outStream](com::android::internal::LayersSnapshotProto&& snapshot) {
        protozero::HeapBuffered<protos::pbzero::TracePacket> packetWriter;
        packetWriter->set_timestamp(static_cast<uint64_t>(snapshot.elapsed_realtime_nanos()));
        packetWriter->set_timestamp_clock_id(protos::pbzero::BUILTIN_CLOCK_MONOTONIC);
        packetWriter->set_trusted_packet_sequence_id(1);

        std::string snapshotBytes;
        snapshot.SerializeToString(&snapshotBytes);
        packetWriter
                ->AppendBytes(com::android::internal::pbzero::FrameworksNativeWinscopeTracePacket::
                                      kSurfaceflingerLayersSnapshotFieldNumber,
                              reinterpret_cast<const uint8_t*>(snapshotBytes.data()),
                              snapshotBytes.size());

        writePacket(outStream, packetWriter.SerializeAsString());
    };

    ALOGD("generateFromFile: traceFile.entry_size()=%d onlyLastEntry=%d", traceFile.entry_size(),
          onlyLastEntry);
    return generateLayersFromTransactionProto(traceFile, traceFlags, fileCallback, onlyLastEntry);
}

} // namespace android
