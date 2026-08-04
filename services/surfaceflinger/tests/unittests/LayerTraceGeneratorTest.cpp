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

#include <Tracing/LayerTracing.h>
#include <Tracing/tools/LayerTraceGenerator.h>
#include <android-base/file.h>
#include <android/tracing/winscope/frameworks_native_winscope.pbzero.h>
#include <frameworks/native/tracing/winscope/layertracegenerator_trace.pb.h>
#include <frameworks/native/tracing/winscope/surfaceflinger_layers.pb.h>
#include <frameworks/native/tracing/winscope/surfaceflinger_transactions.pb.h>
#include <google/protobuf/io/coded_stream.h>
#include <gtest/gtest.h>
#include <perfetto/protozero/scattered_heap_buffer.h>
#include <perfetto/trace/trace.pbzero.h>
#include <perfetto/trace/trace_packet.pbzero.h>
#include <zlib.h>
#include <fstream>

namespace android {
namespace {

void writeTransactionPacket(perfetto::protos::pbzero::Trace* traceWriter, uint64_t timestamp,
                            const com::android::internal::TransactionTraceEntry& entry) {
    auto* packetWriter = traceWriter->add_packet();
    packetWriter->set_timestamp(timestamp);

    std::string entryBytes;
    entry.SerializeToString(&entryBytes);

    packetWriter->AppendBytes(com::android::internal::pbzero::FrameworksNativeWinscopeTracePacket::
                                      kSurfaceflingerTransactionsFieldNumber,
                              entryBytes.data(), entryBytes.size());
}

void verifyOutputTrace(const std::string& path, uint64_t expectedTs1, uint64_t expectedTs2) {
    std::string fileContent;
    ASSERT_TRUE(android::base::ReadFileToString(path, &fileContent));

    android::surfaceflinger::layertracegenerator::Trace trace;
    google::protobuf::io::CodedInputStream codedInput(reinterpret_cast<const uint8_t*>(
                                                              fileContent.data()),
                                                      static_cast<int>(fileContent.size()));
    codedInput.SetTotalBytesLimit(INT_MAX);
    ASSERT_TRUE(trace.ParseFromCodedStream(&codedInput));

    int packetCount = 0;
    uint64_t timestamp1 = 0;
    uint64_t timestamp2 = 0;
    bool hasClockSnapshot = false;
    bool hasSnapshot1 = false;
    bool hasSnapshot2 = false;

    for (const auto& packet : trace.packet()) {
        packetCount++;
        if (packet.has_clock_snapshot()) {
            hasClockSnapshot = true;
        }
        if (packet.has_surfaceflinger_layers_snapshot()) {
            if (packetCount == 2) {
                hasSnapshot1 = true;
                timestamp1 = packet.timestamp();
            } else if (packetCount == 3) {
                hasSnapshot2 = true;
                timestamp2 = packet.timestamp();
            }
        }
    }
    EXPECT_EQ(packetCount, 3);
    EXPECT_TRUE(hasClockSnapshot);
    EXPECT_TRUE(hasSnapshot1);
    EXPECT_EQ(timestamp1, expectedTs1);
    EXPECT_TRUE(hasSnapshot2);
    EXPECT_EQ(timestamp2, expectedTs2);
}

} // namespace

TEST(LayerTraceGeneratorTest, generateFromPerfettoTrace) {
    TemporaryFile perfettoFile;
    ASSERT_NE(perfettoFile.fd, -1);

    // 1. Create a dummy Perfetto trace manually
    protozero::HeapBuffered<perfetto::protos::pbzero::Trace> traceWriter;

    com::android::internal::TransactionTraceEntry entry1;
    entry1.set_elapsed_realtime_nanos(12345);
    writeTransactionPacket(traceWriter.get(), 12345, entry1);

    com::android::internal::TransactionTraceEntry entry2;
    entry2.set_elapsed_realtime_nanos(67890);
    writeTransactionPacket(traceWriter.get(), 67890, entry2);

    std::ofstream output(perfettoFile.path, std::ios::out | std::ios::binary);
    ASSERT_TRUE(output.is_open());
    std::string traceBytes = traceWriter.SerializeAsString();
    output.write(traceBytes.data(), static_cast<std::streamsize>(traceBytes.size()));
    output.close();

    // 2. Setup output stream for LayerTraceGenerator
    TemporaryFile outputFile;
    ASSERT_TRUE(outputFile.fd != -1);

    std::ofstream outStream(outputFile.path, std::ios::binary | std::ios::out);
    ASSERT_TRUE(outStream.is_open());

    // 3. Call generate
    uint32_t traceFlags = 0;
    bool result = LayerTraceGenerator().generateFromFile(perfettoFile.path, traceFlags,
                                                         /*onlyLastEntry=*/false, outStream);

    // 4. Verify
    EXPECT_TRUE(result);
    outStream.flush();
    outStream.close();

    verifyOutputTrace(outputFile.path, 12345ULL, 67890ULL);
}

TEST(LayerTraceGeneratorTest, generateFromLegacyTrace) {
    TemporaryFile legacyFile;
    ASSERT_NE(legacyFile.fd, -1);

    // 1. Create a dummy legacy trace
    com::android::internal::TransactionTraceFile traceFile;
    traceFile.set_magic_number(
            uint64_t(com::android::internal::TransactionTraceFile_MagicNumber_MAGIC_NUMBER_H)
                    << 32 |
            com::android::internal::TransactionTraceFile_MagicNumber_MAGIC_NUMBER_L);
    auto* entry1 = traceFile.add_entry();
    entry1->set_elapsed_realtime_nanos(54321);

    auto* entry2 = traceFile.add_entry();
    entry2->set_elapsed_realtime_nanos(98765);

    std::fstream output(legacyFile.path, std::ios::out | std::ios::binary);
    ASSERT_TRUE(output.is_open());
    ASSERT_TRUE(traceFile.SerializeToOstream(&output));
    output.close();

    // 2. Setup output stream for LayerTraceGenerator
    TemporaryFile outputFile;
    ASSERT_TRUE(outputFile.fd != -1);

    std::ofstream outStream(outputFile.path, std::ios::binary | std::ios::out);
    ASSERT_TRUE(outStream.is_open());

    // 3. Call generate
    uint32_t traceFlags = 0;
    bool result = LayerTraceGenerator().generateFromFile(legacyFile.path, traceFlags,
                                                         /*onlyLastEntry=*/false, outStream);

    // 4. Verify
    EXPECT_TRUE(result);
    outStream.flush();
    outStream.close();

    verifyOutputTrace(outputFile.path, 54321ULL, 98765ULL);
}

TEST(LayerTraceGeneratorTest, generateFromTransactionTraceRingBuffer_callsCallback) {
    // 1. Create a dummy trace file with two entries
    com::android::internal::TransactionTraceFile traceFile;
    auto* entry1 = traceFile.add_entry();
    entry1->set_elapsed_realtime_nanos(54321);

    auto* entry2 = traceFile.add_entry();
    entry2->set_elapsed_realtime_nanos(98765);

    // 2. Call generateLayersFromTransactionProto directly
    uint32_t traceFlags = 0;
    int callbackCount = 0;
    std::vector<int64_t> timestamps;

    bool result = LayerTraceGenerator().generateLayersFromTransactionProto(
            traceFile, traceFlags,
            [&](com::android::internal::LayersSnapshotProto&& snapshot) {
                callbackCount++;
                timestamps.push_back(snapshot.elapsed_realtime_nanos());
            },
            /*onlyLastEntry=*/false);

    // 3. Verify
    EXPECT_TRUE(result);
    EXPECT_EQ(callbackCount, 2);
    ASSERT_EQ(timestamps.size(), 2u);
    EXPECT_EQ(timestamps[0], 54321);
    EXPECT_EQ(timestamps[1], 98765);
}

TEST(LayerTraceGeneratorTest, parsePerfettoTraceWithMixedPackets) {
    TemporaryFile perfettoFile;
    ASSERT_NE(perfettoFile.fd, -1);

    // 1. Create a dummy Perfetto trace with mixed packets manually
    protozero::HeapBuffered<perfetto::protos::pbzero::Trace> traceWriter;

    // Packet 0: non-transaction packet (trivial timestamp-only packet)
    traceWriter->add_packet()->set_timestamp(11111);

    // Packet 1: transaction packet
    {
        com::android::internal::TransactionTraceEntry entry;
        entry.set_elapsed_realtime_nanos(12345);
        writeTransactionPacket(traceWriter.get(), 12345, entry);
    }

    // Packet 2: non-transaction packet (trivial timestamp-only packet)
    traceWriter->add_packet()->set_timestamp(22222);

    // Packet 3: transaction packet
    {
        com::android::internal::TransactionTraceEntry entry;
        entry.set_elapsed_realtime_nanos(67890);
        writeTransactionPacket(traceWriter.get(), 67890, entry);
    }

    std::ofstream output(perfettoFile.path, std::ios::out | std::ios::binary);
    ASSERT_TRUE(output.is_open());
    std::string traceBytes = traceWriter.SerializeAsString();
    output.write(traceBytes.data(), static_cast<std::streamsize>(traceBytes.size()));
    output.close();

    // 2. Call parseTransactionTraceFromFile directly
    com::android::internal::TransactionTraceFile traceFile;
    bool result = LayerTraceGenerator().parseTransactionTraceFromFile(perfettoFile.path, traceFile);

    // 3. Verify
    EXPECT_TRUE(result);
    EXPECT_EQ(traceFile.entry_size(), 2);
    EXPECT_EQ(traceFile.entry(0).elapsed_realtime_nanos(), 12345);
    EXPECT_EQ(traceFile.entry(1).elapsed_realtime_nanos(), 67890);
}

TEST(LayerTraceGeneratorTest, parsePerfettoTraceWithCompressedPackets) {
    TemporaryFile perfettoFile;
    ASSERT_NE(perfettoFile.fd, -1);

    // 1. Create inner trace with transaction packets
    protozero::HeapBuffered<perfetto::protos::pbzero::Trace> innerTraceWriter;
    {
        com::android::internal::TransactionTraceEntry entry;
        entry.set_elapsed_realtime_nanos(11111);
        writeTransactionPacket(innerTraceWriter.get(), 11111, entry);
    }
    {
        com::android::internal::TransactionTraceEntry entry;
        entry.set_elapsed_realtime_nanos(22222);
        writeTransactionPacket(innerTraceWriter.get(), 22222, entry);
    }

    std::string innerTraceBytes = innerTraceWriter.SerializeAsString();
    uLongf compressedBound = compressBound(innerTraceBytes.size());
    std::string compressedData(compressedBound, '\0');
    ASSERT_EQ(compress(reinterpret_cast<Bytef*>(compressedData.data()), &compressedBound,
                       reinterpret_cast<const Bytef*>(innerTraceBytes.data()),
                       innerTraceBytes.size()),
              Z_OK);
    compressedData.resize(compressedBound);

    // 2. Create outer trace wrapping inner compressed trace packet
    protozero::HeapBuffered<perfetto::protos::pbzero::Trace> outerTraceWriter;
    auto* outerPacket = outerTraceWriter->add_packet();
    constexpr uint32_t kCompressedPacketsFieldNumber = 50;
    outerPacket->AppendBytes(kCompressedPacketsFieldNumber, compressedData.data(),
                             compressedData.size());

    std::ofstream output(perfettoFile.path, std::ios::out | std::ios::binary);
    ASSERT_TRUE(output.is_open());
    std::string traceBytes = outerTraceWriter.SerializeAsString();
    output.write(traceBytes.data(), static_cast<std::streamsize>(traceBytes.size()));
    output.close();

    // 3. Call parseTransactionTraceFromFile
    com::android::internal::TransactionTraceFile traceFile;
    bool result = LayerTraceGenerator().parseTransactionTraceFromFile(perfettoFile.path, traceFile);

    // 4. Verify
    EXPECT_TRUE(result);
    EXPECT_EQ(traceFile.entry_size(), 2);
    EXPECT_EQ(traceFile.entry(0).elapsed_realtime_nanos(), 11111);
    EXPECT_EQ(traceFile.entry(1).elapsed_realtime_nanos(), 22222);
}

TEST(LayerTraceGeneratorTest, parseNonExistentFile_returnsFalse) {
    com::android::internal::TransactionTraceFile traceFile;
    bool result = LayerTraceGenerator().parseTransactionTraceFromFile("/path/to/non_existent/file",
                                                                      traceFile);
    EXPECT_FALSE(result);
}

TEST(LayerTraceGeneratorTest, parseEmptyFile_returnsFalse) {
    TemporaryFile emptyFile;
    ASSERT_NE(emptyFile.fd, -1);
    close(emptyFile.fd);
    emptyFile.fd = -1;

    std::ofstream out(emptyFile.path);
    out.close();

    com::android::internal::TransactionTraceFile traceFile;
    bool result = LayerTraceGenerator().parseTransactionTraceFromFile(emptyFile.path, traceFile);
    EXPECT_FALSE(result);
}

TEST(LayerTraceGeneratorTest, parseVerySmallFile_returnsFalse) {
    TemporaryFile smallFile;
    ASSERT_NE(smallFile.fd, -1);

    std::fstream output(smallFile.path, std::ios::out | std::ios::binary);
    ASSERT_TRUE(output.is_open());
    output.write("ABCD", 4);
    output.close();

    com::android::internal::TransactionTraceFile traceFile;
    bool result = LayerTraceGenerator().parseTransactionTraceFromFile(smallFile.path, traceFile);
    EXPECT_FALSE(result);
}

} // namespace android
