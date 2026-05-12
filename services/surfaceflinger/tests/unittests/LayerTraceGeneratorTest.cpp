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
#include <gtest/gtest.h>
#include <perfetto/trace/trace.pb.h>
#include <filesystem>
#include <fstream>

namespace android {

TEST(LayerTraceGeneratorTest, generateFromPerfettoTrace) {
    TemporaryFile perfettoFile;
    ASSERT_TRUE(perfettoFile.fd != -1);

    // 1. Create a dummy Perfetto trace
    perfetto::protos::Trace trace;
    auto* packet1 = trace.add_packet();
    auto* transactions1 = packet1->mutable_surfaceflinger_transactions();
    transactions1->set_elapsed_realtime_nanos(12345);

    auto* packet2 = trace.add_packet();
    auto* transactions2 = packet2->mutable_surfaceflinger_transactions();
    transactions2->set_elapsed_realtime_nanos(67890);

    std::fstream output(perfettoFile.path, std::ios::out | std::ios::binary);
    ASSERT_TRUE(output.is_open());
    ASSERT_TRUE(trace.SerializeToOstream(&output));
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

    perfetto::protos::Trace outputTrace;
    std::fstream input(outputFile.path, std::ios::in | std::ios::binary);
    ASSERT_TRUE(input.is_open());
    ASSERT_TRUE(outputTrace.ParseFromIstream(&input));
    EXPECT_EQ(outputTrace.packet_size(), 3);
    EXPECT_TRUE(outputTrace.packet(0).has_clock_snapshot());
    EXPECT_TRUE(outputTrace.packet(1).has_surfaceflinger_layers_snapshot());
    EXPECT_EQ(outputTrace.packet(1).timestamp(), 12345ULL);
    EXPECT_TRUE(outputTrace.packet(2).has_surfaceflinger_layers_snapshot());
    EXPECT_EQ(outputTrace.packet(2).timestamp(), 67890ULL);
}

TEST(LayerTraceGeneratorTest, generateFromLegacyTrace) {
    TemporaryFile legacyFile;
    ASSERT_TRUE(legacyFile.fd != -1);

    // 1. Create a dummy legacy trace
    perfetto::protos::TransactionTraceFile traceFile;
    traceFile.set_magic_number(
            uint64_t(perfetto::protos::TransactionTraceFile_MagicNumber_MAGIC_NUMBER_H) << 32 |
            perfetto::protos::TransactionTraceFile_MagicNumber_MAGIC_NUMBER_L);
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

    perfetto::protos::Trace outputTrace;
    std::fstream input(outputFile.path, std::ios::in | std::ios::binary);
    ASSERT_TRUE(input.is_open());
    ASSERT_TRUE(outputTrace.ParseFromIstream(&input));
    EXPECT_EQ(outputTrace.packet_size(), 3);
    EXPECT_TRUE(outputTrace.packet(0).has_clock_snapshot());
    EXPECT_TRUE(outputTrace.packet(1).has_surfaceflinger_layers_snapshot());
    EXPECT_EQ(outputTrace.packet(1).timestamp(), 54321ULL);
    EXPECT_TRUE(outputTrace.packet(2).has_surfaceflinger_layers_snapshot());
    EXPECT_EQ(outputTrace.packet(2).timestamp(), 98765ULL);
}

TEST(LayerTraceGeneratorTest, generateFromTransactionTraceRingBuffer_callsCallback) {
    // 1. Create a dummy trace file with two entries
    perfetto::protos::TransactionTraceFile traceFile;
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
            [&](perfetto::protos::LayersSnapshotProto&& snapshot) {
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

} // namespace android
