/*
 * Copyright 2025 The Android Open Source Project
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

#define LOG_TAG "ProtoLog"

#include "DataSource.h"
#include "Fnv1a64Hasher.h"
#include "ProtoLogConfig.h"
#include "ProtoLogTypes.h"
#include "perfetto/public/protos/trace/trace.pzc.h"
#include "protos/trace/android/protolog.pzc.h"
#include "protos/trace/profiling/profile_common.pzc.h"

#include <config/android/protolog_config.pzc.h>
#include <log/log.h>
#include <perfetto/public/abi/pb_decoder_abi.h>
#include <perfetto/public/data_source.h>
#include <perfetto/public/pb_utils.h>
#include <perfetto/public/producer.h>
#include <perfetto/public/protos/config/data_source_config.pzc.h>
#include <perfetto/public/protos/trace/interned_data/interned_data.pzc.h>
#include <perfetto/public/protos/trace/trace_packet.pzc.h>
#include <string.h>
#include <utils/CallStack.h>
#include <utils/String8.h>

#include <algorithm>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <vector>

#include <mutex>
#include <shared_mutex>
#include <string>
#include <thread>
#include <tuple>
#include <unordered_map>
#include <vector>

namespace android {
namespace protolog {

int g_next_callback_id = 1;
struct StartCallbackInfo {
    int id;
    OnTracingStartCallback cb;
};
struct StopCallbackInfo {
    int id;
    OnTracingStopCallback cb;
};
struct StateChangedCallbackInfo {
    int id;
    OnProtoLogStateChangedCallback cb;
};
std::vector<StartCallbackInfo> g_start_callbacks;
std::vector<StopCallbackInfo> g_stop_callbacks;
std::vector<StateChangedCallbackInfo> g_state_changed_callbacks;
uint64_t g_config_generation{0};
std::mutex g_callback_mutex;
std::vector<datasource::InstanceContext> g_active_instances;

typedef int CallbackHandle;
std::vector<uint8_t> MergeActiveConfigurationsLocked();

CallbackHandle RegisterOnTracingInstanceStartCallback(OnTracingStartCallback cb) {
    std::lock_guard<std::mutex> lock(g_callback_mutex);
    CallbackHandle id = g_next_callback_id++;
    g_start_callbacks.push_back({id, cb});

    // Fire callbacks for already running instances. Held under lock to guarantee
    // we emit the start event before a concurrent Perfetto thread can emit a stop event.
    for (const auto& inst : g_active_instances) {
        cb(inst.ds_name, inst.inst_id, inst.config_bytes.data(), inst.config_bytes.size());
    }

    return id;
}

void UnregisterOnTracingInstanceStartCallback(CallbackHandle handle) {
    std::lock_guard<std::mutex> lock(g_callback_mutex);
    auto& vec = g_start_callbacks;
    std::erase_if(vec, [handle](const auto& info) { return info.id == handle; });
}

CallbackHandle RegisterOnTracingInstanceStopCallback(OnTracingStopCallback cb) {
    std::lock_guard<std::mutex> lock(g_callback_mutex);
    CallbackHandle id = g_next_callback_id++;
    g_stop_callbacks.push_back({id, cb});
    return id;
}

void UnregisterOnTracingInstanceStopCallback(CallbackHandle handle) {
    std::lock_guard<std::mutex> lock(g_callback_mutex);
    auto& vec = g_stop_callbacks;
    std::erase_if(vec, [handle](const auto& info) { return info.id == handle; });
}

CallbackHandle RegisterOnProtoLogStateChangedCallback(OnProtoLogStateChangedCallback cb) {
    CallbackHandle id;
    std::vector<uint8_t> merged_config;
    uint64_t generation;
    {
        std::lock_guard<std::mutex> lock(g_callback_mutex);
        id = g_next_callback_id++;
        g_state_changed_callbacks.push_back({id, cb});
        merged_config = MergeActiveConfigurationsLocked();
        generation = ++g_config_generation;
    }

    // Drop the lock before invoking the callback to prevent JNI deadlocks.
    // Pass the captured generation ID to allow the Java client to discard out-of-order stale
    // configurations that might arise due to race conditions between registration and background
    // lifecycle events.
    cb(merged_config.data(), merged_config.size(), generation);

    return id;
}

void UnregisterOnProtoLogStateChangedCallback(CallbackHandle handle) {
    std::lock_guard<std::mutex> lock(g_callback_mutex);
    auto& vec = g_state_changed_callbacks;
    std::erase_if(vec, [handle](const auto& info) { return info.id == handle; });
}

perfetto_protos_ProtoLogLevel GetProtoLogLevel(ProtoLogLevel level) {
    switch (level) {
        case ProtoLogLevel::UNDEFINED:
            return perfetto_protos_PROTOLOG_LEVEL_UNDEFINED;
        case ProtoLogLevel::VERBOSE:
            return perfetto_protos_PROTOLOG_LEVEL_VERBOSE;
        case ProtoLogLevel::DEBUG:
            return perfetto_protos_PROTOLOG_LEVEL_DEBUG;
        case ProtoLogLevel::INFO:
            return perfetto_protos_PROTOLOG_LEVEL_INFO;
        case ProtoLogLevel::WARN:
            return perfetto_protos_PROTOLOG_LEVEL_WARN;
        case ProtoLogLevel::ERROR:
            return perfetto_protos_PROTOLOG_LEVEL_ERROR;
        case ProtoLogLevel::WTF:
            return perfetto_protos_PROTOLOG_LEVEL_WTF;
        default:
            return perfetto_protos_PROTOLOG_LEVEL_UNDEFINED;
    }
}

std::vector<uint8_t> MergeActiveConfigurationsLocked() {
    struct PerfettoPbMsgWriter writer;
    struct PerfettoHeapBuffer* hb = PerfettoHeapBufferCreate(&writer.writer);

    struct perfetto_protos_DataSourceConfig ds_cfg;
    PerfettoPbMsgInit(&ds_cfg.msg, &writer);

    struct perfetto_protos_ProtoLogConfig pl_cfg;
    perfetto_protos_DataSourceConfig_begin_protolog_config(&ds_cfg, &pl_cfg);

    TracingMode merged_mode = TracingMode::DEFAULT;
    ProtoLogLevel merged_default_level =
            (ProtoLogLevel)(static_cast<uint32_t>(ProtoLogLevel::WTF) + 1);
    std::unordered_map<std::string, ProtoLogGroupConfig> merged_groups;

    for (const auto& inst : g_active_instances) {
        if (inst.config) {
            if (inst.config->tracing_mode == TracingMode::ENABLE_ALL) {
                merged_mode = TracingMode::ENABLE_ALL;
            }
            if (inst.config->default_log_from_level < merged_default_level) {
                merged_default_level = inst.config->default_log_from_level;
            }
            for (const auto& [group_name, group_cfg] : inst.config->group_configs) {
                auto& merged_grp = merged_groups[group_name];
                if (group_cfg.log_from < merged_grp.log_from) {
                    merged_grp.log_from = group_cfg.log_from;
                }
                if (group_cfg.collect_stacktrace) {
                    merged_grp.collect_stacktrace = true;
                }
            }
        }
    }

    perfetto_protos_ProtoLogConfig_set_tracing_mode(
            &pl_cfg, static_cast<perfetto_protos_ProtoLogConfig_TracingMode>(merged_mode));
    if (merged_default_level <= ProtoLogLevel::WTF) {
        perfetto_protos_ProtoLogConfig_set_default_log_from_level(&pl_cfg,
                                                                  GetProtoLogLevel(
                                                                          merged_default_level));
    }

    for (const auto& [group_name, group_cfg] : merged_groups) {
        struct perfetto_protos_ProtoLogGroup pl_grp;
        perfetto_protos_ProtoLogConfig_begin_group_overrides(&pl_cfg, &pl_grp);
        perfetto_protos_ProtoLogGroup_set_cstr_group_name(&pl_grp, group_name.c_str());
        if (group_cfg.log_from <= ProtoLogLevel::WTF) {
            perfetto_protos_ProtoLogGroup_set_log_from(&pl_grp,
                                                       GetProtoLogLevel(group_cfg.log_from));
        }
        if (group_cfg.collect_stacktrace) {
            perfetto_protos_ProtoLogGroup_set_collect_stacktrace(&pl_grp, true);
        }
        perfetto_protos_ProtoLogConfig_end_group_overrides(&pl_cfg, &pl_grp);
    }

    perfetto_protos_DataSourceConfig_end_protolog_config(&ds_cfg, &pl_cfg);

    size_t cfg_size = PerfettoStreamWriterGetWrittenSize(&writer.writer);
    std::vector<uint8_t> res(cfg_size);
    PerfettoHeapBufferCopyInto(hb, &writer.writer, res.data(), cfg_size);
    PerfettoHeapBufferDestroy(hb, &writer.writer);

    return res;
}

namespace datasource {

struct PerfettoDs gDataSource = PERFETTO_DS_INIT();
struct PerfettoDs gTestDataSource = PERFETTO_DS_INIT();

thread_local bool tl_use_test_datasource = false;

std::once_flag gInitializeFlag;

static void* OnSetupCb(struct PerfettoDsImpl* ds, PerfettoDsInstanceIndex inst_id, void* ds_config,
                       size_t ds_config_size, void* user_arg, struct PerfettoDsOnSetupArgs* args) {
    std::shared_ptr<ProtoLogConfig> instance_config = std::make_shared<ProtoLogConfig>();
    if (!instance_config->parse(ds_config, ds_config_size)) {
        ALOGE("Failed to parse config for instance %u", inst_id);
    }

    InstanceContext* context = new InstanceContext();
    context->inst_id = inst_id;
    context->ds_name = (ds == gTestDataSource.impl) ? std::string(TEST_NAME) : std::string(NAME);
    if (ds_config && ds_config_size > 0) {
        context->config_bytes.assign(static_cast<const uint8_t*>(ds_config),
                                     static_cast<const uint8_t*>(ds_config) + ds_config_size);
    }

    context->config = std::move(instance_config);

    // Copy callbacks to run outside the lock. This avoids calling foreign JNI code
    // while holding a native lock (preventing deadlocks), but means a callback might
    // fire shortly after being unregistered.
    std::vector<StartCallbackInfo> start_callbacks_copy;
    std::vector<StateChangedCallbackInfo> state_change_callbacks_copy;
    std::vector<uint8_t> merged_config;
    uint64_t generation;
    {
        std::lock_guard<std::mutex> lock(g_callback_mutex);
        g_active_instances.push_back(*context);
        start_callbacks_copy = g_start_callbacks;
        merged_config = MergeActiveConfigurationsLocked();
        state_change_callbacks_copy = g_state_changed_callbacks;
        generation = ++g_config_generation;
    }

    for (const auto& info : state_change_callbacks_copy) {
        info.cb(merged_config.data(), merged_config.size(), generation);
    }

    for (const auto& info : start_callbacks_copy) {
        info.cb(context->ds_name, inst_id, ds_config, ds_config_size);
    }

    return context;
}

static void OnDestroyCb(struct PerfettoDsImpl*, void* user_arg, void* instance_state) {
    if (!instance_state) return;
    InstanceContext* context = static_cast<InstanceContext*>(instance_state);
    PerfettoDsInstanceIndex inst_id = context->inst_id;

    // Copy callbacks to run outside the lock. This avoids calling foreign JNI code
    // while holding a native lock (preventing deadlocks), but means a callback might
    // fire shortly after being unregistered.
    std::vector<StopCallbackInfo> stop_callbacks_copy;
    std::vector<StateChangedCallbackInfo> state_change_callbacks_copy;
    std::vector<uint8_t> merged_config;
    uint64_t generation;
    {
        std::lock_guard<std::mutex> lock(g_callback_mutex);
        std::erase_if(g_active_instances,
                      [inst_id](const auto& inst) { return inst.inst_id == inst_id; });
        stop_callbacks_copy = g_stop_callbacks;
        merged_config = MergeActiveConfigurationsLocked();
        state_change_callbacks_copy = g_state_changed_callbacks;
        generation = ++g_config_generation;
    }

    for (const auto& info : stop_callbacks_copy) {
        info.cb(context->ds_name, inst_id, context->config_bytes.data(),
                context->config_bytes.size());
    }

    for (const auto& info : state_change_callbacks_copy) {
        info.cb(merged_config.data(), merged_config.size(), generation);
    }

    delete context;
}

static void* OnCreateTlsCb(struct PerfettoDsImpl* ds_impl, PerfettoDsInstanceIndex inst_id,
                           struct PerfettoDsTracerImpl* tracer, void* user_arg) {
    ProtoLogTlsState* tls_state = new ProtoLogTlsState();

    void* inst_ctx = PerfettoDsImplGetInstanceLocked(ds_impl, inst_id);
    if (inst_ctx) {
        InstanceContext* context = static_cast<InstanceContext*>(inst_ctx);
        tls_state->config = context->config;
        PerfettoDsImplReleaseInstanceLocked(ds_impl, inst_id);
    } else {
        ALOGE("Config not found for instance %u during on_create_tls_cb!", inst_id);
    }

    return tls_state;
}

static void OnDeleteTlsCb(void* ptr) {
    delete static_cast<ProtoLogTlsState*>(ptr);
}

static void* OnCreateIncrCb(struct PerfettoDsImpl*, PerfettoDsInstanceIndex,
                            struct PerfettoDsTracerImpl*, void*) {
    return new IncrementalState();
}

static void OnDeleteIncrCb(void* ptr) {
    delete static_cast<IncrementalState*>(ptr);
}

void InitDataSource(uint32_t backends) {
    ALOGD("Initializing ProtoLog DataSource");

    std::call_once(gInitializeFlag, [backends] {
        struct PerfettoProducerInitArgs args = PERFETTO_PRODUCER_INIT_ARGS_INIT();
        args.backends = backends;
        PerfettoProducerInit(args);

        struct PerfettoDsParams params = PerfettoDsParamsDefault();
        params.user_arg = nullptr;

        params.on_setup_cb = OnSetupCb;
        params.on_destroy_cb = OnDestroyCb;
        params.on_create_tls_cb = OnCreateTlsCb;
        params.on_delete_tls_cb = OnDeleteTlsCb;
        params.on_create_incr_cb = OnCreateIncrCb;
        params.on_delete_incr_cb = OnDeleteIncrCb;

        PerfettoDsRegister(&gDataSource, NAME.cbegin(), params);
        PerfettoDsRegister(&gTestDataSource, TEST_NAME.cbegin(), params);
    });
}

InternResult IncrementalState::internGroup(std::string_view group) {
    Fnv1a64Hasher hasher;
    hasher.Update(group);
    uint64_t hash = hasher.digest();
    auto [id, is_new] = group_intern_table.getOrEmplace(group, hash);
    return {id, is_new};
}

InternResult IncrementalState::internMessage(ProtoLogLevel level, std::string_view group,
                                             std::string_view format) {
    Fnv1a64Hasher hasher;
    hasher.Update(group);
    hasher.Update(format);
    hasher.Update(static_cast<uint64_t>(level));
    uint64_t hash = hasher.digest();

    auto key = std::make_tuple(level, group, format);
    auto [id, is_new] = message_intern_table.getOrEmplace(key, hash);

    return {id, is_new};
}

InternResult IncrementalState::internString(std::string_view str) {
    auto [id, is_new] = string_intern_table.getOrEmplace(str, next_string_id);
    if (is_new) {
        next_string_id++;
    }
    return {id, is_new};
}

InternResult IncrementalState::internStacktrace(std::string_view str) {
    auto [id, is_new] = stacktrace_intern_table.getOrEmplace(str, next_stacktrace_id);
    if (is_new) {
        next_stacktrace_id++;
    }
    return {id, is_new};
}

} // namespace datasource

void SetThreadLocalTestDataSourceActive(bool active) {
    datasource::tl_use_test_datasource = active;
}

} // namespace protolog
} // namespace android
