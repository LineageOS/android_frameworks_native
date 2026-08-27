# Copyright (C) 2026 The Android Open Source Project
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import json
import os
import subprocess
import tempfile
import textwrap
import time
from typing import Any, cast


def run_cmd(cmd: str, check: bool = True) -> str:
    res = subprocess.run(cmd, shell=True, text=True, capture_output=True)
    if check and res.returncode != 0:
        raise RuntimeError(
            f"Command failed: {cmd}\nStderr: {res.stderr}\nStdout: {res.stdout}"
        )
    return res.stdout.strip()


def get_trace_processor_path() -> str:
    tp_path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "trace_processor_shell"
    )
    return tp_path if os.path.exists(tp_path) else "trace_processor_shell"


def run_sql_query(trace_path: str, query: str) -> list[dict[str, Any]]:
    tp_bin = get_trace_processor_path()
    cmd = [tp_bin, "query", trace_path, query]
    res = subprocess.run(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"Query failed: {res.stderr}\nStdout: {res.stdout}"
        )

    out = res.stdout
    start = out.find("[")
    end = out.rfind("]") + 1
    if start == -1 or end == 0:
        raise RuntimeError(f"Invalid JSON array output:\n{out}")
    return cast(list[dict[str, Any]], json.loads(out[start:end]))


def setup_tracing_flag() -> tuple[str, bool]:
    run_cmd("adb root")
    run_cmd("adb wait-for-device")

    original_val = run_cmd(
        "adb shell getprop debug.sf.enable_always_on_layer_tracing"
    )
    if original_val.lower() not in ["1", "true"]:
        run_cmd("adb shell setprop debug.sf.enable_always_on_layer_tracing 1")
        run_cmd("adb shell stop")
        run_cmd("adb shell start")
        time.sleep(5.0)
        run_cmd("adb wait-for-device")
        return original_val, True
    return original_val, False


def restore_tracing_flag(original_val: str, modified: bool) -> None:
    if modified:
        val = original_val if original_val else "0"
        run_cmd(
            f"adb shell setprop debug.sf.enable_always_on_layer_tracing {val}"
        )
        run_cmd("adb shell stop")
        run_cmd("adb shell start")


def generate_trace() -> str:
    run_cmd("adb shell rm -f /data/misc/perfetto-traces/trace.perfetto-trace")

    perfetto_config = textwrap.dedent("""\
        buffers {
          size_kb: 128000
          fill_policy: RING_BUFFER
          experimental_mode: TRACE_BUFFER_V2
        }
        data_sources {
          config {
            name: "android.surfaceflinger.layers"
            surfaceflinger_layers_config {
              mode: MODE_PROTOVM
              trace_flags: TRACE_FLAG_INPUT
              trace_flags: TRACE_FLAG_BUFFERS
            }
            protovm_config {
              memory_limit_kb: 4096
            }
          }
        }
    """)

    with tempfile.NamedTemporaryFile(
        mode="w", delete=False, suffix=".conf"
    ) as f:
        f.write(perfetto_config)
        config_host_path = f.name

    run_cmd("adb shell mkdir -p /data/misc/perfetto-configs")
    run_cmd(
        f"adb push {config_host_path} /data/misc/perfetto-configs/trace.conf"
    )
    os.remove(config_host_path)

    run_cmd(
        'adb shell "perfetto --background --txt '
        '-c /data/misc/perfetto-configs/trace.conf '
        '-o /data/misc/perfetto-traces/trace.perfetto-trace"'
    )
    time.sleep(1.0)

    try:
        run_cmd("adb shell /data/local/tmp/surfaceflinger_protovm_workload")
        time.sleep(0.5)
    finally:
        run_cmd("adb shell pkill -INT perfetto")
        time.sleep(2.0)

    with tempfile.NamedTemporaryFile(
        delete=False, suffix=".perfetto-trace"
    ) as f:
        trace_host_path = f.name
    run_cmd(
        f"adb pull /data/misc/perfetto-traces/trace.perfetto-trace "
        f"{trace_host_path}"
    )
    run_cmd(
        "adb shell rm -f /data/misc/perfetto-configs/trace.conf "
        "/data/misc/perfetto-traces/trace.perfetto-trace"
    )
    return trace_host_path


def load_layer_states(trace_path: str) -> dict[str, dict[str, Any]]:
    q_exist = textwrap.dedent("""\
        SELECT json_group_array(json_object(
            'layer_name', layer_name
        )) FROM (
            SELECT DISTINCT layer_name FROM surfaceflinger_layer
            WHERE layer_name GLOB '*Workload_*'
        )
    """)
    exist_rows = run_sql_query(trace_path, q_exist)
    existing_layers = {str(row["layer_name"]) for row in exist_rows}

    required_layers = [
        "Workload_Parent",
        "Workload_Child",
        "Workload_Sibling",
        "Workload_Color",
    ]
    for layer in required_layers:
        if not any(layer in name for name in existing_layers):
            raise AssertionError(
                f"Required layer '{layer}' not found in trace. "
                f"Existing: {existing_layers}"
            )

    q_prop = textwrap.dedent("""\
        SELECT json_group_array(
            json_object(
                'layer_name', l.layer_name,
                'parent', l.parent,
                'layer_id', l.layer_id,
                'z', (
                    SELECT int_value
                    FROM args
                    WHERE arg_set_id = l.arg_set_id AND key = 'z'
                ),
                'pos_x', (
                    SELECT COALESCE(
                        string_value,
                        CAST(int_value AS TEXT),
                        CAST(real_value AS TEXT)
                    )
                    FROM args
                    WHERE arg_set_id = l.arg_set_id
                        AND key = 'position.x'
                ),
                'crop_r', (
                    SELECT int_value
                    FROM args
                    WHERE arg_set_id = l.arg_set_id
                        AND key = 'crop.right'
                ),
                'alpha', (
                    SELECT COALESCE(real_value, int_value)
                    FROM args
                    WHERE arg_set_id = l.arg_set_id
                        AND key = 'color.a'
                ),
                'req_dtdx', (
                    SELECT COALESCE(real_value, int_value)
                    FROM args
                    WHERE arg_set_id = l.arg_set_id
                        AND key = 'requested_transform.dtdx'
                ),
                'flags', (
                    SELECT int_value
                    FROM args
                    WHERE arg_set_id = l.arg_set_id AND key = 'flags'
                ),
                'size_w', (
                    SELECT int_value
                    FROM args
                    WHERE arg_set_id = l.arg_set_id
                        AND key = 'destination_frame.right'
                ),
                'color_r', (
                    SELECT COALESCE(real_value, int_value)
                    FROM args
                    WHERE arg_set_id = l.arg_set_id
                        AND key = 'requested_color.r'
                ),
                'corner_radius', (
                    SELECT COALESCE(real_value, int_value)
                    FROM args
                    WHERE arg_set_id = l.arg_set_id
                        AND key = 'requested_corner_radii.tl'
                ),
                'shadow_radius', (
                    SELECT COALESCE(real_value, int_value)
                    FROM args
                    WHERE arg_set_id = l.arg_set_id
                        AND key = 'shadow_radius'
                )
            )
        )
        FROM surfaceflinger_layers_snapshot snap
        JOIN surfaceflinger_layer l ON l.snapshot_id = snap.id
        WHERE l.layer_name GLOB '*Workload_*'
        ORDER BY snap.ts ASC
    """)
    rows = run_sql_query(trace_path, q_prop)

    layer_snapshots: dict[str, list[dict[str, Any]]] = {
        "parent": [],
        "child": [],
        "sibling": [],
        "color": [],
    }

    for r in rows:
        name = str(r.get("layer_name", ""))
        for key, prefix in [
            ("parent", "Workload_Parent"),
            ("child", "Workload_Child"),
            ("sibling", "Workload_Sibling"),
            ("color", "Workload_Color"),
        ]:
            if prefix in name:
                layer_snapshots[key].append(r)

    latest_states: dict[str, dict[str, Any]] = {}
    for key, history in layer_snapshots.items():
        if not history:
            raise AssertionError(f"No snapshot history for layer '{key}'")
        latest = dict(history[-1])
        int_fields = [
            "layer_id",
            "parent",
            "z",
            "crop_r",
            "flags",
            "size_w",
        ]
        for int_field in int_fields:
            val = latest.get(int_field)
            latest[int_field] = int(val) if val not in (None, "") else 0
        float_fields = [
            "pos_x",
            "alpha",
            "req_dtdx",
            "color_r",
            "corner_radius",
            "shadow_radius",
        ]
        for float_field in float_fields:
            val = latest.get(float_field)
            latest[float_field] = float(val) if val not in (None, "") else 0.0
        latest_states[key] = latest

    return latest_states
