// Copyright 2026, The Android Open Source Project
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Telemetry atom creation and logging functions for AisealHostService.

use std::time::Duration;

/// Forwards timing reports to statsd.
pub fn record_aiseal_vm_ready(duration: Duration, success: bool) {
    let duration_millis = duration.as_millis() as i64;

    log::info!("AisealVmReady telemetry: duration_millis={}, success={}", duration_millis, success);

    let uid = binder::ThreadState::get_calling_uid() as i32;
    let aiseal_ready = statslog_aiseal_rust::aiseal_ready::AisealReady {
        uid,
        latency_millis: duration_millis,
        success,
    };

    match aiseal_ready.stats_write() {
        Ok(_) => log::trace!("statslog succeeded for AisealReady"),
        Err(e) => log::warn!("statslog failed with error: {}", e),
    }
}
