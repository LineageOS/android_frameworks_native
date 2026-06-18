// Copyright (C) 2026 The Android Open Source Project
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! CPU topology discovery and hardware counter initialization helpers.

use anyhow::Result;
use std::fs;
use std::path::Path;

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub use crate::x86::setup_x86_perf_events;

/// Details about a discovered CPU core.
#[expect(dead_code)]
#[derive(Debug, Clone)]
pub struct CpuInfo {
    /// The logical CPU index (e.g. 0, 1, 2...).
    pub id: u32,
    /// The cluster ID of this core (determined by its capacity).
    pub cluster_id: u32,
}

const MAX_CPUSTATS_CPUS: u32 = 16;

/// Dynamically counts the number of CPU cores visible under sysfs.
pub fn get_cpu_count() -> u32 {
    let possible = fs::read_to_string("/sys/devices/system/cpu/possible")
        .or_else(|_| fs::read_to_string("/sys/devices/system/cpu/present"))
        .unwrap_or_else(|_| {
            log::error!(
                "FATAL: Failed to read sysfs CPU topology. Falling back to 0-{}.",
                MAX_CPUSTATS_CPUS - 1
            );
            format!("0-{}", MAX_CPUSTATS_CPUS - 1)
        });

    let mut max_cpu = 0;
    for part in possible.trim().split(',') {
        if let Some((_start, end)) = part.split_once('-') {
            if let Ok(end_val) = end.parse::<u32>() {
                max_cpu = max_cpu.max(end_val);
            }
        } else if let Ok(val) = part.parse::<u32>() {
            max_cpu = max_cpu.max(val);
        }
    }
    let count = max_cpu + 1;
    if count > MAX_CPUSTATS_CPUS {
        log::error!(
            "SEVERE: Discovered CPU count ({}) exceeds MAX_CPUSTATS_CPUS ({}).",
            count,
            MAX_CPUSTATS_CPUS
        );
    }
    count
}

/// Discovers the CPU topology of the device by parsing sysfs capacity nodes.
pub fn parse_topology() -> Result<Vec<CpuInfo>> {
    let mut cpus = Vec::new();
    let cpu_count = get_cpu_count();

    // Fallback if sysfs traversal fails
    let limit = if cpu_count == 0 {
        log::error!("FATAL: CPU count is 0. Falling back to {}.", MAX_CPUSTATS_CPUS);
        MAX_CPUSTATS_CPUS
    } else {
        cpu_count
    };

    let mut capacities = Vec::new();
    for i in 0..limit {
        let capacity_path = format!("/sys/devices/system/cpu/cpu{}/cpu_capacity", i);
        if Path::new(&capacity_path).exists() {
            let capacity_str =
                fs::read_to_string(&capacity_path).unwrap_or_default().trim().to_string();
            let capacity = capacity_str.parse::<u32>().unwrap_or(0);
            capacities.push((i, capacity));
        }
    }

    // Group unique capacities and map them to dense, zero-indexed IDs
    let mut unique_capacities: Vec<u32> = capacities.iter().map(|&(_, c)| c).collect();
    unique_capacities.sort_unstable();
    unique_capacities.dedup();

    for (i, capacity) in capacities {
        let cluster_id = unique_capacities.iter().position(|&c| c == capacity).unwrap_or(0) as u32;
        cpus.push(CpuInfo { id: i, cluster_id });
    }
    Ok(cpus)
}
