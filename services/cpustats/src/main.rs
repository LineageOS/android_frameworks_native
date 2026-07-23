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

//! cpustats daemon main entry point.

mod epoll_loop;
mod topology;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
mod x86;

#[cfg(test)]
mod cpustatsd_test;

use anyhow::Result;
use libbpf_rs::MapCore;

fn main() -> Result<()> {
    android_logger::init_once(
        android_logger::Config::default()
            .with_tag("cpustatsd")
            .with_max_level(log::LevelFilter::Info),
    );

    if !cpustats_flags::cpu_stats_migration_infra_enabled() {
        log::info!("CPU Stats Migration Infrastructure is disabled. Parking thread indefinitely.");
        std::thread::park();
        return Ok(());
    }

    let cpus = topology::parse_topology()?;
    let num_cpus = topology::get_cpu_count();
    log::info!("Parsed topology: {} active cpus out of {} possible", cpus.len(), num_cpus);
    for cpu in &cpus {
        log::debug!("CPU {} is in cluster {}", cpu.id, cpu.cluster_id);
    }

    let mut rb_handles = Vec::new();
    for i in 0..num_cpus {
        let path = format!("/sys/fs/bpf/cpustats/map_cpustats_cpustats_ringbuf_{}", i);
        match libbpf_rs::MapHandle::from_pinned_path(&path) {
            Ok(handle) => rb_handles.push(handle),
            Err(e) => log::error!("Failed to get ringbuf handle for cpu {}: {}", i, e),
        }
    }

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    // This vector intentionally keeps the perf event file descriptors alive for the
    // lifetime of the daemon so the BPF program can read the hardware cycle counts.
    let _perf_fds = {
        if let Ok(perf_map) = libbpf_rs::MapHandle::from_pinned_path(
            "/sys/fs/bpf/cpustats/map_cpustats_cpustats_x86_perf_map",
        ) {
            topology::setup_x86_perf_events(&cpus, &perf_map)?
        } else {
            Vec::new()
        }
    };

    if let Ok(enabled_map) = libbpf_rs::MapHandle::from_pinned_path(
        "/sys/fs/bpf/cpustats/map_cpustats_cpustats_enabled_map",
    ) {
        const ENABLED_MAP_KEY: u32 = 0;
        const ENABLED_MAP_VAL: i32 = 1;
        let key = ENABLED_MAP_KEY.to_ne_bytes();
        let val = ENABLED_MAP_VAL.to_ne_bytes();
        // Unpause BPF streaming now that the daemon is ready to consume events.
        // This prevents the ring buffers from overflowing during early-init.
        if let Err(e) = enabled_map.update(&key, &val, libbpf_rs::MapFlags::ANY) {
            log::error!("Failed to enable BPF map: {}", e);
        }
    }

    let failures_map = if epoll_loop::CHECK_RINGBUF_FAILURES {
        libbpf_rs::MapHandle::from_pinned_path(
            "/sys/fs/bpf/cpustats/map_cpustats_cpustats_ringbuf_reserve_failures_map",
        )
        .ok()
    } else {
        None
    };

    // The event processor synchronizes cross-CPU events and batch updates.
    let processor = std::rc::Rc::new(std::cell::RefCell::new(epoll_loop::EventProcessor::new(
        num_cpus as usize,
    )));
    epoll_loop::run_epoll_loop(rb_handles, processor, failures_map)?;
    Ok(())
}
