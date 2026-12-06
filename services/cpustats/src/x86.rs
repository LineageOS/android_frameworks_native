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

//! x86 architecture-specific helper functions for perf event initialization.

use crate::topology::CpuInfo;
use anyhow::Result;
use libbpf_rs::MapCore;
use libbpf_rs::libbpf_sys::perf_event_attr;
use std::os::fd::{FromRawFd, OwnedFd};

const PERF_TYPE_HARDWARE: u32 = 0;
const PERF_COUNT_HW_CPU_CYCLES: u32 = 0;
const PERF_EVENT_PID_ANY: i32 = -1;
const PERF_EVENT_GROUP_LEADER: i32 = -1;

/// Sets up x86-specific hardware cycle counters for each CPU and updates
/// the BPF mapping accordingly.
pub fn setup_x86_perf_events(cpus: &[CpuInfo], map: &libbpf_rs::MapHandle) -> Result<Vec<OwnedFd>> {
    let mut fds = Vec::new();
    for cpu in cpus {
        // SAFETY: perf_event_attr is a C struct where an all-zero bit pattern is a valid initialization state.
        let mut attr: perf_event_attr = unsafe { std::mem::zeroed() };
        attr.type_ = PERF_TYPE_HARDWARE;
        attr.size = std::mem::size_of::<perf_event_attr>() as u32;
        attr.config = PERF_COUNT_HW_CPU_CYCLES as u64;

        // Do not count events that occur while the CPU is executing in a hypervisor.
        attr.set_exclude_hv(1);

        // SAFETY: Calling libc::syscall with SYS_perf_event_open and valid arguments.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_perf_event_open,
                &attr as *const _,
                PERF_EVENT_PID_ANY,      // pid
                cpu.id as i32,           // cpu
                PERF_EVENT_GROUP_LEADER, // group_fd
                0,                       // flags
            )
        };

        if fd >= 0 {
            let key = cpu.id as i32;
            let val = fd as i32;
            if let Err(e) =
                map.update(&key.to_ne_bytes(), &val.to_ne_bytes(), libbpf_rs::MapFlags::ANY)
            {
                log::warn!("Failed to update x86 perf map for CPU {}: {}", cpu.id, e);
            }
            // SAFETY: fd is a valid file descriptor returned by perf_event_open.
            fds.push(unsafe { OwnedFd::from_raw_fd(fd as i32) });
        } else {
            // It is safe to ignore this failure. The BPF program will simply read 0
            // for hardware cycles on this CPU if the perf event is not configured.
            log::warn!(
                "Failed to initialize hardware cycle counter for CPU {}. Error: {}",
                cpu.id,
                std::io::Error::last_os_error()
            );
        }
    }
    Ok(fds)
}
