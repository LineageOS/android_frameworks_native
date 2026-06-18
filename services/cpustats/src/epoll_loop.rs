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

//! Epoll loop and event processing context for cpustats daemon.

use rustc_hash::FxHashMap;
use std::collections::BinaryHeap;

/// Enum for BPF event types.
#[repr(u32)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum EventType {
    /// Context switch event.
    SchedSwitch = 0,
    /// x86-specific context switch event.
    SchedSwitchX86 = 1,
    /// CPU frequency change event.
    CpuFrequency = 2,
    /// Process free event.
    SchedProcessFree = 3,
    /// Unknown event.
    Unknown = u32::MAX,
}

impl From<u32> for EventType {
    fn from(value: u32) -> Self {
        match value {
            0 => EventType::SchedSwitch,
            1 => EventType::SchedSwitchX86,
            2 => EventType::CpuFrequency,
            3 => EventType::SchedProcessFree,
            _ => EventType::Unknown,
        }
    }
}

/// Represents an event from BPF ringbuffers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BpfEvent {
    /// Event timestamp in nanoseconds.
    pub timestamp_ns: u64,
    /// The CPU the event fired on.
    pub cpu_id: u32,
    /// The event type.
    pub event_type: EventType,
}

impl Ord for BpfEvent {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        other
            .timestamp_ns
            .cmp(&self.timestamp_ns)
            .then_with(|| other.cpu_id.cmp(&self.cpu_id))
            .then_with(|| (other.event_type as u32).cmp(&(self.event_type as u32)))
    }
}

impl PartialOrd for BpfEvent {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Maximum number of UIDs tracked in the shared map at the same time.
pub const MAX_CPUSTATS_UID_CAPACITY: u32 = 2048;
/// Maximum number of Processes tracked in the shared map at the same time.
pub const MAX_CPUSTATS_PROCESS_CAPACITY: u32 = 1024;
/// Maximum number of Threads tracked in the shared map at the same time.
pub const MAX_CPUSTATS_THREAD_CAPACITY: u32 = 1024;

/// Maximum number of CPU clusters supported.
pub const MAX_CLUSTERS: usize = 4;
/// Maximum number of CPU frequencies supported.
pub const MAX_FREQUENCIES: usize = 32;

/// Delta of metrics for a specific UID.
#[expect(dead_code)]
#[derive(Default, Copy, Clone)]
pub struct UidDelta {
    /// CPU mega-cycles used by this UID, binned by cluster.
    pub mega_cycles: [u64; MAX_CLUSTERS],
    /// CPU time in nanoseconds, binned by frequency.
    pub time_ns: [u64; MAX_FREQUENCIES],
}

/// Delta of metrics for a specific task (process or thread).
#[expect(dead_code)]
#[derive(Default, Copy, Clone)]
pub struct TaskDelta {
    /// CPU mega-cycles used by this task, binned by cluster.
    pub mega_cycles: [u64; MAX_CLUSTERS],
}

/// Processes BPF events and manages the chronological synchronization barrier across CPUs.
pub struct EventProcessor {
    /// Priority queue to enforce chronologically ordered event streams.
    #[expect(dead_code)]
    pub min_heap: BinaryHeap<BpfEvent>,
    /// Locally accumulated per-UID CPU usage deltas for current batch of events.
    #[expect(dead_code)]
    pub uid_deltas: FxHashMap<u32, UidDelta>,
    /// Locally accumulated per-process CPU usage deltas for current batch of events.
    #[expect(dead_code)]
    pub process_deltas: FxHashMap<i32, TaskDelta>,
    /// Locally accumulated per-thread CPU usage deltas for current batch of events.
    #[expect(dead_code)]
    pub thread_deltas: FxHashMap<i32, TaskDelta>,
}

impl Default for EventProcessor {
    fn default() -> Self {
        Self::new()
    }
}

impl EventProcessor {
    /// Creates an `EventProcessor` with pre-allocated structures.
    pub fn new() -> Self {
        let mut uid_deltas = FxHashMap::default();
        uid_deltas.reserve(MAX_CPUSTATS_UID_CAPACITY as usize);
        let mut process_deltas = FxHashMap::default();
        process_deltas.reserve(MAX_CPUSTATS_PROCESS_CAPACITY as usize);
        let mut thread_deltas = FxHashMap::default();
        thread_deltas.reserve(MAX_CPUSTATS_THREAD_CAPACITY as usize);

        Self {
            min_heap: BinaryHeap::with_capacity(1024),
            uid_deltas,
            process_deltas,
            thread_deltas,
        }
    }
}
