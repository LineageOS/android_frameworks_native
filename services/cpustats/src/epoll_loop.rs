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

use anyhow::{Context, Result};
use libbpf_rs::{MapCore, MapHandle, RingBufferBuilder};
use nix::sys::epoll::{Epoll, EpollCreateFlags, EpollEvent, EpollFlags, EpollTimeout};
use nix::sys::time::TimeSpec;
use nix::sys::timerfd::{ClockId, Expiration, TimerFd, TimerFlags, TimerSetTimeFlags};
use rustc_hash::FxHashMap;
use std::cell::RefCell;
use std::collections::{BinaryHeap, VecDeque};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::io::BorrowedFd;
use std::rc::Rc;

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

/// Header for all BPF ringbuffer events.
#[repr(C)]
pub struct BpfEventHeader {
    pub event_type: u32,
    pub cpu_id: i32,
    pub timestamp_ns: u64,
}

/// Payload for a CPU context switch event emitted from BPF.
#[repr(C)]
pub struct CpuStatSwitchEvent {
    pub header: BpfEventHeader,
    pub prev_pid: i32,
    pub prev_tgid: i32,
    pub prev_uid: u32,
    pub next_pid: i32,
}

/// Payload for an x86-specific CPU context switch event containing hardware cycle counts.
#[repr(C)]
pub struct CpuStatSwitchEventX86 {
    pub header: BpfEventHeader,
    pub prev_pid: i32,
    pub prev_tgid: i32,
    pub prev_uid: u32,
    pub next_pid: i32,
    pub cycle_count: u64,
}

/// Payload for a CPU frequency change event emitted from BPF.
#[repr(C)]
pub struct CpuStatFreqEvent {
    pub header: BpfEventHeader,
    pub next_frequency: u64,
}

/// Payload for a task free event (process/thread exit) emitted from BPF.
#[repr(C)]
pub struct CpuStatFreeEvent {
    pub header: BpfEventHeader,
    pub pid: i32,
    pub tgid: i32,
    pub uid: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BpfEventPayload {
    SchedSwitch { prev_pid: i32, prev_tgid: i32, prev_uid: u32, next_pid: i32 },
    SchedSwitchX86 { prev_pid: i32, prev_tgid: i32, prev_uid: u32, next_pid: i32, cycle_count: u64 },
    CpuFrequency { next_frequency: u64 },
    SchedProcessFree { pid: i32, tgid: i32, uid: u32 },
    Unknown,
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
    /// The associated event payload.
    pub payload: BpfEventPayload,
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

pub const CHECK_RINGBUF_FAILURES: bool = true;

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
#[derive(Default, Copy, Clone)]
#[cfg_attr(not(test), expect(dead_code))]
pub struct UidDelta {
    /// CPU mega-cycles used by this UID, binned by cluster.
    pub mega_cycles: [u64; MAX_CLUSTERS],
    /// CPU time in nanoseconds, binned by frequency.
    pub time_ns: [u64; MAX_FREQUENCIES],
}

/// Delta of metrics for a specific task (process or thread).
#[derive(Default, Copy, Clone)]
#[cfg_attr(not(test), expect(dead_code))]
pub struct TaskDelta {
    /// CPU mega-cycles used by this task, binned by cluster.
    pub mega_cycles: [u64; MAX_CLUSTERS],
}

/// Processes BPF events and manages the chronological synchronization barrier across CPUs.
pub struct EventProcessor {
    /// Priority queue to enforce chronologically ordered event streams.
    pub min_heap: BinaryHeap<BpfEvent>,
    /// Tracks the highest `timestamp_ns` successfully parsed from each CPU's BPF ring buffer.
    /// Timestamps are monotonically increasing, so the global `min_watermark` can be used as a
    /// synchronization barrier that guarantees that no CPU will emit an event older than that
    /// timestamp across the entire system.
    pub watermarks: Vec<u64>,
    /// A per-CPU backlog queuing BPF payloads that arrive while a CPU is held in a paused state.
    /// Prevents event loss when a CPU hits a synchronization barrier (like task teardown)
    /// but must continue draining its BPF ring buffer to prevent overflow. Buffered events are
    /// replayed sequentially once the barrier resolves from the min_heap.
    pub pending_events: Vec<VecDeque<BpfEvent>>,
    /// A per-CPU boolean mask indicating that immediate event dispatching is suspended.
    /// This triggers explicitly when a state-altering barrier event (e.g., `SchedProcessFree`)
    /// is encountered, forcing all subsequent telemetry on that CPU into `pending_events`
    /// until the barrier is safely resolved in chronological order via the global `min_watermark`.
    pub cpu_paused: Vec<bool>,
    /// Locally accumulated per-UID CPU usage deltas for current batch of events.
    #[cfg_attr(not(test), expect(dead_code))]
    pub uid_deltas: FxHashMap<u32, UidDelta>,
    /// Locally accumulated per-process CPU usage deltas for current batch of events.
    #[cfg_attr(not(test), expect(dead_code))]
    pub process_deltas: FxHashMap<i32, TaskDelta>,
    /// Locally accumulated per-thread CPU usage deltas for current batch of events.
    #[cfg_attr(not(test), expect(dead_code))]
    pub thread_deltas: FxHashMap<i32, TaskDelta>,
}

impl EventProcessor {
    /// Creates an `EventProcessor` with pre-allocated structures.
    pub fn new(num_cpus: usize) -> Self {
        let mut uid_deltas = FxHashMap::default();
        uid_deltas.reserve(MAX_CPUSTATS_UID_CAPACITY as usize);
        let mut process_deltas = FxHashMap::default();
        process_deltas.reserve(MAX_CPUSTATS_PROCESS_CAPACITY as usize);
        let mut thread_deltas = FxHashMap::default();
        thread_deltas.reserve(MAX_CPUSTATS_THREAD_CAPACITY as usize);

        Self {
            min_heap: BinaryHeap::with_capacity(1024),
            watermarks: vec![0u64; num_cpus],
            pending_events: vec![VecDeque::with_capacity(1024); num_cpus],
            cpu_paused: vec![false; num_cpus],
            uid_deltas,
            process_deltas,
            thread_deltas,
        }
    }

    /// Simulates receiving a BPF event, updating the watermark and pushing to the heap.
    ///
    /// Events on the same CPU ringbuf arrive sequentially, so out-of-order processing across CPUs
    /// is safe for cumulative time attribution (e.g., adding CPU 2's time before CPU 1's
    /// time). However, `sched_process_free` introduces cross-CPU dependencies: if a task's exit is
    /// processed before its earlier runtime on another CPU, its metadata is cleaned up prematurely,
    /// leaving nowhere to attribute the delayed runtime. `sched_process_free` events are
    /// synchronized across CPUs via the min_heap to prevent this.
    pub fn simulate_bpf_event(&mut self, event: BpfEvent) -> Option<BpfEvent> {
        let cpu_id = event.cpu_id as usize;

        // Prevent panics maliciously or accidentally induced by corrupted BPF payloads
        if cpu_id >= self.watermarks.len() {
            log::warn!("Dropped event: CPU ID {} out of bounds", cpu_id);
            return None;
        }

        self.watermarks[cpu_id] = self.watermarks[cpu_id].max(event.timestamp_ns);

        if self.cpu_paused[cpu_id] {
            self.pending_events[cpu_id].push_back(event);
            return None;
        }
        if event.event_type == EventType::SchedProcessFree {
            self.cpu_paused[cpu_id] = true;
            self.min_heap.push(event);
            None
        } else {
            Some(event)
        }
    }

    pub fn flush_up_to_min_watermark(&mut self, mut on_event: impl FnMut(BpfEvent)) -> usize {
        let mut flushed_count = 0;
        let min_watermark = *self.watermarks.iter().min().unwrap_or(&0);
        while let Some(ev) = self.min_heap.peek() {
            if ev.timestamp_ns <= min_watermark {
                let ev = self.min_heap.pop().expect("min heap empty");
                let cpu_id = ev.cpu_id as usize;
                if ev.event_type == EventType::SchedProcessFree {
                    on_event(ev);
                    flushed_count += 1;
                    self.cpu_paused[cpu_id] = false;
                    while !self.cpu_paused[cpu_id] {
                        if let Some(pending_ev) = self.pending_events[cpu_id].pop_front() {
                            if let Some(ready_ev) = self.simulate_bpf_event(pending_ev) {
                                on_event(ready_ev);
                                flushed_count += 1;
                            }
                        } else {
                            break;
                        }
                    }
                } else {
                    on_event(ev);
                    flushed_count += 1;
                }
            } else {
                break;
            }
        }
        flushed_count
    }

    pub fn force_timer_flush(&mut self, on_event: impl FnMut(BpfEvent)) -> usize {
        let now_ns = match nix::time::clock_gettime(nix::time::ClockId::CLOCK_MONOTONIC) {
            Ok(ts) => (ts.tv_sec() as u64 * 1_000_000_000) + ts.tv_nsec() as u64,
            Err(e) => {
                log::error!("Failed to get CLOCK_MONOTONIC: {}", e);
                0
            }
        };

        for w in self.watermarks.iter_mut() {
            if *w < now_ns {
                *w = now_ns;
            }
        }
        self.flush_up_to_min_watermark(on_event)
    }

    #[cfg(test)]
    pub fn heap_len(&self) -> usize {
        self.min_heap.len()
    }

    #[cfg(test)]
    pub fn peek_heap(&self) -> Option<&BpfEvent> {
        self.min_heap.peek()
    }
}

pub fn run_epoll_loop(
    handles: Vec<MapHandle>,
    processor: Rc<RefCell<EventProcessor>>,
    failures_map: Option<libbpf_rs::MapHandle>,
) -> Result<()> {
    let param = libc::sched_param { sched_priority: 1 };
    // SAFETY: Calling libc::sched_setscheduler with a valid PID and scheduling parameters.
    let res = unsafe { libc::sched_setscheduler(0, libc::SCHED_FIFO, &param) };
    if res != 0 {
        let e = std::io::Error::last_os_error();
        // Failure to acquire RT priority means the daemon runs as a standard SCHED_OTHER task.
        // Under heavy system load, this risks the daemon being preempted for long periods,
        // causing the BPF ring buffers to overflow and drop events.
        log::warn!("Failed to set SCHED_FIFO priority 1: {}", e);
    }

    let mut builder = RingBufferBuilder::new();
    const BPF_EVENT_HEADER_SIZE: usize = std::mem::size_of::<BpfEventHeader>();

    for handle in &handles {
        let processor_clone = Rc::clone(&processor);
        builder
            .add(handle, move |data: &[u8]| {
                if data.len() >= BPF_EVENT_HEADER_SIZE {
                    // SAFETY: data is large enough, and read_unaligned handles unaligned pointers.
                    let header =
                        unsafe { std::ptr::read_unaligned(data.as_ptr() as *const BpfEventHeader) };
                    let event_type = EventType::from(header.event_type);

                    let payload = match event_type {
                        EventType::SchedSwitch => {
                            if data.len() >= std::mem::size_of::<CpuStatSwitchEvent>() {
                                // SAFETY: data is large enough, and read_unaligned handles unaligned pointers.
                                let ev = unsafe {
                                    std::ptr::read_unaligned(
                                        data.as_ptr() as *const CpuStatSwitchEvent
                                    )
                                };
                                BpfEventPayload::SchedSwitch {
                                    prev_pid: ev.prev_pid,
                                    prev_tgid: ev.prev_tgid,
                                    prev_uid: ev.prev_uid,
                                    next_pid: ev.next_pid,
                                }
                            } else {
                                BpfEventPayload::Unknown
                            }
                        }
                        EventType::SchedSwitchX86 => {
                            if data.len() >= std::mem::size_of::<CpuStatSwitchEventX86>() {
                                // SAFETY: data is large enough, and read_unaligned handles unaligned pointers.
                                let ev = unsafe {
                                    std::ptr::read_unaligned(
                                        data.as_ptr() as *const CpuStatSwitchEventX86
                                    )
                                };
                                BpfEventPayload::SchedSwitchX86 {
                                    prev_pid: ev.prev_pid,
                                    prev_tgid: ev.prev_tgid,
                                    prev_uid: ev.prev_uid,
                                    next_pid: ev.next_pid,
                                    cycle_count: ev.cycle_count,
                                }
                            } else {
                                BpfEventPayload::Unknown
                            }
                        }
                        EventType::CpuFrequency => {
                            if data.len() >= std::mem::size_of::<CpuStatFreqEvent>() {
                                // SAFETY: data is large enough, and read_unaligned handles unaligned pointers.
                                let ev = unsafe {
                                    std::ptr::read_unaligned(
                                        data.as_ptr() as *const CpuStatFreqEvent
                                    )
                                };
                                BpfEventPayload::CpuFrequency { next_frequency: ev.next_frequency }
                            } else {
                                BpfEventPayload::Unknown
                            }
                        }
                        EventType::SchedProcessFree => {
                            if data.len() >= std::mem::size_of::<CpuStatFreeEvent>() {
                                // SAFETY: data is large enough, and read_unaligned handles unaligned pointers.
                                let ev = unsafe {
                                    std::ptr::read_unaligned(
                                        data.as_ptr() as *const CpuStatFreeEvent
                                    )
                                };
                                BpfEventPayload::SchedProcessFree {
                                    pid: ev.pid,
                                    tgid: ev.tgid,
                                    uid: ev.uid,
                                }
                            } else {
                                BpfEventPayload::Unknown
                            }
                        }
                        EventType::Unknown => BpfEventPayload::Unknown,
                    };

                    let mut proc = processor_clone.borrow_mut();
                    if let Some(_immediate_event) = proc.simulate_bpf_event(BpfEvent {
                        timestamp_ns: header.timestamp_ns,
                        cpu_id: header.cpu_id as u32,
                        event_type,
                        payload,
                    }) {
                        // In a future commit, we will accumulate this event immediately.
                    }
                }
                0
            })
            .unwrap();
    }

    let ringbuf = builder.build()?;

    let epoll = Epoll::new(EpollCreateFlags::EPOLL_CLOEXEC)?;

    let timer =
        TimerFd::new(ClockId::CLOCK_MONOTONIC, TimerFlags::TFD_NONBLOCK | TimerFlags::TFD_CLOEXEC)
            .context("Failed to create timer fd")?;

    let interval = TimeSpec::new(0, 50_000_000);
    timer
        .set(Expiration::Interval(interval), TimerSetTimeFlags::empty())
        .context("Failed to set timerfd")?;

    let event = EpollEvent::new(EpollFlags::EPOLLIN, timer.as_fd().as_raw_fd() as u64);
    epoll.add(&timer, event)?;

    let rb_event = EpollEvent::new(EpollFlags::EPOLLIN, ringbuf.epoll_fd() as u64);
    // SAFETY: ringbuf.epoll_fd() returns a valid file descriptor.
    let rb_fd = unsafe { BorrowedFd::borrow_raw(ringbuf.epoll_fd()) };
    epoll.add(rb_fd, rb_event)?;

    const MAX_EPOLL_EVENTS: usize = 2;
    let mut events = [EpollEvent::empty(); MAX_EPOLL_EVENTS];
    let mut last_failures_count: u32 = 0;
    loop {
        let n = match epoll.wait(&mut events, EpollTimeout::NONE) {
            Ok(n) => n,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(e) => return Err(anyhow::anyhow!("epoll_wait failed: {}", e)),
        };

        for i in 0..n {
            let ev = events[i as usize];
            if ev.data() == timer.as_fd().as_raw_fd() as u64 {
                if let Err(e) = timer.wait() {
                    log::error!("Failed to read timerfd: {}", e);
                }
                if let Err(e) = ringbuf.consume() {
                    log::error!("Failed to consume ringbuf on timer: {}", e);
                }

                if CHECK_RINGBUF_FAILURES {
                    if let Some(ref map) = failures_map {
                        let key = 0u32.to_ne_bytes();
                        if let Ok(Some(val_bytes)) = map.lookup(&key, libbpf_rs::MapFlags::ANY) {
                            if val_bytes.len() >= 4 {
                                let current_failures =
                                    u32::from_ne_bytes(val_bytes[0..4].try_into().unwrap());
                                if current_failures > last_failures_count {
                                    log::warn!(
                                        "Ringbuf reserve failures increased to {}",
                                        current_failures
                                    );
                                    last_failures_count = current_failures;
                                }
                            }
                        }
                    }
                }

                // Force idle flush
                let mut proc = processor.borrow_mut();
                let _flushed = proc.force_timer_flush(|_ev| {});
                #[cfg(debuggable_build)]
                if _flushed > 0 {
                    log::info!("Flushed {} events on timer wakeup", _flushed);
                }
            } else if ev.data() == ringbuf.epoll_fd() as u64 {
                ringbuf.consume()?;

                // Process events up to the minimum watermark across all CPUs
                let mut proc = processor.borrow_mut();
                let _flushed = proc.flush_up_to_min_watermark(|_ev| {});
                #[cfg(debuggable_build)]
                if _flushed > 0 {
                    log::info!("Flushed {} events on ringbuf wakeup", _flushed);
                }
            }
        }
    }
}
