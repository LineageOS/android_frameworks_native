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

#[cfg(test)]
mod tests {
    use crate::epoll_loop::{
        BpfEvent, CpuStatSwitchEvent, EventProcessor, EventType, MAX_CLUSTERS,
        MAX_CPUSTATS_PROCESS_CAPACITY, MAX_CPUSTATS_THREAD_CAPACITY, MAX_CPUSTATS_UID_CAPACITY,
        MAX_FREQUENCIES, TaskDelta, UidDelta,
    };
    use std::collections::BinaryHeap;

    /// Asserts that BpfEvent correctly implements Ord/PartialOrd to order events
    /// strictly closest-to-zero (chronological) based on timestamp_ns.
    #[test]
    fn test_min_heap_chronological_ordering() {
        let mut min_heap = BinaryHeap::new();
        min_heap.push(BpfEvent {
            timestamp_ns: 100,
            cpu_id: 0,
            event_type: EventType::SchedSwitch,
            payload: crate::epoll_loop::BpfEventPayload::Unknown,
        });
        min_heap.push(BpfEvent {
            timestamp_ns: 50,
            cpu_id: 1,
            event_type: EventType::SchedSwitch,
            payload: crate::epoll_loop::BpfEventPayload::Unknown,
        });
        min_heap.push(BpfEvent {
            timestamp_ns: 200,
            cpu_id: 2,
            event_type: EventType::SchedSwitch,
            payload: crate::epoll_loop::BpfEventPayload::Unknown,
        });

        let first = min_heap.pop().unwrap();
        assert_eq!(first.timestamp_ns, 50);
        let second = min_heap.pop().unwrap();
        assert_eq!(second.timestamp_ns, 100);
    }

    /// Verifies that the min_heap correctly prioritizes older SchedSwitch events
    /// before subsequent SchedProcessFree barriers when both exist in the queue.
    #[test]
    fn test_rapid_entity_death_edge_case() {
        let mut min_heap = BinaryHeap::new();
        // Sched switch event
        min_heap.push(BpfEvent {
            timestamp_ns: 50,
            cpu_id: 0,
            event_type: EventType::SchedSwitch,
            payload: crate::epoll_loop::BpfEventPayload::Unknown,
        });
        // Sched process free event happens before switch is processed
        min_heap.push(BpfEvent {
            timestamp_ns: 60,
            cpu_id: 0,
            event_type: EventType::SchedProcessFree,
            payload: crate::epoll_loop::BpfEventPayload::Unknown,
        });

        let first = min_heap.pop().unwrap();
        assert_eq!(first.event_type, EventType::SchedSwitch);
        let second = min_heap.pop().unwrap();
        assert_eq!(second.event_type, EventType::SchedProcessFree);
    }

    /// Validates the sysfs topology discovery logic. Asserts that cpustatsd accurately
    /// determines maximum capacities and mathematically packs multi-capacity hardware
    /// clusters into a dense, zero-indexed matrix for the backend array structure.
    #[test]
    fn test_dynamic_allocation_integration() {
        // 1. Verify CPU accounting fallback limits vs sysfs
        let cpu_count = crate::topology::get_cpu_count();
        assert!(cpu_count > 0, "Failed: CPU count must be greater than 0");

        // 2. Validate parsing of dynamic capabilities
        let cpus = crate::topology::parse_topology().expect("Failed to parse sysfs topology");
        assert_eq!(
            cpus.len() as u32,
            cpu_count,
            "Mismatch between active capacities and raw CPU possible list"
        );

        let mut max_cluster_id = 0;
        for cpu in &cpus {
            assert!(cpu.id < cpu_count, "CPU logical ID out of bounds bounds: {}", cpu.id);
            if cpu.cluster_id > max_cluster_id {
                max_cluster_id = cpu.cluster_id;
            }
        }

        // 3. Ensure hardware topologies are squeezed into zero-indexed, dense
        // matrices (crucial for maintaining zero-allocation cache-packing later)
        let expected_clusters: Vec<u32> = (0..=max_cluster_id).collect();
        let mut actual_clusters: Vec<u32> = cpus.iter().map(|c| c.cluster_id).collect();
        actual_clusters.sort_unstable();
        actual_clusters.dedup();

        assert_eq!(
            expected_clusters, actual_clusters,
            "FATAL: Cluster mappings must be zero-indexed and completely dense to prevent array bounds violations"
        );
    }

    // Validates the Rust #[repr(C)] memory layout exactly matches the kernel BTF
    // struct offsets. Prevents architecture-dependent padding or structural
    // definition bugs from corrupting raw BPF byte array reads.
    #[test]
    fn test_abi_memory_layout_validation() {
        let mut data = [0u8; 32];
        // event_type = 0 (SchedSwitch)
        data[0..4].copy_from_slice(&0u32.to_ne_bytes());
        // cpu_id = 2
        data[4..8].copy_from_slice(&2i32.to_ne_bytes());
        // timestamp_ns = 100
        data[8..16].copy_from_slice(&100u64.to_ne_bytes());
        // prev_pid = 10
        data[16..20].copy_from_slice(&10i32.to_ne_bytes());
        // prev_tgid = 10
        data[20..24].copy_from_slice(&10i32.to_ne_bytes());
        // prev_uid = 1000
        data[24..28].copy_from_slice(&1000u32.to_ne_bytes());
        // next_pid = 20
        data[28..32].copy_from_slice(&20i32.to_ne_bytes());

        // SAFETY: The data array has been explicitly sized and populated to represent a valid CpuStatSwitchEvent.
        let ev = unsafe { std::ptr::read_unaligned(data.as_ptr() as *const CpuStatSwitchEvent) };
        assert_eq!(ev.header.event_type, 0);
        assert_eq!(ev.header.cpu_id, 2);
        assert_eq!(ev.header.timestamp_ns, 100);
        assert_eq!(ev.prev_pid, 10);
        assert_eq!(ev.prev_tgid, 10);
        assert_eq!(ev.prev_uid, 1000);
        assert_eq!(ev.next_pid, 20);
    }

    /// Asserts the core barrier synchronization logic. Validates that a CPU is
    /// correctly paused and its subsequent events are buffered in userspace until
    /// all other CPUs advance watermarks past the SchedProcessFree barrier timestamp.
    #[test]
    fn test_chronological_consistency_and_cpu_pausing() {
        let mut processor = EventProcessor::new(2);

        // Inject SchedProcessFree on CPU 0 at T=100
        let ev1 = processor.simulate_bpf_event(BpfEvent {
            timestamp_ns: 100,
            cpu_id: 0,
            event_type: EventType::SchedProcessFree,
            payload: crate::epoll_loop::BpfEventPayload::Unknown,
        });
        assert!(ev1.is_none());
        assert_eq!(processor.heap_len(), 1);

        // Inject SchedSwitch on CPU 0 at T=110 (should be buffered)
        let ev2 = processor.simulate_bpf_event(BpfEvent {
            timestamp_ns: 110,
            cpu_id: 0,
            event_type: EventType::SchedSwitch,
            payload: crate::epoll_loop::BpfEventPayload::Unknown,
        });
        assert!(ev2.is_none());
        assert_eq!(processor.pending_events[0].len(), 1);

        // Inject SchedSwitch on CPU 1 at T=90 (should process immediately)
        let ev3 = processor.simulate_bpf_event(BpfEvent {
            timestamp_ns: 90,
            cpu_id: 1,
            event_type: EventType::SchedSwitch,
            payload: crate::epoll_loop::BpfEventPayload::Unknown,
        });
        assert!(ev3.is_some());

        // Call flush_up_to_min_watermark, T=100 should not pop because CPU 1 watermark is 90
        let mut flushed1 = Vec::new();
        processor.flush_up_to_min_watermark(|ev| flushed1.push(ev));
        assert_eq!(flushed1.len(), 0);

        // Inject SchedSwitch on CPU 1 at T=120
        let ev4 = processor.simulate_bpf_event(BpfEvent {
            timestamp_ns: 120,
            cpu_id: 1,
            event_type: EventType::SchedSwitch,
            payload: crate::epoll_loop::BpfEventPayload::Unknown,
        });
        assert!(ev4.is_some());

        // Call flush_up_to_min_watermark
        let mut flushed2 = Vec::new();
        processor.flush_up_to_min_watermark(|ev| flushed2.push(ev));
        assert_eq!(flushed2.len(), 2);
        assert_eq!(flushed2[0].timestamp_ns, 100);
        assert_eq!(flushed2[0].event_type, EventType::SchedProcessFree);
        assert_eq!(flushed2[1].timestamp_ns, 110);
        assert_eq!(flushed2[1].event_type, EventType::SchedSwitch);
    }

    /// Verifies that artificial time-advancement on an idle CPU correctly unblocks
    /// the min_heap, preventing events on active CPUs from stalling indefinitely.
    #[test]
    fn test_idle_cpu_fast_forwarding() {
        let mut processor = EventProcessor::new(2);

        // Inject SchedProcessFree on CPU 0 at T=100
        processor.simulate_bpf_event(BpfEvent {
            timestamp_ns: 100,
            cpu_id: 0,
            event_type: EventType::SchedProcessFree,
            payload: crate::epoll_loop::BpfEventPayload::Unknown,
        });

        // Do not inject any events on CPU 1 (simulating deep idle)
        let mut flushed1 = Vec::new();
        processor.flush_up_to_min_watermark(|ev| flushed1.push(ev));
        assert_eq!(flushed1.len(), 0);

        // Call force_timer_flush, which uses system clock to advance watermarks
        let mut flushed2 = Vec::new();
        processor.force_timer_flush(|ev| flushed2.push(ev));
        // We can't mock clock_gettime easily in Rust without DI, but we can assert that
        // it advances the watermark to the current time and flushes the event.
        assert_eq!(flushed2.len(), 1);
        assert_eq!(flushed2[0].timestamp_ns, 100);
    }

    /// Ensures that artificially advancing the watermark of an idle CPU during a
    /// timer flush does not corrupt tracking bounds when that CPU subsequently wakes
    /// up and resumes emitting chronological events.
    #[test]
    fn test_idle_cpu_resume_after_timer_flush() {
        let mut processor = EventProcessor::new(2);

        // 1. Inject a barrier event on CPU 0 at T=100
        processor.simulate_bpf_event(BpfEvent {
            timestamp_ns: 100,
            cpu_id: 0,
            event_type: EventType::SchedProcessFree,
            payload: crate::epoll_loop::BpfEventPayload::Unknown,
        });

        // 2. CPU 1 is idle, so nothing flushes yet
        assert_eq!(processor.flush_up_to_min_watermark(|_| {}), 0);

        // 3. Force timer flush (advances watermarks to current system time)
        let mut timer_flushed = Vec::new();
        processor.force_timer_flush(|ev| timer_flushed.push(ev));
        assert_eq!(timer_flushed.len(), 1);
        assert_eq!(timer_flushed[0].timestamp_ns, 100);

        // Get the new advanced watermark basis generated by the timer's CLOCK_MONOTONIC ping
        let advanced_time_ns = processor.watermarks[1];
        assert!(advanced_time_ns >= 100);

        // 4. Resume normal execution: inject new events AFTER the advanced system time
        let t1 = advanced_time_ns + 10;
        let t2 = advanced_time_ns + 20;

        // CPU 1 wakes up and injects a barrier
        processor.simulate_bpf_event(BpfEvent {
            timestamp_ns: t1,
            cpu_id: 1,
            event_type: EventType::SchedProcessFree,
            payload: crate::epoll_loop::BpfEventPayload::Unknown,
        });

        // CPU 0 injects a barrier slightly later
        processor.simulate_bpf_event(BpfEvent {
            timestamp_ns: t2,
            cpu_id: 0,
            event_type: EventType::SchedProcessFree,
            payload: crate::epoll_loop::BpfEventPayload::Unknown,
        });

        let mut next_flushed = Vec::new();
        processor.flush_up_to_min_watermark(|ev| next_flushed.push(ev));

        // The timer flush properly retained the idle CPU's state.
        // We injected t1 on CPU 1 and t2 on CPU 0.
        // The new `min_watermark` is exactly `t1` (the lowest maximum watermark seen).
        // Therefore, ONLY `t1` should be safely flushed out of the heap, leaving `t2` blocked.
        assert_eq!(next_flushed.len(), 1);
        assert_eq!(next_flushed[0].timestamp_ns, t1);

        // Verify t2 is still safely held since CPU 1 hasn't proven it advanced past t2
        assert_eq!(processor.heap_len(), 1);
        assert_eq!(processor.peek_heap().unwrap().timestamp_ns, t2);
    }

    /// Explicitly verifies the pre-allocation limits of the local batching maps.
    /// Asserts that the internal HashMaps have sufficient capacity initialized to
    /// prevent latency-inducing heap allocations on the real-time hot path.
    #[test]
    fn test_delta_accumulator_initialization() {
        let processor = EventProcessor::new(2);

        // Verify the pre-allocated capacities to prevent runtime memory allocations
        // on the real-time hot path.
        assert!(processor.uid_deltas.capacity() >= MAX_CPUSTATS_UID_CAPACITY as usize);
        assert!(processor.process_deltas.capacity() >= MAX_CPUSTATS_PROCESS_CAPACITY as usize);
        assert!(processor.thread_deltas.capacity() >= MAX_CPUSTATS_THREAD_CAPACITY as usize);

        // Verify they start mathematically empty
        assert!(processor.uid_deltas.is_empty());
        assert!(processor.process_deltas.is_empty());
        assert!(processor.thread_deltas.is_empty());

        // Verify default struct padding and zeroing
        let default_uid = UidDelta::default();
        assert_eq!(default_uid.mega_cycles, [0u64; MAX_CLUSTERS]);
        assert_eq!(default_uid.time_ns, [0u64; MAX_FREQUENCIES]);

        let default_task = TaskDelta::default();
        assert_eq!(default_task.mega_cycles, [0u64; MAX_CLUSTERS]);
    }

    /// Ensures flush_up_to_min_watermark strictly halts popping if any single CPU's
    /// watermark sits behind the next available event on the min_heap.
    #[test]
    fn test_watermark_blocking() {
        let mut processor = EventProcessor::new(2);
        processor.simulate_bpf_event(BpfEvent {
            timestamp_ns: 100,
            cpu_id: 0,
            event_type: EventType::SchedProcessFree,
            payload: crate::epoll_loop::BpfEventPayload::Unknown,
        });
        // CPU 1 is at t=0
        let mut flushed = Vec::new();
        processor.flush_up_to_min_watermark(|ev| flushed.push(ev));
        assert_eq!(flushed.len(), 0);
    }

    /// Validates multi-CPU barrier handling. Proves that flush_up_to_min_watermark
    /// safely pops and processes multiple barriers in absolute time order across
    /// disjoint CPUs.
    #[test]
    fn test_chronological_flushing() {
        let mut processor = EventProcessor::new(2);
        processor.simulate_bpf_event(BpfEvent {
            timestamp_ns: 100,
            cpu_id: 0,
            event_type: EventType::SchedProcessFree,
            payload: crate::epoll_loop::BpfEventPayload::Unknown,
        });
        processor.simulate_bpf_event(BpfEvent {
            timestamp_ns: 50,
            cpu_id: 1,
            event_type: EventType::SchedProcessFree,
            payload: crate::epoll_loop::BpfEventPayload::Unknown,
        });
        processor.simulate_bpf_event(BpfEvent {
            timestamp_ns: 150,
            cpu_id: 1,
            event_type: EventType::SchedProcessFree,
            payload: crate::epoll_loop::BpfEventPayload::Unknown,
        });

        let mut flushed = Vec::new();
        processor.flush_up_to_min_watermark(|ev| flushed.push(ev));
        assert_eq!(flushed.len(), 2);
        assert_eq!(flushed[0].timestamp_ns, 50);
        assert_eq!(flushed[1].timestamp_ns, 100);
        assert_eq!(processor.heap_len(), 1);
        assert_eq!(processor.peek_heap().unwrap().timestamp_ns, 150);
    }

    /// Asserts that force_timer_flush correctly proxies the bare system clock to
    /// advance idle CPU watermarks safely past any blocking barriers.
    #[test]
    fn test_timer_flush_idle_cpu_handling() {
        let mut processor = EventProcessor::new(2);
        processor.simulate_bpf_event(BpfEvent {
            timestamp_ns: 100,
            cpu_id: 0,
            event_type: EventType::SchedProcessFree,
            payload: crate::epoll_loop::BpfEventPayload::Unknown,
        });
        // CPU 1 is idle

        let mut flushed = Vec::new();
        processor.force_timer_flush(|ev| flushed.push(ev));
        assert_eq!(flushed.len(), 1);
        assert_eq!(flushed[0].timestamp_ns, 100);

        // CPU 1's watermark should be artificially advanced past the barrier (100)
        assert!(processor.watermarks[1] >= 100);
    }
}
