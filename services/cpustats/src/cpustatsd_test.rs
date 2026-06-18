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
    use crate::epoll_loop::{BpfEvent, EventType};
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
        });
        min_heap.push(BpfEvent { timestamp_ns: 50, cpu_id: 1, event_type: EventType::SchedSwitch });
        min_heap.push(BpfEvent {
            timestamp_ns: 200,
            cpu_id: 2,
            event_type: EventType::SchedSwitch,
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
        min_heap.push(BpfEvent { timestamp_ns: 50, cpu_id: 0, event_type: EventType::SchedSwitch });
        // Sched process free event happens before switch is processed
        min_heap.push(BpfEvent {
            timestamp_ns: 60,
            cpu_id: 0,
            event_type: EventType::SchedProcessFree,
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
}
