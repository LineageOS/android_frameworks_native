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

//! Module for managing VM memory donation and relinquishment.

use binder::ParcelFileDescriptor;
use std::collections::HashMap;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::Mutex;
use vmclient::VmInstance;

/// Trait for dma-buf wrapper.
#[cfg_attr(test, mockall::automock)]
pub trait DmaBufDescriptor {
    /// Checks if the descriptor is a dma-buf.
    fn is_dma_buf(&self) -> binder::Result<bool>;

    /// Clones the descriptor into a `File`.
    fn try_clone_to_file(&self) -> binder::Result<File>;
}

// From linux/dma-buf.h
const DMA_BUF_BASE: u8 = b'b';
const DMA_BUF_IOCTL_SYNC: u8 = 0;
#[repr(C)]
struct dma_buf_sync {
    flags: u64,
}
nix::ioctl_write_ptr!(dma_buf_ioctl_sync, DMA_BUF_BASE, DMA_BUF_IOCTL_SYNC, dma_buf_sync);

/// Real implementation of `DmaBufDescriptor` wrapping a `ParcelFileDescriptor`.
pub struct RealDmaBufDescriptor<'a>(pub &'a ParcelFileDescriptor);

impl DmaBufDescriptor for RealDmaBufDescriptor<'_> {
    fn is_dma_buf(&self) -> binder::Result<bool> {
        // The ioctl() will get ENOTTY when the specified request does not apply to the kind of
        // object that the file descriptor references.
        // Otherwise, an invalid flag will cause it to return EINVAL.
        let sync = dma_buf_sync { flags: 0xffff_ffff };
        // SAFETY: `sync` is locally initialized ensuring it is valid during the call,
        // `self.0` is a ParcelFileDescriptor that contains an OwnedFd, which guarantees the file
        // descriptor remains valid and open during the call.
        match unsafe { dma_buf_ioctl_sync(self.0.as_raw_fd(), &sync) } {
            Err(nix::errno::Errno::ENOTTY) => Ok(false),
            Err(nix::errno::Errno::EINVAL) => Ok(true),
            other => Err(binder::Status::new_exception_str(
                binder::ExceptionCode::ILLEGAL_ARGUMENT,
                Some(&format!("Unexpected dma-buf check result: {:?}", other)),
            )),
        }
    }

    fn try_clone_to_file(&self) -> binder::Result<File> {
        self.0.as_ref().try_clone().map(File::from).map_err(|e| {
            binder::Status::new_exception_str(
                binder::ExceptionCode::ILLEGAL_ARGUMENT,
                Some(&format!("Failed to clone file descriptor: {e}")),
            )
        })
    }
}

/// Trait abstracting VM memory operations for mocking.
#[cfg_attr(test, mockall::automock)]
pub trait VmMemory: Send + Sync {
    /// Checks if memory donation is supported by the VM.
    fn check_memory_donation_supported(&self) -> binder::Result<()>;

    /// Adds memory mapping to the VM.
    fn add_memory_mapping(
        &self,
        file: File,
        range_start: u64,
        range_end: u64,
        offset: u64,
        cache_coherent: bool,
    ) -> binder::Result<i32>;

    /// Removes memory mapping from the VM.
    fn remove_memory_mapping(&self, token: i32) -> binder::Result<()>;
}

impl VmMemory for VmInstance {
    fn check_memory_donation_supported(&self) -> binder::Result<()> {
        if !hypervisor_props::is_dynamic_zero_copy_memshare_supported().unwrap_or(false) {
            Err(binder::Status::new_exception_str(
                binder::ExceptionCode::UNSUPPORTED_OPERATION,
                Some("hypervisor doesn't support memory donation to the protected VM"),
            ))
        } else {
            Ok(())
        }
    }

    fn add_memory_mapping(
        &self,
        file: File,
        range_start: u64,
        range_end: u64,
        offset: u64,
        cache_coherent: bool,
    ) -> binder::Result<i32> {
        self.add_memory_mapping(file, range_start, range_end, offset, cache_coherent)
    }

    fn remove_memory_mapping(&self, token: i32) -> binder::Result<()> {
        self.remove_memory_mapping(token)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TokenState {
    Donating,
    Active(i32),
    Relinquishing(i32),
}

struct DonationRollbackGuard<'a> {
    manager: &'a MemoryManager,
    key: &'a str,
    active: bool,
}

impl<'a> DonationRollbackGuard<'a> {
    fn new(manager: &'a MemoryManager, key: &'a str) -> Self {
        Self { manager, key, active: true }
    }

    fn disable(mut self) {
        self.active = false;
    }
}

impl<'a> Drop for DonationRollbackGuard<'a> {
    fn drop(&mut self) {
        if self.active {
            let mut mappings_guard = self.manager.mappings.lock().unwrap();
            mappings_guard.remove(self.key);
        }
    }
}

/// Manages memory donation and relinquishment for a VM.
pub struct MemoryManager {
    vm_memory: Arc<dyn VmMemory>,
    next_gpa: Mutex<u64>,
    mappings: Mutex<HashMap<String, TokenState>>,
}

impl MemoryManager {
    /// Creates a new `MemoryManager`.
    pub fn new(vm_memory: Arc<dyn VmMemory>, memory_mib: i32) -> Self {
        // TODO: parse DTB to get memory region for donation
        let ram_base: u64 = 0x8000_0000;
        let ram_size: u64 = memory_mib as u64 * 1024 * 1024;
        let gap: u64 = 128 * 1024 * 1024;
        let donation_start_gpa = ram_base + ram_size + gap;

        Self {
            vm_memory,
            next_gpa: Mutex::new(donation_start_gpa),
            mappings: Mutex::new(HashMap::new()),
        }
    }

    /// Donates memory backed by the `DmaBufDescriptor` to the VM with a client key.
    pub fn donate_memory_buffer(
        &self,
        key: &str,
        buffer: &dyn DmaBufDescriptor,
    ) -> binder::Result<()> {
        self.vm_memory.check_memory_donation_supported()?;

        // Reserve the key to prevent donation with the same key
        {
            let mut mappings_guard = self.mappings.lock().unwrap();
            if mappings_guard.contains_key(key) {
                return Err(binder::Status::new_exception_str(
                    binder::ExceptionCode::ILLEGAL_ARGUMENT,
                    Some("Memory buffer key is already in use"),
                ));
            }
            mappings_guard.insert(key.to_string(), TokenState::Donating);
        }

        // Guard for rolling back donation. If error occurs during donation, the guard will be
        // dropped before `disable` is called and the key will be removed from the mappings.
        let rollback_guard = DonationRollbackGuard::new(self, key);

        if !buffer.is_dma_buf()? {
            return Err(binder::Status::new_exception_str(
                binder::ExceptionCode::ILLEGAL_ARGUMENT,
                Some("File descriptor is not a dma-buf"),
            ));
        }

        let file = buffer.try_clone_to_file()?;
        let metadata = file.metadata().map_err(|e| {
            binder::Status::new_exception_str(
                binder::ExceptionCode::ILLEGAL_ARGUMENT,
                Some(&format!("Failed to get dma-buf metadata: {e}")),
            )
        })?;
        let size = metadata.len();

        let mut next_gpa_guard = self.next_gpa.lock().unwrap();
        let range_start = *next_gpa_guard;
        let alignment = 64 * 1024;
        let range_start = range_start.checked_add(alignment - 1).ok_or_else(|| {
            binder::Status::new_exception_str(
                binder::ExceptionCode::ILLEGAL_STATE,
                Some("GPA range calculation overflowed"),
            )
        })? & !(alignment - 1);
        let range_end = range_start.checked_add(size).ok_or_else(|| {
            binder::Status::new_exception_str(
                binder::ExceptionCode::ILLEGAL_STATE,
                Some("GPA range calculation overflowed"),
            )
        })?;
        *next_gpa_guard = range_end;
        drop(next_gpa_guard);

        let cache_coherent = true;
        let offset = 0;
        let memory_id = self.vm_memory.add_memory_mapping(
            file,
            range_start,
            range_end,
            offset,
            cache_coherent,
        )?;

        // TODO: notify the microdroid manager about the new memory mapping

        // Commit the key to the token mappings
        {
            let mut mappings_guard = self.mappings.lock().unwrap();
            mappings_guard.insert(key.to_string(), TokenState::Active(memory_id));
        }
        rollback_guard.disable();
        log::info!("Donated memory: key={}, memory_id={}", key, memory_id);

        Ok(())
    }

    /// Relinquishes previously donated memory buffer by key.
    pub fn relinquish_memory_buffer(&self, key: &str) -> binder::Result<()> {
        self.vm_memory.check_memory_donation_supported()?;
        // TODO: ask the microdroid manager to relinquish memory before removing the mapping
        let memory_id = {
            let mut mappings_guard = self.mappings.lock().unwrap();
            let state = mappings_guard.get_mut(key).ok_or_else(|| {
                binder::Status::new_exception_str(
                    binder::ExceptionCode::ILLEGAL_ARGUMENT,
                    Some("Invalid key"),
                )
            })?;
            match state {
                TokenState::Donating => {
                    return Err(binder::Status::new_exception_str(
                        binder::ExceptionCode::ILLEGAL_STATE,
                        Some("Donation in progress"),
                    ));
                }
                TokenState::Relinquishing(_) => {
                    return Err(binder::Status::new_exception_str(
                        binder::ExceptionCode::ILLEGAL_STATE,
                        Some("Relinquish in progress"),
                    ));
                }
                TokenState::Active(id_ref) => {
                    let id = *id_ref;
                    *state = TokenState::Relinquishing(id);
                    id
                }
            }
        };
        log::info!("Relinquishing memory: key={}, memory_id={}", key, memory_id);

        match self.vm_memory.remove_memory_mapping(memory_id) {
            Ok(()) => {
                let mut mappings_guard = self.mappings.lock().unwrap();
                mappings_guard.remove(key);
                Ok(())
            }
            Err(e) => {
                let mut mappings_guard = self.mappings.lock().unwrap();
                if let Some(state) = mappings_guard.get_mut(key) {
                    if let TokenState::Relinquishing(_) = state {
                        *state = TokenState::Active(memory_id);
                    }
                }
                Err(e)
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn insert_mapping_for_test(&self, key: &str, mapping_id: i32) {
        self.mappings.lock().unwrap().insert(key.to_string(), TokenState::Active(mapping_id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_file(size: usize) -> File {
        let path = std::env::temp_dir().join(format!("aiseal_test_{}", rand::random::<u64>()));
        let file = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .expect("Failed to create test file");
        let _ = std::fs::remove_file(&path);
        file.set_len(size as u64).expect("Failed to set_len");
        file
    }

    fn create_mock_buffer(size: usize) -> MockDmaBufDescriptor {
        let mut mock_buffer = MockDmaBufDescriptor::new();
        mock_buffer.expect_is_dma_buf().returning(|| Ok(true));
        mock_buffer.expect_try_clone_to_file().returning(move || Ok(create_test_file(size)));
        mock_buffer
    }

    fn create_mock_vm() -> MockVmMemory {
        let mut mock_vm = MockVmMemory::new();
        mock_vm.expect_check_memory_donation_supported().returning(|| Ok(()));
        mock_vm
    }

    #[test]
    fn test_donate_memory_success() {
        let mut mock_vm = create_mock_vm();
        let expected_mapping_id = 42;
        mock_vm
            .expect_add_memory_mapping()
            .withf(|_file, range_start, range_end, offset, cache_coherent| {
                *range_start == 0x8800_0000
                    && *range_end == 0x8800_0400 // 1024 bytes
                    && *offset == 0
                    && *cache_coherent
            })
            .times(1)
            .returning(move |_, _, _, _, _| Ok(expected_mapping_id));

        let manager = MemoryManager::new(Arc::new(mock_vm), 0); // memory_mib = 0
        let mock_buffer = create_mock_buffer(1024);

        let result = manager.donate_memory_buffer("key1", &mock_buffer);
        assert!(result.is_ok());
    }

    #[test]
    fn test_donate_memory_duplicate_key() {
        let mut mock_vm = create_mock_vm();
        mock_vm.expect_add_memory_mapping().times(1).returning(|_, _, _, _, _| Ok(1));

        let manager = MemoryManager::new(Arc::new(mock_vm), 0);
        let mock_buffer1 = create_mock_buffer(1024);

        assert!(manager.donate_memory_buffer("key1", &mock_buffer1).is_ok());
        let mock_buffer2 = create_mock_buffer(1024);
        let err = manager.donate_memory_buffer("key1", &mock_buffer2).unwrap_err();
        assert_eq!(err.exception_code(), binder::ExceptionCode::ILLEGAL_ARGUMENT);
    }

    #[test]
    fn test_donate_memory_not_dma_buf() {
        let mock_vm = create_mock_vm();
        let manager = MemoryManager::new(Arc::new(mock_vm), 0);
        let mut mock_buffer = MockDmaBufDescriptor::new();
        mock_buffer.expect_is_dma_buf().returning(|| Ok(false));

        let result = manager.donate_memory_buffer("key1", &mock_buffer);
        assert!(result.is_err());
        let status = result.unwrap_err();
        assert_eq!(status.exception_code(), binder::ExceptionCode::ILLEGAL_ARGUMENT);
        assert!(status.get_description().contains("not a dma-buf"));
    }

    #[test]
    fn test_donate_memory_multiple() {
        let mut mock_vm = create_mock_vm();
        mock_vm
            .expect_add_memory_mapping()
            .withf(|_file, range_start, range_end, _, _| {
                *range_start == 0x8800_0000 && *range_end == 0x8800_0400
            })
            .times(1)
            .returning(|_, _, _, _, _| Ok(1));

        mock_vm
            .expect_add_memory_mapping()
            .withf(|_file, range_start, range_end, _, _| {
                *range_start == 0x8801_0000 && *range_end == 0x8801_0800
            })
            .times(1)
            .returning(|_, _, _, _, _| Ok(2));

        let manager = MemoryManager::new(Arc::new(mock_vm), 0);

        let mock_buffer1 = create_mock_buffer(1024);
        let mock_buffer2 = create_mock_buffer(2048);

        assert!(manager.donate_memory_buffer("key1", &mock_buffer1).is_ok());
        assert!(manager.donate_memory_buffer("key2", &mock_buffer2).is_ok());
    }

    #[test]
    fn test_donate_memory_failure_propagate() {
        let mut mock_vm = create_mock_vm();
        mock_vm.expect_add_memory_mapping().times(1).returning(|_, _, _, _, _| {
            Err(binder::Status::new_service_specific_error_str(-42, Some("Mapping failed")))
        });

        let manager = MemoryManager::new(Arc::new(mock_vm), 0);
        let mock_buffer = create_mock_buffer(1024);

        let result = manager.donate_memory_buffer("key1", &mock_buffer);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().service_specific_error(), -42);
    }

    #[test]
    fn test_relinquish_memory_success() {
        let mut mock_vm = create_mock_vm();
        mock_vm
            .expect_remove_memory_mapping()
            .with(mockall::predicate::eq(42))
            .times(1)
            .returning(|_| Ok(()));

        let manager = MemoryManager::new(Arc::new(mock_vm), 0);
        let key = "test_key";
        manager.insert_mapping_for_test(key, 42);

        let result = manager.relinquish_memory_buffer(key);
        assert!(result.is_ok());
    }

    #[test]
    fn test_relinquish_memory_invalid_token() {
        let mock_vm = create_mock_vm();
        let manager = MemoryManager::new(Arc::new(mock_vm), 0);
        let result = manager.relinquish_memory_buffer("non_existent_key");
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().exception_code(), binder::ExceptionCode::ILLEGAL_ARGUMENT);
    }

    #[test]
    fn test_relinquish_memory_double_free() {
        let mut mock_vm = create_mock_vm();
        mock_vm
            .expect_remove_memory_mapping()
            .with(mockall::predicate::eq(42))
            .times(1)
            .returning(|_| Ok(()));

        let manager = MemoryManager::new(Arc::new(mock_vm), 0);
        let key = "test_key";
        manager.insert_mapping_for_test(key, 42);

        assert!(manager.relinquish_memory_buffer(key).is_ok());

        let result = manager.relinquish_memory_buffer(key);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().exception_code(), binder::ExceptionCode::ILLEGAL_ARGUMENT);
    }

    #[test]
    fn test_relinquish_memory_failure_rollback() {
        let mut mock_vm = create_mock_vm();
        mock_vm
            .expect_remove_memory_mapping()
            .with(mockall::predicate::eq(42))
            .times(1)
            .returning(|_| Err(binder::Status::new_service_specific_error_str(-5, Some("Failed"))));
        mock_vm
            .expect_remove_memory_mapping()
            .with(mockall::predicate::eq(42))
            .times(1)
            .returning(|_| Ok(()));

        let manager = MemoryManager::new(Arc::new(mock_vm), 0);
        let key = "test_key";
        manager.insert_mapping_for_test(key, 42);

        let result = manager.relinquish_memory_buffer(key);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().service_specific_error(), -5);

        assert!(manager.relinquish_memory_buffer(key).is_ok());
    }

    #[test]
    fn test_donate_memory_failure_rollback_allows_retry() {
        let mut mock_vm = create_mock_vm();
        // First call fails
        mock_vm.expect_add_memory_mapping().times(1).returning(|_, _, _, _, _| {
            Err(binder::Status::new_service_specific_error_str(-42, Some("Hypervisor error")))
        });
        // Second call succeeds
        mock_vm.expect_add_memory_mapping().times(1).returning(|_, _, _, _, _| Ok(100));

        let manager = MemoryManager::new(Arc::new(mock_vm), 0);
        let mock_buffer1 = create_mock_buffer(1024);
        let mock_buffer2 = create_mock_buffer(1024);

        // First attempt fails during VM call
        let result1 = manager.donate_memory_buffer("key1", &mock_buffer1);
        assert!(result1.is_err());

        // Second attempt with same key succeeds because DonationRollbackGuard cleaned up key1
        let result2 = manager.donate_memory_buffer("key1", &mock_buffer2);
        assert!(result2.is_ok());
    }

    #[test]
    fn test_donate_memory_concurrent_same_key_rejected() {
        use std::sync::mpsc;

        let mut mock_vm = create_mock_vm();
        let (tx_enter, rx_enter) = mpsc::channel();
        let (tx_release, rx_release) = mpsc::channel();

        mock_vm.expect_add_memory_mapping().times(1).returning(move |_, _, _, _, _| {
            tx_enter.send(()).unwrap();
            rx_release.recv().unwrap();
            Ok(1)
        });

        let manager = Arc::new(MemoryManager::new(Arc::new(mock_vm), 0));
        let manager_clone = Arc::clone(&manager);

        let handle = std::thread::spawn(move || {
            let mock_buffer = create_mock_buffer(1024);
            manager_clone.donate_memory_buffer("shared_key", &mock_buffer)
        });

        // Wait until Thread 1 has entered add_memory_mapping
        rx_enter.recv().unwrap();

        // Thread 2 tries to donate with the exact same key while Thread 1 is inside VM mapping call
        let mock_buffer2 = create_mock_buffer(1024);
        let err = manager.donate_memory_buffer("shared_key", &mock_buffer2).unwrap_err();
        assert_eq!(err.exception_code(), binder::ExceptionCode::ILLEGAL_ARGUMENT);

        // Unblock Thread 1
        tx_release.send(()).unwrap();

        // Thread 1 completes successfully
        let result1 = handle.join().unwrap();
        assert!(result1.is_ok());
    }
}
