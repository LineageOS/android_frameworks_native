// Copyright 2025, The Android Open Source Project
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

//! Manages VM storage directory and image files.

use crate::config::AiSealConfig;
use android_system_virtualizationservice::aidl::android::system::virtualizationservice::{
    IVirtualizationService::IVirtualizationService, PartitionType::PartitionType,
};
use anyhow::{Context, Result, anyhow};
use binder::ParcelFileDescriptor;
use log::warn;
use serde::{Deserialize, Serialize};
use std::{fs, path::Path};

const AISEAL_DEVICE_ENCRYPTED_DIR: &str = "/data/system/aiseal";
const AISEAL_INSTANCE_IMAGE_SIZE: i64 = 10 * 1024 * 1024;
const BOOT_HISTORY_FILENAME: &str = "boot_history.json";

fn get_instance_id_path() -> String {
    format!("{AISEAL_DEVICE_ENCRYPTED_DIR}/instance_id")
}

fn get_boot_history_path() -> String {
    format!("{AISEAL_DEVICE_ENCRYPTED_DIR}/{BOOT_HISTORY_FILENAME}")
}

/// Diagnostic history of VM boots.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct BootHistory {
    /// Version of the history format for backward compatibility.
    #[serde(default = "current_version")]
    pub(crate) version: u32,
    /// Number of consecutive boot failures.
    pub(crate) boot_failures: u32,
    /// History of the last few death reasons.
    pub(crate) death_reasons: Vec<String>,
}

fn current_version() -> u32 {
    1
}

impl Default for BootHistory {
    fn default() -> Self {
        Self { version: current_version(), boot_failures: 0, death_reasons: Vec::new() }
    }
}

/// Reads the boot history from disk.
pub(crate) fn read_boot_history() -> Result<BootHistory> {
    let path = get_boot_history_path();
    if !Path::new(&path).exists() {
        return Ok(BootHistory::default());
    }
    let content = fs::read_to_string(&path)
        .with_context(|| format!("Failed to read boot history from {path}"))?;
    match serde_json::from_str::<BootHistory>(&content) {
        Ok(history) if history.version == current_version() => Ok(history),
        Ok(history) => {
            warn!(
                "Boot history version mismatch (found {}, expected {}). Resetting.",
                history.version,
                current_version()
            );
            Ok(BootHistory::default())
        }
        Err(e) => {
            warn!("Failed to parse boot history from {path}: {}. Resetting.", e);
            Ok(BootHistory::default())
        }
    }
}

/// Writes the boot history to disk atomically and durably.
pub(crate) fn write_boot_history(history: &BootHistory) -> Result<()> {
    let path = get_boot_history_path();
    let tmp_path = format!("{path}.tmp");
    let content = serde_json::to_string(history).context("Failed to serialize boot history")?;

    {
        let mut tmp_file = fs::File::create(&tmp_path)
            .with_context(|| format!("Failed to create boot history file at {tmp_path}"))?;
        std::io::Write::write_all(&mut tmp_file, content.as_bytes())
            .with_context(|| format!("Failed to write boot history to {tmp_path}"))?;
        tmp_file.sync_all().with_context(|| format!("Failed to sync {tmp_path}"))?;
    }

    fs::rename(&tmp_path, &path)
        .with_context(|| format!("Failed to rename {tmp_path} to {path}"))?;

    // On some filesystems (like F2FS), a directory sync is needed to ensure the rename is persistent.
    let parent_dir = Path::new(&path)
        .parent()
        .ok_or_else(|| anyhow!("Failed to get parent directory of {path}"))?;
    fs::File::open(parent_dir)
        .and_then(|d| d.sync_all())
        .with_context(|| format!("Failed to sync directory {}", parent_dir.display()))?;

    Ok(())
}

/// Resets the boot history.
pub(crate) fn reset_boot_history() -> Result<()> {
    write_boot_history(&BootHistory::default())
}

fn get_vm_dir() -> String {
    // TODO: generate based on instance ID
    format!("{AISEAL_DEVICE_ENCRYPTED_DIR}/vm")
}

fn get_instance_image_path(vm_dir: &str) -> String {
    format!("{vm_dir}/instance.img")
}

fn get_encrypted_storage_path(vm_dir: &str) -> String {
    format!("{vm_dir}/storage.img")
}

/// Holds information about files required to boot the VM instance.
pub(crate) struct InstanceData {
    /// Unique VM instance ID.
    pub(crate) instance_id: [u8; 64],
    /// Path to the VM directory.
    pub(crate) vm_dir: String,
    /// File descriptor for the instance image.
    pub(crate) instance_image: ParcelFileDescriptor,
    /// File descriptor for the encrypted storage image.
    pub(crate) encrypted_storage: ParcelFileDescriptor,
}

impl InstanceData {
    /// Loads an existing VM instance.
    pub(crate) fn load_existing(
        virt_service: &dyn IVirtualizationService,
        aiseal_config: &AiSealConfig,
    ) -> Result<InstanceData> {
        let instance_id_path = get_instance_id_path();
        let instance_id = load_instance_id(&instance_id_path)
            .with_context(|| format!("Failed to read instance id from {instance_id_path}"))?;

        let vm_dir = get_vm_dir();

        let instance_image_path = get_instance_image_path(&vm_dir);
        let instance_image = load_image(&instance_image_path)
            .with_context(|| format!("Failed to open instance image from {instance_image_path}"))?;

        let encrypted_storage_path = get_encrypted_storage_path(&vm_dir);
        let encrypted_storage = load_image(&encrypted_storage_path).with_context(|| {
            format!("Failed to open encrypted storage from {encrypted_storage_path}")
        })?;

        // Update storage size to the current size from configuration, if needed
        virt_service
            .setEncryptedStorageSize(&encrypted_storage, aiseal_config.encrypted_storage_bytes)?;

        Ok(InstanceData { instance_id, vm_dir, instance_image, encrypted_storage })
    }

    /// Creates a new VM instance.
    pub(crate) fn create(
        virt_service: &dyn IVirtualizationService,
        aiseal_config: &AiSealConfig,
    ) -> Result<InstanceData> {
        let instance_id: [u8; 64] =
            virt_service.allocateInstanceId().context("Failed to allocate instance id")?;
        let instance_id_path = get_instance_id_path();
        write_instance_id(&instance_id, &instance_id_path)
            .with_context(|| format!("Failed to write instance id to {instance_id_path}"))?;

        let vm_dir = get_vm_dir();
        create_vm_dir(&vm_dir)?;

        let instance_image_path = get_instance_image_path(&vm_dir);
        let instance_image = create_image(
            virt_service,
            &instance_image_path,
            AISEAL_INSTANCE_IMAGE_SIZE,
            PartitionType::ANDROID_VM_INSTANCE,
        )
        .with_context(|| format!("Failed to create instance image in {instance_image_path}"))?;

        let encrypted_storage_path = get_encrypted_storage_path(&vm_dir);
        let encrypted_storage = create_image(
            virt_service,
            &encrypted_storage_path,
            aiseal_config.encrypted_storage_bytes,
            PartitionType::ENCRYPTEDSTORE,
        )
        .with_context(|| {
            format!("Failed to create encrypted storage in {encrypted_storage_path}")
        })?;

        Ok(InstanceData { instance_id, vm_dir, instance_image, encrypted_storage })
    }
}

/// Removes all data related to the current VM instance.
pub(crate) fn invalidate_current_vm(
    instance_id: &[u8; 64],
    vm_dir: &str,
    virt_service: &dyn IVirtualizationService,
) -> Result<()> {
    // Reset boot history first to ensure we don't end up in an infinite wipe loop
    if let Err(e) = reset_boot_history() {
        warn!("Failed to reset boot history: {:?}", e);
    }
    // We have to delete instance id file first to make sure it is not reused
    let instance_id_path = get_instance_id_path();
    fs::remove_file(&instance_id_path)
        .with_context(|| format!("Failed to remove instance id file at {instance_id_path}"))?;
    delete_vm(vm_dir, instance_id, virt_service)
}

fn create_vm_dir(vm_dir: &str) -> Result<()> {
    let path = Path::new(vm_dir);
    if !path.exists() {
        fs::create_dir_all(path)?;
    }
    Ok(())
}

fn delete_vm(
    vm_dir: &str,
    instance_id: &[u8; 64],
    virt_service: &dyn IVirtualizationService,
) -> Result<()> {
    // Try to delete instance id from virt service.
    // We still need to delete VM directory even if it fails, so the error is only logged.
    if let Err(e) = virt_service.removeVmInstance(instance_id) {
        warn!("Failed to remove instance id from virtualization service: {:?}", e);
    }

    let path = Path::new(vm_dir);
    if path.exists() {
        fs::remove_dir_all(path)?;
    }
    Ok(())
}

fn load_instance_id(path: &str) -> Result<[u8; 64]> {
    let instance_id = fs::read(path)?;
    instance_id.try_into().map_err(|_| anyhow!("Invalid instance id"))
}

fn write_instance_id(instance_id: &[u8; 64], path: &str) -> Result<()> {
    fs::write(path, instance_id).context("Failed to write instance id")
}

fn load_image(path: &str) -> Result<ParcelFileDescriptor> {
    let image = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .context("Failed to open image file")?;
    let image = ParcelFileDescriptor::new(image);
    Ok(image)
}

fn create_image(
    virt_service: &dyn IVirtualizationService,
    path: &str,
    size: i64,
    partition_type: PartitionType,
) -> Result<ParcelFileDescriptor> {
    let image = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(path)
        .context("Failed to create image file")?;
    let image = ParcelFileDescriptor::new(image);
    virt_service.initializeWritablePartition(&image, size, partition_type)?;
    Ok(image)
}
