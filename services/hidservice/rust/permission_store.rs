/*
 * Copyright (C) 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

use android_hardware_hid::aidl::android::hardware::hid::HidDevicePermission::HidDevicePermission;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use xml::reader::{EventReader, XmlEvent as ReadEvent};
use xml::writer::{EventWriter, XmlEvent as WriteEvent};

/// Representation of an in-memory device grant entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantEntry {
    /// The human-readable device name loaded from descriptors.
    pub device_name: String,
    /// True if the permission was granted temporarily for the session ("Allow once").
    pub is_session_only: bool,
}

/// Representation of a persisted device permission entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermissionEntry {
    /// The package name of the client application.
    pub package_name: String,
    /// The unique composite key identifying the HID device.
    pub device_key: String,
    /// The human-readable device name loaded from descriptors.
    pub device_name: String,
}

/// Encapsulated, thread-safe HID device permission cache and persistence store.
#[derive(Clone)]
pub struct PermissionStore {
    // grant_table maps (userId, packageName) -> BTreeMap<deviceKey, GrantEntry>
    grant_table: Arc<Mutex<BTreeMap<(i32, String), BTreeMap<String, GrantEntry>>>>,
    // loaded_users keeps track of users whose permission files have already been loaded from disk.
    loaded_users: Arc<Mutex<BTreeSet<i32>>>,
    // Dedicated lock to serialize disk I/O operations per store
    io_lock: Arc<Mutex<()>>,
    // Optional override path for testing disk I/O
    #[cfg(test)]
    storage_dir: Option<String>,
}

impl Default for PermissionStore {
    fn default() -> Self {
        Self::new()
    }
}

impl PermissionStore {
    /// Returns an empty instance of the PermissionStore.
    pub fn new() -> Self {
        PermissionStore {
            grant_table: Arc::new(Mutex::new(BTreeMap::new())),
            loaded_users: Arc::new(Mutex::new(BTreeSet::new())),
            io_lock: Arc::new(Mutex::new(())),
            #[cfg(test)]
            storage_dir: None,
        }
    }

    /// Creates a new `PermissionStore` instance using a custom storage directory.
    /// Used for testing purposes.
    #[cfg(test)]
    pub fn new_with_storage(dir: String) -> Self {
        PermissionStore {
            grant_table: Arc::new(Mutex::new(BTreeMap::new())),
            loaded_users: Arc::new(Mutex::new(BTreeSet::new())),
            io_lock: Arc::new(Mutex::new(())),
            storage_dir: Some(dir),
        }
    }

    /// Absolute XML permissions storage file path generator per-user.
    fn get_permissions_file_path(&self, user_id: i32) -> String {
        #[cfg(test)]
        if let Some(dir) = &self.storage_dir {
            return format!("{}/{}_hid_permissions.xml", dir, user_id);
        }
        format!("/data/system_ce/{}/hid/hid_permissions.xml", user_id)
    }

    /// Checks if the target packageName and userId has direct permission cache granted for deviceKey.
    ///
    /// Automatically loads the user settings file on-demand if not cached yet.
    pub fn is_permission_granted(
        &self,
        user_id: i32,
        package_name: &str,
        device_key: &str,
    ) -> bool {
        self.ensure_user_permissions_loaded(user_id);
        let key = (user_id, package_name.to_string());
        if let Some(grants) = self.grant_table.lock().unwrap().get(&key) {
            return grants.contains_key(device_key);
        }
        false
    }

    /// Caches a package-isolated permission for a device composite key and human-readable device name,
    /// and immediately triggers atomic XML disk updates for that user.
    pub fn grant_permission(
        &self,
        user_id: i32,
        package_name: &str,
        device_key: &str,
        device_name: &str,
    ) {
        self.ensure_user_permissions_loaded(user_id);
        {
            let mut guard = self.grant_table.lock().unwrap();
            let key = (user_id, package_name.to_string());
            guard.entry(key).or_default().insert(
                device_key.to_string(),
                GrantEntry { device_name: device_name.to_string(), is_session_only: false },
            );
        }
        self.persist_user_permissions_to_disk(user_id);
    }

    /// Caches a temporary, session-only permission for a device composite key without persisting to disk.
    pub fn grant_session_permission(&self, user_id: i32, package_name: &str, device_key: &str) {
        self.ensure_user_permissions_loaded(user_id);
        let mut guard = self.grant_table.lock().unwrap();
        let key = (user_id, package_name.to_string());
        guard.entry(key).or_default().insert(
            device_key.to_string(),
            GrantEntry { device_name: "".to_string(), is_session_only: true },
        );
    }

    /// Revokes a device permission for a given package and userId, and flushes disk changes atomically.
    pub fn revoke_permission(&self, user_id: i32, package_name: &str, device_key: &str) {
        self.ensure_user_permissions_loaded(user_id);
        let key = (user_id, package_name.to_string());
        if let Some(grants) = self.grant_table.lock().unwrap().get_mut(&key) {
            grants.remove(device_key);
        }
        self.persist_user_permissions_to_disk(user_id);
    }

    /// Revokes a temporary, session-only permission for a device composite key.
    pub fn revoke_session_permission(&self, user_id: i32, package_name: &str, device_key: &str) {
        self.ensure_user_permissions_loaded(user_id);
        let key = (user_id, package_name.to_string());
        if let Some(grants) = self.grant_table.lock().unwrap().get_mut(&key) {
            if grants.get(device_key).is_some_and(|entry| entry.is_session_only) {
                grants.remove(device_key);
            }
        }
    }

    /// Returns all composite permission keys granted to the given packageName and userId.
    pub fn get_granted_permissions(
        &self,
        user_id: i32,
        package_name: &str,
    ) -> Vec<HidDevicePermission> {
        self.ensure_user_permissions_loaded(user_id);
        let guard = self.grant_table.lock().unwrap();
        let key = (user_id, package_name.to_string());
        if let Some(grants) = guard.get(&key) {
            return grants
                .iter()
                .filter(|(_, entry)| !entry.is_session_only)
                .map(|(key, entry)| HidDevicePermission {
                    packageName: package_name.to_string(),
                    deviceKey: key.clone(),
                    deviceName: entry.device_name.clone(),
                })
                .collect();
        }
        Vec::new()
    }

    /// Private implementation helper to load permissions on-demand.
    fn ensure_user_permissions_loaded(&self, user_id: i32) {
        let mut loaded = self.loaded_users.lock().unwrap();
        if loaded.contains(&user_id) {
            return;
        }

        log::info!("Loading persisted permissions on-demand for user {}", user_id);
        match self.read_permissions_from_disk(user_id) {
            Ok(entries) => {
                let mut grants = self.grant_table.lock().unwrap();
                for entry in entries {
                    let key = (user_id, entry.package_name);
                    grants.entry(key).or_default().insert(
                        entry.device_key,
                        GrantEntry { device_name: entry.device_name, is_session_only: false },
                    );
                }
                loaded.insert(user_id);
            }
            Err(e) => {
                log::error!("Failed to load permissions from disk for user {}: {:?}", user_id, e);
            }
        }
    }

    /// Private implementation helper to read permissions from user settings path.
    fn read_permissions_from_disk(&self, user_id: i32) -> Result<Vec<PermissionEntry>, String> {
        let file_path_str = self.get_permissions_file_path(user_id);
        let file_path = Path::new(&file_path_str);

        if !file_path.exists() {
            return Ok(Vec::new());
        }

        let file =
            File::open(file_path).map_err(|e| format!("Failed to open XML file: {:?}", e))?;
        let reader = EventReader::new(BufReader::new(file));

        let mut permissions = Vec::new();
        let mut root_verified = false;

        for event in reader {
            match event {
                Ok(ReadEvent::StartElement { name, attributes, .. }) => {
                    if name.local_name == "permissions" {
                        let version = attributes
                            .iter()
                            .find(|attr| attr.name.local_name == "version")
                            .map(|attr| attr.value.as_str());

                        if version != Some("1") {
                            return Err(format!(
                                "Unsupported XML version: {:?}",
                                version.unwrap_or("none")
                            ));
                        }
                        root_verified = true;
                    } else if name.local_name == "permission" {
                        if !root_verified {
                            return Err(
                                "Invalid XML: <permission> tag found before root <permissions>"
                                    .to_string(),
                            );
                        }

                        let mut package = None;
                        let mut key = None;
                        let mut transport = None;
                        let mut vid = None;
                        let mut pid = None;
                        let mut unique_id = None;
                        let mut device_name = None;

                        for attr in attributes {
                            match attr.name.local_name.as_str() {
                                "packageName" => package = Some(attr.value),
                                "deviceKey" => key = Some(attr.value),
                                "transport" => transport = Some(attr.value),
                                "vendorId" => vid = Some(attr.value),
                                "productId" => pid = Some(attr.value),
                                "uniqueId" => unique_id = Some(attr.value),
                                "deviceName" => device_name = Some(attr.value),
                                _ => {}
                            }
                        }

                        let resolved_key = if let Some(k) = key {
                            Some(k)
                        } else if let (Some(t), Some(v), Some(p), Some(u)) =
                            (transport, vid, pid, unique_id)
                        {
                            let v_dec = i32::from_str_radix(&v, 16)
                                .map(|val| val.to_string())
                                .unwrap_or_else(|_| v.clone());
                            let p_dec = i32::from_str_radix(&p, 16)
                                .map(|val| val.to_string())
                                .unwrap_or_else(|_| p.clone());

                            if p_dec.is_empty() && u.is_empty() {
                                Some(format!("{}:{}", t, v_dec))
                            } else if u.is_empty() {
                                Some(format!("{}:{}:{}:", t, v_dec, p_dec))
                            } else {
                                Some(format!("{}:{}:{}:{}", t, v_dec, p_dec, u))
                            }
                        } else {
                            None
                        };

                        if let (Some(package), Some(key), Some(device_name)) =
                            (package, resolved_key, device_name)
                        {
                            permissions.push(PermissionEntry {
                                package_name: package,
                                device_key: key,
                                device_name,
                            });
                        }
                    }
                }
                Err(e) => return Err(format!("XML parsing error: {:?}", e)),
                _ => {}
            }
        }

        Ok(permissions)
    }

    /// Private implementation helper to persist user cache permissions atomically to XML.
    fn persist_user_permissions_to_disk(&self, user_id: i32) {
        let grant_table = self.grant_table.clone();
        let io_lock = self.io_lock.clone();
        let file_path_str = self.get_permissions_file_path(user_id);

        tokio::task::spawn_blocking(move || {
            let _io_guard = io_lock.lock().unwrap();

            let entries = {
                let guard = grant_table.lock().unwrap();
                let mut entries = Vec::new();
                for ((uid, package), device_map) in &*guard {
                    if *uid == user_id {
                        for (key, entry) in device_map {
                            if !entry.is_session_only {
                                entries.push(PermissionEntry {
                                    package_name: package.clone(),
                                    device_key: key.clone(),
                                    device_name: entry.device_name.clone(),
                                });
                            }
                        }
                    }
                }
                entries
            };

            let file_path = Path::new(&file_path_str);

            if let Some(parent) = file_path.parent() {
                if !parent.exists() {
                    log::error!("User settings directory does not exist: {:?}", parent);
                    return;
                }
            }

            let tmp_path_str = format!("{}.tmp", file_path_str);
            let tmp_path = Path::new(&tmp_path_str);

            {
                let file = match OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(tmp_path)
                {
                    Ok(f) => f,
                    Err(e) => {
                        log::error!("Failed to create temp XML write file: {:?}", e);
                        return;
                    }
                };
                let writer = BufWriter::new(file);
                let mut serializer = EventWriter::new(writer);

                if let Err(e) =
                    serializer.write(WriteEvent::start_element("permissions").attr("version", "1"))
                {
                    log::error!("Failed to write permissions root XML: {:?}", e);
                    return;
                }

                for entry in entries {
                    let parts: Vec<&str> = entry.device_key.splitn(4, ':').collect();
                    let (transport, vid_str, pid_str, unique_id) = match parts.len() {
                        4 => (parts[0], parts[1], parts[2], parts[3]),
                        3 => (parts[0], parts[1], parts[2], ""),
                        2 => (parts[0], parts[1], "", ""),
                        1 => (parts[0], "", "", ""),
                        _ => ("", "", "", ""),
                    };

                    let vid_hex = vid_str
                        .parse::<i32>()
                        .map(|v| format!("{:04x}", v))
                        .unwrap_or_else(|_| vid_str.to_string());
                    let pid_hex = pid_str
                        .parse::<i32>()
                        .map(|p| format!("{:04x}", p))
                        .unwrap_or_else(|_| pid_str.to_string());

                    if let Err(e) = serializer.write(
                        WriteEvent::start_element("permission")
                            .attr("packageName", &entry.package_name)
                            .attr("deviceKey", &entry.device_key)
                            .attr("transport", transport)
                            .attr("vendorId", &vid_hex)
                            .attr("productId", &pid_hex)
                            .attr("uniqueId", unique_id)
                            .attr("deviceName", &entry.device_name),
                    ) {
                        log::error!("Failed to write permission entry to XML: {:?}", e);
                        let _ = std::fs::remove_file(tmp_path);
                        return;
                    }
                    if let Err(e) = serializer.write(WriteEvent::end_element()) {
                        log::error!("Failed to close permission tag in XML: {:?}", e);
                        let _ = std::fs::remove_file(tmp_path);
                        return;
                    }
                }

                if let Err(e) = serializer.write(WriteEvent::end_element()) {
                    log::error!("Failed to close root tag in XML: {:?}", e);
                    let _ = std::fs::remove_file(tmp_path);
                    return;
                }
            } // Flushed and closed

            if let Err(e) = std::fs::rename(tmp_path, file_path) {
                log::error!("Failed to execute atomic POSIX rename swap: {:?}", e);
            }
        });
    }

    /// Waits for any pending background I/O operations to complete.
    /// Used for testing purposes.
    #[cfg(test)]
    pub async fn wait_io_for_test(&self) {
        let io_lock = self.io_lock.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let _guard = io_lock.lock().unwrap();
        })
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    #[tokio::test]
    async fn test_encapsulated_store_roundtrip_success() {
        let store = PermissionStore::new();
        let test_user = 99;

        // 1. Grant permission and verify they are cached
        store.grant_permission(test_user, "com.example.app", "USB:1234:5678:", "Test Buttonpad");
        assert!(store.is_permission_granted(test_user, "com.example.app", "USB:1234:5678:"));

        // 2. Verify list and isolated queries
        let permissions = store.get_granted_permissions(test_user, "com.example.app");
        assert_eq!(permissions.len(), 1);
        assert_eq!(permissions[0].packageName, "com.example.app");
        assert_eq!(permissions[0].deviceKey, "USB:1234:5678:");
        assert_eq!(permissions[0].deviceName, "Test Buttonpad");

        // 3. Revoke permission and verify cache updates
        store.revoke_permission(test_user, "com.example.app", "USB:1234:5678:");
        assert!(!store.is_permission_granted(test_user, "com.example.app", "USB:1234:5678:"));
    }

    #[tokio::test]
    async fn test_session_only_grants_excluded_from_list() {
        let store = PermissionStore::new();
        let test_user = 99;

        store.grant_session_permission(test_user, "com.example.app", "USB:1234:5678:");

        // Permission is granted for access checks
        assert!(store.is_permission_granted(test_user, "com.example.app", "USB:1234:5678:"));

        // But excluded from administrative list queries
        let permissions = store.get_granted_permissions(test_user, "com.example.app");
        assert!(permissions.is_empty());
    }

    #[tokio::test]
    async fn test_multiple_packages_and_users_isolation() {
        let store = PermissionStore::new();
        let user_a = 10;
        let user_b = 11;

        store.grant_permission(user_a, "com.example.app", "USB:1234:5678:", "Test Buttonpad");

        assert!(store.is_permission_granted(user_a, "com.example.app", "USB:1234:5678:"));
        assert!(!store.is_permission_granted(user_b, "com.example.app", "USB:1234:5678:"));
        assert!(!store.is_permission_granted(user_a, "com.other.app", "USB:1234:5678:"));
    }

    #[tokio::test]
    async fn test_xml_persistence_write_and_read() {
        let dir = tempdir().unwrap();
        let dir_str = dir.path().to_str().unwrap().to_string();

        let store1 = PermissionStore::new_with_storage(dir_str.clone());
        let test_user = 55;

        store1.grant_permission(test_user, "com.example.app", "USB:1234:5678:", "Test Buttonpad");
        store1.wait_io_for_test().await;

        // Verify disk file was created and formatted with 4-digit hex
        let xml_path = format!("{}/{}_hid_permissions.xml", dir_str, test_user);
        assert!(Path::new(&xml_path).exists());
        let xml_content = std::fs::read_to_string(&xml_path).unwrap();
        assert!(xml_content.contains("vendorId=\"04d2\""));
        assert!(xml_content.contains("productId=\"162e\""));

        // Create a second independent store pointing to the same storage directory
        let store2 = PermissionStore::new_with_storage(dir_str);
        // On-demand load should read the persisted XML from disk
        assert!(store2.is_permission_granted(test_user, "com.example.app", "USB:1234:5678:"));

        let permissions = store2.get_granted_permissions(test_user, "com.example.app");
        assert_eq!(permissions.len(), 1);
        assert_eq!(permissions[0].packageName, "com.example.app");
        assert_eq!(permissions[0].deviceKey, "USB:1234:5678:");
        assert_eq!(permissions[0].deviceName, "Test Buttonpad");
    }

    #[tokio::test]
    async fn test_xml_persistence_corrupted_xml_handling() {
        let dir = tempdir().unwrap();
        let dir_str = dir.path().to_str().unwrap().to_string();
        let test_user = 66;

        let xml_path = format!("{}/{}_hid_permissions.xml", dir_str, test_user);
        {
            let mut file = File::create(&xml_path).unwrap();
            file.write_all(b"<permissions version=\"1\"><permission corrupted_tag></file>")
                .unwrap();
        }

        let store = PermissionStore::new_with_storage(dir_str);
        // Should gracefully handle parsing error without panicking
        assert!(!store.is_permission_granted(test_user, "com.example.app", "USB:1234:5678:"));
    }

    #[tokio::test]
    async fn test_xml_persistence_unsupported_version() {
        let dir = tempdir().unwrap();
        let dir_str = dir.path().to_str().unwrap().to_string();
        let test_user = 77;

        let xml_path = format!("{}/{}_hid_permissions.xml", dir_str, test_user);
        {
            let mut file = File::create(&xml_path).unwrap();
            file.write_all(b"<permissions version=\"2\"></permissions>").unwrap();
        }

        let store = PermissionStore::new_with_storage(dir_str);
        // Should gracefully reject unsupported XML version
        assert!(!store.is_permission_granted(test_user, "com.example.app", "USB:1234:5678:"));
    }
}
