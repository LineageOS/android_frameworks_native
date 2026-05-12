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
use std::sync::{Arc, Mutex};

/// Representation of an in-memory device grant entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantEntry {
    /// The human-readable device name loaded from descriptors.
    pub device_name: String,
    /// True if the permission was granted temporarily for the session ("Allow once").
    pub is_session_only: bool,
}

/// Encapsulated, thread-safe HID device permission cache store.
#[derive(Clone)]
pub struct PermissionStore {
    // grant_table maps (userId, packageName) -> BTreeMap<deviceKey, GrantEntry>
    grant_table: Arc<Mutex<BTreeMap<(i32, String), BTreeMap<String, GrantEntry>>>>,
    // loaded_users keeps track of users whose permissions have been initialized.
    loaded_users: Arc<Mutex<BTreeSet<i32>>>,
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
        }
    }

    /// Checks if the target packageName and userId has direct permission cache granted for deviceKey.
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

    /// Caches a package-isolated permission for a device composite key and human-readable device name.
    pub fn grant_permission(
        &self,
        user_id: i32,
        package_name: &str,
        device_key: &str,
        device_name: &str,
    ) {
        self.ensure_user_permissions_loaded(user_id);
        let mut guard = self.grant_table.lock().unwrap();
        let key = (user_id, package_name.to_string());
        guard.entry(key).or_default().insert(
            device_key.to_string(),
            GrantEntry { device_name: device_name.to_string(), is_session_only: false },
        );
    }

    /// Caches a temporary, session-only permission for a device composite key.
    pub fn grant_session_permission(&self, user_id: i32, package_name: &str, device_key: &str) {
        self.ensure_user_permissions_loaded(user_id);
        let mut guard = self.grant_table.lock().unwrap();
        let key = (user_id, package_name.to_string());
        guard.entry(key).or_default().insert(
            device_key.to_string(),
            GrantEntry { device_name: "".to_string(), is_session_only: true },
        );
    }

    /// Revokes a device permission for a given package and userId.
    pub fn revoke_permission(&self, user_id: i32, package_name: &str, device_key: &str) {
        self.ensure_user_permissions_loaded(user_id);
        let key = (user_id, package_name.to_string());
        if let Some(grants) = self.grant_table.lock().unwrap().get_mut(&key) {
            grants.remove(device_key);
        }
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

    /// Private implementation helper to initialize user permissions.
    fn ensure_user_permissions_loaded(&self, user_id: i32) {
        let mut loaded = self.loaded_users.lock().unwrap();
        if !loaded.contains(&user_id) {
            loaded.insert(user_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encapsulated_store_roundtrip_success() {
        let store = PermissionStore::new();
        let test_user = 99;

        // 1. Grant permission and verify they are cached
        store.grant_permission(test_user, "com.example.app", "USB:1234:5678", "Test Buttonpad");
        assert!(store.is_permission_granted(test_user, "com.example.app", "USB:1234:5678"));

        // 2. Verify list and isolated queries
        let permissions = store.get_granted_permissions(test_user, "com.example.app");
        assert_eq!(permissions.len(), 1);
        assert_eq!(permissions[0].packageName, "com.example.app");
        assert_eq!(permissions[0].deviceKey, "USB:1234:5678");
        assert_eq!(permissions[0].deviceName, "Test Buttonpad");

        // 3. Revoke permission and verify cache updates
        store.revoke_permission(test_user, "com.example.app", "USB:1234:5678");
        assert!(!store.is_permission_granted(test_user, "com.example.app", "USB:1234:5678"));
    }

    #[test]
    fn test_session_only_grants_excluded_from_list() {
        let store = PermissionStore::new();
        let test_user = 99;

        store.grant_session_permission(test_user, "com.example.app", "USB:1234:5678");

        // Permission is granted for access checks
        assert!(store.is_permission_granted(test_user, "com.example.app", "USB:1234:5678"));

        // But excluded from administrative list queries
        let permissions = store.get_granted_permissions(test_user, "com.example.app");
        assert!(permissions.is_empty());
    }

    #[test]
    fn test_multiple_packages_and_users_isolation() {
        let store = PermissionStore::new();
        let user_a = 10;
        let user_b = 11;

        store.grant_permission(user_a, "com.example.app", "USB:1234:5678", "Test Buttonpad");

        assert!(store.is_permission_granted(user_a, "com.example.app", "USB:1234:5678"));
        assert!(!store.is_permission_granted(user_b, "com.example.app", "USB:1234:5678"));
        assert!(!store.is_permission_granted(user_a, "com.other.app", "USB:1234:5678"));
    }
}
