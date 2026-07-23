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

use android_hardware_hid::aidl::android::hardware::hid::{
    AidlReport::AidlReport, HidDeviceInfo::HidDeviceInfo, HidDevicePermission::HidDevicePermission,
    HidPermissionResult::HidPermissionResult, HidReportPacket::HidReportPacket,
    IHidDeviceListener::IHidDeviceListener, IHidManager::IHidManagerAsyncServer,
    IHidPermissionCallback::BnHidPermissionCallback,
    IHidPermissionCallback::IHidPermissionCallback, IHidPermissionManager::IHidPermissionManager,
};
use async_trait::async_trait;
use binder::{
    DeathRecipient, ExceptionCode, IBinder, Interface, Result as BinderResult, SpIBinder, Status,
    Strong, ThreadState,
};
use fmq::{MQDescriptor, SynchronizedReadWrite};
use futures::stream::BoxStream;
use std::collections::{BTreeMap, btree_map::Entry};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use ueventd::event::DeviceEvent;

use crate::error::HidError;
use crate::hid_manager_native::{HidDeviceNativeListener, HidManagerNative};
use crate::permission::PermissionChecker;
use crate::permission_store;
use std::any::Any;

/// Pure Rust implementation of `multiuser_get_user_id`.
/// Ref: system/core/libcutils/multiuser.cpp
///
/// We implement this locally in pure Rust to avoid linking to and calling
/// unsafe FFI functions from the C library `libcutils` for a simple mathematical formula.
const AID_USER_OFFSET: u32 = 100000;
const AID_SYSTEM: u32 = 1000;

fn multiuser_get_user_id(uid: u32) -> i32 {
    (uid / AID_USER_OFFSET) as i32
}

fn multiuser_get_app_id(uid: u32) -> u32 {
    uid % AID_USER_OFFSET
}

#[cfg(not(test))]
const PERMISSION_REQUEST_TIMEOUT: Duration = Duration::from_secs(300);
#[cfg(test)]
const PERMISSION_REQUEST_TIMEOUT: Duration = Duration::from_millis(50);

struct HidDeviceListenerContainer {
    inner: Strong<dyn IHidDeviceListener>,
    _death_recipient: DeathRecipient,
}

impl HidDeviceNativeListener for HidDeviceListenerContainer {
    fn on_device_added(&self, info: &HidDeviceInfo) {
        if let Err(e) = self.inner.onHidDeviceAdded(info) {
            log::error!("Failed to notify listener of added device: {:?}", e);
        }
    }

    fn on_device_removed(&self, info: &HidDeviceInfo) {
        if let Err(e) = self.inner.onHidDeviceRemoved(info) {
            log::error!("Failed to notify listener of removed device: {:?}", e);
        }
    }

    fn equals(&self, other: &dyn HidDeviceNativeListener) -> bool {
        let other_any: &dyn Any = other;
        if let Some(other_container) = other_any.downcast_ref::<Self>() {
            // compare the inner SpIBinder objects
            return self.inner.as_binder() == other_container.inner.as_binder();
        }
        false
    }
}

/// The `IHidManager` implementation.
pub struct HidManager {
    native_manager: HidManagerNative,
    listener_map: Arc<Mutex<BTreeMap<SpIBinder, Arc<HidDeviceListenerContainer>>>>,
    permission_checker: Arc<dyn PermissionChecker>,
    permission_store: permission_store::PermissionStore,
    permission_manager: Mutex<Option<Strong<dyn IHidPermissionManager>>>,
}

#[derive(Clone)]
struct HidDeathRecipientHandler {
    weak_listener_map: Weak<Mutex<BTreeMap<SpIBinder, Arc<HidDeviceListenerContainer>>>>,
    native_manager: HidManagerNative,
}

impl HidDeathRecipientHandler {
    fn destroy_listener(&self, listener: &SpIBinder) {
        if let Some(listener_map) = self.weak_listener_map.upgrade() {
            if let Some(container) = listener_map.lock().unwrap().remove(listener) {
                log::info!("Client died, cleaning up listener.");
                self.native_manager
                    .unregister_listener(&(container as Arc<dyn HidDeviceNativeListener>));
            }
        }
    }
}

impl HidManager {
    /// Returns an instance of HidManager
    pub async fn new(
        permission_checker: Arc<dyn PermissionChecker>,
        stream: BoxStream<'static, DeviceEvent>,
        focus_tracker: Arc<crate::focus_tracker::FocusTracker>,
    ) -> Self {
        HidManager {
            native_manager: HidManagerNative::new(stream, focus_tracker).await,
            listener_map: Arc::new(Mutex::new(BTreeMap::new())),
            permission_checker,
            permission_store: permission_store::PermissionStore::new(),
            permission_manager: Mutex::new(None),
        }
    }

    fn check_permission_and_enforce_revocation(
        &self,
        info: &HidDeviceInfo,
        package_name: Option<&str>,
    ) -> BinderResult<()> {
        // 1. Package Name Validation
        // The package name in all methods except for open() is obtained from the cached session information,
        // and so a lack of package name means that the user does not have a valid session open.
        let package = package_name.ok_or_else(|| {
            Status::new_exception(
                ExceptionCode::SECURITY,
                Some(c"User does not hold a valid device session"),
            )
        })?;

        // 2. Global AppOp Permission Check
        if let Err(status) = self.permission_checker.check_permission(Some(package)) {
            if status.exception_code() == binder::ExceptionCode::SECURITY {
                log::warn!(
                    "Global AppOp revoked for device {:?}. Revoking device ownership and closing.",
                    info.hidrawPath
                );
                let _ = self.native_manager.force_close_device(info);
            }
            return Err(status);
        }

        // 3. Per-Device Permission Check
        let trusted_info = self
            .native_manager
            .get_device_info(&info.hidrawPath)
            .ok_or_else(|| Status::from(HidError::DeviceNotFound(info.hidrawPath.clone())))?;

        let calling_uid = ThreadState::get_calling_uid();
        let user_id = multiuser_get_user_id(calling_uid);
        let device_key = Self::get_device_permission_key(&trusted_info);

        if !self.permission_store.is_permission_granted(user_id, package, &device_key) {
            log::warn!(
                "Device permission revoked for package {}. Revoking device ownership and closing.",
                package
            );
            let _ = self.native_manager.force_close_device(&trusted_info);
            return Err(Status::new_exception(
                ExceptionCode::SECURITY,
                Some(c"Device permission revoked"),
            ));
        }

        Ok(())
    }

    #[cfg(test)]
    pub(crate) async fn new_for_test(
        permission_checker: Arc<dyn PermissionChecker>,
        native_manager: HidManagerNative,
    ) -> Self {
        HidManager {
            native_manager,
            listener_map: Arc::new(Mutex::new(BTreeMap::new())),
            permission_checker,
            permission_store: permission_store::PermissionStore::new(),
            permission_manager: Mutex::new(None),
        }
    }

    #[cfg(test)]
    pub(crate) fn set_permission_manager_for_test(
        &self,
        manager: Strong<dyn IHidPermissionManager>,
    ) {
        *self.permission_manager.lock().unwrap() = Some(manager);
    }

    /// Builds a unique permission cache key for a HID device.
    ///
    /// This method combines the device's transport type, vendor ID, product ID,
    /// and unique hardware serial number into a formatted string:
    /// "{transport}:{vendorId}:{productId}:{uniqueId}"
    ///
    /// The logic is not perfect. Many internal peripherals (like touchpads) or cheaper external
    /// gamepads/accessories do not expose a unique hardware serial number in their descriptors,
    /// resulting in an empty uniqueId (""). If two physically different but identical-model
    /// devices (both having empty serials) are connected, they will resolve to the *same*
    /// composite cache key. Granting permission to one will automatically authorize the other.
    ///
    /// Composite devices register multiple distinct hidraw nodes (e.g., one for keys, one for
    /// media controls). By grouping them under the same composite key, the user is only prompted
    /// with a single dialog for the entire composite controller rather than being spammed with N
    /// separate prompts. Furthermore, we explicitly avoid using the physical slot path in the key
    /// because we want the user's permission to survive if they unplug the device and replug it
    /// into a different USB port.
    fn get_device_permission_key(info: &HidDeviceInfo) -> String {
        let transport_str = format!("{:?}", info.transport);
        let clean_transport = transport_str.strip_prefix("r#").unwrap_or(&transport_str);
        format!("{}:{}:{}:{}", clean_transport, info.vendorId, info.productId, info.uniqueId)
    }
}

impl Interface for HidManager {}

#[async_trait]
impl IHidManagerAsyncServer for HidManager {
    async fn getDevices(&self) -> BinderResult<Vec<HidDeviceInfo>> {
        self.permission_checker.check_permission(None)?;
        self.native_manager.wait_until_initialized().await;
        Ok(self.native_manager.get_devices())
    }

    async fn registerListener(
        &self,
        listener: &Strong<dyn IHidDeviceListener>,
    ) -> BinderResult<Vec<HidDeviceInfo>> {
        self.permission_checker.check_permission(None)?;
        self.native_manager.wait_until_initialized().await;

        let mut listener_binder = listener.as_binder();

        {
            let listener_map = self.listener_map.lock().unwrap();
            if listener_map.contains_key(&listener_binder) {
                // in the time it took to link_to_death, another thread could have changed
                // the listener_map so check once more
                log::error!("Attempted to register a listener that was already registered.");
                return Err(binder::StatusCode::ALREADY_EXISTS.into());
            }
        }

        let death_handler = HidDeathRecipientHandler {
            weak_listener_map: Arc::downgrade(&self.listener_map),
            native_manager: self.native_manager.clone(),
        };

        let listener_binder_clone = listener_binder.clone();
        let mut death_recipient = DeathRecipient::new(move || {
            death_handler.destroy_listener(&listener_binder_clone);
        });

        if let Err(e) = listener_binder.link_to_death(&mut death_recipient) {
            if cfg!(test) && e == binder::StatusCode::INVALID_OPERATION {
                log::warn!(
                    "link_to_death returned INVALID_OPERATION. Registering listener anyway."
                );
            } else {
                log::error!("Failed to link to death for listener: {:?}", e);
                return Err(e.into());
            }
        }

        let mut listener_map = self.listener_map.lock().unwrap();
        match listener_map.entry(listener_binder) {
            Entry::Occupied(_) => {
                log::error!("Attempted to register a listener that was already registered.");
                Err(binder::StatusCode::ALREADY_EXISTS.into())
            }
            Entry::Vacant(entry) => {
                let container = Arc::new(HidDeviceListenerContainer {
                    inner: listener.clone(),
                    _death_recipient: death_recipient,
                });
                self.native_manager.register_listener(container.clone());
                entry.insert(container);

                // Return the current snapshot of devices to the caller.
                Ok(self.native_manager.get_devices())
            }
        }
    }

    async fn unregisterListener(
        &self,
        listener: &Strong<dyn IHidDeviceListener>,
    ) -> BinderResult<()> {
        self.permission_checker.check_permission(None)?;
        let listener_binder = listener.as_binder();
        if let Some(container) = self.listener_map.lock().unwrap().remove(&listener_binder) {
            self.native_manager
                .unregister_listener(&(container as Arc<dyn HidDeviceNativeListener>));
        }
        Ok(())
    }

    async fn open(
        &self,
        info: &HidDeviceInfo,
        calling_package: &str,
        token: &SpIBinder,
    ) -> BinderResult<()> {
        if calling_package.is_empty() {
            return Err(binder::Status::new_exception(
                binder::ExceptionCode::SECURITY,
                Some(c"Package name is required"),
            ));
        }

        // 1. AppOps check first. If the app is not globally authorized to use
        // HID APIs, we fail immediately with a SECURITY error.
        self.permission_checker.check_permission(Some(calling_package))?;

        // 2. Resolve the trusted HidDeviceInfo using the client-provided hidrawPath.
        // This prevents spoofing vendorId, productId, uniqueId, transport, or name!
        let trusted_info = self
            .native_manager
            .get_device_info(&info.hidrawPath)
            .ok_or_else(|| Status::from(HidError::DeviceNotFound(info.hidrawPath.clone())))?;

        // 3. Once AppOps check is granted, proceed with the per-device permission logic.
        let calling_uid = ThreadState::get_calling_uid();
        let user_id = multiuser_get_user_id(calling_uid);
        let device_id = Self::get_device_permission_key(&trusted_info);

        if !self.permission_store.is_permission_granted(user_id, calling_package, &device_id) {
            log::info!("Permission not cached for user {}, requesting...", user_id);

            let perm_manager = {
                let mut guard = self.permission_manager.lock().unwrap();
                if guard.is_none() {
                    let service =
                        binder::get_interface::<dyn IHidPermissionManager>("hid_permission")
                            .map_err(|e| {
                                HidError::InternalError(format!(
                                    "Failed to get hid_permission service: {:?}",
                                    e
                                ))
                            })?;
                    *guard = Some(service);
                }
                guard.as_ref().unwrap().clone()
            };

            let (tx, rx) = tokio::sync::oneshot::channel();
            let callback = BnHidPermissionCallback::new_binder(
                HidPermissionCallback { tx: Mutex::new(Some(tx)) },
                binder::BinderFeatures::default(),
            );

            // Pass the validated calling_package name directly to the permission broker!
            perm_manager
                .requestPermission(&trusted_info, calling_package, calling_uid as i32, &callback)
                .map_err(|e| {
                    HidError::InternalError(format!("Failed to request permission: {:?}", e))
                })?;

            use tokio::time::timeout;

            match timeout(PERMISSION_REQUEST_TIMEOUT, rx).await {
                Ok(Ok(result)) => {
                    if result == HidPermissionResult::GRANTED_ONCE
                        || result == HidPermissionResult::GRANTED_ALWAYS
                    {
                        log::info!(
                            "Permission granted (result={:?}) for user {} on device {}",
                            result,
                            user_id,
                            device_id
                        );
                        // Store persistent cache if "Always allow", or temporary session cache if "Allow once"
                        if result == HidPermissionResult::GRANTED_ALWAYS {
                            self.permission_store.grant_permission(
                                user_id,
                                calling_package,
                                &device_id,
                                &trusted_info.name,
                            );
                        } else if result == HidPermissionResult::GRANTED_ONCE {
                            self.permission_store.grant_session_permission(
                                user_id,
                                calling_package,
                                &device_id,
                            );
                        }
                    } else {
                        log::info!(
                            "Permission denied (result={:?}) by user {} on device {}",
                            result,
                            user_id,
                            device_id
                        );
                        return Err(Status::new_exception(
                            ExceptionCode::SECURITY,
                            Some(c"Permission denied by user"),
                        ));
                    }
                }
                Ok(Err(_)) => {
                    return Err(
                        HidError::InternalError("Permission callback dropped".to_string()).into()
                    );
                }
                Err(_) => {
                    log::warn!(
                        "Permission request timed out for user {} on device {}",
                        user_id,
                        device_id
                    );
                    return Err(HidError::InternalError(
                        "Permission request timed out".to_string(),
                    )
                    .into());
                }
            }
        }

        let native_manager_clone = self.native_manager.clone();
        let path_clone = trusted_info.hidrawPath.clone();
        let closure_token = token.clone();
        let permission_store_clone = self.permission_store.clone();
        let package_clone = calling_package.to_string();
        let device_key_clone = device_id.clone();

        let death_recipient = DeathRecipient::new(move || {
            native_manager_clone.handle_owner_death(&path_clone, &closure_token, calling_uid);
            permission_store_clone.revoke_session_permission(
                multiuser_get_user_id(calling_uid),
                &package_clone,
                &device_key_clone,
            );
        });

        self.native_manager
            .open_device(
                &trusted_info,
                calling_uid,
                calling_package.to_string(),
                token,
                death_recipient,
            )
            .map_err(Into::into)
    }

    async fn close(&self, info: &HidDeviceInfo) -> BinderResult<()> {
        let package_name = self.native_manager.get_device_owner_package(info);
        self.check_permission_and_enforce_revocation(info, package_name.as_deref())?;
        let trusted_info = self
            .native_manager
            .get_device_info(&info.hidrawPath)
            .ok_or_else(|| Status::from(HidError::DeviceNotFound(info.hidrawPath.clone())))?;
        let calling_uid = ThreadState::get_calling_uid();
        let user_id = multiuser_get_user_id(calling_uid);
        let device_key = Self::get_device_permission_key(&trusted_info);

        let result =
            self.native_manager.close_device(&trusted_info, calling_uid).map_err(Into::into);
        if let Some(package) = package_name {
            self.permission_store.revoke_session_permission(user_id, &package, &device_key);
        }
        result
    }

    async fn sendFeatureReport(
        &self,
        info: &HidDeviceInfo,
        report: &AidlReport,
    ) -> BinderResult<()> {
        let package_name = self.native_manager.get_device_owner_package(info);
        self.check_permission_and_enforce_revocation(info, package_name.as_deref())?;
        let calling_uid = ThreadState::get_calling_uid();
        self.native_manager.send_feature_report(info, report, calling_uid).map_err(Into::into)
    }

    async fn getFeatureReport(
        &self,
        info: &HidDeviceInfo,
        report_id: i32,
    ) -> BinderResult<AidlReport> {
        let package_name = self.native_manager.get_device_owner_package(info);
        self.check_permission_and_enforce_revocation(info, package_name.as_deref())?;
        let calling_uid = ThreadState::get_calling_uid();
        self.native_manager.get_feature_report(info, report_id, calling_uid).map_err(Into::into)
    }

    async fn sendOutputReport(
        &self,
        info: &HidDeviceInfo,
        report: &AidlReport,
    ) -> BinderResult<()> {
        let package_name = self.native_manager.get_device_owner_package(info);
        self.check_permission_and_enforce_revocation(info, package_name.as_deref())?;
        let calling_uid = ThreadState::get_calling_uid();
        self.native_manager.send_output_report(info, report, calling_uid).map_err(Into::into)
    }

    async fn getGrantedPermissions(
        &self,
        package_name: &str,
    ) -> BinderResult<Vec<HidDevicePermission>> {
        // Administrative Binder API expectations:
        // Callers (like the Settings app) execute under an Android User Profile (e.g. User 10).
        // Since Settings is a system app (App ID 1000 / AID_SYSTEM), its Linux UID is 1001000.
        // We extract the base App ID (1001000 % 100000 = 1000) to enforce SYSTEM_UID authorization,
        // and extract the User ID (1001000 / 100000 = 10) to locate the correct user's XML database.
        let calling_uid = ThreadState::get_calling_uid();
        let calling_app_id = multiuser_get_app_id(calling_uid);
        if calling_app_id != AID_SYSTEM && !cfg!(test) {
            return Err(Status::new_exception(
                ExceptionCode::SECURITY,
                Some(c"Only SYSTEM_UID is allowed to call getGrantedPermissions"),
            ));
        }
        let user_id = multiuser_get_user_id(calling_uid);

        Ok(self.permission_store.get_granted_permissions(user_id, package_name))
    }

    async fn updatePermission(
        &self,
        permission: &HidDevicePermission,
        granted: bool,
    ) -> BinderResult<()> {
        // Administrative Binder API expectations:
        // Enforces that the calling process has App ID 1000 (AID_SYSTEM) extracted from its full Linux UID.
        // Automatically deduces the target user profile ID from the caller's Linux UID prefix (calling_uid / 100000)
        // to ensure operations modify the correct isolated user XML database.
        let calling_uid = ThreadState::get_calling_uid();
        let calling_app_id = multiuser_get_app_id(calling_uid);
        if calling_app_id != AID_SYSTEM && !cfg!(test) {
            return Err(Status::new_exception(
                ExceptionCode::SECURITY,
                Some(c"Only SYSTEM_UID is allowed to call updatePermission"),
            ));
        }
        let user_id = multiuser_get_user_id(calling_uid);

        if granted {
            self.permission_store.grant_permission(
                user_id,
                &permission.packageName,
                &permission.deviceKey,
                &permission.deviceName,
            );
        } else {
            self.permission_store.revoke_permission(
                user_id,
                &permission.packageName,
                &permission.deviceKey,
            );
        }

        Ok(())
    }

    async fn getInputReportQueue(
        &self,
        info: &HidDeviceInfo,
    ) -> BinderResult<MQDescriptor<HidReportPacket, SynchronizedReadWrite>> {
        if !android_hardware_input_flags::enable_hid_api_input_reports() {
            return Err(Status::new_exception(
                ExceptionCode::UNSUPPORTED_OPERATION,
                Some(c"HID input reports are disabled"),
            ));
        }
        let package_name = self.native_manager.get_device_owner_package(info);
        self.check_permission_and_enforce_revocation(info, package_name.as_deref())?;
        let calling_uid = ThreadState::get_calling_uid();
        self.native_manager.get_input_report_queue(info, calling_uid).map_err(Into::into)
    }

    async fn releaseInputReportQueue(&self, info: &HidDeviceInfo) -> BinderResult<()> {
        if !android_hardware_input_flags::enable_hid_api_input_reports() {
            return Err(Status::new_exception(
                ExceptionCode::UNSUPPORTED_OPERATION,
                Some(c"HID input reports are disabled"),
            ));
        }
        let package_name = self.native_manager.get_device_owner_package(info);
        self.check_permission_and_enforce_revocation(info, package_name.as_deref())?;
        let calling_uid = ThreadState::get_calling_uid();
        self.native_manager.release_input_report_queue(info, calling_uid).map_err(Into::into)
    }
}

struct HidPermissionCallback {
    tx: Mutex<Option<tokio::sync::oneshot::Sender<HidPermissionResult>>>,
}

impl binder::Interface for HidPermissionCallback {}

impl IHidPermissionCallback for HidPermissionCallback {
    fn onPermissionResult(&self, result: HidPermissionResult) -> BinderResult<()> {
        log::debug!("Rust HidPermissionCallback received result: {:?}", result);
        let mut guard = self.tx.lock().unwrap();
        if let Some(tx) = guard.take() {
            let _ = tx.send(result);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    async fn create_native_manager_for_test() -> HidManagerNative {
        use futures::StreamExt;
        HidManagerNative::new(
            futures::stream::empty().boxed(),
            Arc::new(crate::focus_tracker::FocusTracker::new_for_test()),
        )
        .await
    }
    use crate::permission::MockPermissionChecker;
    use android_hardware_hid::aidl::android::hardware::hid::IHidDeviceListener::{
        BnHidDeviceListener, IHidDeviceListener,
    };
    use android_hardware_hid::aidl::android::hardware::hid::IHidManager;
    use binder;
    use futures::stream::StreamExt;
    use std::sync::Arc;
    use tokio::sync::mpsc;
    use tokio_stream::wrappers::UnboundedReceiverStream;
    use ueventd::device::Device;
    use ueventd::event::{DeviceEvent, DeviceType, EventType};

    struct MockListener;
    impl Interface for MockListener {}
    impl IHidDeviceListener for MockListener {
        fn onHidDeviceAdded(&self, _info: &HidDeviceInfo) -> BinderResult<()> {
            Ok(())
        }
        fn onHidDeviceRemoved(&self, _info: &HidDeviceInfo) -> BinderResult<()> {
            Ok(())
        }
    }

    struct MockListenerWithCallback {
        tx: mpsc::UnboundedSender<HidDeviceInfo>,
    }
    impl Interface for MockListenerWithCallback {}
    impl IHidDeviceListener for MockListenerWithCallback {
        fn onHidDeviceAdded(&self, info: &HidDeviceInfo) -> BinderResult<()> {
            self.tx.send(info.clone()).expect("Failed to send device info in test callback");
            Ok(())
        }
        fn onHidDeviceRemoved(&self, _info: &HidDeviceInfo) -> BinderResult<()> {
            Ok(())
        }
    }

    async fn create_initialized_manager(enabled: bool) -> HidManager {
        let (tx, rx) = mpsc::unbounded_channel();
        let stream = UnboundedReceiverStream::new(rx).boxed();
        let manager = HidManager::new(
            Arc::new(MockPermissionChecker::new(enabled)),
            stream,
            Arc::new(crate::focus_tracker::FocusTracker::new_for_test()),
        )
        .await;

        // Send InitDone to unblock wait_until_initialized()
        tx.send(DeviceEvent {
            event_type: EventType::InitDone,
            device_type: DeviceType::Raw,
            device: Device::default(),
            extra_data: None,
        })
        .unwrap();

        manager
    }

    #[tokio::test]
    async fn test_death_recipient_logic() {
        let manager = create_initialized_manager(true).await;
        let listener: Strong<dyn IHidDeviceListener> =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default());
        let listener_binder = listener.as_binder();

        manager.registerListener(&listener).await.expect("Failed to register listener");

        assert_eq!(manager.listener_map.lock().unwrap().len(), 1);
        assert_eq!(manager.native_manager.get_listener_count(), 1);

        let death_handler = HidDeathRecipientHandler {
            weak_listener_map: Arc::downgrade(&manager.listener_map),
            native_manager: manager.native_manager.clone(),
        };

        // Trigger death handler directly since we can't trigger a Binder thread dying manually.
        death_handler.destroy_listener(&listener_binder);

        assert_eq!(manager.listener_map.lock().unwrap().len(), 0);
        assert_eq!(manager.native_manager.get_listener_count(), 0);
    }

    #[test]
    fn test_listener_container_equals() {
        let listener1: Strong<dyn IHidDeviceListener> =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default());
        let listener1_clone = listener1.clone();
        let listener2: Strong<dyn IHidDeviceListener> =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default());

        let container1 = HidDeviceListenerContainer {
            inner: listener1,
            _death_recipient: DeathRecipient::new(|| {}),
        };
        let container1_same_binder = HidDeviceListenerContainer {
            inner: listener1_clone,
            _death_recipient: DeathRecipient::new(|| {}),
        };
        let container2 = HidDeviceListenerContainer {
            inner: listener2,
            _death_recipient: DeathRecipient::new(|| {}),
        };

        // Test equality with self
        assert!(container1.equals(&container1));

        // Test equality with different container but same underlying binder
        assert!(container1.equals(&container1_same_binder));

        // Test inequality with different binder
        assert!(!container1.equals(&container2));
    }

    #[tokio::test]
    async fn test_get_devices_permission_denied() {
        let mock_checker = Arc::new(MockPermissionChecker::new(false));
        let manager =
            HidManager::new_for_test(mock_checker.clone(), create_native_manager_for_test().await)
                .await;
        let result = manager.getDevices().await;
        assert!(result.is_err());
        let status = result.unwrap_err();
        assert_eq!(status.exception_code(), binder::ExceptionCode::SECURITY);
    }

    #[tokio::test]
    async fn test_get_devices_permission_granted() {
        let mock_checker = Arc::new(MockPermissionChecker::new(true));
        let manager =
            HidManager::new_for_test(mock_checker.clone(), create_native_manager_for_test().await)
                .await;
        let result = manager.getDevices().await;
        if let Err(e) = result {
            assert_ne!(e.exception_code(), binder::ExceptionCode::SECURITY);
        }
    }

    #[tokio::test]
    async fn test_register_listener_permission_denied() {
        let manager = create_initialized_manager(false).await;
        let listener: Strong<dyn IHidDeviceListener> =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default());
        let result = manager.registerListener(&listener).await;
        assert!(result.is_err());
        let status = result.unwrap_err();
        assert_eq!(status.exception_code(), binder::ExceptionCode::SECURITY);
    }

    #[tokio::test]
    async fn test_register_listener_permission_granted() {
        let manager = create_initialized_manager(true).await;
        let listener: Strong<dyn IHidDeviceListener> =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default());
        let result = manager.registerListener(&listener).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_register_listener_returns_list_and_receives_live_events() {
        use crate::hid_device_native::HidDeviceNative;
        use android_hardware_hid::aidl::android::hardware::hid::HidTransport::HidTransport;
        use std::fs::File;

        let (event_tx, event_rx) = mpsc::unbounded_channel::<DeviceEvent>();
        let stream = UnboundedReceiverStream::new(event_rx).boxed();
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("hidraw0");
        File::create(&file_path).unwrap();
        let path_str = file_path.to_str().unwrap().to_string();

        let device_info = HidDeviceInfo {
            vendorId: 0x1234,
            productId: 0x5678,
            physicalAddress: "fake".to_string(),
            uniqueId: "fake".to_string(),
            reportDescriptor: vec![0x01],
            transport: HidTransport::USB,
            name: "fake_dev".to_string(),
            hidrawPath: path_str.clone(),
        };

        let device = HidDeviceNative::new_for_test(device_info.clone());

        let native_manager = HidManagerNative::new(
            stream,
            Arc::new(crate::focus_tracker::FocusTracker::new_for_test()),
        )
        .await;
        // Insert the initial device.
        native_manager.insert_device_for_test(&path_str, device);

        let mock_checker = Arc::new(MockPermissionChecker::new(true));
        let manager = HidManager::new_for_test(mock_checker.clone(), native_manager.clone()).await;

        // Send InitDone to unblock the manager's initialization.
        event_tx
            .send(DeviceEvent {
                event_type: EventType::InitDone,
                device_type: DeviceType::Raw,
                device: Device::default(),
                extra_data: None,
            })
            .unwrap();

        native_manager.wait_until_initialized().await;

        let (callback_tx, mut callback_rx) = mpsc::unbounded_channel();
        let listener = BnHidDeviceListener::new_binder(
            MockListenerWithCallback { tx: callback_tx },
            binder::BinderFeatures::default(),
        );

        // Verify that registration returns the currently connected devices.
        let initial_devices = manager.registerListener(&listener).await.unwrap();
        assert_eq!(initial_devices.len(), 1);
        assert_eq!(initial_devices[0].hidrawPath, path_str);

        // Simulate a live hotplug event.
        let new_path = "/dev/hidraw1".to_string();
        let device1 = HidDeviceNative::new_for_test(HidDeviceInfo {
            hidrawPath: new_path.clone(),
            ..HidDeviceInfo::default()
        });
        native_manager.insert_device_for_test(&new_path, device1);

        // Verify the listener receives the live callback.
        let live_info = callback_rx.recv().await.expect("Should receive live callback");
        assert_eq!(live_info.hidrawPath, new_path);
    }

    #[tokio::test]
    async fn test_unregister_listener_permission_denied() {
        let mock_checker = Arc::new(MockPermissionChecker::new(false));
        let manager =
            HidManager::new_for_test(mock_checker.clone(), create_native_manager_for_test().await)
                .await;
        let listener: Strong<dyn IHidDeviceListener> =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default());
        let result = manager.unregisterListener(&listener).await;
        assert!(result.is_err());
        let status = result.unwrap_err();
        assert_eq!(status.exception_code(), binder::ExceptionCode::SECURITY);
    }

    #[tokio::test]
    async fn test_unregister_listener_permission_granted() {
        let mock_checker = Arc::new(MockPermissionChecker::new(true));
        let manager =
            HidManager::new_for_test(mock_checker.clone(), create_native_manager_for_test().await)
                .await;
        let listener: Strong<dyn IHidDeviceListener> =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default());
        let result = manager.unregisterListener(&listener).await;
        if let Err(e) = result {
            assert_ne!(e.exception_code(), binder::ExceptionCode::SECURITY);
        }
    }

    #[tokio::test]
    async fn test_open_permission_denied() {
        let mock_checker = Arc::new(MockPermissionChecker::new(false));
        let manager =
            HidManager::new_for_test(mock_checker.clone(), create_native_manager_for_test().await)
                .await;
        let token =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();

        let info = HidDeviceInfo::default();
        let result = manager.open(&info, "com.example.app", &token).await;
        assert!(result.is_err());
        let status = result.unwrap_err();
        assert_eq!(status.exception_code(), binder::ExceptionCode::SECURITY);
    }

    #[tokio::test]
    async fn test_open_permission_granted() {
        let mock_checker = Arc::new(MockPermissionChecker::new(true));
        let manager =
            HidManager::new_for_test(mock_checker.clone(), create_native_manager_for_test().await)
                .await;
        let token =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();

        let info = HidDeviceInfo::default();
        let calling_uid = binder::ThreadState::get_calling_uid();
        let user_id = multiuser_get_user_id(calling_uid);
        let permission_key = HidManager::get_device_permission_key(&info);
        manager.permission_store.grant_permission(
            user_id,
            "com.example.app",
            &permission_key,
            "Mock Device",
        );

        let result = manager.open(&info, "com.example.app", &token).await;
        if let Err(e) = result {
            assert_ne!(e.exception_code(), binder::ExceptionCode::SECURITY);
        }
    }

    #[tokio::test]
    async fn test_open_empty_package_name_fails() {
        let mock_checker = Arc::new(MockPermissionChecker::new(true));
        let manager =
            HidManager::new_for_test(mock_checker.clone(), create_native_manager_for_test().await)
                .await;
        let token =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();

        let info = HidDeviceInfo::default();
        let result = manager.open(&info, "", &token).await;
        assert!(result.is_err());
        let status = result.unwrap_err();
        assert_eq!(status.exception_code(), binder::ExceptionCode::SECURITY);
    }

    #[tokio::test]
    async fn test_close_permission_denied() {
        let mock_checker = Arc::new(MockPermissionChecker::new(false));
        let manager =
            HidManager::new_for_test(mock_checker.clone(), create_native_manager_for_test().await)
                .await;
        let info = HidDeviceInfo::default();
        let result = manager.close(&info).await;
        assert!(result.is_err());
        let status = result.unwrap_err();
        assert_eq!(status.exception_code(), binder::ExceptionCode::SECURITY);
    }

    #[tokio::test]
    async fn test_close_permission_granted() {
        use crate::hid_device_native::HidDeviceNative;
        use android_hardware_hid::aidl::android::hardware::hid::HidTransport::HidTransport;
        use std::fs::File;

        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("hidraw0");
        File::create(&file_path).unwrap();
        let path_str = file_path.to_str().unwrap().to_string();

        let device_info = HidDeviceInfo {
            vendorId: 0x1234,
            productId: 0x5678,
            physicalAddress: "fake".to_string(),
            uniqueId: "fake".to_string(),
            reportDescriptor: vec![0x01],
            transport: HidTransport::USB,
            name: "fake_dev".to_string(),
            hidrawPath: path_str.clone(),
        };

        let device = HidDeviceNative::new_for_test(device_info.clone());

        let native_manager = create_native_manager_for_test().await;
        native_manager.insert_device_for_test(&path_str, device);

        let mock_checker = Arc::new(MockPermissionChecker::new(true));
        let manager = HidManager::new_for_test(mock_checker.clone(), native_manager.clone()).await;

        let calling_uid = binder::ThreadState::get_calling_uid();
        let user_id = multiuser_get_user_id(calling_uid);
        let permission_key = HidManager::get_device_permission_key(&device_info);

        manager.permission_store.grant_permission(
            user_id,
            "com.example.app",
            &permission_key,
            "Mock Device",
        );

        let token =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();

        manager.open(&device_info, "com.example.app", &token).await.expect("Failed to open");

        let result = manager.close(&device_info).await;
        if let Err(e) = result {
            assert_ne!(e.exception_code(), binder::ExceptionCode::SECURITY);
        }
    }

    #[tokio::test]
    async fn test_send_feature_report_permission_denied() {
        let mock_checker = Arc::new(MockPermissionChecker::new(false));
        let manager =
            HidManager::new_for_test(mock_checker.clone(), create_native_manager_for_test().await)
                .await;
        let info = HidDeviceInfo::default();
        let report = AidlReport::default();
        let result = manager.sendFeatureReport(&info, &report).await;
        assert!(result.is_err());
        let status = result.unwrap_err();
        assert_eq!(status.exception_code(), binder::ExceptionCode::SECURITY);
    }

    #[tokio::test]
    async fn test_send_feature_report_permission_granted() {
        use crate::hid_device_native::HidDeviceNative;
        use android_hardware_hid::aidl::android::hardware::hid::HidTransport::HidTransport;
        use std::fs::File;

        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("hidraw0");
        File::create(&file_path).unwrap();
        let path_str = file_path.to_str().unwrap().to_string();

        let device_info = HidDeviceInfo {
            vendorId: 0x1234,
            productId: 0x5678,
            physicalAddress: "fake".to_string(),
            uniqueId: "fake".to_string(),
            reportDescriptor: vec![0x01],
            transport: HidTransport::USB,
            name: "fake_dev".to_string(),
            hidrawPath: path_str.clone(),
        };

        let device = HidDeviceNative::new_for_test(device_info.clone());

        let native_manager = create_native_manager_for_test().await;
        native_manager.insert_device_for_test(&path_str, device);

        let mock_checker = Arc::new(MockPermissionChecker::new(true));
        let manager = HidManager::new_for_test(mock_checker.clone(), native_manager.clone()).await;

        let calling_uid = binder::ThreadState::get_calling_uid();
        let user_id = multiuser_get_user_id(calling_uid);
        let permission_key = HidManager::get_device_permission_key(&device_info);

        manager.permission_store.grant_permission(
            user_id,
            "com.example.app",
            &permission_key,
            "Mock Device",
        );

        let token =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();

        manager.open(&device_info, "com.example.app", &token).await.expect("Failed to open");

        let report = AidlReport::default();
        let result = manager.sendFeatureReport(&device_info, &report).await;
        if let Err(e) = result {
            assert_ne!(e.exception_code(), binder::ExceptionCode::SECURITY);
        }
    }

    #[tokio::test]
    async fn test_get_feature_report_permission_denied() {
        let mock_checker = Arc::new(MockPermissionChecker::new(false));
        let manager =
            HidManager::new_for_test(mock_checker.clone(), create_native_manager_for_test().await)
                .await;
        let info = HidDeviceInfo::default();
        let result = manager.getFeatureReport(&info, 1).await;
        assert!(result.is_err());
        let status = result.unwrap_err();
        assert_eq!(status.exception_code(), binder::ExceptionCode::SECURITY);
    }

    #[tokio::test]
    async fn test_get_feature_report_permission_granted() {
        use crate::hid_device_native::HidDeviceNative;
        use android_hardware_hid::aidl::android::hardware::hid::HidTransport::HidTransport;
        use std::fs::File;

        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("hidraw0");
        File::create(&file_path).unwrap();
        let path_str = file_path.to_str().unwrap().to_string();

        let device_info = HidDeviceInfo {
            vendorId: 0x1234,
            productId: 0x5678,
            physicalAddress: "fake".to_string(),
            uniqueId: "fake".to_string(),
            reportDescriptor: vec![0x01],
            transport: HidTransport::USB,
            name: "fake_dev".to_string(),
            hidrawPath: path_str.clone(),
        };

        let device = HidDeviceNative::new_for_test(device_info.clone());

        let native_manager = create_native_manager_for_test().await;
        native_manager.insert_device_for_test(&path_str, device);

        let mock_checker = Arc::new(MockPermissionChecker::new(true));
        let manager = HidManager::new_for_test(mock_checker.clone(), native_manager.clone()).await;

        let calling_uid = binder::ThreadState::get_calling_uid();
        let user_id = multiuser_get_user_id(calling_uid);
        let permission_key = HidManager::get_device_permission_key(&device_info);

        manager.permission_store.grant_permission(
            user_id,
            "com.example.app",
            &permission_key,
            "Mock Device",
        );

        let token =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();

        manager.open(&device_info, "com.example.app", &token).await.expect("Failed to open");

        let result = manager.getFeatureReport(&device_info, 1).await;
        if let Err(e) = result {
            assert_ne!(e.exception_code(), binder::ExceptionCode::SECURITY);
        }
    }

    #[tokio::test]
    async fn test_send_output_report_permission_denied() {
        let mock_checker = Arc::new(MockPermissionChecker::new(false));
        let manager =
            HidManager::new_for_test(mock_checker.clone(), create_native_manager_for_test().await)
                .await;
        let info = HidDeviceInfo::default();
        let report = AidlReport::default();
        let result = manager.sendOutputReport(&info, &report).await;
        assert!(result.is_err());
        let status = result.unwrap_err();
        assert_eq!(status.exception_code(), binder::ExceptionCode::SECURITY);
    }

    #[tokio::test]
    async fn test_send_output_report_permission_granted() {
        use crate::hid_device_native::HidDeviceNative;
        use android_hardware_hid::aidl::android::hardware::hid::HidTransport::HidTransport;
        use std::fs::File;

        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("hidraw0");
        File::create(&file_path).unwrap();
        let path_str = file_path.to_str().unwrap().to_string();

        let device_info = HidDeviceInfo {
            vendorId: 0x1234,
            productId: 0x5678,
            physicalAddress: "fake".to_string(),
            uniqueId: "fake".to_string(),
            reportDescriptor: vec![0x01],
            transport: HidTransport::USB,
            name: "fake_dev".to_string(),
            hidrawPath: path_str.clone(),
        };

        let device = HidDeviceNative::new_for_test(device_info.clone());

        let native_manager = create_native_manager_for_test().await;
        native_manager.insert_device_for_test(&path_str, device);

        let mock_checker = Arc::new(MockPermissionChecker::new(true));
        let manager = HidManager::new_for_test(mock_checker.clone(), native_manager.clone()).await;

        let calling_uid = binder::ThreadState::get_calling_uid();
        let user_id = multiuser_get_user_id(calling_uid);
        let permission_key = HidManager::get_device_permission_key(&device_info);

        manager.permission_store.grant_permission(
            user_id,
            "com.example.app",
            &permission_key,
            "Mock Device",
        );

        let token =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();

        manager.open(&device_info, "com.example.app", &token).await.expect("Failed to open");

        let report = AidlReport::default();
        let result = manager.sendOutputReport(&device_info, &report).await;
        if let Err(e) = result {
            assert_ne!(e.exception_code(), binder::ExceptionCode::SECURITY);
        }
    }

    #[tokio::test]
    async fn test_get_devices_blocks_until_initialized() {
        use tokio::sync::mpsc;
        use tokio_stream::wrappers::UnboundedReceiverStream;
        use ueventd::device::Device;
        use ueventd::event::{DeviceEvent, DeviceType, EventType};

        let (tx, rx) = mpsc::unbounded_channel();
        let stream = UnboundedReceiverStream::new(rx).boxed();

        let mock_checker = Arc::new(MockPermissionChecker::new(true));
        let manager = Arc::new(
            HidManager::new(
                mock_checker,
                stream,
                Arc::new(crate::focus_tracker::FocusTracker::new_for_test()),
            )
            .await,
        );

        let manager_clone = manager.clone();
        let (result_tx, mut result_rx) = mpsc::unbounded_channel();

        // Spawn a task to call getDevices
        tokio::spawn(async move {
            let res = manager_clone.getDevices().await;
            let _ = result_tx.send(res);
        });

        // Wait a bit and check that getDevices hasn't resolved yet (it should be blocked)
        tokio::select! {
            _ = tokio::time::sleep(tokio::time::Duration::from_millis(100)) => {
                // Expected: timeout occurs because getDevices is blocked
            }
            _ = result_rx.recv() => {
                panic!("getDevices resolved before initialization was complete!");
            }
        }

        // Send InitDone event to unblock it
        let device = Device::default();
        tx.send(DeviceEvent {
            event_type: EventType::InitDone,
            device_type: DeviceType::Raw,
            device,
            extra_data: None,
        })
        .unwrap();

        // Now it should resolve
        tokio::select! {
            res = result_rx.recv() => {
                let res = res.unwrap();
                assert!(res.is_ok());
                let devices = res.unwrap();
                assert!(devices.is_empty());
            }
            _ = tokio::time::sleep(tokio::time::Duration::from_millis(500)) => {
                panic!("Timed out waiting for getDevices to resolve after InitDone!");
            }
        }
    }

    #[tokio::test]
    async fn test_permission_revocation_closes_device() {
        use crate::hid_device_native::HidDeviceNative;
        use android_hardware_hid::aidl::android::hardware::hid::HidTransport::HidTransport;
        use std::fs::File;

        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("hidraw0");
        File::create(&file_path).unwrap();
        let path_str = file_path.to_str().unwrap().to_string();

        // Create a fake device
        let device_info = HidDeviceInfo {
            vendorId: 0x1234,
            productId: 0x5678,
            physicalAddress: "fake".to_string(),
            uniqueId: "fake".to_string(),
            reportDescriptor: vec![0x01],
            transport: HidTransport::USB,
            name: "fake_dev".to_string(),
            hidrawPath: path_str.clone(),
        };

        let device = HidDeviceNative::new_for_test(device_info.clone());

        // Create HidManagerNative using public constructor and inject device
        let native_manager = create_native_manager_for_test().await;
        native_manager.insert_device_for_test(&path_str, device);

        // Create HidManager with MockPermissionChecker (initially succeeding)
        let mock_checker = Arc::new(MockPermissionChecker::new(true));
        let manager = HidManager::new_for_test(mock_checker.clone(), native_manager.clone()).await;

        let calling_uid = binder::ThreadState::get_calling_uid();
        let user_id = multiuser_get_user_id(calling_uid);
        let permission_key = HidManager::get_device_permission_key(&device_info);
        manager.permission_store.grant_permission(
            user_id,
            "com.example.app",
            &permission_key,
            "Mock Device",
        );

        let token =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();

        // 1. Open the device successfully
        manager.open(&device_info, "com.example.app", &token).await.expect("Failed to open");

        // Verify it is open and has owner using helpers
        assert!(native_manager.is_device_open_for_test(&path_str));
        assert!(native_manager.is_device_owned_for_test(&path_str));

        // 2. Toggle permission checker to fail (revoke permission)
        mock_checker.set_should_succeed(false);

        // 3. Call sendFeatureReport (should fail with SECURITY error)
        let report = AidlReport::default();
        let result = manager.sendFeatureReport(&device_info, &report).await;
        assert!(result.is_err());
        let status = result.unwrap_err();
        assert_eq!(status.exception_code(), binder::ExceptionCode::SECURITY);

        // 4. Verify the device is now closed and owner is cleared using helpers
        assert!(!native_manager.is_device_open_for_test(&path_str));
        assert!(!native_manager.is_device_owned_for_test(&path_str));
    }

    #[tokio::test]
    async fn test_client_death_closes_device() {
        use crate::hid_device_native::HidDeviceNative;
        use android_hardware_hid::aidl::android::hardware::hid::HidTransport::HidTransport;
        use std::fs::File;

        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("hidraw0");
        File::create(&file_path).unwrap();
        let path_str = file_path.to_str().unwrap().to_string();

        // Create a fake device
        let device_info = HidDeviceInfo {
            vendorId: 0x1234,
            productId: 0x5678,
            physicalAddress: "fake".to_string(),
            uniqueId: "fake".to_string(),
            reportDescriptor: vec![0x01],
            transport: HidTransport::USB,
            name: "fake_dev".to_string(),
            hidrawPath: path_str.clone(),
        };

        let device = HidDeviceNative::new_for_test(device_info.clone());

        // Create HidManagerNative using public constructor and inject device
        let native_manager = create_native_manager_for_test().await;
        native_manager.insert_device_for_test(&path_str, device);

        // Create HidManager with MockPermissionChecker
        let mock_checker = Arc::new(MockPermissionChecker::new(true));
        let manager = HidManager::new_for_test(mock_checker.clone(), native_manager.clone()).await;

        let calling_uid = binder::ThreadState::get_calling_uid();
        let user_id = multiuser_get_user_id(calling_uid);
        let permission_key = HidManager::get_device_permission_key(&device_info);
        manager.permission_store.grant_permission(
            user_id,
            "com.example.app",
            &permission_key,
            "Mock Device",
        );

        let token =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();

        // 1. Open the device successfully
        manager.open(&device_info, "com.example.app", &token).await.expect("Failed to open");

        // Verify it is open
        assert!(native_manager.is_device_open_for_test(&path_str));
        assert!(native_manager.is_device_owned_for_test(&path_str));

        // 2. Simulate client death by calling handle_owner_death directly on native_manager.
        let calling_uid = binder::ThreadState::get_calling_uid();
        native_manager.handle_owner_death(&device_info.hidrawPath, &token, calling_uid);

        // 3. Verify the device is now closed and owner is cleared
        assert!(!native_manager.is_device_open_for_test(&path_str));
        assert!(!native_manager.is_device_owned_for_test(&path_str));
    }

    #[tokio::test]
    async fn test_unauthorized_close_does_not_remove_death_recipient() {
        use crate::hid_device_native::{HidActiveSession, HidDeviceNative, HidDeviceOwner};
        use android_hardware_hid::aidl::android::hardware::hid::HidTransport::HidTransport;
        use std::fs::File;
        use std::os::fd::OwnedFd;

        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("hidraw0");
        File::create(&file_path).unwrap();
        let path_str = file_path.to_str().unwrap().to_string();

        // 1. Create a fake device
        let device_info = HidDeviceInfo {
            vendorId: 0x1234,
            productId: 0x5678,
            physicalAddress: "fake".to_string(),
            uniqueId: "fake".to_string(),
            reportDescriptor: vec![0x01],
            transport: HidTransport::USB,
            name: "fake_dev".to_string(),
            hidrawPath: path_str.clone(),
        };

        let device = HidDeviceNative::new_for_test(device_info.clone());

        // 2. Inject an active open session owned by UID 10000
        let fd: OwnedFd = File::open("/dev/null").unwrap().into();
        let token =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();
        let mock_death_recipient = DeathRecipient::new(move || {});
        let session = HidActiveSession {
            fd,
            owner: HidDeviceOwner {
                uid: 10000, // Legitimate owner UID
                package_name: "com.example.owner".to_string(),
            },
            token,
            death_recipient: mock_death_recipient,
            fmq: None,
            fmq_cancel_tx: None,
            fmq_terminating: false,
        };
        *device.session.lock().unwrap() = Some(session);

        // Create HidManagerNative using public constructor and inject device
        let native_manager = create_native_manager_for_test().await;
        native_manager.insert_device_for_test(&path_str, device);

        // Create HidManager with MockPermissionChecker (initially succeeding)
        let mock_checker = Arc::new(MockPermissionChecker::new(true));
        let manager = HidManager::new_for_test(mock_checker.clone(), native_manager.clone()).await;

        // 3. Grant permission specifically for package owner "com.example.owner" to bypass report checking
        let calling_uid = binder::ThreadState::get_calling_uid();
        let user_id = multiuser_get_user_id(calling_uid);
        let permission_key = HidManager::get_device_permission_key(&device_info);
        manager.permission_store.grant_permission(
            user_id,
            "com.example.owner",
            &permission_key,
            "Mock Device",
        );

        // 4. Attempt to close from unauthorized caller (uses test runner UID which is not 10000)
        let result = manager.close(&device_info).await;

        // Verify the close call failed due to UID ownership check
        assert!(result.is_err());

        // Verify the device remains open and owned in native_manager
        assert!(native_manager.is_device_open_for_test(&path_str));
    }

    struct MockPermissionManager {
        result_to_return: HidPermissionResult,
        delay_ms: Option<u64>,
    }

    impl binder::Interface for MockPermissionManager {}

    impl android_hardware_hid::aidl::android::hardware::hid::IHidPermissionManager::IHidPermissionManager for MockPermissionManager {
        fn requestPermission(
            &self,
            _info: &HidDeviceInfo,
            _calling_package: &str,
            _calling_uid: i32,
            callback: &binder::Strong<dyn android_hardware_hid::aidl::android::hardware::hid::IHidPermissionCallback::IHidPermissionCallback>,
        ) -> binder::Result<()> {
            let callback = callback.clone();
            let result = self.result_to_return;
            let delay = self.delay_ms;
            tokio::spawn(async move {
                if let Some(delay) = delay {
                    tokio::time::sleep(tokio::time::Duration::from_millis(delay)).await;
                }
                if let Err(e) = callback.onPermissionResult(result) {
                    log::error!("Failed to deliver permission result in mock: {:?}", e);
                }
            });
            Ok(())
        }
    }

    #[tokio::test]
    async fn test_open_permission_broker_granted() {
        use crate::hid_device_native::HidDeviceNative;
        use android_hardware_hid::aidl::android::hardware::hid::HidTransport::HidTransport;
        use std::fs::File;

        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("hidraw0");
        File::create(&file_path).unwrap();
        let path_str = file_path.to_str().unwrap().to_string();

        let device_info = HidDeviceInfo {
            vendorId: 0x1234,
            productId: 0x5678,
            physicalAddress: "fake".to_string(),
            uniqueId: "fake".to_string(),
            reportDescriptor: vec![0x01],
            transport: HidTransport::USB,
            name: "fake_dev".to_string(),
            hidrawPath: path_str.clone(),
        };

        let device = HidDeviceNative::new_for_test(device_info.clone());

        let mock_checker = Arc::new(MockPermissionChecker::new(true));
        let native_manager = create_native_manager_for_test().await;
        native_manager.insert_device_for_test(&path_str, device);
        let manager = HidManager::new_for_test(mock_checker, native_manager.clone()).await;

        let mock_perm_manager = android_hardware_hid::aidl::android::hardware::hid::IHidPermissionManager::BnHidPermissionManager::new_binder(
            MockPermissionManager {
                result_to_return: HidPermissionResult::GRANTED_ONCE,
                delay_ms: Some(10),
            },
            binder::BinderFeatures::default(),
        );
        manager.set_permission_manager_for_test(mock_perm_manager);

        let token =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();

        let result = manager.open(&device_info, "com.example.app", &token).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_open_permission_broker_denied() {
        use crate::hid_device_native::HidDeviceNative;

        let mock_checker = Arc::new(MockPermissionChecker::new(true));
        let native_manager = create_native_manager_for_test().await;

        let path_str = "fake_hidraw0".to_string();
        let info = HidDeviceInfo { hidrawPath: path_str.clone(), ..HidDeviceInfo::default() };
        let device = HidDeviceNative::new_for_test(info.clone());
        native_manager.insert_device_for_test(&path_str, device);

        let manager = HidManager::new_for_test(mock_checker, native_manager).await;

        let mock_perm_manager = android_hardware_hid::aidl::android::hardware::hid::IHidPermissionManager::BnHidPermissionManager::new_binder(
            MockPermissionManager {
                result_to_return: HidPermissionResult::DENIED,
                delay_ms: Some(10),
            },
            binder::BinderFeatures::default(),
        );
        manager.set_permission_manager_for_test(mock_perm_manager);

        let token =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();

        let result = manager.open(&info, "com.example.app", &token).await;
        assert!(result.is_err());
        let status = result.unwrap_err();
        assert_eq!(status.exception_code(), binder::ExceptionCode::SECURITY);
    }

    #[tokio::test]
    async fn test_open_permission_broker_timeout() {
        use crate::hid_device_native::HidDeviceNative;

        let mock_checker = Arc::new(MockPermissionChecker::new(true));
        let native_manager = create_native_manager_for_test().await;

        let path_str = "fake_hidraw0".to_string();
        let info = HidDeviceInfo { hidrawPath: path_str.clone(), ..HidDeviceInfo::default() };
        let device = HidDeviceNative::new_for_test(info.clone());
        native_manager.insert_device_for_test(&path_str, device);

        let manager = HidManager::new_for_test(mock_checker, native_manager).await;

        let mock_perm_manager = android_hardware_hid::aidl::android::hardware::hid::IHidPermissionManager::BnHidPermissionManager::new_binder(
            MockPermissionManager {
                result_to_return: HidPermissionResult::GRANTED_ONCE,
                delay_ms: Some(100),
            },
            binder::BinderFeatures::default(),
        );
        manager.set_permission_manager_for_test(mock_perm_manager);

        let token =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();

        let result = manager.open(&info, "com.example.app", &token).await;
        assert!(result.is_err());
        let status = result.unwrap_err();
        assert_eq!(status.service_specific_error(), IHidManager::ERROR_INTERNAL_ERROR);
    }

    #[tokio::test]
    async fn test_is_permission_granted_isolated() {
        let mock_checker = Arc::new(MockPermissionChecker::new(true));
        let manager =
            HidManager::new_for_test(mock_checker.clone(), create_native_manager_for_test().await)
                .await;

        let calling_uid = binder::ThreadState::get_calling_uid();
        let user_id = multiuser_get_user_id(calling_uid);
        let info = HidDeviceInfo::default();
        let permission_key = HidManager::get_device_permission_key(&info);

        // 1. Grant permission specifically for "com.example.app"
        manager.permission_store.grant_permission(
            user_id,
            "com.example.app",
            &permission_key,
            "Mock Device",
        );

        // 2. Verify that "com.example.app" now has permission granted
        assert!(manager.permission_store.is_permission_granted(
            user_id,
            "com.example.app",
            &permission_key
        ));

        // 3. Verify that "com.malicious.app" under the SAME user_id is denied access (strict isolation)
        assert!(!manager.permission_store.is_permission_granted(
            user_id,
            "com.malicious.app",
            &permission_key
        ));
    }

    #[tokio::test]
    async fn test_api_enforce_permission_revocation() {
        use crate::hid_device_native::HidDeviceNative;
        use android_hardware_hid::aidl::android::hardware::hid::HidTransport::HidTransport;
        use std::fs::File;

        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("hidraw0");
        File::create(&file_path).unwrap();
        let path_str = file_path.to_str().unwrap().to_string();

        // Create a mock device
        let device_info = HidDeviceInfo {
            vendorId: 0x1234,
            productId: 0x5678,
            physicalAddress: "fake".to_string(),
            uniqueId: "fake".to_string(),
            reportDescriptor: vec![0x01],
            transport: HidTransport::USB,
            name: "fake_dev".to_string(),
            hidrawPath: path_str.clone(),
        };

        let device = HidDeviceNative::new_for_test(device_info.clone());

        // Create HidManagerNative using public constructor and inject device
        let native_manager = create_native_manager_for_test().await;
        native_manager.insert_device_for_test(&path_str, device);

        // Create HidManager with MockPermissionChecker
        let mock_checker = Arc::new(MockPermissionChecker::new(true));
        let manager = HidManager::new_for_test(mock_checker.clone(), native_manager.clone()).await;

        let calling_uid = binder::ThreadState::get_calling_uid();
        let user_id = multiuser_get_user_id(calling_uid);
        let permission_key = HidManager::get_device_permission_key(&device_info);

        // 1. Grant permission and verify we are loaded/cached
        manager.permission_store.grant_permission(
            user_id,
            "com.example.app",
            &permission_key,
            "Mock Device",
        );

        let token =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();

        // 2. Open device successfully
        manager.open(&device_info, "com.example.app", &token).await.expect("Failed to open");
        assert!(native_manager.is_device_open_for_test(&path_str));

        // 3. Simulate dynamic permission revocation via updatePermission Binder API
        let mock_perm = HidDevicePermission {
            packageName: "com.example.app".to_string(),
            deviceKey: permission_key.clone(),
            deviceName: "Mock Device".to_string(),
        };
        manager.updatePermission(&mock_perm, false).await.expect("Failed to revoke");

        // 4. Call sendFeatureReport (should fail immediately with SECURITY device revoked exception)
        let report = AidlReport::default();
        let result = manager.sendFeatureReport(&device_info, &report).await;
        assert!(result.is_err());
        let status = result.unwrap_err();
        assert_eq!(status.exception_code(), binder::ExceptionCode::SECURITY);

        // 5. Verify device native ownership and socket connection are dynamically terminated/closed
        assert!(!native_manager.is_device_open_for_test(&path_str));
        assert!(!native_manager.is_device_owned_for_test(&path_str));

        // 6. Verify that the persistent permission was fully revoked from the store across threads
        assert!(!manager.permission_store.is_permission_granted(
            user_id,
            "com.example.app",
            &permission_key
        ));
        // And verify that attempting to reopen the device fails with SERVICE_SPECIFIC exception (since permission manager is not set in this test)
        let reopen_result = manager.open(&device_info, "com.example.app", &token).await;
        assert!(reopen_result.is_err());
        assert_eq!(
            reopen_result.unwrap_err().service_specific_error(),
            IHidManager::ERROR_INTERNAL_ERROR
        );
    }

    #[tokio::test]
    async fn test_session_permission_allows_reports_and_close() {
        use crate::hid_device_native::HidDeviceNative;
        use android_hardware_hid::aidl::android::hardware::hid::HidTransport::HidTransport;
        use std::fs::File;

        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("hidraw0");
        File::create(&file_path).unwrap();
        let path_str = file_path.to_str().unwrap().to_string();

        let device_info = HidDeviceInfo {
            vendorId: 0x1234,
            productId: 0x5678,
            physicalAddress: "fake".to_string(),
            uniqueId: "fake".to_string(),
            reportDescriptor: vec![0x01],
            transport: HidTransport::USB,
            name: "fake_dev".to_string(),
            hidrawPath: path_str.clone(),
        };

        let device = HidDeviceNative::new_for_test(device_info.clone());

        let native_manager = create_native_manager_for_test().await;
        native_manager.insert_device_for_test(&path_str, device);

        let mock_checker = Arc::new(MockPermissionChecker::new(true));
        let manager = HidManager::new_for_test(mock_checker.clone(), native_manager.clone()).await;

        let calling_uid = binder::ThreadState::get_calling_uid();
        let user_id = multiuser_get_user_id(calling_uid);
        let permission_key = HidManager::get_device_permission_key(&device_info);

        // 1. Simulate "Allow once" by granting temporary session permission
        manager.permission_store.grant_session_permission(
            user_id,
            "com.example.app",
            &permission_key,
        );

        let token =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();

        // 2. Open device successfully
        manager.open(&device_info, "com.example.app", &token).await.expect("Failed to open");
        assert!(native_manager.is_device_open_for_test(&path_str));

        // 3. Verify that get_granted_permissions (used by Settings) does NOT return session grants
        let settings_list =
            manager.permission_store.get_granted_permissions(user_id, "com.example.app");
        assert!(settings_list.is_empty());

        // 4. Call sendFeatureReport (should succeed permission check, returning InvalidState/DeviceNotFound rather than SecurityException)
        let report = AidlReport::default();
        let result = manager.sendFeatureReport(&device_info, &report).await;
        if let Err(status) = result {
            assert_ne!(status.exception_code(), binder::ExceptionCode::SECURITY);
        }

        // 5. Call close (should succeed without SecurityException)
        let close_result = manager.close(&device_info).await;
        if let Err(status) = close_result {
            assert_ne!(status.exception_code(), binder::ExceptionCode::SECURITY);
        }

        // 6. Verify that the session-only permission grant has been fully revoked upon close()
        assert!(!manager.permission_store.is_permission_granted(
            user_id,
            "com.example.app",
            &permission_key
        ));
    }

    #[tokio::test]
    async fn test_get_input_report_queue_unsupported_when_flag_disabled() {
        if android_hardware_input_flags::enable_hid_api_input_reports() {
            return;
        }
        let native = create_native_manager_for_test().await;
        let mock_checker = Arc::new(MockPermissionChecker::new(true));
        let manager = HidManager::new_for_test(mock_checker, native).await;
        let info = HidDeviceInfo::default();
        let res = manager.getInputReportQueue(&info).await;
        assert!(res.is_err());
        assert_eq!(res.unwrap_err().exception_code(), binder::ExceptionCode::UNSUPPORTED_OPERATION);
    }

    #[tokio::test]
    async fn test_get_input_report_queue_permission_denied() {
        if !android_hardware_input_flags::enable_hid_api_input_reports() {
            return;
        }

        let mock_checker = Arc::new(MockPermissionChecker::new(false));
        let manager =
            HidManager::new_for_test(mock_checker.clone(), create_native_manager_for_test().await)
                .await;

        let info = HidDeviceInfo::default();
        let result = manager.getInputReportQueue(&info).await;
        assert!(result.is_err());
        let status = result.unwrap_err();
        assert_eq!(status.exception_code(), binder::ExceptionCode::SECURITY);
    }

    #[tokio::test]
    async fn test_get_input_report_queue_permission_granted() {
        use crate::hid_device_native::HidDeviceNative;
        use std::fs::File;

        if !android_hardware_input_flags::enable_hid_api_input_reports() {
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("hidraw0");
        File::create(&file_path).unwrap();
        let path_str = file_path.to_str().unwrap().to_string();

        let native_manager = create_native_manager_for_test().await;
        let info = HidDeviceInfo { hidrawPath: path_str.clone(), ..HidDeviceInfo::default() };
        let device = HidDeviceNative::new_for_test(info.clone());
        native_manager.insert_device_for_test(&path_str, device);

        let mock_checker = Arc::new(MockPermissionChecker::new(true));
        let manager = HidManager::new_for_test(mock_checker.clone(), native_manager).await;
        let token =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();

        let calling_uid = binder::ThreadState::get_calling_uid();
        let user_id = multiuser_get_user_id(calling_uid);
        let permission_key = HidManager::get_device_permission_key(&info);
        manager.permission_store.grant_permission(
            user_id,
            "com.example.app",
            &permission_key,
            "Mock Device",
        );

        manager.open(&info, "com.example.app", &token).await.expect("Failed to open");

        let result = manager.getInputReportQueue(&info).await;
        if let Err(e) = result {
            assert_ne!(e.exception_code(), binder::ExceptionCode::SECURITY);
        }
    }
}
