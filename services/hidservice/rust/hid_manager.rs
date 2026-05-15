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
    AidlReport::AidlReport, HidDeviceInfo::HidDeviceInfo, IHidDeviceListener::IHidDeviceListener,
    IHidManager::IHidManagerAsyncServer,
};
use async_trait::async_trait;
use binder::{
    DeathRecipient, IBinder, Interface, Result as BinderResult, SpIBinder, Strong, ThreadState,
};
use futures::stream::BoxStream;
use std::collections::{BTreeMap, btree_map::Entry};
use std::sync::{Arc, Mutex, Weak};
use ueventd::event::DeviceEvent;

use crate::hid_manager_native::{HidDeviceNativeListener, HidManagerNative};
use crate::permission::PermissionChecker;
use std::any::Any;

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
    ) -> Self {
        HidManager {
            native_manager: HidManagerNative::new(stream).await,
            listener_map: Arc::new(Mutex::new(BTreeMap::new())),
            permission_checker,
        }
    }

    fn check_permission_and_enforce_revocation(
        &self,
        info: &HidDeviceInfo,
        package_name: Option<&str>,
    ) -> BinderResult<()> {
        if let Err(status) = self.permission_checker.check_permission(package_name) {
            if status.exception_code() == binder::ExceptionCode::SECURITY {
                log::warn!(
                    "Permission revoked for device {:?}. Revoking device ownership and closing.",
                    info.hidrawPath
                );
                let _ = self.native_manager.force_close_device(info);
            }
            return Err(status);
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
        }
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

        listener_binder.link_to_death(&mut death_recipient)?;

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
        self.permission_checker.check_permission(Some(calling_package))?;
        let calling_uid = ThreadState::get_calling_uid();

        let native_manager_clone = self.native_manager.clone();
        let path_clone = info.hidrawPath.clone();
        let closure_token = token.clone();
        let death_recipient = DeathRecipient::new(move || {
            native_manager_clone.handle_owner_death(&path_clone, &closure_token, calling_uid);
        });

        self.native_manager
            .open_device(info, calling_uid, calling_package.to_string(), token, death_recipient)
            .map_err(Into::into)
    }

    async fn close(&self, info: &HidDeviceInfo) -> BinderResult<()> {
        let package_name = self.native_manager.get_device_owner_package(info);
        self.check_permission_and_enforce_revocation(info, package_name.as_deref())?;
        let calling_uid = ThreadState::get_calling_uid();

        self.native_manager.close_device(info, calling_uid).map_err(Into::into)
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::permission::MockPermissionChecker;
    use android_hardware_hid::aidl::android::hardware::hid::IHidDeviceListener::{
        BnHidDeviceListener, IHidDeviceListener,
    };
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
        let manager = HidManager::new(Arc::new(MockPermissionChecker::new(enabled)), stream).await;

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

        // link_to_death fails with INVALID_OPERATION because we are using a local binder object.
        let res = manager.registerListener(&listener).await;

        match res {
            Ok(_) => panic!("registerListener unexpectedly succeeded."),
            Err(e) if e.transaction_error() == binder::StatusCode::INVALID_OPERATION => {
                // Since registration failed before insertion, we manually insert it
                // here so we can test the cleanup logic of the handler.
                let death_handler = HidDeathRecipientHandler {
                    weak_listener_map: Arc::downgrade(&manager.listener_map),
                    native_manager: manager.native_manager.clone(),
                };
                let listener_binder_clone = listener_binder.clone();
                let death_recipient = DeathRecipient::new(move || {
                    death_handler.destroy_listener(&listener_binder_clone);
                });
                let container = Arc::new(HidDeviceListenerContainer {
                    inner: listener.clone(),
                    _death_recipient: death_recipient,
                });
                manager.native_manager.register_listener(container.clone());
                manager.listener_map.lock().unwrap().insert(listener_binder.clone(), container);
            }
            Err(e) => panic!("Unexpected registration error: {:?}", e),
        }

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
        let manager = HidManager::new(mock_checker.clone(), futures::stream::empty().boxed()).await;
        let result = manager.getDevices().await;
        assert!(result.is_err());
        let status = result.unwrap_err();
        assert_eq!(status.exception_code(), binder::ExceptionCode::SECURITY);
    }

    #[tokio::test]
    async fn test_get_devices_permission_granted() {
        let mock_checker = Arc::new(MockPermissionChecker::new(true));
        let manager = HidManager::new(mock_checker.clone(), futures::stream::empty().boxed()).await;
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

        let device = HidDeviceNative {
            device_info: device_info.clone(),
            session: Arc::new(Mutex::new(None)),
        };

        let native_manager = HidManagerNative::new(stream).await;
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
        let device1 = HidDeviceNative {
            device_info: HidDeviceInfo { hidrawPath: new_path.clone(), ..HidDeviceInfo::default() },
            session: Arc::new(Mutex::new(None)),
        };
        native_manager.insert_device_for_test(&new_path, device1);

        // Verify the listener receives the live callback.
        let live_info = callback_rx.recv().await.expect("Should receive live callback");
        assert_eq!(live_info.hidrawPath, new_path);
    }

    #[tokio::test]
    async fn test_unregister_listener_permission_denied() {
        let mock_checker = Arc::new(MockPermissionChecker::new(false));
        let manager = HidManager::new(mock_checker.clone(), futures::stream::empty().boxed()).await;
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
        let manager = HidManager::new(mock_checker.clone(), futures::stream::empty().boxed()).await;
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
        let manager = HidManager::new(mock_checker.clone(), futures::stream::empty().boxed()).await;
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
        let manager = HidManager::new(mock_checker.clone(), futures::stream::empty().boxed()).await;
        let token =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();

        let info = HidDeviceInfo::default();
        let result = manager.open(&info, "com.example.app", &token).await;
        if let Err(e) = result {
            assert_ne!(e.exception_code(), binder::ExceptionCode::SECURITY);
        }
    }

    #[tokio::test]
    async fn test_open_empty_package_name_fails() {
        let mock_checker = Arc::new(MockPermissionChecker::new(true));
        let manager = HidManager::new(mock_checker.clone(), futures::stream::empty().boxed()).await;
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
        let manager = HidManager::new(mock_checker.clone(), futures::stream::empty().boxed()).await;
        let info = HidDeviceInfo::default();
        let result = manager.close(&info).await;
        assert!(result.is_err());
        let status = result.unwrap_err();
        assert_eq!(status.exception_code(), binder::ExceptionCode::SECURITY);
    }

    #[tokio::test]
    async fn test_close_permission_granted() {
        let mock_checker = Arc::new(MockPermissionChecker::new(true));
        let manager = HidManager::new(mock_checker.clone(), futures::stream::empty().boxed()).await;
        let info = HidDeviceInfo::default();
        let result = manager.close(&info).await;
        if let Err(e) = result {
            assert_ne!(e.exception_code(), binder::ExceptionCode::SECURITY);
        }
    }

    #[tokio::test]
    async fn test_send_feature_report_permission_denied() {
        let mock_checker = Arc::new(MockPermissionChecker::new(false));
        let manager = HidManager::new(mock_checker.clone(), futures::stream::empty().boxed()).await;
        let info = HidDeviceInfo::default();
        let report = AidlReport::default();
        let result = manager.sendFeatureReport(&info, &report).await;
        assert!(result.is_err());
        let status = result.unwrap_err();
        assert_eq!(status.exception_code(), binder::ExceptionCode::SECURITY);
    }

    #[tokio::test]
    async fn test_send_feature_report_permission_granted() {
        let mock_checker = Arc::new(MockPermissionChecker::new(true));
        let manager = HidManager::new(mock_checker.clone(), futures::stream::empty().boxed()).await;
        let info = HidDeviceInfo::default();
        let report = AidlReport::default();
        let result = manager.sendFeatureReport(&info, &report).await;
        if let Err(e) = result {
            assert_ne!(e.exception_code(), binder::ExceptionCode::SECURITY);
        }
    }

    #[tokio::test]
    async fn test_get_feature_report_permission_denied() {
        let mock_checker = Arc::new(MockPermissionChecker::new(false));
        let manager = HidManager::new(mock_checker.clone(), futures::stream::empty().boxed()).await;
        let info = HidDeviceInfo::default();
        let result = manager.getFeatureReport(&info, 1).await;
        assert!(result.is_err());
        let status = result.unwrap_err();
        assert_eq!(status.exception_code(), binder::ExceptionCode::SECURITY);
    }

    #[tokio::test]
    async fn test_get_feature_report_permission_granted() {
        let mock_checker = Arc::new(MockPermissionChecker::new(true));
        let manager = HidManager::new(mock_checker.clone(), futures::stream::empty().boxed()).await;
        let info = HidDeviceInfo::default();
        let result = manager.getFeatureReport(&info, 1).await;
        if let Err(e) = result {
            assert_ne!(e.exception_code(), binder::ExceptionCode::SECURITY);
        }
    }

    #[tokio::test]
    async fn test_send_output_report_permission_denied() {
        let mock_checker = Arc::new(MockPermissionChecker::new(false));
        let manager = HidManager::new(mock_checker.clone(), futures::stream::empty().boxed()).await;
        let info = HidDeviceInfo::default();
        let report = AidlReport::default();
        let result = manager.sendOutputReport(&info, &report).await;
        assert!(result.is_err());
        let status = result.unwrap_err();
        assert_eq!(status.exception_code(), binder::ExceptionCode::SECURITY);
    }

    #[tokio::test]
    async fn test_send_output_report_permission_granted() {
        let mock_checker = Arc::new(MockPermissionChecker::new(true));
        let manager = HidManager::new(mock_checker.clone(), futures::stream::empty().boxed()).await;
        let info = HidDeviceInfo::default();
        let report = AidlReport::default();
        let result = manager.sendOutputReport(&info, &report).await;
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
        let manager = Arc::new(HidManager::new(mock_checker, stream).await);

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
        use futures::StreamExt;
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

        let device = HidDeviceNative {
            device_info: device_info.clone(),
            session: Arc::new(Mutex::new(None)),
        };

        // Create HidManagerNative using public constructor and inject device
        let native_manager = HidManagerNative::new(futures::stream::empty().boxed()).await;
        native_manager.insert_device_for_test(&path_str, device);

        // Create HidManager with MockPermissionChecker (initially succeeding)
        let mock_checker = Arc::new(MockPermissionChecker::new(true));
        let manager = HidManager::new_for_test(mock_checker.clone(), native_manager.clone()).await;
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
        use futures::StreamExt;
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

        let device = HidDeviceNative {
            device_info: device_info.clone(),
            session: Arc::new(Mutex::new(None)),
        };

        // Create HidManagerNative using public constructor and inject device
        let native_manager = HidManagerNative::new(futures::stream::empty().boxed()).await;
        native_manager.insert_device_for_test(&path_str, device);

        // Create HidManager with MockPermissionChecker
        let mock_checker = Arc::new(MockPermissionChecker::new(true));
        let manager = HidManager::new_for_test(mock_checker.clone(), native_manager.clone()).await;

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
        use futures::StreamExt;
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

        let device = HidDeviceNative {
            device_info: device_info.clone(),
            session: Arc::new(Mutex::new(None)),
        };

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
        };
        *device.session.lock().unwrap() = Some(session);

        // Create HidManagerNative using public constructor and inject device
        let native_manager = HidManagerNative::new(futures::stream::empty().boxed()).await;
        native_manager.insert_device_for_test(&path_str, device);

        // Create HidManager with MockPermissionChecker (initially succeeding)
        let mock_checker = Arc::new(MockPermissionChecker::new(true));
        let manager = HidManager::new_for_test(mock_checker.clone(), native_manager.clone()).await;

        // 4. Attempt to close from unauthorized caller (uses test runner UID which is not 10000)
        let result = manager.close(&device_info).await;

        // Verify the close call failed due to UID ownership check
        assert!(result.is_err());

        // Verify the device remains open and owned in native_manager
        assert!(native_manager.is_device_open_for_test(&path_str));
    }
}
