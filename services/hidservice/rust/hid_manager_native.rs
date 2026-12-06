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
use crate::device_events_handler::DeviceEventCallback;
use crate::hid_device_native::HidDeviceNative;
use android_hardware_hid::aidl::android::hardware::hid::{
    AidlReport::AidlReport, HidDeviceInfo::HidDeviceInfo, HidReportPacket::HidReportPacket,
};
use fmq::{MQDescriptor, SynchronizedReadWrite};

use crate::error::{HidError, HidResult};
use anyhow::Result;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::device_events_handler::DeviceEventsHandler;
use futures::stream::BoxStream;
use ueventd::event::DeviceEvent;

#[cfg(test)]
use mockall::automock;

use std::any::Any;

#[cfg_attr(test, automock)]
pub trait HidDeviceNativeFactory {
    fn create_from_path(&self, path: &str) -> Result<HidDeviceNative>;
}

struct DeviceFactory {
    focus_tracker: Arc<crate::focus_tracker::FocusTracker>,
}
impl HidDeviceNativeFactory for DeviceFactory {
    fn create_from_path(&self, path: &str) -> Result<HidDeviceNative> {
        HidDeviceNative::from_path(path, self.focus_tracker.clone())
    }
}
/// Trait for native HID device listeners.
#[cfg_attr(test, automock)]
pub trait HidDeviceNativeListener: Any + Send + Sync + 'static {
    fn on_device_added(&self, info: &HidDeviceInfo);
    fn on_device_removed(&self, info: &HidDeviceInfo);
    fn equals(&self, other: &dyn HidDeviceNativeListener) -> bool;
}

use binder::{DeathRecipient, SpIBinder};

#[derive(Clone)]
pub struct HidManagerNative {
    hidraw_devices: Arc<Mutex<HashMap<String, HidDeviceNative>>>,
    factory: Arc<dyn HidDeviceNativeFactory + Send + Sync>,
    listeners: Arc<Mutex<Vec<Arc<dyn HidDeviceNativeListener>>>>,
    initialized: Arc<Mutex<bool>>,
    init_notifier: Arc<tokio::sync::Notify>,
}

impl HidManagerNative {
    /// Returns an instance of HidManagerNative
    pub async fn new(
        stream: BoxStream<'static, DeviceEvent>,
        focus_tracker: Arc<crate::focus_tracker::FocusTracker>,
    ) -> Self {
        let instance = HidManagerNative {
            hidraw_devices: Arc::new(Mutex::new(HashMap::new())),
            factory: Arc::new(DeviceFactory { focus_tracker }),
            listeners: Arc::new(Mutex::new(Vec::new())),
            initialized: Arc::new(Mutex::new(false)),
            init_notifier: Arc::new(tokio::sync::Notify::new()),
        };

        // TODO: b/496259912 - Investigate SysfsWatcher and monitoring /sys/class/hidraw
        DeviceEventsHandler::start_new(
            stream,
            Box::new(instance.clone()) as Box<dyn DeviceEventCallback + Send>,
        )
        .await;

        instance
    }

    pub fn get_devices(&self) -> Vec<HidDeviceInfo> {
        let node_map = self.hidraw_devices.lock().unwrap();
        node_map.values().map(|native_dev| native_dev.device_info.clone()).collect()
    }

    pub async fn wait_until_initialized(&self) {
        let notified = self.init_notifier.notified();
        if *self.initialized.lock().unwrap() {
            return;
        }
        notified.await;
    }

    pub fn register_listener(&self, listener: Arc<dyn HidDeviceNativeListener>) {
        self.listeners.lock().unwrap().push(listener);
    }

    pub fn unregister_listener(&self, listener: &Arc<dyn HidDeviceNativeListener>) {
        let mut listeners = self.listeners.lock().unwrap();
        let target: &dyn HidDeviceNativeListener = listener.as_ref();
        listeners.retain(|l| !l.equals(target));
    }

    #[cfg(test)]
    pub fn get_listener_count(&self) -> usize {
        self.listeners.lock().unwrap().len()
    }

    pub fn get_device_owner_package(&self, info: &HidDeviceInfo) -> Option<String> {
        let devices = self.hidraw_devices.lock().unwrap();
        devices.get(&info.hidrawPath).and_then(|dev| {
            dev.session.lock().unwrap().as_ref().map(|s| s.owner.package_name.clone())
        })
    }

    pub fn get_device_info(&self, path: &str) -> Option<HidDeviceInfo> {
        let devices = self.hidraw_devices.lock().unwrap();
        devices.get(path).map(|dev| dev.device_info.clone())
    }

    #[cfg(test)]
    pub(crate) fn insert_device_for_test(&self, path: &str, dev: HidDeviceNative) {
        self.hidraw_devices.lock().unwrap().insert(path.to_string(), dev.clone());
        let listeners = self.listeners.lock().unwrap().clone();
        for listener in listeners {
            listener.on_device_added(&dev.device_info);
        }
    }

    #[cfg(test)]
    pub(crate) fn is_device_open_for_test(&self, path: &str) -> bool {
        let devices = self.hidraw_devices.lock().unwrap();
        devices.get(path).is_some_and(|dev| dev.session.lock().unwrap().is_some())
    }

    #[cfg(test)]
    pub(crate) fn is_device_owned_for_test(&self, path: &str) -> bool {
        let devices = self.hidraw_devices.lock().unwrap();
        devices.get(path).is_some_and(|dev| dev.session.lock().unwrap().is_some())
    }

    pub fn open_device(
        &self,
        info: &HidDeviceInfo,
        calling_uid: u32,
        calling_package: String,
        token: &SpIBinder,
        death_recipient: DeathRecipient,
    ) -> HidResult<()> {
        let mut devices = self.hidraw_devices.lock().unwrap();
        let Some(dev) = devices.get_mut(&info.hidrawPath) else {
            return Err(HidError::DeviceNotFound(info.hidrawPath.clone()));
        };

        if (dev.device_info.vendorId != info.vendorId)
            || (dev.device_info.productId != info.productId)
        {
            return Err(HidError::DeviceMismatch {
                path: info.hidrawPath.clone(),
                expected_vendor: info.vendorId,
                expected_product: info.productId,
                found_vendor: dev.device_info.vendorId,
                found_product: dev.device_info.productId,
            });
        }

        dev.open(calling_uid, calling_package, token.clone(), death_recipient)
    }

    pub fn close_device(&self, info: &HidDeviceInfo, calling_uid: u32) -> HidResult<()> {
        let mut devices = self.hidraw_devices.lock().unwrap();
        let Some(dev) = devices.get_mut(&info.hidrawPath) else {
            return Err(HidError::DeviceNotFound(info.hidrawPath.clone()));
        };
        dev.close(calling_uid)
    }

    pub fn force_close_device(&self, info: &HidDeviceInfo) -> HidResult<()> {
        let mut devices = self.hidraw_devices.lock().unwrap();
        let Some(dev) = devices.get_mut(&info.hidrawPath) else {
            return Err(HidError::DeviceNotFound(info.hidrawPath.clone()));
        };
        let mut session = dev.session.lock().unwrap();
        *session = None;
        Ok(())
    }

    pub fn handle_owner_death(&self, path: &str, dead_token: &SpIBinder, _uid: u32) {
        log::info!("Owner of device {} died, cleaning up.", path);

        let mut devices = self.hidraw_devices.lock().unwrap();
        let Some(dev) = devices.get_mut(path) else {
            log::error!("Device not found on owner death: {}", path);
            return;
        };

        let mut session = dev.session.lock().unwrap();
        if session.as_ref().is_some_and(|s| s.token == *dead_token) {
            *session = None;
        }
    }

    pub fn send_feature_report(
        &self,
        info: &HidDeviceInfo,
        report: &AidlReport,
        calling_uid: u32,
    ) -> HidResult<()> {
        let dev = self.hidraw_devices.lock().unwrap().get(&info.hidrawPath).cloned();
        if let Some(dev) = dev {
            dev.send_feature_report(report, calling_uid)
        } else {
            Err(HidError::DeviceNotFound(info.hidrawPath.clone()))
        }
    }

    pub fn get_feature_report(
        &self,
        info: &HidDeviceInfo,
        report_id: i32,
        calling_uid: u32,
    ) -> HidResult<AidlReport> {
        let dev = self.hidraw_devices.lock().unwrap().get(&info.hidrawPath).cloned();
        if let Some(dev) = dev {
            dev.get_feature_report(report_id, calling_uid)
        } else {
            Err(HidError::DeviceNotFound(info.hidrawPath.clone()))
        }
    }

    pub fn send_output_report(
        &self,
        info: &HidDeviceInfo,
        report: &AidlReport,
        calling_uid: u32,
    ) -> HidResult<()> {
        let dev = self.hidraw_devices.lock().unwrap().get(&info.hidrawPath).cloned();
        if let Some(dev) = dev {
            dev.send_output_report(report, calling_uid)
        } else {
            Err(HidError::DeviceNotFound(info.hidrawPath.clone()))
        }
    }

    pub fn get_input_report_queue(
        &self,
        info: &HidDeviceInfo,
        calling_uid: u32,
    ) -> HidResult<MQDescriptor<HidReportPacket, SynchronizedReadWrite>> {
        let dev = self.hidraw_devices.lock().unwrap().get(&info.hidrawPath).cloned();
        if let Some(dev) = dev {
            dev.get_input_report_queue(calling_uid)
        } else {
            Err(HidError::DeviceNotFound(info.hidrawPath.clone()))
        }
    }

    pub fn release_input_report_queue(
        &self,
        info: &HidDeviceInfo,
        calling_uid: u32,
    ) -> HidResult<()> {
        let dev = self.hidraw_devices.lock().unwrap().get(&info.hidrawPath).cloned();
        if let Some(dev) = dev {
            dev.release_input_report_queue(calling_uid)
        } else {
            Err(HidError::DeviceNotFound(info.hidrawPath.clone()))
        }
    }
}

impl DeviceEventCallback for HidManagerNative {
    fn on_device_added(&mut self, devnode_str: &str) {
        match self.factory.create_from_path(devnode_str) {
            Ok(dev) => {
                log::info!("Created new device from path : {}", devnode_str);
                self.hidraw_devices.lock().unwrap().insert(devnode_str.to_string(), dev.clone());
                let listeners = self.listeners.lock().unwrap().clone();
                for listener in listeners {
                    listener.on_device_added(&dev.device_info);
                }
            }
            Err(e) => {
                log::error!("Failed to create device at location {}: {}", devnode_str, e)
            }
        }
    }

    fn on_device_removed(&mut self, devnode_str: &str) {
        let dev = self.hidraw_devices.lock().unwrap().remove(devnode_str);
        if let Some(dev) = dev {
            log::info!("Removed device from path: {}", devnode_str);

            let listeners = self.listeners.lock().unwrap().clone();
            for listener in listeners {
                listener.on_device_removed(&dev.device_info);
            }
        } else {
            log::warn!("Tried to remove non-existent device at path: {}", devnode_str);
        }
    }

    fn on_initial_enumeration_complete(&mut self) {
        log::info!("Initial device enumeration complete.");
        *self.initialized.lock().unwrap() = true;
        self.init_notifier.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use android_hardware_hid::aidl::android::hardware::hid::{
        HidTransport::HidTransport, IHidDeviceListener::BnHidDeviceListener,
        IHidDeviceListener::IHidDeviceListener,
    };
    use binder::{self, Interface, Result as BinderResult};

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

    fn create_fake_device(name: &str, path: &str) -> HidDeviceNative {
        HidDeviceNative::new_for_test(HidDeviceInfo {
            vendorId: 0x1234,
            productId: 0x5678,
            physicalAddress: "fake".to_string(),
            uniqueId: "fake".to_string(),
            reportDescriptor: vec![0x01],
            transport: HidTransport::USB,
            name: name.to_string(),
            hidrawPath: path.to_string(),
        })
    }

    fn create_manager(
        devices: HashMap<String, HidDeviceNative>,
        factory: Arc<dyn HidDeviceNativeFactory + Send + Sync>,
    ) -> HidManagerNative {
        HidManagerNative {
            hidraw_devices: Arc::new(Mutex::new(devices)),
            factory,
            listeners: Arc::new(Mutex::new(Vec::new())),
            initialized: Arc::new(Mutex::new(true)),
            init_notifier: Arc::new(tokio::sync::Notify::new()),
        }
    }

    #[test]
    fn test_on_device_added_success() {
        let mut mock_factory = MockHidDeviceNativeFactory::new();
        let path = "/dev/hidraw0";
        let device = create_fake_device("test_dev", path);
        let device_clone = device.clone();

        mock_factory
            .expect_create_from_path()
            .with(mockall::predicate::eq(path))
            .times(1)
            .returning(move |_| Ok(device_clone.clone()));

        let mut manager = create_manager(HashMap::new(), Arc::new(mock_factory));

        manager.on_device_added(path);

        let devices = manager.get_devices();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].name, "test_dev");
        assert_eq!(devices[0].hidrawPath, path);
    }

    #[test]
    fn test_on_device_added_failure() {
        let mut mock_factory = MockHidDeviceNativeFactory::new();
        let path = "/dev/hidraw0";

        mock_factory
            .expect_create_from_path()
            .with(mockall::predicate::eq(path))
            .times(1)
            .returning(|_| Err(anyhow::anyhow!("Mock failure")));

        let mut manager = create_manager(HashMap::new(), Arc::new(mock_factory));

        manager.on_device_added(path);

        assert!(manager.get_devices().is_empty());
    }

    #[test]
    fn test_on_device_removed() {
        let mock_factory = MockHidDeviceNativeFactory::new();
        let mut devices = HashMap::new();
        let path = "/dev/hidraw0";
        devices.insert(path.to_string(), create_fake_device("dev0", path));

        let mut manager = create_manager(devices, Arc::new(mock_factory));

        assert_eq!(manager.get_devices().len(), 1);

        manager.on_device_removed(path);

        assert!(manager.get_devices().is_empty());
    }

    #[test]
    fn test_register_unregister_listener() {
        let manager = create_manager(HashMap::new(), Arc::new(MockHidDeviceNativeFactory::new()));

        let mut mock_listener = MockHidDeviceNativeListener::new();
        // unregister_listener calls equals, so set expectation for it
        mock_listener.expect_equals().returning(|_| true);

        let listener: Arc<dyn HidDeviceNativeListener> = Arc::new(mock_listener);

        manager.register_listener(listener.clone());
        assert_eq!(manager.listeners.lock().unwrap().len(), 1);

        manager.unregister_listener(&listener);
        assert_eq!(manager.listeners.lock().unwrap().len(), 0);
    }

    #[test]
    fn test_listener_notification_on_add_remove() {
        let mut mock_factory = MockHidDeviceNativeFactory::new();
        let path = "/dev/hidraw0";
        let device = create_fake_device("test_dev", path);
        let device_clone = device.clone();

        mock_factory
            .expect_create_from_path()
            .with(mockall::predicate::eq(path))
            .times(1)
            .returning(move |_| Ok(device_clone.clone()));

        let mut manager = create_manager(HashMap::new(), Arc::new(mock_factory));

        let mut mock_listener = MockHidDeviceNativeListener::new();
        mock_listener.expect_on_device_added().times(1).returning(|_| ());
        mock_listener.expect_on_device_removed().times(1).returning(|_| ());

        let listener: Arc<dyn HidDeviceNativeListener> = Arc::new(mock_listener);
        manager.register_listener(listener.clone());

        // Test notification on add
        manager.on_device_added(path);

        // Test notification on remove
        manager.on_device_removed(path);
    }

    #[test]
    fn test_open_close_device_success() {
        use std::fs::File;
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("hidraw0");
        File::create(&file_path).unwrap();
        let path_str = file_path.to_str().unwrap().to_string();

        let device = create_fake_device("test_dev", &path_str);
        let mut devices = HashMap::new();
        devices.insert(path_str.clone(), device.clone());

        let manager = create_manager(devices, Arc::new(MockHidDeviceNativeFactory::new()));

        // Test open_device
        let token =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();
        let mock_recipient = DeathRecipient::new(move || {});
        manager
            .open_device(
                &device.device_info,
                123,
                "com.example.app".to_string(),
                &token,
                mock_recipient,
            )
            .expect("Failed to open device");
        // Check the device in the manager's map
        assert!(
            manager
                .hidraw_devices
                .lock()
                .unwrap()
                .get(&path_str)
                .unwrap()
                .session
                .lock()
                .unwrap()
                .is_some()
        );

        // Test close_device
        manager.close_device(&device.device_info, 123).expect("Failed to close device");
        assert!(
            manager
                .hidraw_devices
                .lock()
                .unwrap()
                .get(&path_str)
                .unwrap()
                .session
                .lock()
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn test_open_device_info_mismatch() {
        let path = "/dev/hidraw0";
        let device = create_fake_device("test_dev", path);
        let mut devices = HashMap::new();
        devices.insert(path.to_string(), device.clone());

        let manager = create_manager(devices, Arc::new(MockHidDeviceNativeFactory::new()));

        let mut mismatch_info = device.device_info.clone();
        mismatch_info.vendorId = 0x9999; // Different vendorId

        let token =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();
        let mock_recipient = DeathRecipient::new(move || {});
        let result = manager.open_device(
            &mismatch_info,
            123,
            "com.example.app".to_string(),
            &token,
            mock_recipient,
        );
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), HidError::DeviceMismatch { .. }));
    }

    #[test]
    fn test_open_close_device_not_found() {
        let manager = create_manager(HashMap::new(), Arc::new(MockHidDeviceNativeFactory::new()));

        let device_info = HidDeviceInfo {
            vendorId: 0,
            productId: 0,
            physicalAddress: "".to_string(),
            uniqueId: "".to_string(),
            reportDescriptor: vec![],
            transport: HidTransport::USB,
            name: "".to_string(),
            hidrawPath: "/dev/nonexistent".to_string(),
        };

        let token =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();
        let mock_recipient = DeathRecipient::new(move || {});
        assert!(matches!(
            manager
                .open_device(
                    &device_info,
                    123,
                    "com.example.app".to_string(),
                    &token,
                    mock_recipient
                )
                .unwrap_err(),
            HidError::DeviceNotFound(_)
        ));
        assert!(matches!(
            manager.close_device(&device_info, 123).unwrap_err(),
            HidError::DeviceNotFound(_)
        ));
    }

    #[test]
    fn test_send_feature_report_not_found() {
        let manager = create_manager(HashMap::new(), Arc::new(MockHidDeviceNativeFactory::new()));

        let device_info = HidDeviceInfo {
            hidrawPath: "/dev/nonexistent".to_string(),
            ..HidDeviceInfo::default()
        };
        let report = AidlReport::default();

        let result = manager.send_feature_report(&device_info, &report, 123);
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), HidError::DeviceNotFound(_)));
    }

    #[test]
    fn test_get_feature_report_not_found() {
        let manager = create_manager(HashMap::new(), Arc::new(MockHidDeviceNativeFactory::new()));

        let device_info = HidDeviceInfo {
            hidrawPath: "/dev/nonexistent".to_string(),
            ..HidDeviceInfo::default()
        };

        let result = manager.get_feature_report(&device_info, 1, 123);
        assert!(result.is_err());
        assert!(matches!(result, Err(HidError::DeviceNotFound(_))));
    }

    #[test]
    fn test_send_output_report_not_found() {
        let manager = create_manager(HashMap::new(), Arc::new(MockHidDeviceNativeFactory::new()));

        let device_info = HidDeviceInfo {
            hidrawPath: "/dev/nonexistent".to_string(),
            ..HidDeviceInfo::default()
        };
        let report = AidlReport::default();

        let result = manager.send_output_report(&device_info, &report, 123);
        assert!(result.is_err());
        assert!(matches!(result, Err(HidError::DeviceNotFound(_))));
    }

    #[test]
    fn test_send_feature_report_found_but_not_open() {
        let path = "/dev/hidraw0";
        let device = create_fake_device("test_dev", path);
        let mut devices = HashMap::new();
        devices.insert(path.to_string(), device.clone());

        let manager = create_manager(devices, Arc::new(MockHidDeviceNativeFactory::new()));

        let report = AidlReport::default();
        let result = manager.send_feature_report(&device.device_info, &report, 123);
        assert!(result.is_err());
        assert!(matches!(result, Err(HidError::InvalidState(_))));
    }

    #[test]
    fn test_get_feature_report_found_but_not_open() {
        let path = "/dev/hidraw0";
        let device = create_fake_device("test_dev", path);
        let mut devices = HashMap::new();
        devices.insert(path.to_string(), device.clone());

        let manager = create_manager(devices, Arc::new(MockHidDeviceNativeFactory::new()));

        let result = manager.get_feature_report(&device.device_info, 1, 123);
        assert!(result.is_err());
        assert!(matches!(result, Err(HidError::InvalidState(_))));
    }

    #[test]
    fn test_send_output_report_found_but_not_open() {
        let path = "/dev/hidraw0";
        let device = create_fake_device("test_dev", path);
        let mut devices = HashMap::new();
        devices.insert(path.to_string(), device.clone());

        let manager = create_manager(devices, Arc::new(MockHidDeviceNativeFactory::new()));

        let report = AidlReport::default();
        let result = manager.send_output_report(&device.device_info, &report, 123);
        assert!(result.is_err());
        assert!(matches!(result, Err(HidError::InvalidState(_))));
    }

    #[test]
    fn test_send_feature_report_found_and_open() {
        use std::fs::File;
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("hidraw0");
        File::create(&file_path).unwrap();
        let path_str = file_path.to_str().unwrap().to_string();

        let device = create_fake_device("test_dev", &path_str);
        let mut devices = HashMap::new();
        devices.insert(path_str.clone(), device.clone());

        let manager = create_manager(devices, Arc::new(MockHidDeviceNativeFactory::new()));

        let token =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();
        let mock_recipient = DeathRecipient::new(move || {});
        manager
            .open_device(
                &device.device_info,
                123,
                "com.example.app".to_string(),
                &token,
                mock_recipient,
            )
            .expect("Failed to open");

        let report = AidlReport::default();
        let result = manager.send_feature_report(&device.device_info, &report, 123);
        // It should be an error because we are calling ioctl on a regular file,
        // but it shouldn't be "Device not found" or "Device is not open".
        assert!(result.is_err());
        assert!(!matches!(result, Err(HidError::DeviceNotFound(_))));
        assert!(!matches!(result, Err(HidError::InvalidState(_))));
    }

    #[test]
    fn test_get_feature_report_found_and_open() {
        use std::fs::File;
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("hidraw0");
        File::create(&file_path).unwrap();
        let path_str = file_path.to_str().unwrap().to_string();

        let device = create_fake_device("test_dev", &path_str);
        let mut devices = HashMap::new();
        devices.insert(path_str.clone(), device.clone());

        let manager = create_manager(devices, Arc::new(MockHidDeviceNativeFactory::new()));

        let token =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();
        let mock_recipient = DeathRecipient::new(move || {});
        manager
            .open_device(
                &device.device_info,
                123,
                "com.example.app".to_string(),
                &token,
                mock_recipient,
            )
            .expect("Failed to open");

        let result = manager.get_feature_report(&device.device_info, 1, 123);
        assert!(result.is_err());
        assert!(!matches!(result, Err(HidError::DeviceNotFound(_))));
        assert!(!matches!(result, Err(HidError::InvalidState(_))));
    }

    #[test]
    fn test_send_output_report_found_and_open() {
        use std::fs::File;
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("hidraw0");
        File::create(&file_path).unwrap();
        let path_str = file_path.to_str().unwrap().to_string();

        let device = create_fake_device("test_dev", &path_str);
        let mut devices = HashMap::new();
        devices.insert(path_str.clone(), device.clone());

        let manager = create_manager(devices, Arc::new(MockHidDeviceNativeFactory::new()));

        let token =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();
        let mock_recipient = DeathRecipient::new(move || {});
        manager
            .open_device(
                &device.device_info,
                123,
                "com.example.app".to_string(),
                &token,
                mock_recipient,
            )
            .expect("Failed to open");

        let report = AidlReport::default();
        let result = manager.send_output_report(&device.device_info, &report, 123);
        assert!(result.is_err());
        assert!(!matches!(result, Err(HidError::DeviceNotFound(_))));
        assert!(!matches!(result, Err(HidError::InvalidState(_))));
    }

    #[tokio::test]
    async fn test_stream_remove_device_integration() {
        use futures::StreamExt;
        use std::path::Path;
        use tokio::sync::mpsc;
        use tokio_stream::wrappers::UnboundedReceiverStream;
        use ueventd::device::Device;
        use ueventd::event::{DeviceEvent, DeviceType, EventType};
        use ueventd::mock_sysfs::{MockSysfs, SysfsFile};

        let (tx, rx) = mpsc::unbounded_channel();
        let stream = UnboundedReceiverStream::new(rx).boxed();

        let manager = HidManagerNative::new(
            stream,
            Arc::new(crate::focus_tracker::FocusTracker::new_for_test()),
        )
        .await;

        // Insert a fake device to be removed
        let path = "/dev/hidraw0";
        let device = create_fake_device("test_dev", path);
        manager.hidraw_devices.lock().unwrap().insert(path.to_string(), device);

        assert_eq!(manager.get_devices().len(), 1);

        // Setup mock listener to expect remove notification
        let mut mock_listener = MockHidDeviceNativeListener::new();
        mock_listener.expect_on_device_removed().times(1).returning(|_| ());
        manager.register_listener(Arc::new(mock_listener));

        // Inject remove event
        let sysfs = SysfsFile::Dir(HashMap::from([(
            "mock_device",
            SysfsFile::Dir(HashMap::from([("uevent", SysfsFile::RegularFile(""))])),
        )]));
        let mock_sysfs = MockSysfs::new(sysfs).unwrap();
        let sysfs_path = mock_sysfs.path().join("mock_device");
        let uevent_device = Device::with_root_and_syspath(mock_sysfs.path(), &sysfs_path).unwrap();

        tx.send(DeviceEvent {
            event_type: EventType::Remove,
            device_type: DeviceType::DeviceNode { devnode_path: Path::new(path).to_path_buf() },
            device: uevent_device,
            extra_data: None,
        })
        .unwrap();

        // Wait a bit for the handler to process
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;

        assert!(manager.get_devices().is_empty());
    }

    #[test]
    fn test_get_input_report_queue_not_found() {
        let manager = create_manager(HashMap::new(), Arc::new(MockHidDeviceNativeFactory::new()));

        let device_info = HidDeviceInfo {
            hidrawPath: "/dev/nonexistent".to_string(),
            ..HidDeviceInfo::default()
        };

        let result = manager.get_input_report_queue(&device_info, 123);
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), HidError::DeviceNotFound(_)));
    }

    #[test]
    fn test_get_input_report_queue_found_but_not_open() {
        let path = "/dev/hidraw0";
        let device = create_fake_device("test_dev", path);
        let mut devices = HashMap::new();
        devices.insert(path.to_string(), device.clone());

        let manager = create_manager(devices, Arc::new(MockHidDeviceNativeFactory::new()));

        let result = manager.get_input_report_queue(&device.device_info, 123);
        assert!(result.is_err());
        assert!(matches!(result, Err(HidError::InvalidState(_))));
    }

    #[tokio::test]
    async fn test_get_input_report_queue_found_and_open_success() {
        if !android_hardware_input_flags::enable_hid_api_input_reports() {
            return;
        }
        use crate::hid_device_native::{HidActiveSession, HidDeviceOwner};
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;
        let path_str = "/dev/hidraw0".to_string();
        let device = create_fake_device("test_dev", &path_str);

        let (_writer, reader) = UnixStream::pair().unwrap();
        reader.set_nonblocking(true).unwrap();
        let token =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();
        let mock_recipient = DeathRecipient::new(move || {});
        let session = HidActiveSession {
            fd: OwnedFd::from(reader),
            owner: HidDeviceOwner { uid: 123, package_name: "com.example.app".to_string() },
            token,
            death_recipient: mock_recipient,
            fmq: None,
            fmq_cancel_tx: None,
            fmq_terminating: false,
        };
        *device.session.lock().unwrap() = Some(session);

        let mut devices = HashMap::new();
        devices.insert(path_str.clone(), device.clone());
        let manager = create_manager(devices, Arc::new(MockHidDeviceNativeFactory::new()));

        let desc = manager
            .get_input_report_queue(&device.device_info, 123)
            .expect("Failed to get input report queue");
        assert!(desc.quantum > 0);
    }

    #[tokio::test]
    async fn test_get_input_report_queue_found_and_open_wrong_uid() {
        if !android_hardware_input_flags::enable_hid_api_input_reports() {
            return;
        }
        use crate::hid_device_native::{HidActiveSession, HidDeviceOwner};
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;
        let path_str = "/dev/hidraw0".to_string();
        let device = create_fake_device("test_dev", &path_str);

        let (_writer, reader) = UnixStream::pair().unwrap();
        reader.set_nonblocking(true).unwrap();
        let token =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();
        let mock_recipient = DeathRecipient::new(move || {});
        let session = HidActiveSession {
            fd: OwnedFd::from(reader),
            owner: HidDeviceOwner { uid: 123, package_name: "com.example.app".to_string() },
            token,
            death_recipient: mock_recipient,
            fmq: None,
            fmq_cancel_tx: None,
            fmq_terminating: false,
        };
        *device.session.lock().unwrap() = Some(session);

        let mut devices = HashMap::new();
        devices.insert(path_str.clone(), device.clone());
        let manager = create_manager(devices, Arc::new(MockHidDeviceNativeFactory::new()));

        let result = manager.get_input_report_queue(&device.device_info, 456);
        assert!(result.is_err());
        assert!(matches!(result, Err(HidError::InvalidState(_))));
    }
}
