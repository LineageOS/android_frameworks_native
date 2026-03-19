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
use crate::device_events_handler::{DeviceEventCallback, DeviceEventsHandler};
use crate::hid_device_native::HidDeviceNative;
use android_hardware_hid::aidl::android::hardware::hid::HidDeviceInfo::HidDeviceInfo;

use anyhow::Result;
use futures::StreamExt;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use ueventd::device_node::watcher::Watcher;

#[cfg(test)]
use mockall::automock;

#[cfg_attr(test, automock)]
pub trait HidDeviceNativeFactory {
    fn create_from_path(&self, path: &str) -> Result<HidDeviceNative>;
}

struct DeviceFactory;
impl HidDeviceNativeFactory for DeviceFactory {
    fn create_from_path(&self, path: &str) -> Result<HidDeviceNative> {
        HidDeviceNative::from_path(path)
    }
}

#[derive(Clone)]
pub struct HidManagerNative {
    hidraw_devices: Arc<Mutex<HashMap<String, HidDeviceNative>>>,
    factory: Arc<dyn HidDeviceNativeFactory + Send + Sync>,
}

impl HidManagerNative {
    /// Returns an instance of HidManagerNative
    pub async fn new() -> Self {
        let instance = HidManagerNative {
            hidraw_devices: Arc::new(Mutex::new(HashMap::new())),
            factory: Arc::new(DeviceFactory),
        };

        // TODO: b/496259912 - Investigate SysfsWatcher and monitoring /sys/class/hidraw
        let (mut watcher, stream) = Watcher::new().await.expect("failed to watch /dev");

        tokio::spawn(async move {
            watcher.run_event_loop().await;
        });
        DeviceEventsHandler::start_new(
            stream.boxed(),
            Box::new(instance.clone()) as Box<dyn DeviceEventCallback + Send>,
        )
        .await;

        instance
    }

    pub fn get_devices(&self) -> Vec<HidDeviceInfo> {
        let node_map = self.hidraw_devices.lock().unwrap();
        node_map.values().map(|native_dev| native_dev.device_info.clone()).collect()
    }
}

impl DeviceEventCallback for HidManagerNative {
    fn on_device_added(&mut self, devnode_str: &str) {
        match self.factory.create_from_path(devnode_str) {
            Ok(dev) => {
                log::info!("Created new device from path : {}", devnode_str);
                self.hidraw_devices.lock().unwrap().insert(devnode_str.to_string(), dev);
            }
            Err(e) => {
                log::error!("Failed to create device at location {}: {}", devnode_str, e)
            }
        }
    }

    fn on_device_removed(&mut self, devnode_str: &str) {
        if self.hidraw_devices.lock().unwrap().remove(devnode_str).is_none() {
            log::warn!("Tried to remove non-existent device at path: {}", devnode_str);
        }
        log::info!("Removed device from path : {}", devnode_str);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use android_hardware_hid::aidl::android::hardware::hid::HidTransport::HidTransport;

    fn create_fake_device(name: &str, path: &str) -> HidDeviceNative {
        HidDeviceNative {
            device_info: HidDeviceInfo {
                vendorId: 0x1234,
                productId: 0x5678,
                physicalAddress: "fake".to_string(),
                uniqueId: "fake".to_string(),
                reportDescriptor: vec![0x01],
                transport: HidTransport::USB,
                name: name.to_string(),
                hidrawPath: path.to_string(),
            },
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

        let mut manager = HidManagerNative {
            hidraw_devices: Arc::new(Mutex::new(HashMap::new())),
            factory: Arc::new(mock_factory),
        };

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

        let mut manager = HidManagerNative {
            hidraw_devices: Arc::new(Mutex::new(HashMap::new())),
            factory: Arc::new(mock_factory),
        };

        manager.on_device_added(path);

        assert!(manager.get_devices().is_empty());
    }

    #[test]
    fn test_on_device_removed() {
        let mock_factory = MockHidDeviceNativeFactory::new();
        let mut devices = HashMap::new();
        let path = "/dev/hidraw0";
        devices.insert(path.to_string(), create_fake_device("dev0", path));

        let mut manager = HidManagerNative {
            hidraw_devices: Arc::new(Mutex::new(devices)),
            factory: Arc::new(mock_factory),
        };

        assert_eq!(manager.get_devices().len(), 1);

        manager.on_device_removed(path);

        assert!(manager.get_devices().is_empty());
    }
}
