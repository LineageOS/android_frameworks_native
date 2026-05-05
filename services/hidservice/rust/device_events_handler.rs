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

use anyhow::Result;
use futures::stream::BoxStream;
use tokio::task::JoinHandle;
use tokio_stream::StreamExt;
use ueventd::event::{DeviceEvent, DeviceType, EventType};

#[mockall::automock]
pub trait DeviceEventCallback {
    fn on_device_added(&mut self, address: &str);
    fn on_device_removed(&mut self, address: &str);
    fn on_initial_enumeration_complete(&mut self);
}

pub struct DeviceEventsHandler {
    stream: BoxStream<'static, DeviceEvent>,
    callback: Box<dyn DeviceEventCallback + Send>,
    initial_enumeration_completed: bool,
}

impl DeviceEventsHandler {
    pub async fn start_new(
        stream: BoxStream<'static, DeviceEvent>,
        callback: Box<dyn DeviceEventCallback + Send>,
    ) -> JoinHandle<()> {
        let handler =
            DeviceEventsHandler { stream, callback, initial_enumeration_completed: false };
        tokio::spawn(async move {
            if let Err(e) = handler.run().await {
                log::error!("Error running DeviceEventsHandler: {}", e);
            }
        })
    }

    async fn run(mut self) -> Result<()> {
        while let Some(event) = self.stream.next().await {
            self.handle_device_event(event).await?;
        }
        if !self.initial_enumeration_completed {
            self.callback.on_initial_enumeration_complete();
            self.initial_enumeration_completed = true;
        }
        Ok(())
    }

    async fn handle_device_event(&mut self, device_event: DeviceEvent) -> Result<()> {
        if device_event.event_type == EventType::InitDone {
            if !self.initial_enumeration_completed {
                self.callback.on_initial_enumeration_complete();
                self.initial_enumeration_completed = true;
            }
            return Ok(());
        }

        let DeviceType::DeviceNode { devnode_path } = device_event.device_type else {
            log::error!("unexpected device type {:?}", device_event.device_type);
            return Ok(());
        };

        let devnode_str = devnode_path.to_string_lossy().to_string();

        // TODO: b/496259912 - Investigate monitoring /sys/class/hidraw instead of /dev
        if !devnode_str.starts_with("/dev/hidraw") {
            return Ok(());
        };

        match device_event.event_type {
            EventType::Add => {
                self.callback.on_device_added(&devnode_str);
            }
            EventType::Remove => {
                self.callback.on_device_removed(&devnode_str);
            }
            _ => {
                log::info!(
                    "Ignoring event type {:?} for device {}",
                    device_event.event_type,
                    devnode_str
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::StreamExt;
    use std::collections::HashMap;
    use std::path::Path;
    use ueventd::device::Device;
    use ueventd::event::{DeviceEvent, DeviceType, EventType};
    use ueventd::mock_sysfs::{MockSysfs, SysfsFile};

    fn init_test_logging() {
        android_logger::init_once(
            android_logger::Config::default()
                .with_tag("device_events_handler_tests")
                .with_max_level(log::LevelFilter::Debug),
        );
    }

    fn create_hidraw_device() -> Device {
        let sysfs = SysfsFile::Dir(HashMap::from([(
            "mock_device",
            SysfsFile::Dir(HashMap::from([("uevent", SysfsFile::RegularFile(""))])),
        )]));
        let mock_sysfs = MockSysfs::new(sysfs).unwrap();
        let sysfs_path = mock_sysfs.path().join("mock_device");
        Device::with_root_and_syspath(mock_sysfs.path(), &sysfs_path).unwrap()
    }

    #[tokio::test]
    async fn test_handle_add_hid_device() {
        init_test_logging();
        let device = create_hidraw_device();
        let stream = tokio_stream::iter(vec![DeviceEvent {
            event_type: EventType::Add,
            device_type: DeviceType::DeviceNode {
                devnode_path: Path::new("/dev/hidraw0").to_path_buf(),
            },
            device,
            extra_data: None,
        }])
        .boxed();

        let mut callback = MockDeviceEventCallback::new();

        callback
            .expect_on_device_added()
            .with(mockall::predicate::eq("/dev/hidraw0"))
            .times(1)
            .returning(|_| ());
        callback.expect_on_device_removed().never();
        callback.expect_on_initial_enumeration_complete().times(1).returning(|| ());

        let handle = DeviceEventsHandler::start_new(stream, Box::new(callback)).await;
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn test_handle_remove_hid_device() {
        init_test_logging();
        let device = create_hidraw_device();
        let stream = tokio_stream::iter(vec![DeviceEvent {
            event_type: EventType::Remove,
            device_type: DeviceType::DeviceNode {
                devnode_path: Path::new("/dev/hidraw0").to_path_buf(),
            },
            device,
            extra_data: None,
        }])
        .boxed();

        let mut callback = MockDeviceEventCallback::new();
        callback.expect_on_device_added().never();
        callback
            .expect_on_device_removed()
            .with(mockall::predicate::eq("/dev/hidraw0"))
            .times(1)
            .returning(|_| ());
        callback.expect_on_initial_enumeration_complete().times(1).returning(|| ());

        let handle = DeviceEventsHandler::start_new(stream, Box::new(callback)).await;
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn test_handle_wrong_device_path() {
        init_test_logging();
        let device = create_hidraw_device();
        let stream = tokio_stream::iter(vec![DeviceEvent {
            event_type: EventType::Add,
            device_type: DeviceType::DeviceNode {
                devnode_path: Path::new("/dev/not_hidraw").to_path_buf(),
            },
            device,
            extra_data: None,
        }])
        .boxed();

        let mut callback = MockDeviceEventCallback::new();
        callback.expect_on_device_added().never();
        callback.expect_on_device_removed().never();
        callback.expect_on_initial_enumeration_complete().times(1).returning(|| ());

        let handle = DeviceEventsHandler::start_new(stream, Box::new(callback)).await;
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn test_handle_init_done() {
        init_test_logging();
        let device = create_hidraw_device();
        let stream = tokio_stream::iter(vec![DeviceEvent {
            event_type: EventType::InitDone,
            device_type: DeviceType::Raw,
            device,
            extra_data: None,
        }])
        .boxed();

        let mut callback = MockDeviceEventCallback::new();
        callback.expect_on_device_added().never();
        callback.expect_on_device_removed().never();
        callback.expect_on_initial_enumeration_complete().times(1).returning(|| ());

        let handle = DeviceEventsHandler::start_new(stream, Box::new(callback)).await;
        handle.await.unwrap();
    }
}
