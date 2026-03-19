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
    HidDeviceInfo::HidDeviceInfo, IHidManager::IHidManagerAsyncServer,
};
use async_trait::async_trait;
use binder::{Interface, Result as BinderResult};

use crate::hid_manager_native::HidManagerNative;

/// The `IHidManager` implementation.
pub struct HidManager {
    native_manager: HidManagerNative,
}

impl HidManager {
    /// Returns an instance of HidManager
    pub async fn new() -> Self {
        HidManager { native_manager: HidManagerNative::new().await }
    }
}

impl Interface for HidManager {}

#[async_trait]
impl IHidManagerAsyncServer for HidManager {
    async fn getDevices(&self) -> BinderResult<Vec<HidDeviceInfo>> {
        Ok(self.native_manager.get_devices())
    }
}
