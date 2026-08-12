// Copyright (C) 2026 The Android Open Source Project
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

//! `libhidservice` contains the main part of Native HID Service.

mod device_events_handler;
pub mod error;
mod hid_device_native;
mod hid_manager_native;
mod raw_hid;

/// Window focus tracking trait and implementations.
pub mod focus_tracker;

/// Permission checking trait and implementations.
pub mod permission;

/// Implements `IHidManager` service
pub mod hid_manager;

/// Standalone module to manage persistent permissions
pub mod permission_store;
