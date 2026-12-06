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

//! Error types for the HID service.

use android_hardware_hid::aidl::android::hardware::hid::IHidManager;
use binder::Status;
use thiserror::Error;

/// Errors that can occur in the HID service.
#[derive(Debug, Error)]
pub enum HidError {
    /// The requested device path was not found.
    #[error("Device not found: {0}")]
    DeviceNotFound(String),

    /// The device was found but vendor/product ID did not match.
    #[error(
        "Device info mismatch for {path}: expected {expected_vendor:04x}:{expected_product:04x}, found {found_vendor:04x}:{found_product:04x}"
    )]
    DeviceMismatch {
        /// The path of the device.
        path: String,
        /// The expected vendor ID.
        expected_vendor: i32,
        /// The expected product ID.
        expected_product: i32,
        /// The found vendor ID.
        found_vendor: i32,
        /// The found product ID.
        found_product: i32,
    },

    /// Invalid argument provided.
    #[error("Invalid argument: {0}")]
    InvalidArgument(String),

    /// Device is in an invalid state for the operation.
    #[error("Invalid state: {0}")]
    InvalidState(String),

    /// Low-level I/O error.
    #[error("I/O error: {0}")]
    IoError(#[from] std::io::Error),

    /// Internal error.
    #[error("Internal error: {0}")]
    InternalError(String),
}

/// Type alias for convenience when dealing with HidError.
pub type HidResult<T> = std::result::Result<T, HidError>;

impl HidError {
    /// Converts the `HidError` to a Binder `Status` with a service-specific error code.
    pub fn to_binder_status(&self) -> Status {
        let code = match self {
            HidError::DeviceNotFound(_) => IHidManager::ERROR_DEVICE_NOT_FOUND,
            HidError::DeviceMismatch { .. } => IHidManager::ERROR_DEVICE_MISMATCH,
            HidError::InvalidArgument(_) => IHidManager::ERROR_INVALID_ARGUMENT,
            HidError::InvalidState(_) => IHidManager::ERROR_INVALID_STATE,
            HidError::IoError(_) => IHidManager::ERROR_IO_ERROR,
            HidError::InternalError(_) => IHidManager::ERROR_INTERNAL_ERROR,
        };
        Status::new_service_specific_error_str(code, Some(self.to_string()))
    }
}

impl From<HidError> for Status {
    fn from(err: HidError) -> Self {
        err.to_binder_status()
    }
}
