/*
 * Copyright (C) 2026, The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

use nix::{ioctl_read, ioctl_readwrite_buf, ioctl_write_buf};
use std::ffi::CStr;

/// ioctls, data types and constants are defined in kernel source include/linux/hidraw.h

/// defined in kernel source linux/hid.h
pub const HID_MAX_DESCRIPTOR_SIZE: usize = 4096;

#[repr(C)]
pub struct HidrawReportDescriptor {
    pub size: u32,
    pub value: [u8; HID_MAX_DESCRIPTOR_SIZE],
}

#[repr(C)]
#[derive(Default)]
pub struct HidrawDevinfo {
    pub bustype: u32,
    pub vendor: u16,
    pub product: u16,
}

ioctl_read!(read_report_desc_size, b'H', 0x01, i32);
ioctl_read!(read_report_desc, b'H', 0x02, HidrawReportDescriptor);
ioctl_read!(read_device_info, b'H', 0x03, HidrawDevinfo);
ioctl_read!(read_device_name, b'H', 0x04, [u8; 256]);
ioctl_read!(read_device_physical_address, b'H', 0x05, [u8; 256]);
ioctl_read!(read_device_uniq_id, b'H', 0x08, [u8; 256]);
ioctl_write_buf!(write_feature_report, b'H', 0x06, u8);
ioctl_readwrite_buf!(read_feature_report, b'H', 0x07, u8);
ioctl_write_buf!(write_output_report, b'H', 0x0B, u8);

/// Helper to convert C byte buffer to rust String
pub fn c_buf_to_str(buf: &[u8]) -> String {
    CStr::from_bytes_until_nul(buf)
        .map(|cstr| cstr.to_string_lossy().into_owned())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_c_buf_to_str_basic() {
        let mut buf = [0u8; 256];
        let name = b"Test Device";
        buf[..name.len()].copy_from_slice(name);
        assert_eq!(c_buf_to_str(&buf), "Test Device");
    }

    #[test]
    fn test_c_buf_to_str_empty() {
        let buf = [0u8; 256];
        assert_eq!(c_buf_to_str(&buf), "");
    }

    #[test]
    fn test_c_buf_to_str_no_null() {
        let buf = b"NoNull";
        assert_eq!(c_buf_to_str(buf), "");
    }

    #[test]
    fn test_c_buf_to_str_internal_null() {
        let buf = b"With\0Null";
        assert_eq!(c_buf_to_str(buf), "With");
    }
}
