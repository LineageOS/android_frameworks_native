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

use binder::{ExceptionCode, Result as BinderResult, Status, Strong};
use framework_permission_aidl::aidl::android::content::AttributionSourceState::AttributionSourceState;
use framework_permission_aidl::aidl::android::permission::IPermissionChecker::IPermissionChecker;
use framework_permission_aidl::aidl::android::permission::IPermissionChecker::PERMISSION_GRANTED;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::error::HidError;

/// AppOp code for accessing HID devices, as defined at:
/// frameworks/proto_logging/stats/enums/app_shared/app_op_enums.proto
const APP_OP_ACCESS_HID: i32 = 178;

/// Permission string for accessing HID devices.
const PERMISSION_ACCESS_HID: &str = "android.permission.ACCESS_HID";

/// Trait for checking Android permissions.
pub trait PermissionChecker: Send + Sync {
    /// Checks if the caller has the specified permission and AppOp.
    fn check_permission(&self, package_name: Option<&str>) -> BinderResult<()>;
}

/// Real implementation that calls IPermissionChecker.
pub struct RealPermissionChecker {
    permission_checker: Strong<dyn IPermissionChecker>,
}

impl RealPermissionChecker {
    /// Creates a new RealPermissionChecker by fetching the service.
    pub fn new() -> BinderResult<Self> {
        let permission_checker =
            binder::get_interface::<dyn IPermissionChecker>("permission_checker").map_err(|e| {
                Status::from(HidError::InternalError(format!(
                    "Failed to get permission_checker: {:?}",
                    e
                )))
            })?;
        Ok(Self { permission_checker })
    }
}

impl PermissionChecker for RealPermissionChecker {
    fn check_permission(&self, package_name: Option<&str>) -> BinderResult<()> {
        let calling_uid = binder::ThreadState::get_calling_uid();
        let calling_pid = binder::ThreadState::get_calling_pid();

        let attribution_source = AttributionSourceState {
            uid: calling_uid as i32,
            pid: calling_pid,
            packageName: package_name.map(String::from),
            ..Default::default()
        };

        let result = self.permission_checker.checkPermission(
            PERMISSION_ACCESS_HID,
            &attribution_source,
            None,
            false,
            false,
            false,
            APP_OP_ACCESS_HID,
        )?;

        if result != PERMISSION_GRANTED {
            return Err(Status::new_exception(ExceptionCode::SECURITY, Some(c"Permission denied")));
        }

        Ok(())
    }
}

/// Mock implementation for testing.
pub struct MockPermissionChecker {
    should_succeed: AtomicBool,
}

impl MockPermissionChecker {
    /// Creates a new MockPermissionChecker with specified initial success state.
    pub fn new(succeed: bool) -> Self {
        Self { should_succeed: AtomicBool::new(succeed) }
    }

    /// Sets whether the check should succeed or fail.
    pub fn set_should_succeed(&self, succeed: bool) {
        self.should_succeed.store(succeed, Ordering::Relaxed);
    }
}

impl PermissionChecker for MockPermissionChecker {
    fn check_permission(&self, _package_name: Option<&str>) -> BinderResult<()> {
        if self.should_succeed.load(Ordering::Relaxed) {
            Ok(())
        } else {
            Err(Status::new_exception(ExceptionCode::SECURITY, Some(c"Permission denied by mock")))
        }
    }
}
