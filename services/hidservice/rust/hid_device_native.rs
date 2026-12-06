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

//! Representation of a connected human interface device (HID).

use crate::error::{HidError, HidResult};
use crate::focus_tracker::FocusTracker;
use crate::raw_hid;

use android_hardware_hid::aidl::android::hardware::hid::{
    AidlReport::AidlReport, HidDeviceInfo::HidDeviceInfo, HidReportPacket::HidReportPacket,
    HidTransport::HidTransport,
};
use binder::binder_impl::IBinderInternal;
use binder::{DeathRecipient, IBinder, SpIBinder};
use fmq::{MQDescriptor, MessageQueue, SynchronizedReadWrite};

use anyhow::{Error, Result};
use nix::libc;
use std::fs::OpenOptions;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::{Arc, Mutex};

#[cfg(test)]
use mockall::automock;

/// Size of fixed byte arrays used to query device string properties (name, address).
const HIDRAW_STRING_BUFFER_SIZE: usize = 256;
/// Max buffer size in bytes for get_feature_report ioctls (256 payload + 1 byte ID).
const FEATURE_REPORT_MAX_BUFFER_SIZE: usize = 257;
/// Maximum number of input report packets buffered in the shared memory queue.
const FMQ_QUEUE_SIZE: usize = 1024;
/// Maximum payload chunk size in bytes per FMQ report packet.
const FMQ_CHUNK_SIZE: usize = 64;
/// Size of stack buffers used for draining and reading raw hidraw character nodes.
const HIDRAW_BUFFER_SIZE: usize = 16384;
/// Maximum number of iterations allowed when draining stale events upon initial device open.
const STALE_FLUSH_MAX_ITERATIONS: usize = 64;

/// Container for raw data returned by hidraw ioctls.
pub struct RawHidData {
    pub info: raw_hid::HidrawDevinfo,
    pub report_desc: [u8; raw_hid::HID_MAX_DESCRIPTOR_SIZE],
    pub report_desc_size: i32,
    pub name: [u8; HIDRAW_STRING_BUFFER_SIZE],
    pub phys: [u8; HIDRAW_STRING_BUFFER_SIZE],
    pub uniq: [u8; HIDRAW_STRING_BUFFER_SIZE],
}

#[cfg_attr(test, automock)]
pub trait HidrawDataReader {
    /// Reads all raw HID information from the given file descriptor.
    fn read_raw_data<'a>(&self, borrowed_fd: BorrowedFd<'a>) -> Result<RawHidData>;
}

pub struct IoctlHidrawReader;

impl HidrawDataReader for IoctlHidrawReader {
    fn read_raw_data(&self, borrowed_fd: BorrowedFd) -> Result<RawHidData> {
        let mut report_desc_size = 0i32;
        let mut raw_device_info = raw_hid::HidrawDevinfo::default();
        let mut name_buffer = [0u8; HIDRAW_STRING_BUFFER_SIZE];
        let mut physaddr_buffer = [0u8; HIDRAW_STRING_BUFFER_SIZE];
        let mut uniq_buffer = [0u8; HIDRAW_STRING_BUFFER_SIZE];

        // SAFETY:
        // All buffers are initialized to their maximum expected sizes.
        // Also, `borrowed_fd` lives the entire scope of this function as does its file
        // which is open and valid, making `fd` safe to pass into these functions.
        unsafe {
            let fd = borrowed_fd.as_raw_fd();
            raw_hid::read_report_desc_size(fd, &mut report_desc_size).map_err(|e| {
                log::error!("Failed to read report descriptor size: {:?}", e);
                Error::msg(e)
            })?;

            let report_desc_size = if report_desc_size <= 0
                || report_desc_size > raw_hid::HID_MAX_DESCRIPTOR_SIZE as i32
            {
                return Err(Error::msg(format!(
                    "report descriptor size reported invalid size {}. Should be \
                    greater than 0 and less than {}",
                    report_desc_size,
                    raw_hid::HID_MAX_DESCRIPTOR_SIZE
                )));
            } else {
                report_desc_size
            };

            let mut desc = raw_hid::HidrawReportDescriptor {
                size: report_desc_size as u32,
                value: [0u8; raw_hid::HID_MAX_DESCRIPTOR_SIZE],
            };
            raw_hid::read_report_desc(fd, &mut desc).map_err(|e| {
                log::error!("Failed to read report descriptor: {:?}", e);
                Error::msg(e)
            })?;

            raw_hid::read_device_info(fd, &mut raw_device_info).map_err(|e| {
                log::error!("Failed to read device info: {:?}", e);
                Error::msg(e)
            })?;
            raw_hid::read_device_physical_address(fd, &mut physaddr_buffer).map_err(|e| {
                log::error!("Failed to read physical address: {:?}", e);
                Error::msg(e)
            })?;
            raw_hid::read_device_name(fd, &mut name_buffer).map_err(|e| {
                log::error!("Failed to read name: {:?}", e);
                Error::msg(e)
            })?;
            raw_hid::read_device_uniq_id(fd, &mut uniq_buffer).map_err(|e| {
                log::error!("Failed to read unique ID: {:?}", e);
                Error::msg(e)
            })?;

            Ok(RawHidData {
                info: raw_device_info,
                report_desc: desc.value,
                report_desc_size,
                name: name_buffer,
                phys: physaddr_buffer,
                uniq: uniq_buffer,
            })
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct HidDeviceOwner {
    pub uid: u32,
    pub package_name: String,
}

pub struct HidActiveSession {
    pub fd: OwnedFd,
    pub owner: HidDeviceOwner,
    pub token: SpIBinder,
    pub death_recipient: DeathRecipient,
    pub fmq: Option<Arc<Mutex<MessageQueue<HidReportPacket>>>>,
    pub fmq_cancel_tx: Option<tokio::sync::watch::Sender<bool>>,
    pub fmq_terminating: bool,
}

impl Drop for HidActiveSession {
    fn drop(&mut self) {
        if let Some(fmq_cancel_tx) = &self.fmq_cancel_tx {
            let _ = fmq_cancel_tx.send(true);
        }
        if self.token.is_binder_alive() {
            let _ = self.token.unlink_to_death(&mut self.death_recipient);
        }
    }
}

/// Serves as consolidated cleanup upon worker termination, cancellation, panic,
/// or any initialization/I/O error happening during polling task execution.
struct PollingTaskCleanupGuard {
    session_arc: Arc<Mutex<Option<HidActiveSession>>>,
    fmq_arc: Arc<Mutex<MessageQueue<HidReportPacket>>>,
    focus_tracker: Arc<FocusTracker>,
}

impl Drop for PollingTaskCleanupGuard {
    fn drop(&mut self) {
        self.focus_tracker.client_stopped();
        if let Ok(mut session_guard) = self.session_arc.lock() {
            if let Some(active) = session_guard.as_mut() {
                let is_same = active.fmq.as_ref().is_some_and(|f| Arc::ptr_eq(f, &self.fmq_arc));
                if is_same {
                    active.fmq = None;
                    active.fmq_cancel_tx = None;
                    active.fmq_terminating = false;
                }
            }
        }
    }
}

#[derive(Clone)]
pub struct HidDeviceNative {
    pub device_info: HidDeviceInfo,
    pub session: Arc<Mutex<Option<HidActiveSession>>>,
    pub focus_tracker: Arc<FocusTracker>,
}

#[cfg(test)]
impl HidDeviceNative {
    pub fn new_for_test(device_info: HidDeviceInfo) -> Self {
        Self {
            device_info,
            session: Arc::new(std::sync::Mutex::new(None)),
            focus_tracker: Arc::new(crate::focus_tracker::FocusTracker::new_for_test()),
        }
    }
}

impl HidDeviceNative {
    /// Create a HidDeviceNative object from a hidraw device path
    pub fn from_path(path: &str, focus_tracker: Arc<FocusTracker>) -> Result<Self> {
        Self::from_path_with_reader(path, &IoctlHidrawReader, focus_tracker)
    }

    pub fn from_path_with_reader(
        path: &str,
        reader: &dyn HidrawDataReader,
        focus_tracker: Arc<FocusTracker>,
    ) -> Result<Self> {
        match OpenOptions::new().read(true).write(true).custom_flags(libc::O_NONBLOCK).open(path) {
            Ok(file) => {
                // SAFETY:
                // The fd comes from a file which was successfully opened.
                let borrowed_fd = unsafe { BorrowedFd::borrow_raw(file.as_raw_fd()) };
                let raw_data = reader.read_raw_data(borrowed_fd)?;
                let device_info = Self::process_raw_data(raw_data, path);
                Ok(HidDeviceNative {
                    device_info,
                    session: Arc::new(Mutex::new(None)),
                    focus_tracker,
                })
            }
            Err(e) => {
                log::error!("Unable to open the file {}, found error {}", path, e);
                Err(Error::msg(e))
            }
        }
    }

    fn process_raw_data(raw: RawHidData, hidraw_path: &str) -> HidDeviceInfo {
        let transport = match raw.info.bustype {
            0x03 => HidTransport::USB,
            0x05 => HidTransport::BLUETOOTH,
            0x1C => HidTransport::SPI,
            0x18 => HidTransport::I2C,
            0x06 => HidTransport::VIRTUAL,
            _ => HidTransport::UNKNOWN,
        };

        HidDeviceInfo {
            vendorId: raw.info.vendor.into(),
            productId: raw.info.product.into(),
            physicalAddress: raw_hid::c_buf_to_str(&raw.phys),
            uniqueId: raw_hid::c_buf_to_str(&raw.uniq),
            reportDescriptor: raw.report_desc[..raw.report_desc_size as usize].to_vec(),
            transport,
            name: raw_hid::c_buf_to_str(&raw.name),
            hidrawPath: hidraw_path.to_string(),
        }
    }

    pub fn open(
        &mut self,
        calling_uid: u32,
        calling_package: String,
        token: SpIBinder,
        death_recipient: DeathRecipient,
    ) -> HidResult<()> {
        let mut session = self.session.lock().unwrap();
        if let Some(active_session) = &*session {
            let is_same_owner = active_session.owner.uid == calling_uid
                && active_session.owner.package_name == calling_package;
            if is_same_owner {
                if active_session.token == token {
                    // The session's lifecycle remains bound to the original caller's token.
                    // This is safe because components within the same app process will die at the same time.
                    log::info!("Device already open by same owner and token, no-op");
                    return Ok(());
                }
                log::info!(
                    "Device already open by same owner but different token. Re-opening session."
                );
            } else {
                log::info!(
                    "Device already open by {:?}. Revoking access to grant to new requester: uid={}, package={}",
                    active_session.owner,
                    calling_uid,
                    calling_package
                );
            }
        }

        match OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&self.device_info.hidrawPath)
        {
            Ok(file) => {
                log::debug!(
                    "Successfully opened device {} for app ID {}",
                    self.device_info.hidrawPath,
                    calling_uid
                );
                let mut token_clone = token.clone();
                let mut dr = death_recipient;
                if let Err(e) = token_clone.link_to_death(&mut dr) {
                    if cfg!(test) && e == binder::StatusCode::INVALID_OPERATION {
                        // link_to_death() returns INVALID_OPERATION when attempting to link a
                        // death recipient to a local binder object (e.g. in the same exact
                        // process). There is no IPC lifecycle to monitor, but we treat the
                        // logic in the same way, as this could very likely be a unit test.
                        log::warn!(
                            "link_to_death returned INVALID_OPERATION. Storing session anyway."
                        );
                    } else {
                        log::error!("link_to_death failed: {:?}", e);
                        return Err(HidError::InternalError(format!(
                            "link_to_death failed: {:?}",
                            e
                        )));
                    }
                }

                let owner = HidDeviceOwner { uid: calling_uid, package_name: calling_package };
                *session = Some(HidActiveSession {
                    fd: OwnedFd::from(file),
                    owner,
                    token: token_clone,
                    death_recipient: dr,
                    fmq: None,
                    fmq_cancel_tx: None,
                    fmq_terminating: false,
                });
                Ok(())
            }
            Err(e) => {
                log::error!(
                    "Error opening device {}, found error {}",
                    self.device_info.hidrawPath,
                    e
                );
                Err(HidError::IoError(e))
            }
        }
    }

    pub fn close(&mut self, calling_uid: u32) -> HidResult<()> {
        let mut session = self.session.lock().unwrap();
        let active_session = session.as_ref().ok_or_else(|| {
            HidError::InvalidState("Attempted to close a device that was not open.".to_string())
        })?;
        if active_session.owner.uid != calling_uid {
            return Err(HidError::InvalidState(
                "Caller is not the owner of the device.".to_string(),
            ));
        }
        *session = None;
        Ok(())
    }

    pub fn with_active_session<F, R>(&self, calling_uid: u32, f: F) -> HidResult<R>
    where
        F: FnOnce(RawFd) -> HidResult<R>,
    {
        let guard = self.session.lock().unwrap();
        if let Some(session) = &*guard {
            if session.owner.uid != calling_uid {
                return Err(HidError::InvalidState("Caller is not the owner".to_string()));
            }
            f(session.fd.as_raw_fd())
        } else {
            Err(HidError::InvalidState(format!(
                "Device is not open: {}",
                self.device_info.hidrawPath
            )))
        }
    }

    pub fn get_input_report_queue(
        &self,
        calling_uid: u32,
    ) -> HidResult<MQDescriptor<HidReportPacket, SynchronizedReadWrite>> {
        log::debug!(
            "Acquiring report streaming queue for device {} (app ID {})",
            self.device_info.hidrawPath,
            calling_uid
        );
        let mut session_guard = self.session.lock().unwrap();
        let active_session = session_guard.as_mut().ok_or_else(|| {
            HidError::InvalidState(
                "Attempted to get input report queue for a device that was not open.".to_string(),
            )
        })?;
        if active_session.owner.uid != calling_uid {
            return Err(HidError::InvalidState(
                "Caller is not the owner of the device.".to_string(),
            ));
        }

        if active_session.fmq.is_some() || active_session.fmq_terminating {
            return Err(HidError::InvalidState(
                "Input report queue already acquired for this session.".to_string(),
            ));
        }

        let mq = MessageQueue::<HidReportPacket>::new(FMQ_QUEUE_SIZE, true);
        let desc = mq.dupe_desc();
        let fmq_arc = Arc::new(Mutex::new(mq));
        active_session.fmq = Some(fmq_arc.clone());

        let (fmq_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        active_session.fmq_cancel_tx = Some(fmq_cancel_tx);

        let hidraw_path = self.device_info.hidrawPath.clone();
        let fd_clone = active_session.fd.try_clone().map_err(HidError::IoError)?;
        let mut file_clone = std::fs::File::from(fd_clone);

        // Synchronously drain stale reports prior to spawning background polling.
        // We intentionally ignore I/O errors during stale report draining because this
        // is an optional best-effort flush prior to entering asynchronous polling.
        if let Ok(drained) = Self::drain_stale_events(&mut file_clone) {
            if drained > 0 {
                log::debug!(
                    "Drained {} stale bytes for device {} (app ID {})",
                    drained,
                    hidraw_path,
                    calling_uid
                );
            }
        }

        let session_clone = self.session.clone();

        tokio::spawn(Self::run_hidraw_polling_task(
            hidraw_path,
            calling_uid,
            file_clone,
            fmq_arc,
            cancel_rx,
            session_clone,
            self.focus_tracker.clone(),
        ));

        Ok(desc)
    }

    pub fn release_input_report_queue(&self, calling_uid: u32) -> HidResult<()> {
        let mut session_guard = self.session.lock().unwrap();
        let active = session_guard.as_mut().ok_or_else(|| {
            HidError::InvalidState(
                "Attempted to release queue for a device that was not open.".to_string(),
            )
        })?;
        if active.owner.uid != calling_uid {
            return Err(HidError::InvalidState(
                "Caller is not the owner of the device.".to_string(),
            ));
        }
        active.fmq_terminating = true;
        if let Some(fmq_cancel_tx) = active.fmq_cancel_tx.take() {
            let _ = fmq_cancel_tx.send(true);
        }
        Ok(())
    }

    // Frames raw variable-length hardware reports into fixed-size 64-byte FMQ packets,
    // preserving multi-chunk sequence metadata for downstream consumer reassembly.
    fn package_report_chunks(data: &[u8]) -> Vec<HidReportPacket> {
        let chunks = data.chunks(FMQ_CHUNK_SIZE);
        let total_chunks = chunks.len();
        let mut packets = Vec::with_capacity(total_chunks);
        for (i, chunk) in chunks.enumerate() {
            let mut payload = [0u8; FMQ_CHUNK_SIZE];
            payload[..chunk.len()].copy_from_slice(chunk);
            packets.push(HidReportPacket {
                payload,
                payloadSize: chunk.len() as i32,
                currentChunk: i as i32,
                totalChunks: total_chunks as i32,
            });
        }
        packets
    }

    // Prior to registering active asynchronous event polling, drain any pre-existing
    // hardware reports buffered in kernel queues while the device was idle.
    // We bound this drain loop to STALE_FLUSH_MAX_ITERATIONS to ensure prompt exit
    // in environments where high-polling-rate devices (e.g. 1000Hz gaming mice) stream
    // events continuously faster than a consumer loop can drain them.
    fn drain_stale_events<R: std::io::Read>(mut reader: R) -> std::io::Result<usize> {
        let mut discard_buf = [0u8; HIDRAW_BUFFER_SIZE];
        let mut total_drained = 0;
        for _ in 0..STALE_FLUSH_MAX_ITERATIONS {
            match reader.read(&mut discard_buf) {
                Ok(0) => break,
                Ok(n) => {
                    total_drained += n;
                    continue;
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(total_drained)
    }

    async fn run_hidraw_polling_task(
        hidraw_path: String,
        calling_uid: u32,
        fd_clone: std::fs::File,
        fmq_arc: Arc<Mutex<MessageQueue<HidReportPacket>>>,
        mut cancel_rx: tokio::sync::watch::Receiver<bool>,
        session_arc: Arc<Mutex<Option<HidActiveSession>>>,
        focus_tracker: Arc<FocusTracker>,
    ) {
        focus_tracker.client_started();
        let _guard = PollingTaskCleanupGuard {
            session_arc,
            fmq_arc: fmq_arc.clone(),
            focus_tracker: focus_tracker.clone(),
        };

        use std::io::Read;
        log::debug!("Starting input polling for device {} (app ID {})", hidraw_path, calling_uid);

        // The cloned character descriptor permanently shares the underlying OFD opened
        // with `libc::O_NONBLOCK`, ensuring compatibility with `AsyncFd` epoll registration.
        let async_fd = match tokio::io::unix::AsyncFd::new(fd_clone) {
            Ok(fd) => fd,
            Err(e) => {
                log::error!("Failed to register asynchronous event polling: {}", e);
                return;
            }
        };

        let mut dropped_count: u64 = 0;
        let mut read_buf = [0u8; HIDRAW_BUFFER_SIZE];
        loop {
            tokio::select! {
                _ = cancel_rx.changed() => {
                    log::debug!("Received cancellation signal for device {}", hidraw_path);
                    break;
                }
                guard_res = async_fd.readable() => {
                    match guard_res {
                        Ok(mut guard) => {
                            let n = match guard.try_io(|inner| inner.get_ref().read(&mut read_buf)) {
                                Ok(Ok(0)) => {
                                    log::info!("EOF detected on hidraw device {}", hidraw_path);
                                    break;
                                }
                                Ok(Ok(n)) => n,
                                Ok(Err(ref e)) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                                Ok(Err(e)) => {
                                    log::error!("Read error on device {}: {}", hidraw_path, e);
                                    break;
                                }
                                Err(_would_block) => continue,
                            };

                            let data = &read_buf[..n];

                            let uid_i32 = i32::try_from(calling_uid).unwrap_or(-1);
                            if uid_i32 < 0 || !focus_tracker.is_uid_focused(uid_i32) {
                                continue;
                            }

                            let packets = Self::package_report_chunks(data);

                            let mut queue_full = false;
                            if let Ok(mut mq_guard) = fmq_arc.lock() {
                                let n_packets = packets.len();
                                // Use non-blocking multi-item API to write chunks atomically
                                if let Some(mut writer) = mq_guard.write_many(n_packets) {
                                    for p in packets {
                                        if let Err(_unwritten) = writer.write(p) {
                                            // If writing errors midway through a multi-chunk
                                            // report, `break` leaves partial framing committed.
                                            // Downstream clients can discard incomplete
                                            // reports using multi-chunk sequence metadata.
                                            log::error!(
                                                "Delivery failure for device {} (app ID {})",
                                                hidraw_path,
                                                calling_uid
                                            );
                                            break;
                                        }
                                    }
                                } else {
                                    queue_full = true;
                                }
                            }
                            if queue_full {
                                Self::handle_full_queue(&mut dropped_count, calling_uid).await;
                            }
                        }
                        Err(e) => {
                            if e.kind() == std::io::ErrorKind::Interrupted {
                                continue;
                            }
                            log::error!("Error reading report from device: {}", e);
                            break;
                        }
                    }
                }
            }
        }
    }

    async fn handle_full_queue(dropped_count: &mut u64, calling_uid: u32) {
        // Log on the 1st dropped report to notify immediately,
        // then throttle subsequent warnings to every 1,000 drops
        // to prevent logcat flooding when consumers stall.
        *dropped_count += 1;
        let is_interval = dropped_count.is_multiple_of(1000);
        if *dropped_count == 1 || is_interval {
            log::warn!(
                "Queue full for app ID {}; dropped {} input reports.",
                calling_uid,
                dropped_count
            );
        }
        // Given that `try_io` succeeded in reading from the kernel,
        // reactor readiness remains ready. Sleep 1ms to prevent
        // a tight CPU spinloop while waiting for queue draining.
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }

    pub fn send_feature_report(&self, report: &AidlReport, calling_uid: u32) -> HidResult<()> {
        let report_id: u8 = report.reportId.try_into().map_err(|_| {
            HidError::InvalidArgument(format!(
                "Report ID {} is out of bounds (0-255)",
                report.reportId
            ))
        })?;
        self.with_active_session(calling_uid, |raw_fd| {
            let mut report_buffer = Vec::with_capacity(report.data.len() + 1);
            // first byte should be report id
            report_buffer.push(report_id);
            // the rest should be the report data
            report_buffer.extend_from_slice(&report.data);

            // SAFETY:
            // `raw_fd` is derived from `session` which is guaranteed to be a valid file
            // descriptor as long as the device is open and the lock is held.
            unsafe { raw_hid::write_feature_report(raw_fd, &mut report_buffer) }.map_err(|e| {
                log::error!("Error writing a feature report, received error: {}", e);
                HidError::IoError(e.into())
            })?;
            Ok(())
        })
    }

    pub fn get_feature_report(&self, report_id: i32, calling_uid: u32) -> HidResult<AidlReport> {
        let report_id: u8 = report_id.try_into().map_err(|_| {
            HidError::InvalidArgument(format!("Report ID {} is out of bounds (0-255)", report_id))
        })?;
        self.with_active_session(calling_uid, |raw_fd| {
            // TODO: b/502947755 - allocate buffer size dynamically via report descriptor
            // buffer length is 256 + 1 byte for report id.
            let mut report_buffer = vec![0u8; FEATURE_REPORT_MAX_BUFFER_SIZE];
            // first byte is report id
            report_buffer[0] = report_id;

            // SAFETY:
            // `raw_fd` is derived from `session` which is guaranteed to be a valid file
            // descriptor as long as the device is open and the lock is held.
            let bytes_read = unsafe { raw_hid::read_feature_report(raw_fd, &mut report_buffer) }
                .map_err(|e| {
                    log::error!("Error reading a feature report, received error: {}", e);
                    HidError::IoError(e.into())
                })?;

            let bytes_read: usize = bytes_read.try_into().map_err(|_| {
                HidError::IoError(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("Invalid (negative) bytes read from device: {}", bytes_read),
                ))
            })?;

            if bytes_read == 0 {
                return Err(HidError::IoError(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "Error reading a feature report: 0 bytes read",
                )));
            }

            if report_id != report_buffer[0] {
                log::warn!(
                    "The input report ID {} and the report ID returned from device {} do not match",
                    report_id,
                    report_buffer[0]
                );
            }

            Ok(AidlReport {
                reportId: report_buffer[0] as i32,
                data: if bytes_read > 1 {
                    report_buffer[1..bytes_read].to_vec()
                } else {
                    Vec::new()
                },
            })
        })
    }

    pub fn send_output_report(&self, report: &AidlReport, calling_uid: u32) -> HidResult<()> {
        let report_id: u8 = report.reportId.try_into().map_err(|_| {
            HidError::InvalidArgument(format!(
                "Report ID {} is out of bounds (0-255)",
                report.reportId
            ))
        })?;
        self.with_active_session(calling_uid, |raw_fd| {
            let mut report_buffer = Vec::with_capacity(report.data.len() + 1);
            // first byte should be report id
            report_buffer.push(report_id);
            // the rest should be the report data
            report_buffer.extend_from_slice(&report.data);

            // SAFETY:
            // `raw_fd` is derived from `session` which is guaranteed to be a valid file
            // descriptor as long as the device is open and the lock is held.
            unsafe { raw_hid::write_output_report(raw_fd, &mut report_buffer) }.map_err(|e| {
                log::error!("Error writing an output report, received error: {}", e);
                HidError::IoError(e.into())
            })?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use android_hardware_hid::aidl::android::hardware::hid::{
        IHidDeviceListener::BnHidDeviceListener, IHidDeviceListener::IHidDeviceListener,
    };
    use binder::{self, Interface, Result as BinderResult};
    use std::fs::File;
    use tempfile::tempdir;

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

    #[test]
    fn test_from_path_with_reader_success() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("hidraw0");
        File::create(&file_path).unwrap();

        let mut mock_reader = MockHidrawDataReader::new();
        mock_reader.expect_read_raw_data().times(1).returning(|_| {
            let mut name = [0u8; 256];
            name[..4].copy_from_slice(b"Mock");
            let mut desc = [0u8; raw_hid::HID_MAX_DESCRIPTOR_SIZE];
            desc[..3].copy_from_slice(&[0x1, 0x2, 0x3]);

            Ok(RawHidData {
                info: raw_hid::HidrawDevinfo { bustype: 0x03, vendor: 0x12, product: 0x34 },
                report_desc: desc,
                report_desc_size: 3,
                name,
                phys: [0u8; 256],
                uniq: [0u8; 256],
            })
        });

        let mock_focus_tracker = FocusTracker::new_for_test();

        let device = HidDeviceNative::from_path_with_reader(
            file_path.to_str().unwrap(),
            &mock_reader,
            Arc::new(mock_focus_tracker),
        )
        .unwrap();

        assert_eq!(device.device_info.name, "Mock");
        assert_eq!(device.device_info.vendorId, 0x12);
        assert_eq!(device.device_info.productId, 0x34);
        assert_eq!(device.device_info.transport, HidTransport::USB);
        assert_eq!(device.device_info.reportDescriptor, vec![0x1, 0x2, 0x3]);
        assert_eq!(device.device_info.hidrawPath, file_path.to_str().unwrap());
        assert!(device.session.lock().unwrap().is_none());
    }

    #[test]
    fn test_process_raw_data_mapping() {
        let mut name = [0u8; 256];
        name[..11].copy_from_slice(b"Test Device");
        let mut phys = [0u8; 256];
        phys[..7].copy_from_slice(b"usb-123");
        let mut uniq = [0u8; 256];
        uniq[..3].copy_from_slice(b"ABC");
        let mut desc = [0u8; raw_hid::HID_MAX_DESCRIPTOR_SIZE];
        desc[..2].copy_from_slice(&[0xDE, 0xAD]);

        let raw = RawHidData {
            info: raw_hid::HidrawDevinfo { bustype: 0x05, vendor: 0xAA, product: 0xBB },
            report_desc: desc,
            report_desc_size: 2,
            name,
            phys,
            uniq,
        };

        let info = HidDeviceNative::process_raw_data(raw, "/dev/hidrawX");

        assert_eq!(info.name, "Test Device");
        assert_eq!(info.physicalAddress, "usb-123");
        assert_eq!(info.uniqueId, "ABC");
        assert_eq!(info.vendorId, 0xAA);
        assert_eq!(info.productId, 0xBB);
        assert_eq!(info.transport, HidTransport::BLUETOOTH);
        assert_eq!(info.reportDescriptor, vec![0xDE, 0xAD]);
        assert_eq!(info.hidrawPath, "/dev/hidrawX");
    }

    #[test]
    fn test_from_path_open_failure() {
        let mock_reader = MockHidrawDataReader::new();
        let result = HidDeviceNative::from_path_with_reader(
            "/non/existent/path",
            &mock_reader,
            Arc::new(FocusTracker::new_for_test()),
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_open_close_success() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("hidraw0");
        File::create(&file_path).unwrap();

        let mut device = create_fake_device("test", file_path.to_str().unwrap());

        assert!(device.session.lock().unwrap().is_none());

        // Test open
        let token =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();
        let mock_recipient = DeathRecipient::new(move || {});
        device
            .open(123, "com.example.app".to_string(), token, mock_recipient)
            .expect("Failed to open device");
        assert!(device.session.lock().unwrap().is_some());

        // Test close
        device.close(123).expect("Failed to close device");
        assert!(device.session.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn test_get_input_report_queue_success() {
        if !android_hardware_input_flags::enable_hid_api_input_reports() {
            return;
        }
        use std::os::unix::net::UnixStream;

        let device = create_fake_device("test", "/dev/hidrawX");

        // Test fails before open
        assert!(device.get_input_report_queue(123).is_err());

        // Test open (using UnixStream pair for epoll/AsyncFd compatibility)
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

        // Test fails with wrong uid
        assert!(device.get_input_report_queue(456).is_err());

        // Test success with correct uid
        let desc = device.get_input_report_queue(123).expect("Failed to get input report queue");
        assert!(desc.quantum > 0);

        // Test subsequent calls return error (single consumer enforcement)
        assert!(device.get_input_report_queue(123).is_err());
    }

    #[test]
    fn test_close_wrong_uid_fails() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("hidraw0");
        File::create(&file_path).unwrap();

        let mut device = create_fake_device("test", file_path.to_str().unwrap());

        let token =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();
        let mock_recipient = DeathRecipient::new(move || {});
        device
            .open(123, "com.example.app".to_string(), token, mock_recipient)
            .expect("Failed to open device");

        let result = device.close(456); // Wrong UID
        assert!(result.is_err());
        assert!(matches!(result, Err(HidError::InvalidState(_))));

        assert!(device.session.lock().unwrap().is_some());
        assert_eq!(
            device.session.lock().unwrap().as_ref().map(|s| &s.owner),
            Some(&HidDeviceOwner { uid: 123, package_name: "com.example.app".to_string() })
        );
    }

    #[test]
    fn test_send_feature_report_wrong_uid_fails() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("hidraw0");
        File::create(&file_path).unwrap();

        let mut device = create_fake_device("test", file_path.to_str().unwrap());
        let token =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();
        let mock_recipient = DeathRecipient::new(move || {});
        device
            .open(123, "com.example.app".to_string(), token, mock_recipient)
            .expect("Failed to open");

        let report = AidlReport { reportId: 1, data: vec![0x01] };
        let result = device.send_feature_report(&report, 456); // Wrong UID
        assert!(result.is_err());
        assert!(matches!(result, Err(HidError::InvalidState(_))));
    }

    #[test]
    fn test_open_failure() {
        let mut device = create_fake_device("test", "/non/existent/path");
        let token =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();
        let mock_recipient = DeathRecipient::new(move || {});
        let result = device.open(123, "com.example.app".to_string(), token, mock_recipient);
        assert!(result.is_err());
    }

    #[test]
    fn test_send_feature_report_not_open() {
        let device = create_fake_device("test", "/dev/hidraw0");
        let report = AidlReport { reportId: 1, data: vec![0x01, 0x02] };
        let result = device.send_feature_report(&report, 123);
        assert!(result.is_err());
        assert!(matches!(result, Err(HidError::InvalidState(_))));
    }

    #[test]
    fn test_send_feature_report_out_of_bounds() {
        let device = create_fake_device("test", "/dev/hidraw0");
        let report = AidlReport { reportId: 256, data: vec![0x01] };
        let result = device.send_feature_report(&report, 123);
        assert!(result.is_err());
        assert!(matches!(result, Err(HidError::InvalidArgument(_))));
    }

    #[test]
    fn test_get_feature_report_not_open() {
        let device = create_fake_device("test", "/dev/hidraw0");
        let result = device.get_feature_report(1, 123);
        assert!(result.is_err());
        assert!(matches!(result, Err(HidError::InvalidState(_))));
    }

    #[test]
    fn test_get_feature_report_out_of_bounds() {
        let device = create_fake_device("test", "/dev/hidraw0");
        let result = device.get_feature_report(-1, 123);
        assert!(result.is_err());
        assert!(matches!(result, Err(HidError::InvalidArgument(_))));
    }

    #[test]
    fn test_send_output_report_not_open() {
        let device = create_fake_device("test", "/dev/hidraw0");
        let report = AidlReport { reportId: 1, data: vec![0x01] };
        let result = device.send_output_report(&report, 123);
        assert!(result.is_err());
        assert!(matches!(result, Err(HidError::InvalidState(_))));
    }

    #[test]
    fn test_send_output_report_out_of_bounds() {
        let device = create_fake_device("test", "/dev/hidraw0");
        let report = AidlReport { reportId: -5, data: vec![0x01] };
        let result = device.send_output_report(&report, 123);
        assert!(result.is_err());
        assert!(matches!(result, Err(HidError::InvalidArgument(_))));
    }

    #[test]
    fn test_open_last_requester_wins() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("hidraw0");
        File::create(&file_path).unwrap();

        let mut device = create_fake_device("test", file_path.to_str().unwrap());

        // App A opens device
        let token_a =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();
        let mock_recipient_a = DeathRecipient::new(move || {});
        device
            .open(123, "com.example.appA".to_string(), token_a, mock_recipient_a)
            .expect("App A failed to open");
        assert_eq!(
            device.session.lock().unwrap().as_ref().map(|s| &s.owner),
            Some(&HidDeviceOwner { uid: 123, package_name: "com.example.appA".to_string() })
        );

        // App B opens device (different owner) -> should succeed and revoke App A
        let token_b =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();
        let mock_recipient_b = DeathRecipient::new(move || {});
        device
            .open(456, "com.example.appB".to_string(), token_b, mock_recipient_b)
            .expect("App B failed to open");
        assert_eq!(
            device.session.lock().unwrap().as_ref().map(|s| &s.owner),
            Some(&HidDeviceOwner { uid: 456, package_name: "com.example.appB".to_string() })
        );

        // App A tries to perform operation -> should fail (no longer owner)
        let report = AidlReport { reportId: 1, data: vec![0x01] };
        let result = device.send_feature_report(&report, 123);
        assert!(result.is_err());
        assert!(matches!(result, Err(HidError::InvalidState(_))));

        // App B tries to perform operation -> should succeed (passes owner check)
        let result = device.send_feature_report(&report, 456);
        // It should fail with IoError (because it's a tempfile), but NOT "Caller is not the owner".
        assert!(result.is_err());
        assert!(!matches!(result, Err(HidError::InvalidState(_))));
    }

    #[test]
    fn test_open_same_owner_noop() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("hidraw0");
        File::create(&file_path).unwrap();

        let mut device = create_fake_device("test", file_path.to_str().unwrap());

        // App A opens device
        let token1 =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();
        let mock_recipient1 = DeathRecipient::new(move || {});
        device
            .open(123, "com.example.appA".to_string(), token1, mock_recipient1)
            .expect("First open failed");

        // App A opens device again (same owner) -> should succeed (noop)
        let token2 =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();
        let mock_recipient2 = DeathRecipient::new(move || {});
        device
            .open(123, "com.example.appA".to_string(), token2, mock_recipient2)
            .expect("Second open failed");

        assert_eq!(
            device.session.lock().unwrap().as_ref().map(|s| &s.owner),
            Some(&HidDeviceOwner { uid: 123, package_name: "com.example.appA".to_string() })
        );
    }

    #[test]
    fn test_open_same_owner_different_token_reopens() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("hidraw0");
        File::create(&file_path).unwrap();

        let mut device = create_fake_device("test", file_path.to_str().unwrap());

        let token1 =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();
        let mock_recipient1 = DeathRecipient::new(move || {});
        device
            .open(123, "com.example.appA".to_string(), token1.clone(), mock_recipient1)
            .expect("First open failed");

        assert_eq!(device.session.lock().unwrap().as_ref().map(|s| s.token.clone()), Some(token1));

        let token2 =
            BnHidDeviceListener::new_binder(MockListener, binder::BinderFeatures::default())
                .as_binder();
        let mock_recipient2 = DeathRecipient::new(move || {});

        device
            .open(123, "com.example.appA".to_string(), token2.clone(), mock_recipient2)
            .expect("Second open failed");

        assert_eq!(device.session.lock().unwrap().as_ref().map(|s| s.token.clone()), Some(token2));
    }

    #[test]
    fn test_package_report_chunks_empty() {
        let packets = HidDeviceNative::package_report_chunks(&[]);
        assert!(packets.is_empty());
    }

    #[test]
    fn test_package_report_chunks_single() {
        let data = [0x42u8; 50];
        let packets = HidDeviceNative::package_report_chunks(&data);
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].payloadSize, 50);
        assert_eq!(packets[0].currentChunk, 0);
        assert_eq!(packets[0].totalChunks, 1);
        assert_eq!(&packets[0].payload[..50], &data[..]);
    }

    #[test]
    fn test_package_report_chunks_multiple() {
        let data = [0x99u8; 300];
        let packets = HidDeviceNative::package_report_chunks(&data);
        assert_eq!(packets.len(), 5);
        assert_eq!(packets[0].payloadSize, 64);
        assert_eq!(packets[0].currentChunk, 0);
        assert_eq!(packets[0].totalChunks, 5);
        assert_eq!(packets[1].payloadSize, 64);
        assert_eq!(packets[1].currentChunk, 1);
        assert_eq!(packets[1].totalChunks, 5);
        assert_eq!(packets[2].payloadSize, 64);
        assert_eq!(packets[2].currentChunk, 2);
        assert_eq!(packets[2].totalChunks, 5);
        assert_eq!(packets[3].payloadSize, 64);
        assert_eq!(packets[3].currentChunk, 3);
        assert_eq!(packets[3].totalChunks, 5);
        assert_eq!(packets[4].payloadSize, 44);
        assert_eq!(packets[4].currentChunk, 4);
        assert_eq!(packets[4].totalChunks, 5);
    }

    #[test]
    fn test_drain_stale_events() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;

        let (mut writer, mut reader) = UnixStream::pair().unwrap();
        reader.set_nonblocking(true).unwrap();
        let test_payload = [0x55u8; 1024];
        writer.write_all(&test_payload).unwrap();

        HidDeviceNative::drain_stale_events(&mut reader).unwrap();

        let mut remaining = [0u8; 16];
        let res = reader.read(&mut remaining);
        assert!(res.is_err() && res.unwrap_err().kind() == std::io::ErrorKind::WouldBlock);
    }

    struct MockInfiniteReader;
    impl std::io::Read for MockInfiniteReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            buf.fill(0x55);
            Ok(buf.len())
        }
    }

    #[test]
    fn test_drain_stale_events_max_iterations() {
        let res = HidDeviceNative::drain_stale_events(MockInfiniteReader);
        assert_eq!(res.unwrap(), HIDRAW_BUFFER_SIZE * STALE_FLUSH_MAX_ITERATIONS);
    }

    struct MockEintrReader {
        interrupted: bool,
    }
    impl std::io::Read for MockEintrReader {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "EINTR"))
            } else {
                Ok(0)
            }
        }
    }

    #[test]
    fn test_drain_stale_events_eintr_retry() {
        let mut mock = MockEintrReader { interrupted: false };
        let res = HidDeviceNative::drain_stale_events(&mut mock);
        assert_eq!(res.unwrap(), 0);
        assert!(mock.interrupted);
    }
}
