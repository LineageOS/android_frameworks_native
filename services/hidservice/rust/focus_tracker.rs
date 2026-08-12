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

//! Focus tracker for gating HID input reports based on window focus.

use android_view_window_manager_native_aidl::aidl::android::view::{
    IFocusListener::{BnFocusListener, IFocusListener},
    IWindowManagerNative::IWindowManagerNative,
};
use binder::{BinderFeatures, IBinder, Interface, Result as BinderResult};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::task::JoinHandle;

const WINDOW_FOCUS_SERVICE: &str = "window_native";
const REGISTRATION_RETRY_TIMEOUT: Duration = Duration::from_secs(10);

/// State for the focus tracker.
struct FocusState {
    focused_uids: HashMap<i32, i32>, // display_id -> focused_uid
    globally_focused_display: i32,
    listener_registered: bool,
    active_clients: usize,
    listener_binder: Option<binder::SpIBinder>,
    registration_task: Option<JoinHandle<()>>,
    notification_service: Option<binder::Strong<dyn IWindowManagerNative>>,
    death_recipient: Option<binder::DeathRecipient>,
}

trait FocusListenerRegistrar: Send + Sync {
    fn register_listener(&self, state: Arc<Mutex<FocusState>>);
    fn unregister_listener(
        &self,
        service: Option<binder::Strong<dyn IWindowManagerNative>>,
        listener_binder: Option<binder::SpIBinder>,
    );
}

struct DefaultRegistrar;

impl FocusListenerRegistrar for DefaultRegistrar {
    fn register_listener(&self, state: Arc<Mutex<FocusState>>) {
        let state_clone = state.clone();
        let handle = tokio::spawn(async move {
            loop {
                // If the registration was cancelled before we complete, stop trying
                {
                    let lock = state_clone.lock().unwrap();
                    if lock.active_clients == 0 {
                        break;
                    }
                }

                log::debug!("Trying to connect to {}...", WINDOW_FOCUS_SERVICE);
                let service_res = tokio::task::spawn_blocking(|| {
                    binder::get_interface::<dyn IWindowManagerNative>(WINDOW_FOCUS_SERVICE)
                })
                .await
                .unwrap_or_else(|_| Err(binder::StatusCode::UNKNOWN_ERROR.into()));

                match service_res {
                    Ok(service) => {
                        let listener = FocusListenerImpl { state: Arc::downgrade(&state_clone) };
                        let listener_binder =
                            BnFocusListener::new_binder(listener, BinderFeatures::default());

                        let service_clone = service.clone();
                        let listener_binder_clone = listener_binder.clone();
                        let reg_res = tokio::task::spawn_blocking(move || {
                            service_clone.registerFocusListener(&listener_binder_clone)
                        })
                        .await
                        .unwrap_or_else(|_| Err(binder::StatusCode::UNKNOWN_ERROR.into()));

                        match reg_res {
                            Ok(_) => {
                                log::info!(
                                    "Successfully registered focus listener with {}",
                                    WINDOW_FOCUS_SERVICE
                                );
                                let (death_tx, mut death_rx) =
                                    tokio::sync::mpsc::unbounded_channel::<()>();
                                {
                                    let mut lock = state_clone.lock().unwrap();
                                    lock.listener_registered = true;
                                    lock.listener_binder = Some(listener_binder.as_binder());
                                    lock.notification_service = Some(service.clone());

                                    let state_dr = state_clone.clone();
                                    let mut dr = binder::DeathRecipient::new(move || {
                                        log::warn!("WMS died, resetting focus state...");
                                        let mut l = state_dr.lock().unwrap();
                                        l.listener_registered = false;
                                        l.focused_uids.clear();
                                        l.globally_focused_display = -1;
                                        let _ = death_tx.send(());
                                    });

                                    let mut service_binder = service.as_binder();
                                    if service_binder.link_to_death(&mut dr).is_ok() {
                                        lock.death_recipient = Some(dr);
                                    }
                                }

                                // Await WMS death or cancellation
                                let _ = death_rx.recv().await;
                                continue;
                            }
                            Err(e) => {
                                log::error!("Failed to register focus listener: {:?}", e);
                            }
                        }
                    }
                    Err(e) => {
                        log::warn!(
                            "Failed to get {} service: {:?}. Retrying...",
                            WINDOW_FOCUS_SERVICE,
                            e
                        );
                    }
                }
                tokio::time::sleep(REGISTRATION_RETRY_TIMEOUT).await;
            }
        });

        let mut lock = state.lock().unwrap();
        if lock.active_clients == 0 {
            handle.abort();
        } else {
            lock.registration_task = Some(handle);
        }
    }

    fn unregister_listener(
        &self,
        service: Option<binder::Strong<dyn IWindowManagerNative>>,
        listener_binder: Option<binder::SpIBinder>,
    ) {
        if let (Some(service), Some(listener_binder)) = (service, listener_binder) {
            tokio::spawn(async move {
                if let Ok(listener_proxy) = listener_binder.into_interface::<dyn IFocusListener>() {
                    let _ = tokio::task::spawn_blocking(move || {
                        if let Err(e) = service.unregisterFocusListener(&listener_proxy) {
                            log::error!("Failed to unregister focus listener: {:?}", e);
                        } else {
                            log::info!(
                                "Successfully unregistered focus listener from {}",
                                WINDOW_FOCUS_SERVICE
                            );
                        }
                    })
                    .await;
                }
            });
        }
    }
}

/// Tracks window focus events and determines if a UID is currently focused.
#[derive(Clone)]
pub struct FocusTracker {
    state: Arc<Mutex<FocusState>>,
    registrar: Arc<dyn FocusListenerRegistrar>,
}

impl FocusTracker {
    /// Creates a new `FocusTracker`. Does not actively register until clients connect.
    pub fn new() -> Self {
        Self::with_registrar(Arc::new(DefaultRegistrar))
    }

    fn with_registrar(registrar: Arc<dyn FocusListenerRegistrar>) -> Self {
        let state = Arc::new(Mutex::new(FocusState {
            focused_uids: HashMap::new(),
            globally_focused_display: -1,
            listener_registered: false,
            active_clients: 0,
            listener_binder: None,
            registration_task: None,
            notification_service: None,
            death_recipient: None,
        }));

        FocusTracker { state, registrar }
    }

    /// Increments the active client count. Registers listener on 0 -> 1.
    pub fn client_started(&self) {
        if !android_hardware_input_flags::enable_hid_api_input_reports()
            || !android_hardware_input_flags::enable_hid_service_focus_monitoring()
        {
            return;
        }

        let mut needs_registration = false;
        {
            let mut state = self.state.lock().unwrap();
            state.active_clients += 1;
            if state.active_clients == 1 {
                if !state.listener_registered {
                    needs_registration = true;
                }
            }
        }

        if needs_registration {
            log::info!("First HID input reports client started. Registering focus listener.");
            self.registrar.register_listener(self.state.clone());
        }
    }

    /// Decrements the active client count. Unregisters listener on 1 -> 0.
    pub fn client_stopped(&self) {
        if !android_hardware_input_flags::enable_hid_api_input_reports()
            || !android_hardware_input_flags::enable_hid_service_focus_monitoring()
        {
            return;
        }

        let mut service_to_unregister = None;
        let mut binder_to_unregister = None;
        let mut should_unregister = false;
        {
            let mut state = self.state.lock().unwrap();
            if state.active_clients > 0 {
                state.active_clients -= 1;
                if state.active_clients == 0 {
                    log::info!(
                        "Last HID input reports client stopped. Unregistering focus listener."
                    );

                    if let Some(task) = state.registration_task.take() {
                        task.abort();
                    }

                    if state.listener_registered {
                        service_to_unregister = state.notification_service.take();
                        binder_to_unregister = state.listener_binder.take();
                        state.listener_registered = false;
                        should_unregister = true;
                    }

                    state.focused_uids.clear();
                    state.globally_focused_display = -1;
                    state.death_recipient = None;
                }
            }
        }

        if should_unregister {
            self.registrar.unregister_listener(service_to_unregister, binder_to_unregister);
        }
    }
}

impl Default for FocusTracker {
    fn default() -> Self {
        Self::new()
    }
}

/// Internal implementation of the window focus listener.
pub struct FocusListenerImpl {
    state: std::sync::Weak<Mutex<FocusState>>,
}

impl Interface for FocusListenerImpl {}

impl IFocusListener for FocusListenerImpl {
    fn onFocusChanged(
        &self,
        display_id: i32,
        focused_uid: i32,
        _focused_pid: i32,
    ) -> BinderResult<()> {
        let Some(state_arc) = self.state.upgrade() else {
            return Ok(());
        };
        let mut lock = state_arc.lock().unwrap();
        if focused_uid == -1 {
            log::debug!("Display {} lost focus", display_id);
            lock.focused_uids.remove(&display_id);
        } else {
            log::debug!("Display {} focus changed to uid {}", display_id, focused_uid);
            lock.focused_uids.insert(display_id, focused_uid);
        }
        Ok(())
    }

    fn onFocusedDisplayChanged(&self, display_id: i32) -> BinderResult<()> {
        let Some(state_arc) = self.state.upgrade() else {
            return Ok(());
        };
        let mut lock = state_arc.lock().unwrap();
        log::debug!("Globally focused display is now {}", display_id);
        lock.globally_focused_display = display_id;
        Ok(())
    }
}

impl FocusTracker {
    /// Returns true if the provided UID is currently focused on the globally focused display.
    pub fn is_uid_focused(&self, uid: i32) -> bool {
        if !android_hardware_input_flags::enable_hid_service_focus_monitoring() {
            return true;
        }
        let lock = self.state.lock().unwrap();
        lock.focused_uids.get(&lock.globally_focused_display) == Some(&uid)
    }

    /// Creates a mock test instance of `FocusTracker` using a `NoopRegistrar`.
    #[cfg(test)]
    pub fn new_for_test() -> Self {
        struct NoopRegistrar;
        impl FocusListenerRegistrar for NoopRegistrar {
            fn register_listener(&self, _state: Arc<Mutex<FocusState>>) {}
            fn unregister_listener(
                &self,
                _service: Option<binder::Strong<dyn IWindowManagerNative>>,
                _listener_binder: Option<binder::SpIBinder>,
            ) {
            }
        }
        Self::with_registrar(Arc::new(NoopRegistrar))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_uid_focused_fail_secure() {
        if !android_hardware_input_flags::enable_hid_service_focus_monitoring() {
            return;
        }
        let tracker = FocusTracker::new_for_test();
        // Listener is not registered (focus cache is empty)
        // Ensure that without explicit focus state from WMS, we default to deny.
        assert!(!tracker.is_uid_focused(1000));
        assert!(!tracker.is_uid_focused(0));
    }

    #[test]
    fn test_is_uid_focused_globally() {
        if !android_hardware_input_flags::enable_hid_service_focus_monitoring() {
            return;
        }
        let tracker = FocusTracker::new_for_test();
        {
            let mut state = tracker.state.lock().unwrap();
            state.globally_focused_display = 0;
            state.focused_uids.insert(0, 1000); // Display 0 has UID 1000 focused
        }

        assert!(tracker.is_uid_focused(1000));
        assert!(!tracker.is_uid_focused(2000));
    }

    #[test]
    fn test_is_uid_focused_drops_secondary_displays() {
        if !android_hardware_input_flags::enable_hid_service_focus_monitoring() {
            return;
        }
        let tracker = FocusTracker::new_for_test();
        {
            let mut state = tracker.state.lock().unwrap();
            state.globally_focused_display = 1; // Display 1 is globally focused
            state.focused_uids.insert(0, 1000); // UID 1000 has focus on Display 0
            state.focused_uids.insert(1, 2000); // UID 2000 has focus on Display 1 (global)
        }

        // Only the globally focused display UID should get output.
        assert!(!tracker.is_uid_focused(1000), "Should drop from non-global display");
        assert!(tracker.is_uid_focused(2000), "Should allow globally focused display UID");
        assert!(!tracker.is_uid_focused(3000));
    }

    struct MockRegistrar {
        registered: Arc<Mutex<bool>>,
        unregistered: Arc<Mutex<bool>>,
    }

    impl MockRegistrar {
        fn new(registered: Arc<Mutex<bool>>, unregistered: Arc<Mutex<bool>>) -> Self {
            Self { registered, unregistered }
        }
    }

    impl FocusListenerRegistrar for MockRegistrar {
        fn register_listener(&self, state: Arc<Mutex<FocusState>>) {
            // Simulate listener registration success
            let mut lock = state.lock().unwrap();
            lock.listener_registered = true;
            *self.registered.lock().unwrap() = true;
        }

        fn unregister_listener(
            &self,
            _service: Option<binder::Strong<dyn IWindowManagerNative>>,
            _listener_binder: Option<binder::SpIBinder>,
        ) {
            *self.unregistered.lock().unwrap() = true;
        }
    }

    #[test]
    fn test_client_lazy_registration_cycle() {
        if !android_hardware_input_flags::enable_hid_service_focus_monitoring() {
            return;
        }
        let is_registered = Arc::new(Mutex::new(false));
        let is_unregistered = Arc::new(Mutex::new(false));
        let mock_registrar =
            Arc::new(MockRegistrar::new(is_registered.clone(), is_unregistered.clone()));

        let tracker = FocusTracker::with_registrar(mock_registrar.clone());

        assert_eq!(tracker.state.lock().unwrap().active_clients, 0);

        tracker.client_started();
        assert_eq!(tracker.state.lock().unwrap().active_clients, 1);
        assert!(*is_registered.lock().unwrap(), "registration should have been triggered");

        // We injected true in our mock
        assert!(tracker.state.lock().unwrap().listener_registered);

        tracker.client_started();
        assert_eq!(tracker.state.lock().unwrap().active_clients, 2);

        // Stopping one client should not trigger unregistration
        tracker.client_stopped();
        assert_eq!(tracker.state.lock().unwrap().active_clients, 1);
        assert!(!*is_unregistered.lock().unwrap(), "unregistration should not have triggered yet");

        // Stopping the last client should trigger unregistration.
        tracker.client_stopped();
        assert_eq!(tracker.state.lock().unwrap().active_clients, 0);
        // It clears the state upon 1 -> 0
        assert_eq!(tracker.state.lock().unwrap().globally_focused_display, -1);

        assert!(*is_unregistered.lock().unwrap(), "unregistration should have been triggered");
    }

    #[test]
    fn test_input_dropping_based_on_focus() {
        if !android_hardware_input_flags::enable_hid_service_focus_monitoring() {
            return;
        }
        let focus_tracker = FocusTracker::new_for_test();

        // Simulate WMS granting focus to an unexpected UID on Display 0
        let listener = FocusListenerImpl { state: Arc::downgrade(&focus_tracker.state) };
        listener.onFocusedDisplayChanged(0).unwrap();
        listener.onFocusChanged(0, 9999, 1234).unwrap(); // UID 9999 is focused

        // Test that the app with UID 1000 is explicitly denied
        assert!(!focus_tracker.is_uid_focused(1000));

        // Give focus to UID 1000
        listener.onFocusChanged(0, 1000, 1234).unwrap();

        // Now it should allow input
        assert!(focus_tracker.is_uid_focused(1000));
    }

    #[test]
    fn test_is_uid_focused_when_flag_disabled() {
        if android_hardware_input_flags::enable_hid_service_focus_monitoring() {
            return;
        }
        let tracker = FocusTracker::new_for_test();
        assert!(tracker.is_uid_focused(1000));
        assert!(tracker.is_uid_focused(2000));
    }
}
