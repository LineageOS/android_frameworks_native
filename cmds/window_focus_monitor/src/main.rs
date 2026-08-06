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

//! Window Focus Monitor CLI Tool.
//!
//! This tool connects to the "window_native" service and prints
//! focus events in real-time.

use android_view_window_manager_native_aidl::aidl::android::view::{
    IFocusListener::{BnFocusListener, IFocusListener},
    IWindowManagerNative::IWindowManagerNative,
};
use binder::{BinderFeatures, Interface};
use std::collections::HashMap;
use std::env;
use std::fs::File;
use std::io::{BufRead, BufReader};

const PER_USER_RANGE: i32 = 100_000;

struct FocusListener {
    raw_mode: bool,
    packages: HashMap<i32, Vec<String>>,
}

impl Interface for FocusListener {}

impl IFocusListener for FocusListener {
    fn onFocusChanged(
        &self,
        display_id: i32,
        focused_uid: i32,
        focused_pid: i32,
    ) -> binder::Result<()> {
        if self.raw_mode || focused_uid < 0 {
            println!(
                "FocusChanged: display={}, uid={}, pid={}",
                display_id, focused_uid, focused_pid
            );
        } else {
            let user_id = focused_uid / PER_USER_RANGE;
            let app_id = focused_uid % PER_USER_RANGE;
            let empty_vec = Vec::new();

            // TODO(b/538026817): consider querying PackageManager directly instead of
            // preloading the static list of app ids.

            let pkg_list = self.packages.get(&app_id).unwrap_or(&empty_vec);
            match pkg_list.len() {
                0 => {
                    println!(
                        "FocusChanged: display={}, uid={} [user={}, app_id={}, package=unknown], pid={}",
                        display_id, focused_uid, user_id, app_id, focused_pid
                    );
                }
                1 => {
                    println!(
                        "FocusChanged: display={}, uid={} [user={}, app_id={}, package={}], pid={}",
                        display_id, focused_uid, user_id, app_id, pkg_list[0], focused_pid
                    );
                }
                _ => {
                    println!(
                        "FocusChanged: display={}, uid={} [user={}, app_id={}, packages=many], pid={}",
                        display_id, focused_uid, user_id, app_id, focused_pid
                    );
                    for pkg in pkg_list {
                        println!("\t{}", pkg);
                    }
                }
            }
        }
        Ok(())
    }

    fn onFocusedDisplayChanged(&self, display_id: i32) -> binder::Result<()> {
        println!("FocusedDisplayChanged: display={}", display_id);
        Ok(())
    }
}

fn parse_packages() -> Result<HashMap<i32, Vec<String>>, std::io::Error> {
    let mut packages: HashMap<i32, Vec<String>> = HashMap::new();
    let file = File::open("/data/system/packages.list")?;
    let reader = BufReader::new(file);
    for line in reader.lines() {
        let line = line?;
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 2 {
            let package_name = parts[0].to_string();
            if let Ok(app_id) = parts[1].parse::<i32>() {
                packages.entry(app_id).or_default().push(package_name);
            }
        }
    }
    Ok(packages)
}

fn print_help() {
    println!("Window Focus Monitor");
    println!("A diagnostic tool to monitor Android window focus events in real-time.");
    println!();
    println!("Usage: window_focus_monitor [options]");
    println!();
    println!("Options:");
    println!("  --raw       Disable package name resolution and print raw UIDs.");
    println!("  -h, --help  Show this help message and exit.");
    println!();
    println!(
        "Note: This tool requires root privileges (e.g. run 'adb root') to register the focus"
    );
    println!("      listener and to resolve package names.");
}

fn main() {
    let args: Vec<String> = env::args().collect();

    if args.contains(&"--help".to_string()) || args.contains(&"-h".to_string()) {
        print_help();
        std::process::exit(0);
    }

    let mut raw_mode = args.contains(&"--raw".to_string());

    let packages = if raw_mode {
        HashMap::new()
    } else {
        match parse_packages() {
            Ok(map) => map,
            Err(e) => {
                eprintln!(
                    "Warning: Failed to parse packages.list: {:?}. Falling back to raw mode.",
                    e
                );
                raw_mode = true;
                HashMap::new()
            }
        }
    };

    println!("Starting window_focus_monitor...");
    if raw_mode {
        println!("Running in RAW mode (no package resolution).");
    } else {
        println!("Running in RESOLVED mode (resolving package names).");
    }

    // Initialize binder thread pool
    binder::ProcessState::start_thread_pool();

    // Get the service
    let service_name = "window_native";
    let binder = binder::get_interface::<dyn IWindowManagerNative>(service_name);

    let service = match binder {
        Ok(service) => service,
        Err(e) => {
            eprintln!("Failed to get service '{}': {:?}", service_name, e);
            std::process::exit(1);
        }
    };

    // Create listener
    let listener = FocusListener { raw_mode, packages };
    let listener_binder = BnFocusListener::new_binder(listener, BinderFeatures::default());

    // Register listener
    match service.registerFocusListener(&listener_binder) {
        Ok(_) => println!("Registered focus listener. Monitoring events..."),
        Err(e) => {
            eprintln!("Failed to register listener: {:?}", e);
            eprintln!("Ensure the tool is running with sufficient privileges (e.g. as root).");
            std::process::exit(1);
        }
    }

    // TODO(b/538034557): consider registering a death-recipient for the service.

    // Join thread pool to keep running
    binder::ProcessState::join_thread_pool();
}
