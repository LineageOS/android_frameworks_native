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

//! Conversions between Rust wrapper types and Java objects for use with JNI.

use jni::{Env, objects::JObject, sys::jobject};
use nativewindow::{HardwareBuffer, Surface};
use nativewindow_jni_bindgen::{
    AHardwareBuffer_fromHardwareBuffer, AHardwareBuffer_toHardwareBuffer,
    ANativeWindow_fromSurface, ANativeWindow_toSurface,
};
use std::ptr::NonNull;

/// Trait to convert from a Java wrapper type to the corresponding Rust wrapper type.
pub trait FromJava: Sized {
    /// Returns the Rust value wrapping the same native type as the given Java object.
    ///
    /// Returns `None` if the java object is the wrong type.
    fn from_java(env: &Env, java_object: JObject) -> Option<Self>;
}

/// Trait to convert from a Rust wrapper type to the corresponding Java wrapper type.
pub trait ToJava {
    /// Returns a Java object wrapping the same native type as this Rust type.
    fn to_java<'env_local>(&self, env: &mut Env<'env_local>) -> JObject<'env_local>;
}

impl FromJava for HardwareBuffer {
    /// Returns a `HardwareBuffer` wrapping the `AHardwareBuffer` associated with the given Java
    /// `HardwareBuffer` object.
    fn from_java(env: &Env, java_object: JObject) -> Option<Self> {
        // SAFETY: env.get_raw() is guaranteed to return a valid JNIEnv pointer, and
        // java_object.as_raw() is likewise guaranteed to return a valid jobject pointer.
        let hardware_buffer =
            unsafe { AHardwareBuffer_fromHardwareBuffer(env.get_raw(), java_object.as_raw() as _) };
        let hardware_buffer = NonNull::new(hardware_buffer)?;
        // SAFETY: AHardwareBuffer_fromHardwareBuffer is guaranteed to return a AHardwareBuffer
        // which is valid as long as the Java HardwareBuffer. clone_from_raw acquires an additional
        // reference so that it will be valid for our lifetime.
        Some(unsafe { Self::clone_from_raw(hardware_buffer) })
    }
}

impl ToJava for HardwareBuffer {
    /// Returns a Java `HardwareBuffer` object wrapping the `AHardwareBuffer`.
    fn to_java<'env_local>(&self, env: &mut Env<'env_local>) -> JObject<'env_local> {
        // Check that the 'env_local reference lifetime will be tied to the Env lifetime for the top
        // JNI stack frame. This is necessary for safety.
        env.assert_top();
        // SAFETY: env.get_raw() is guaranteed to return a valid JNIEnv pointer and the
        // AHardwareBuffer was guaranteed to be valid when we were constructed.
        let surface =
            unsafe { AHardwareBuffer_toHardwareBuffer(env.get_raw(), self.as_raw().as_ptr()) }
                as jobject;
        // SAFETY: env.get_raw() is guaranteed to return a valid JNIEnv pointer.
        // AHardwareBuffer_toHardwareBuffer is guaranteed to return a valid Java object, and there
        // are no other reference wrappers for it. The env.assert_top() check guarantees that the
        // lifetime we return is valid.
        unsafe { JObject::from_raw(env, surface) }
    }
}

impl FromJava for Surface {
    /// Returns a `Surface` wrapping the `ANativeWindow` associated with the given Java `Surface`
    /// object.
    fn from_java(env: &Env, java_object: JObject) -> Option<Self> {
        // SAFETY: env.get_raw() is guaranteed to return a valid JNIEnv pointer, and
        // java_object.as_raw() is likewise guaranteed to return a valid jobject pointer.
        let native_window =
            unsafe { ANativeWindow_fromSurface(env.get_raw(), java_object.as_raw() as _) };
        let native_window = NonNull::new(native_window)?;
        // SAFETY: ANativeWindow_fromSurface is guaranteed to return a valid ANativeWindow pointer,
        // and already increments the reference count for us so we can take ownership of it.
        Some(unsafe { Self::from_raw(native_window) })
    }
}

impl ToJava for Surface {
    /// Returns a Java `Surface` object derived from the `ANativeWindow`.
    fn to_java<'env_local>(&self, env: &mut Env<'env_local>) -> JObject<'env_local> {
        // Check that the 'env_local reference lifetime will be tied to the Env lifetime for the top
        // JNI stack frame. This is necessary for safety.
        env.assert_top();
        // SAFETY: env.get_raw() is guaranteed to return a valid JNIEnv pointer and the
        // ANativeWindow was guaranteed to be valid when we were constructed.
        let surface =
            unsafe { ANativeWindow_toSurface(env.get_raw(), self.as_raw().as_ptr()) } as jobject;
        // SAFETY: env.get_raw() is guaranteed to return a valid JNIEnv pointer.
        // ANativeWindow_toSurface is guaranteed to return a valid Java object, and there are no
        // other reference wrappers for it. The env.assert_top() check guarantees that the lifetime
        // we return is valid.
        unsafe { JObject::from_raw(env, surface) }
    }
}
