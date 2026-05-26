# Android Vulkan Device Memory Report Layer

This directory contains an Android Vulkan layer implementation (
`VK_LAYER_ANDROID_device_memory_report`) that tracks and reports Vulkan memory usage.

It uses the Vulkan extension `VK_EXT_device_memory_report` to capture memory events,
logs them to logcat, and reports them to Perfetto for system-wide profiling.

---

## How to Build

The layer is integrated into the Android build system (Soong).

1. Source the build environment:
   ```bash
   source build/envsetup.sh
   ```
2. Lunch your target (e.g., `aosp_arm64-trunk_staging-eng`):
   ```bash
   lunch aosp_arm64-trunk_staging-eng
   ```

### Building for Android

Build the APK:
```bash
m VkLayerDevMemReport
```

The build will produce `VkLayerDevMemReport.apk` containing the `libVkLayer_DevMemReport.so` shared library.

### Building for Linux Host

Build the shared library:
```bash
m libVkLayer_DevMemReport
```

The build will produce `libVkLayer_DevMemReport.so` for the host system (typically located in `out/host/linux-x86/lib64/libVkLayer_DevMemReport.so`).

---

## How to Install and Enable

You can deploy and enable the layer on a connected Android device.

### Android

#### 1. Install the APK

Install the built APK to your device:

```bash
adb install -r $ANDROID_PRODUCT_OUT/system/app/VkLayerDevMemReport/VkLayerDevMemReport.apk
```

#### 2. Enable the Layer for your Application

To enable the layer for a specific application (e.g., `com.example.vulkanapp`), run the following
`adb` commands:

```bash
# Enable debug layers globally
adb shell settings put global enable_gpu_debug_layers 1

# Specify the target application
adb shell settings put global gpu_debug_app com.example.vulkanapp

# Specify the layer to load (VK_LAYER_ANDROID_device_memory_report)
adb shell settings put global gpu_debug_layers VK_LAYER_ANDROID_device_memory_report

# Specify the package containing the layer library (libVkLayer_DevMemReport.so)
adb shell settings put global gpu_debug_layer_app com.android.vulkan.device_memory_report_layer
```

For more detailed information and alternative ways to enable Vulkan layers on Android (including
system-wide enablement or app-specific embedding), refer to the
official [Android NDK Graphics Guide on Validation Layers](https://developer.android.com/ndk/guides/graphics/validation-layer).

#### 3. Verify the Layer is Loaded

Monitor logcat for the `VkDevMemReportLayer` tag:

```bash
adb logcat -s VkDevMemReportLayer
```

When you launch your target application (`com.example.vulkanapp`), you should see the following
output confirming the layer was loaded and initialized successfully:

```
VkDevMemReportLayer: Establishing Perfetto connection
VkDevMemReportLayer: Instance initialized successfully.
VkDevMemReportLayer: Enabling VK_EXT_device_memory_report and feature for device
VkDevMemReportLayer: Device initialized successfully. Layer initialization complete.
```

### Linux

You can use the sample layer on the host Linux system, which may be easier to develop and debug.

#### 1. Enable the Layer for your Application

```bash
$ export VK_LAYER_PATH=$ANDROID_SOONG_HOST_OUT/etc/vulkan/explicit_layer.d/VkLayer_devmemreport.json
$ export VK_LOADER_LAYERS_ENABLE=VK_LAYER_ANDROID_device_memory_report
```
#### 2. Launch the application

```bash
$ vkcube
```

#### 3. Verify the Layer is loaded

```bash
Selected WSI platform: wayland
VkDevMemReportLayer [INFO]: Establishing Perfetto connection
VkDevMemReportLayer [INFO]: Instance initialized successfully.
Selected GPU 0: AMD Radeon Pro WX 3200 Series (RADV POLARIS12), type: DiscreteGpu
VkDevMemReportLayer [INFO]: Enabling VK_EXT_device_memory_report and feature for device
VkDevMemReportLayer [INFO]: Device initialized successfully. Layer initialization complete.
```

---

## C++20 Vulkan Header Workarounds

Due to compatibility issues in the standard `vulkan.hpp` headers in C++20 mode on some Android
branches, this sample includes two workarounds to ensure it builds out-of-the-box:

1. **Disabled Spaceship Operator**: Defined `VULKAN_HPP_NO_SPACESHIP_OPERATOR` in `devmemreport_layer.cpp`
   to disable the buggy C++20 comparison operator generation for Vulkan handles in the headers, as
   well as to speed up compilation times.
2. **Compiler Warnings Bypass**: Added `-Wno-defaulted-function-deleted` to `cflags` in `Android.bp`
   to prevent compiler errors related to deleted comparison operators in the headers.

These can be removed if your target branch uses a newer version of Vulkan headers where these issues
are resolved.
