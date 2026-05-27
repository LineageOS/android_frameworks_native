# Android Vulkan Sample Layer

This directory contains a bare-minimum sample Android Vulkan layer implementation (
`VK_LAYER_ANDROID_sample`).

It is designed to serve as a starting point for developers wishing to implement their own Android
Vulkan layers, allowing them to bypass the initial setup and focus immediately on their specific
layer logic.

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

3. Build the APK:
   ```bash
   m VkLayerSample
   ```

The build will produce `VkLayerSample.apk` containing the `libVkLayer_sample.so` shared library.

## How to Install and Enable

You can deploy and enable the layer on a connected Android device.

### 1. Install the APK

Install the built APK to your device:

```bash
adb install -r $ANDROID_PRODUCT_OUT/system/app/VkLayerSampleAPK/VkLayerSample.apk
```

### 2. Enable the Layer for your Application

To enable the layer for a specific application (e.g., `com.example.vulkanapp`), run the following
`adb` commands:

```bash
# Enable debug layers globally
adb shell settings put global enable_gpu_debug_layers 1

# Specify the target application
adb shell settings put global gpu_debug_app com.example.vulkanapp

# Specify the layer to load (VK_LAYER_ANDROID_sample)
adb shell settings put global gpu_debug_layers VK_LAYER_ANDROID_sample

# Specify the package containing the layer library (libVkLayer_sample.so)
adb shell settings put global gpu_debug_layer_app com.android.vulkan.sample_layer
```

For more detailed information and alternative ways to enable Vulkan layers on Android (including
system-wide enablement or app-specific embedding), refer to the
official [Android NDK Graphics Guide on Validation Layers](https://developer.android.com/ndk/guides/graphics/validation-layer).

### 3. Verify the Layer is Loaded

Monitor logcat for the `VkSampleLayer` tag:

```bash
adb logcat -s VkSampleLayer
```

When you launch your target application (`com.example.vulkanapp`), you should see the following
output confirming the layer was loaded and initialized successfully:

```
VkSampleLayer: Sample Layer: Instance initialized successfully.
VkSampleLayer: Sample Layer: Device initialized successfully. Layer initialization complete.
```
