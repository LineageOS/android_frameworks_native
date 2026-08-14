/*
 * Copyright (C) 2005 The Android Open Source Project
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

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/input-event-codes.h>
#include <linux/ioctl.h>
#include <memory.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/capability.h>
#include <sys/epoll.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#define LOG_TAG "EventHub"

// #define LOG_NDEBUG 0
#include <android-base/file.h>
#include <android-base/logging.h>
#include <android-base/parseint.h>
#include <android-base/strings.h>
#include <com_android_input_flags.h>
#include <cutils/properties.h>
#include <ftl/enum.h>
#include <input/Input.h>
#include <input/InputEventLabels.h>
#include <input/KeyCharacterMap.h>
#include <input/KeyCode.h>
#include <input/KeyCodeClassifications.h>
#include <input/KeyLayoutMap.h>
#include <input/PrintTools.h>
#include <input/VirtualKeyMap.h>
#include <openssl/sha.h>
#include <statslog_inputflinger.h>
#include <utils/Errors.h>
#include <utils/Timers.h>

#include <filesystem>
#include <format>
#include <limits>
#include <optional>
#include <regex>
#include <utility>
#include <vector>

#include "EventHub.h"

#define INDENT "  "
#define INDENT2 "    "
#define INDENT3 "      "

namespace android {

namespace input_flags = com::android::input::flags;

using namespace ftl::flag_operators;

static const char* DEVICE_INPUT_PATH = "/dev/input";
// v4l2 devices go directly into /dev
static const char* DEVICE_PATH = "/dev";

static constexpr size_t OBFUSCATED_LENGTH = 8;

static constexpr int32_t FF_STRONG_MAGNITUDE_CHANNEL_IDX = 0;
static constexpr int32_t FF_WEAK_MAGNITUDE_CHANNEL_IDX = 1;

static constexpr size_t EVENT_BUFFER_SIZE = 256;

// Logs if the difference between the event timestamp and the read time is
// greater than this threshold.
static constexpr nsecs_t SLOW_READ_LOG_THRESHOLD_NS = ms2ns(100);

// Mapping for input battery class node IDs lookup.
// https://www.kernel.org/doc/Documentation/power/power_supply_class.txt
static const std::unordered_map<std::string, InputBatteryClass> BATTERY_CLASSES =
        {{"capacity", InputBatteryClass::CAPACITY},
         {"capacity_level", InputBatteryClass::CAPACITY_LEVEL},
         {"status", InputBatteryClass::STATUS}};

// Mapping for input battery class node names lookup.
// https://www.kernel.org/doc/Documentation/power/power_supply_class.txt
static const std::unordered_map<InputBatteryClass, std::string> BATTERY_NODES =
        {{InputBatteryClass::CAPACITY, "capacity"},
         {InputBatteryClass::CAPACITY_LEVEL, "capacity_level"},
         {InputBatteryClass::STATUS, "status"}};

// must be kept in sync with definitions in kernel /drivers/power/supply/power_supply_sysfs.c
static const std::unordered_map<std::string, int32_t> BATTERY_STATUS =
        {{"Unknown", BATTERY_STATUS_UNKNOWN},
         {"Charging", BATTERY_STATUS_CHARGING},
         {"Discharging", BATTERY_STATUS_DISCHARGING},
         {"Not charging", BATTERY_STATUS_NOT_CHARGING},
         {"Full", BATTERY_STATUS_FULL}};

// Mapping taken from
// https://gitlab.freedesktop.org/upower/upower/-/blob/master/src/linux/up-device-supply.c#L484
static const std::unordered_map<std::string, int32_t> BATTERY_LEVEL = {{"Critical", 5},
                                                                       {"Low", 10},
                                                                       {"Normal", 55},
                                                                       {"High", 70},
                                                                       {"Full", 100},
                                                                       {"Unknown", 50}};

// Mapping for input led class node names lookup.
// https://www.kernel.org/doc/html/latest/leds/leds-class.html
static const std::unordered_map<std::string, InputLightClass> LIGHT_CLASSES =
        {{"red", InputLightClass::RED},
         {"green", InputLightClass::GREEN},
         {"blue", InputLightClass::BLUE},
         {"global", InputLightClass::GLOBAL},
         {"brightness", InputLightClass::BRIGHTNESS},
         {"multi_index", InputLightClass::MULTI_INDEX},
         {"multi_intensity", InputLightClass::MULTI_INTENSITY},
         {"max_brightness", InputLightClass::MAX_BRIGHTNESS},
         {"kbd_backlight", InputLightClass::KEYBOARD_BACKLIGHT},
         {"mic_mute", InputLightClass::KEYBOARD_MIC_MUTE},
         {"mute", InputLightClass::KEYBOARD_VOLUME_MUTE}};

// Mapping for input multicolor led class node names.
// https://www.kernel.org/doc/html/latest/leds/leds-class-multicolor.html
static const std::unordered_map<InputLightClass, std::string> LIGHT_NODES =
        {{InputLightClass::BRIGHTNESS, "brightness"},
         {InputLightClass::MULTI_INDEX, "multi_index"},
         {InputLightClass::MULTI_INTENSITY, "multi_intensity"}};

// Mapping for light color name and the light color
const std::unordered_map<std::string, LightColor> LIGHT_COLORS = {{"red", LightColor::RED},
                                                                  {"green", LightColor::GREEN},
                                                                  {"blue", LightColor::BLUE}};

// Mapping for country code to Layout info.
// See bCountryCode in 6.2.1 of https://usb.org/sites/default/files/hid1_11.pdf.
const std::unordered_map<std::int32_t, RawLayoutInfo> LAYOUT_INFOS =
        {{0, RawLayoutInfo{.languageTag = "", .layoutType = ""}},             // NOT_SUPPORTED
         {1, RawLayoutInfo{.languageTag = "ar-Arab", .layoutType = ""}},      // ARABIC
         {2, RawLayoutInfo{.languageTag = "fr-BE", .layoutType = ""}},        // BELGIAN
         {3, RawLayoutInfo{.languageTag = "fr-CA", .layoutType = ""}},        // CANADIAN_BILINGUAL
         {4, RawLayoutInfo{.languageTag = "fr-CA", .layoutType = ""}},        // CANADIAN_FRENCH
         {5, RawLayoutInfo{.languageTag = "cs", .layoutType = ""}},           // CZECH_REPUBLIC
         {6, RawLayoutInfo{.languageTag = "da", .layoutType = ""}},           // DANISH
         {7, RawLayoutInfo{.languageTag = "fi", .layoutType = ""}},           // FINNISH
         {8, RawLayoutInfo{.languageTag = "fr-FR", .layoutType = ""}},        // FRENCH
         {9, RawLayoutInfo{.languageTag = "de", .layoutType = ""}},           // GERMAN
         {10, RawLayoutInfo{.languageTag = "el", .layoutType = ""}},          // GREEK
         {11, RawLayoutInfo{.languageTag = "iw", .layoutType = ""}},          // HEBREW
         {12, RawLayoutInfo{.languageTag = "hu", .layoutType = ""}},          // HUNGARY
         {13, RawLayoutInfo{.languageTag = "en", .layoutType = "extended"}},  // INTERNATIONAL (ISO)
         {14, RawLayoutInfo{.languageTag = "it", .layoutType = ""}},          // ITALIAN
         {15, RawLayoutInfo{.languageTag = "ja", .layoutType = ""}},          // JAPAN
         {16, RawLayoutInfo{.languageTag = "ko", .layoutType = ""}},          // KOREAN
         {17, RawLayoutInfo{.languageTag = "es-419", .layoutType = ""}},      // LATIN_AMERICA
         {18, RawLayoutInfo{.languageTag = "nl", .layoutType = ""}},          // DUTCH
         {19, RawLayoutInfo{.languageTag = "nb", .layoutType = ""}},          // NORWEGIAN
         {20, RawLayoutInfo{.languageTag = "fa", .layoutType = ""}},          // PERSIAN
         {21, RawLayoutInfo{.languageTag = "pl", .layoutType = ""}},          // POLAND
         {22, RawLayoutInfo{.languageTag = "pt", .layoutType = ""}},          // PORTUGUESE
         {23, RawLayoutInfo{.languageTag = "ru", .layoutType = ""}},          // RUSSIA
         {24, RawLayoutInfo{.languageTag = "sk", .layoutType = ""}},          // SLOVAKIA
         {25, RawLayoutInfo{.languageTag = "es-ES", .layoutType = ""}},       // SPANISH
         {26, RawLayoutInfo{.languageTag = "sv", .layoutType = ""}},          // SWEDISH
         {27, RawLayoutInfo{.languageTag = "fr-CH", .layoutType = ""}},       // SWISS_FRENCH
         {28, RawLayoutInfo{.languageTag = "de-CH", .layoutType = ""}},       // SWISS_GERMAN
         {29, RawLayoutInfo{.languageTag = "de-CH", .layoutType = ""}},       // SWITZERLAND
         {30, RawLayoutInfo{.languageTag = "zh-TW", .layoutType = ""}},       // TAIWAN
         {31, RawLayoutInfo{.languageTag = "tr", .layoutType = "turkish_q"}}, // TURKISH_Q
         {32, RawLayoutInfo{.languageTag = "en-GB", .layoutType = ""}},       // UK
         {33, RawLayoutInfo{.languageTag = "en-US", .layoutType = ""}},       // US
         {34, RawLayoutInfo{.languageTag = "", .layoutType = ""}},            // YUGOSLAVIA
         {35, RawLayoutInfo{.languageTag = "tr", .layoutType = "turkish_f"}}}; // TURKISH_F

static std::string sha1(const std::string& in) {
    SHA_CTX ctx;
    SHA1_Init(&ctx);
    SHA1_Update(&ctx, reinterpret_cast<const u_char*>(in.c_str()), in.size());
    u_char digest[SHA_DIGEST_LENGTH];
    SHA1_Final(digest, &ctx);

    std::string out;
    for (size_t i = 0; i < SHA_DIGEST_LENGTH; i++) {
        out += std::format("{:02x}", digest[i]);
    }
    return out;
}

/**
 * Return true if name matches "v4l-touch*"
 */
static bool isV4lTouchNode(std::string name) {
    return name.find("v4l-touch") != std::string::npos;
}

/**
 * Returns true if V4L devices should be scanned.
 *
 * The system property ro.input.video_enabled can be used to control whether
 * EventHub scans and opens V4L devices. As V4L does not support multiple
 * clients, EventHub effectively blocks access to these devices when it opens
 * them.
 *
 * Setting this to "false" would prevent any video devices from being discovered and
 * associated with input devices.
 *
 * This property can be used as follows:
 * 1. To turn off features that are dependent on video device presence.
 * 2. During testing and development, to allow other clients to read video devices
 * directly from /dev.
 */
static bool isV4lScanningEnabled() {
    return property_get_bool("ro.input.video_enabled", /*default_value=*/true);
}

static nsecs_t processEventTimestamp(const struct input_event& event) {
    // Use the time specified in the event instead of the current time
    // so that downstream code can get more accurate estimates of
    // event dispatch latency from the time the event is enqueued onto
    // the evdev client buffer.
    //
    // The event's timestamp fortuitously uses the same monotonic clock
    // time base as the rest of Android. The kernel event device driver
    // (drivers/input/evdev.c) obtains timestamps using ktime_get_ts().
    // The systemTime(SYSTEM_TIME_MONOTONIC) function we use everywhere
    // calls clock_gettime(CLOCK_MONOTONIC) which is implemented as a
    // system call that also queries ktime_get_ts().

    const nsecs_t inputEventTime = seconds_to_nanoseconds(event.input_event_sec) +
            microseconds_to_nanoseconds(event.input_event_usec);
    return inputEventTime;
}

/**
 * Returns the sysfs root path of the input device.
 */
static std::optional<std::filesystem::path> getSysfsRootForEvdevDevicePath(const char* devicePath) {
    std::error_code errorCode;

    // Stat the device path to get the major and minor number of the character file
    struct stat statbuf;
    if (stat(devicePath, &statbuf) == -1) {
        LOG(ERROR) << "Could not stat device " << devicePath
                   << " due to error: " << std::strerror(errno) << ".";
        return std::nullopt;
    }

    unsigned int major_num = major(statbuf.st_rdev);
    unsigned int minor_num = minor(statbuf.st_rdev);

    // Realpath "/sys/dev/char/{major}:{minor}" to get the sysfs path to the input event
    auto sysfsPath = std::filesystem::path("/sys/dev/char/");
    sysfsPath /= std::to_string(major_num) + ":" + std::to_string(minor_num);
    sysfsPath = std::filesystem::canonical(sysfsPath, errorCode);

    // Make sure nothing went wrong in call to canonical()
    if (errorCode) {
        LOG(WARNING) << "Could not run filesystem::canonical() due to error " << errorCode.value()
                     << " : " << errorCode.message() << ".";
        return std::nullopt;
    }

    // Continue to go up a directory until we reach a directory named "input"
    while (sysfsPath != "/" && sysfsPath.filename() != "input") {
        sysfsPath = sysfsPath.parent_path();
    }

    // Then go up one more and you will be at the sysfs root of the device
    sysfsPath = sysfsPath.parent_path();

    // Make sure we didn't reach root path and that directory actually exists
    if (sysfsPath == "/" || !std::filesystem::exists(sysfsPath, errorCode)) {
        if (errorCode) {
            LOG(WARNING) << "Could not run filesystem::exists() due to error " << errorCode.value()
                         << " : " << errorCode.message() << ".";
        }

        // Not found
        return std::nullopt;
    }

    return sysfsPath;
}

/**
 * Returns the list of files under a specified path.
 */
static std::vector<std::filesystem::path> allFilesInPath(const std::filesystem::path& path) {
    std::vector<std::filesystem::path> nodes;
    std::error_code errorCode;
    auto iter = std::filesystem::directory_iterator(path, errorCode);
    if (errorCode) {
        LOG(ERROR) << "Could not open directory " << path << ": " << errorCode.message();
        return nodes;
    }
    while (iter != std::filesystem::directory_iterator()) {
        nodes.push_back(iter->path());
        iter.increment(errorCode);
        LOG_ALWAYS_FATAL_IF(errorCode.value() != 0, "Error iterating directory %s: %s",
                            path.c_str(), errorCode.message().c_str());
    }
    return nodes;
}

/**
 * Returns the list of files under a specified directory in a sysfs path.
 * Example:
 * findSysfsNodes(sysfsRootPath, SysfsClass::LEDS) will return all led nodes under "leds" directory
 * in the sysfs path.
 */
static std::vector<std::filesystem::path> findSysfsNodes(const std::filesystem::path& sysfsRoot,
                                                         SysfsClass clazz) {
    std::string nodeStr = ftl::enum_string(clazz);
    std::for_each(nodeStr.begin(), nodeStr.end(),
                  [](char& c) { c = std::tolower(static_cast<unsigned char>(c)); });
    std::vector<std::filesystem::path> nodes;
    for (auto path = sysfsRoot; path != "/" && nodes.empty(); path = path.parent_path()) {
        nodes = allFilesInPath(path / nodeStr);
    }
    return nodes;
}

static std::optional<std::array<LightColor, COLOR_NUM>> getColorIndexArray(
        std::filesystem::path path) {
    std::string indexStr;
    if (!base::ReadFileToString(path, &indexStr)) {
        return std::nullopt;
    }

    // Parse the multi color LED index file, refer to kernel docs
    // leds/leds-class-multicolor.html
    std::regex indexPattern("(red|green|blue)\\s(red|green|blue)\\s(red|green|blue)[\\n]");
    std::smatch results;
    std::array<LightColor, COLOR_NUM> colors;
    if (!std::regex_match(indexStr, results, indexPattern)) {
        return std::nullopt;
    }

    for (size_t i = 1; i < results.size(); i++) {
        const auto it = LIGHT_COLORS.find(results[i].str());
        if (it != LIGHT_COLORS.end()) {
            // intensities.emplace(it->second, 0);
            colors[i - 1] = it->second;
        }
    }
    return colors;
}

static base::Result<std::shared_ptr<PropertyMap>> loadConfiguration(
        const InputDeviceIdentifier& ident) {
    std::string configurationFile =
            getInputDeviceConfigurationFilePathByDeviceIdentifier(ident,
                                                                  InputDeviceConfigurationFileType::
                                                                          CONFIGURATION);
    if (configurationFile.empty()) {
        LOG(INFO) << "No input device configuration file found for device '" << ident.name << "'.";
        return base::Error(ENOENT);
    }
    base::Result<std::shared_ptr<PropertyMap>> propertyMap =
            PropertyMap::load(configurationFile.c_str());
    if (propertyMap.has_value()) {
        propertyMap.value()->addProperty("configurationFile", configurationFile);
    }

    return propertyMap;
}

/**
 * Read country code information exposed through the sysfs path and convert it to Layout info.
 */
static std::optional<RawLayoutInfo> readLayoutConfiguration(
        const std::filesystem::path& sysfsRootPath) {
    // Check the sysfs root path
    int32_t hidCountryCode = -1;
    std::string str;
    if (base::ReadFileToString(sysfsRootPath / "country", &str)) {
        hidCountryCode = std::stoi(str, nullptr, 16);
        // Update this condition if new supported country codes are added to HID spec.
        if (hidCountryCode > 35 || hidCountryCode < 0) {
            LOG(ERROR) << "HID country code should be in range [0, 35], but for sysfs path "
                       << sysfsRootPath << " it was " << hidCountryCode;
        }
    }
    const auto it = LAYOUT_INFOS.find(hidCountryCode);
    if (it != LAYOUT_INFOS.end()) {
        return it->second;
    }

    return std::nullopt;
}

/**
 * Read information about batteries exposed through the sysfs path.
 */
static std::unordered_map<int32_t /*batteryId*/, RawBatteryInfo> readBatteryConfiguration(
        const std::filesystem::path& sysfsRootPath) {
    std::unordered_map<int32_t, RawBatteryInfo> batteryInfos;
    int32_t nextBatteryId = 0;
    // Check if device has any battery.
    const auto& paths = findSysfsNodes(sysfsRootPath, SysfsClass::POWER_SUPPLY);
    for (const auto& nodePath : paths) {
        RawBatteryInfo info;
        info.id = ++nextBatteryId;
        info.path = nodePath;
        info.name = nodePath.filename();

        // Scan the path for all the files
        // Refer to https://www.kernel.org/doc/Documentation/leds/leds-class.txt
        const auto& files = allFilesInPath(nodePath);
        for (const auto& file : files) {
            const auto it = BATTERY_CLASSES.find(file.filename().string());
            if (it != BATTERY_CLASSES.end()) {
                info.flags |= it->second;
            }
        }
        batteryInfos.insert_or_assign(info.id, info);
        LOG(INFO) << "configureBatteryLocked rawBatteryId " << info.id << " name " << info.name;
    }
    return batteryInfos;
}

/**
 *  Read information about lights exposed through the sysfs path.
 */
static std::unordered_map<int32_t /*lightId*/, RawLightInfo> readLightsConfiguration(
        const std::filesystem::path& sysfsRootPath, const std::shared_ptr<PropertyMap>& config) {
    std::unordered_map<int32_t, RawLightInfo> lightInfos;
    int32_t nextLightId = 0;
    // Check if device has any lights.  If the Input Device Configuration file specifies any lights,
    // use those in addition to searching the device node itself for lights.
    std::vector<std::filesystem::path> paths = findSysfsNodes(sysfsRootPath, SysfsClass::LEDS);

    if (config) {
        auto additionalLights = config->getString("device.additionalSysfsLedsNode");
        if (additionalLights) {
            LOG(INFO) << "IDC specifies additional path for lights at '" << additionalLights.value()
                      << "'";
            paths.push_back(std::filesystem::path(additionalLights.value()));
        }
    }

    for (const auto& nodePath : paths) {
        RawLightInfo info;
        info.id = ++nextLightId;
        info.path = nodePath;
        info.name = nodePath.filename();
        info.maxBrightness = std::nullopt;

        // Light name should follow the naming pattern <name>:<color>:<function>
        // Refer kernel docs /leds/leds-class.html for valid supported LED names.
        std::regex indexPattern("([a-zA-Z0-9_.:]*:)?([a-zA-Z0-9_.]*):([a-zA-Z0-9_.]*)");
        std::smatch results;

        if (std::regex_match(info.name, results, indexPattern)) {
            // regex_match will return full match at index 0 and <name> at index 1. For RawLightInfo
            // we only care about sections <color> and <function> which will be at index 2 and 3.
            for (int i = 2; i <= 3; i++) {
                const auto it = LIGHT_CLASSES.find(results.str(i));
                if (it != LIGHT_CLASSES.end()) {
                    info.flags |= it->second;
                }
            }

            // Set name of the raw light to <function> which represents playerIDs for LEDs that
            // turn on/off based on the current player ID (Refer to PeripheralController.cpp for
            // player ID logic)
            info.name = results.str(3);
        }
        // Scan the path for all the files
        // Refer to https://www.kernel.org/doc/Documentation/leds/leds-class.txt
        const auto& files = allFilesInPath(nodePath);
        for (const auto& file : files) {
            const auto it = LIGHT_CLASSES.find(file.filename().string());
            if (it != LIGHT_CLASSES.end()) {
                info.flags |= it->second;
                // If the node has maximum brightness, read it
                if (it->second == InputLightClass::MAX_BRIGHTNESS) {
                    std::string str;
                    if (base::ReadFileToString(file, &str)) {
                        info.maxBrightness = std::stoi(str);
                    }
                }
            }
        }
        lightInfos.insert_or_assign(info.id, info);
        LOG(INFO) << "configureLightsLocked rawLightId " << info.id << " name " << info.name;
    }
    return lightInfos;
}

static std::optional<std::filesystem::path> findWakeupEventCountPath(
        const std::filesystem::path& sysfsRoot) {
    if (!com::android::input::flags::enable_read_input_device_wakeup_event_count()) {
        return std::nullopt;
    }
    // Search for event_count file in wakeup subdirectories.
    const auto& paths = findSysfsNodes(sysfsRoot, SysfsClass::WAKEUP);
    for (const auto& path : paths) {
        std::filesystem::path eventCountPath = path / "event_count";
        std::error_code errorCode;
        if (std::filesystem::exists(eventCountPath, errorCode)) {
            return eventCountPath;
        } else if (errorCode) {
            LOG(WARNING) << "Could not run filesystem::exists() on " << eventCountPath
                         << " due to error " << errorCode.value() << " : " << errorCode.message()
                         << ".";
        }
    }

    // Not found
    return std::nullopt;
}

// --- Global Functions ---

ftl::Flags<InputDeviceClass> getAbsAxisUsage(int32_t axis,
                                             ftl::Flags<InputDeviceClass> deviceClasses) {
    // Touch devices get dibs on touch-related axes.
    if (deviceClasses.test(InputDeviceClass::TOUCH)) {
        switch (axis) {
            case ABS_X:
            case ABS_Y:
            case ABS_PRESSURE:
            case ABS_TOOL_WIDTH:
            case ABS_DISTANCE:
            case ABS_TILT_X:
            case ABS_TILT_Y:
            case ABS_MT_SLOT:
            case ABS_MT_TOUCH_MAJOR:
            case ABS_MT_TOUCH_MINOR:
            case ABS_MT_WIDTH_MAJOR:
            case ABS_MT_WIDTH_MINOR:
            case ABS_MT_ORIENTATION:
            case ABS_MT_POSITION_X:
            case ABS_MT_POSITION_Y:
            case ABS_MT_TOOL_TYPE:
            case ABS_MT_BLOB_ID:
            case ABS_MT_TRACKING_ID:
            case ABS_MT_PRESSURE:
            case ABS_MT_DISTANCE:
                return InputDeviceClass::TOUCH;
        }
    }

    if (deviceClasses.test(InputDeviceClass::SENSOR)) {
        switch (axis) {
            case ABS_X:
            case ABS_Y:
            case ABS_Z:
            case ABS_RX:
            case ABS_RY:
            case ABS_RZ:
                return InputDeviceClass::SENSOR;
        }
    }

    // External stylus gets the pressure axis
    if (deviceClasses.test(InputDeviceClass::EXTERNAL_STYLUS)) {
        if (axis == ABS_PRESSURE) {
            return InputDeviceClass::EXTERNAL_STYLUS;
        }
    }

    // Joystick devices get the rest.
    return deviceClasses & InputDeviceClass::JOYSTICK;
}

// --- EventHub::Device ---

EventHub::Device::Device(int fd, int32_t id, std::string path, InputDeviceIdentifier identifier,
                         std::shared_ptr<PropertyMap> config)
      : fd(fd),
        id(id),
        path(std::move(path)),
        identifier(std::move(identifier)),
        classes(0),
        configuration(std::move(config)),
        virtualKeyMap(nullptr),
        ffEffectPlaying(false),
        ffEffectId(-1),
        controllerNumber(0),
        enabled(true),
        isVirtual(fd < 0),
        currentFrameDropped(false) {}

EventHub::Device::~Device() {
    close();
}

void EventHub::Device::close() {
    if (fd >= 0) {
        ::close(fd);
        fd = -1;
    }
}

status_t EventHub::Device::enable() {
    fd = open(path.c_str(), O_RDWR | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        LOG(ERROR) << "could not enable " << path << ": " << strerror(errno) << "\n";
        return -errno;
    }
    enabled = true;
    return OK;
}

status_t EventHub::Device::disable() {
    close();
    enabled = false;
    return OK;
}

bool EventHub::Device::hasValidFd() const {
    return !isVirtual && enabled;
}

const std::shared_ptr<KeyCharacterMap> EventHub::Device::getKeyCharacterMap() const {
    return keyMap.keyCharacterMap;
}

template <std::size_t N>
status_t EventHub::Device::readDeviceBitMask(unsigned long ioctlCode, BitArray<N>& bitArray) const {
    if (!hasValidFd()) {
        return BAD_VALUE;
    }
    if ((_IOC_SIZE(ioctlCode) == 0)) {
        ioctlCode |= _IOC(0, 0, 0, bitArray.bytes());
    }

    typename BitArray<N>::Buffer buffer;
    status_t ret = ioctl(fd, ioctlCode, buffer.data());
    bitArray.loadFromBuffer(buffer);
    return ret;
}

bool EventHub::Device::configureFd() {
    // Set fd parameters with ioctl, such as key repeat, suspend block, and clock type
    if (classes.test(InputDeviceClass::KEYBOARD)) {
        // Disable kernel key repeat since we handle it ourselves
        unsigned int repeatRate[] = {0, 0};
        if (ioctl(fd, EVIOCSREP, repeatRate)) {
            LOG(WARNING) << "Unable to disable kernel key repeat for " << path << ": "
                         << strerror(errno);
        }
    }

    // Tell the kernel that we want to use the monotonic clock for reporting timestamps
    // associated with input events.  This is important because the input system
    // uses the timestamps extensively and assumes they were recorded using the monotonic
    // clock.
    int clockId = CLOCK_MONOTONIC;
    if (classes.test(InputDeviceClass::SENSOR)) {
        // Each new sensor event should use the same time base as
        // SystemClock.elapsedRealtimeNanos().
        clockId = CLOCK_BOOTTIME;
    }
    bool usingClockIoctl = !ioctl(fd, EVIOCSCLOCKID, &clockId);
    LOG(INFO) << "usingClockIoctl=" << toString(usingClockIoctl);

    // Query the initial state of keys and switches, which is tracked by EventHub.
    return readDeviceState();
}

bool EventHub::Device::readDeviceState() {
    if (readDeviceBitMask(EVIOCGKEY(0), keyState) < 0) {
        LOG(INFO) << "Unable to query the global key state for " << path << ": " << strerror(errno);
    }
    if (readDeviceBitMask(EVIOCGSW(0), swState) < 0) {
        LOG(INFO) << "Unable to query the global switch state for " << path << ": "
                  << strerror(errno);
    }

    // Read absolute axis info and values for all available axes for the device.
    return populateAbsoluteAxisStates();
}

bool EventHub::Device::populateAbsoluteAxisStates() {
    absState.clear();

    for (int axis = 0; axis <= ABS_MAX; axis++) {
        if (!absBitmask.test(axis)) {
            continue;
        }
        struct input_absinfo info {};
        if (ioctl(fd, EVIOCGABS(axis), &info)) {
            LOG(ERROR) << "Error reading axis info for device '" << identifier.name << "' axis "
                       << InputEventLookup::getLinuxEvdevLabel(EV_ABS, axis, 0).code << " fd " << fd
                       << ": " << strerror(errno);
            if (errno == ENODEV) {
                // The device no longer exists. There's no point trying to query any more axes.
                return false;
            }
            continue;
        }
        auto& [axisInfo, value] = absState[axis];
        axisInfo.minValue = info.minimum;
        axisInfo.maxValue = info.maximum;
        axisInfo.flat = info.flat;
        axisInfo.fuzz = info.fuzz;
        axisInfo.resolution = info.resolution;
        value = info.value;
    }
    return true;
}

bool EventHub::Device::hasKeycodeLocked(int keycode) const {
    if (hasKeycodeInternalLocked(keycode)) {
        return true;
    }
    if (!keyMap.haveKeyCharacterMap()) {
        return false;
    }
    for (auto& fromKey : getKeyCharacterMap()->findKeyCodesMappedToKeyCode(keycode)) {
        if (hasKeycodeInternalLocked(fromKey)) {
            return true;
        }
    }
    return false;
}

bool EventHub::Device::hasKeycodeInternalLocked(int keycode) const {
    if (!keyMap.haveKeyLayout()) {
        return false;
    }

    std::vector<int32_t> scanCodes = keyMap.keyLayoutMap->findScanCodesForKey(keycode);
    const size_t N = scanCodes.size();
    for (size_t i = 0; i < N && i <= KEY_MAX; i++) {
        int32_t sc = scanCodes[i];
        if (sc >= 0 && sc <= KEY_MAX && keyBitmask.test(sc)) {
            return true;
        }
    }

    std::vector<int32_t> usageCodes = keyMap.keyLayoutMap->findUsageCodesForKey(keycode);
    if (usageCodes.size() > 0 && mscBitmask.test(MSC_SCAN)) {
        return true;
    }
    return false;
}

bool EventHub::Device::loadVirtualKeyMapLocked() {
    // The virtual key map is supplied by the kernel as a system board property file.
    std::string propPath = "/sys/board_properties/virtualkeys.";
    propPath += identifier.getCanonicalName();
    if (access(propPath.c_str(), R_OK)) {
        return false;
    }
    virtualKeyMap = VirtualKeyMap::load(propPath);
    return virtualKeyMap != nullptr;
}

status_t EventHub::Device::loadKeyMapLocked() {
    return keyMap.load(identifier, configuration.get());
}

bool EventHub::Device::isExternalDeviceLocked() {
    if (configuration) {
        std::optional<bool> isInternal = configuration->getBool("device.internal");
        if (isInternal.has_value()) {
            return !isInternal.value();
        }
    }
    return identifier.bus == BUS_USB || identifier.bus == BUS_BLUETOOTH;
}

bool EventHub::Device::deviceHasMicLocked() {
    if (configuration) {
        std::optional<bool> hasMic = configuration->getBool("audio.mic");
        if (hasMic.has_value()) {
            return hasMic.value();
        }
    }
    return false;
}

void EventHub::Device::setLedStateLocked(int32_t led, bool on) {
    int32_t sc;
    if (hasValidFd() && mapLed(led, &sc) != NAME_NOT_FOUND) {
        struct input_event ev;
        ev.input_event_sec = 0;
        ev.input_event_usec = 0;
        ev.type = EV_LED;
        ev.code = sc;
        ev.value = on ? 1 : 0;

        ssize_t nWrite;
        do {
            nWrite = write(fd, &ev, sizeof(struct input_event));
        } while (nWrite == -1 && errno == EINTR);
    }
}

void EventHub::Device::setLedForControllerLocked() {
    for (int i = 0; i < MAX_CONTROLLER_LEDS; i++) {
        setLedStateLocked(ALED_CONTROLLER_1 + i, controllerNumber == i + 1);
    }
}

status_t EventHub::Device::mapLed(int32_t led, int32_t* outScanCode) const {
    if (!keyMap.haveKeyLayout()) {
        return NAME_NOT_FOUND;
    }

    std::optional<int32_t> scanCode = keyMap.keyLayoutMap->findScanCodeForLed(led);
    if (scanCode.has_value()) {
        if (*scanCode >= 0 && *scanCode <= LED_MAX && ledBitmask.test(*scanCode)) {
            *outScanCode = *scanCode;
            return NO_ERROR;
        }
    }
    return NAME_NOT_FOUND;
}

void EventHub::Device::trackInputEvent(const struct input_event& event) {
    switch (event.type) {
        case EV_KEY: {
            LOG_ALWAYS_FATAL_IF(!currentFrameDropped &&
                                        !keyState.set(static_cast<size_t>(event.code),
                                                      event.value != 0),
                                "%s: device '%s' received invalid EV_KEY event code: %s value: %d",
                                __func__, identifier.name.c_str(),
                                InputEventLookup::getLinuxEvdevLabel(EV_KEY, event.code, 1)
                                        .code.c_str(),
                                event.value);
            break;
        }
        case EV_SW: {
            LOG_ALWAYS_FATAL_IF(!currentFrameDropped &&
                                        !swState.set(static_cast<size_t>(event.code),
                                                     event.value != 0),
                                "%s: device '%s' received invalid EV_SW event code: %s value: %d",
                                __func__, identifier.name.c_str(),
                                InputEventLookup::getLinuxEvdevLabel(EV_SW, event.code, 1)
                                        .code.c_str(),
                                event.value);
            break;
        }
        case EV_ABS: {
            if (currentFrameDropped) {
                break;
            }
            auto it = absState.find(event.code);
            LOG_ALWAYS_FATAL_IF(it == absState.end(),
                                "%s: device '%s' received invalid EV_ABS event code: %s value: %d",
                                __func__, identifier.name.c_str(),
                                InputEventLookup::getLinuxEvdevLabel(EV_ABS, event.code, 0)
                                        .code.c_str(),
                                event.value);
            it->second.value = event.value;
            break;
        }
        case EV_SYN: {
            switch (event.code) {
                case SYN_REPORT:
                    if (currentFrameDropped) {
                        // To recover after a SYN_DROPPED, we need to query the state of the device
                        // to synchronize our device state with the kernel's to account for the
                        // dropped events on receiving the next SYN_REPORT.
                        // Note we don't drop the SYN_REPORT at this point but it is used by the
                        // InputDevice to reset and repopulate mapper state
                        readDeviceState();
                        currentFrameDropped = false;
                    }
                    break;
                case SYN_DROPPED:
                    // When we receive SYN_DROPPED, all events in the current frame should be
                    // dropped up to and including next SYN_REPORT
                    currentFrameDropped = true;
                    break;
                default:
                    break;
            }
            break;
        }
        default:
            break;
    }
}

input_trace::TracedEvdevDevice EventHub::Device::toTracedEvdevDevice() const {
    uint32_t nodeNumber = std::numeric_limits<uint32_t>::max();
    if (!base::ParseUint(path.substr(path.find_last_not_of("0123456789") + 1), &nodeNumber)) {
        LOG(WARNING) << "Couldn't parse evdev node number from device path '" << path
                     << "'; reporting " << nodeNumber << " instead";
    }
    BitArray<EV_MAX + 1> evBitmask;
    readDeviceBitMask(EVIOCGBIT(0, 0), evBitmask);
    input_trace::TracedEvdevDevice tracedDevice = {
            .eventHubId = id,
            .evdevNodeNumber = nodeNumber,
            .identifier = identifier,
            .evBitmask = evBitmask.toVector(),
            .propBitmask = propBitmask.toVector(),
    };

    // We could check the bits in evBitmask in these if statements, but since the rest of the system
    // processes events from an axis type whether or not that axis is present in evBitmask, let's
    // match that behaviour with the data we record in the trace.
    if (keyBitmask.any()) {
        tracedDevice.eventTypeBitmasks[EV_KEY] = keyBitmask.toVector();
        for (size_t i = 0; i <= KEY_MAX; i++) {
            if (keyBitmask.test(i) && keyState.test(i)) {
                tracedDevice.axisStates[EV_KEY][i] = 1;
            }
        }
    }
    if (absBitmask.any()) {
        tracedDevice.eventTypeBitmasks[EV_ABS] = absBitmask.toVector();
        for (const auto& [axis, state] : absState) {
            tracedDevice.absInfos[axis] = state.info;
            tracedDevice.axisStates[EV_ABS][axis] = state.value;
        }

        if (auto it = absState.find(ABS_MT_SLOT);
            absBitmask.test(ABS_MT_SLOT) && it != absState.end()) {
            const int32_t slotCount = it->second.info.maxValue + 1;
            for (int32_t axis = ABS_MT_TOUCH_MAJOR; axis <= ABS_MT_TOOL_Y; axis++) {
                if (!absBitmask.test(axis)) {
                    continue;
                }
                std::vector<int32_t> outValues(slotCount + 1);
                outValues[0] = axis;
                if (status_t ret = ioctl(fd, EVIOCGMTSLOTS(outValues.size() * sizeof(int32_t)),
                                         outValues.data());
                    ret != OK) {
                    LOG(WARNING) << "Couldn't fetch current slot values for "
                                 << InputEventLookup::getLinuxEvdevLabel(EV_ABS, axis, 0).code
                                 << " from device " << id << " for tracing (status " << ret << ")";
                }
                outValues.erase(outValues.begin());
                tracedDevice.absMtStates[axis] = outValues;
            }
        }
    }
    if (relBitmask.any()) {
        tracedDevice.eventTypeBitmasks[EV_REL] = relBitmask.toVector();
    }
    if (swBitmask.any()) {
        tracedDevice.eventTypeBitmasks[EV_SW] = swBitmask.toVector();
        for (size_t i = 0; i <= SW_MAX; i++) {
            if (swBitmask.test(i) && swState.test(i)) {
                tracedDevice.axisStates[EV_SW][i] = 1;
            }
        }
    }
    if (ledBitmask.any()) {
        tracedDevice.eventTypeBitmasks[EV_LED] = ledBitmask.toVector();
        BitArray<LED_CNT> ledState;
        if (status_t ret = readDeviceBitMask(EVIOCGLED(0), ledState); ret == OK) {
            for (size_t i = 0; i <= LED_MAX; i++) {
                if (ledBitmask.test(i) && ledState.test(i)) {
                    tracedDevice.axisStates[EV_LED][i] = 1;
                }
            }
        } else {
            LOG(WARNING) << "Couldn't fetch LED states from device " << id
                         << " for tracing (status " << ret << ")";
        }
    }
    if (ffBitmask.any()) {
        tracedDevice.eventTypeBitmasks[EV_FF] = ffBitmask.toVector();
    }
    if (mscBitmask.any()) {
        tracedDevice.eventTypeBitmasks[EV_MSC] = mscBitmask.toVector();
    }

    return tracedDevice;
}

/**
 * Get the capabilities for the current process.
 * Crashes the system if unable to create / check / destroy the capabilities object.
 */
class Capabilities final {
public:
    explicit Capabilities() {
        mCaps = cap_get_proc();
        LOG_ALWAYS_FATAL_IF(mCaps == nullptr, "Could not get capabilities of the current process");
    }

    /**
     * Check whether the current process has a specific capability
     * in the set of effective capabilities.
     * Return CAP_SET if the process has the requested capability
     * Return CAP_CLEAR otherwise.
     */
    cap_flag_value_t checkEffectiveCapability(cap_value_t capability) {
        cap_flag_value_t value;
        const int result = cap_get_flag(mCaps, capability, CAP_EFFECTIVE, &value);
        LOG_ALWAYS_FATAL_IF(result == -1, "Could not obtain the requested capability");
        return value;
    }

    ~Capabilities() {
        const int result = cap_free(mCaps);
        LOG_ALWAYS_FATAL_IF(result == -1, "Could not release the capabilities structure");
    }

private:
    cap_t mCaps;
};

static void ensureProcessCanBlockSuspend() {
    Capabilities capabilities;
    const bool canBlockSuspend =
            capabilities.checkEffectiveCapability(CAP_BLOCK_SUSPEND) == CAP_SET;
    LOG_ALWAYS_FATAL_IF(!canBlockSuspend,
                        "Input must be able to block suspend to properly process events");
}

// --- EventHub ---

const int EventHub::EPOLL_MAX_EVENTS;

EventHub::EventHub(void)
      : mBuiltInKeyboardId(NO_BUILT_IN_KEYBOARD),
        mNextDeviceId(1),
        mControllerNumbers(),
        mNeedToScanDevices(true),
        mPendingEventCount(0),
        mPendingEventIndex(0),
        mPendingINotify(false) {
    ensureProcessCanBlockSuspend();

    mEpollFd = epoll_create1(EPOLL_CLOEXEC);
    LOG_ALWAYS_FATAL_IF(mEpollFd < 0, "Could not create epoll instance: %s", strerror(errno));

    mINotifyFd = inotify_init1(IN_CLOEXEC);
    LOG_ALWAYS_FATAL_IF(mINotifyFd < 0, "Could not create inotify instance: %s", strerror(errno));

    std::error_code errorCode;
    bool isDeviceInotifyAdded = false;
    if (std::filesystem::exists(DEVICE_INPUT_PATH, errorCode)) {
        addDeviceInputInotify();
    } else {
        addDeviceInotify();
        isDeviceInotifyAdded = true;
        if (errorCode) {
            LOG(WARNING) << "Could not run filesystem::exists() due to error " << errorCode.value()
                         << " : " << errorCode.message() << ".";
        }
    }

    if (isV4lScanningEnabled() && !isDeviceInotifyAdded) {
        addDeviceInotify();
    } else {
        LOG(INFO) << "Video device scanning disabled";
    }

    struct epoll_event eventItem = {};
    eventItem.events = EPOLLIN | EPOLLWAKEUP;
    eventItem.data.fd = mINotifyFd;
    int result = epoll_ctl(mEpollFd, EPOLL_CTL_ADD, mINotifyFd, &eventItem);
    LOG_ALWAYS_FATAL_IF(result != 0, "Could not add INotify to epoll instance.  errno=%d", errno);

    int wakeFds[2];
    result = pipe2(wakeFds, O_CLOEXEC);
    LOG_ALWAYS_FATAL_IF(result != 0, "Could not create wake pipe.  errno=%d", errno);

    mWakeReadPipeFd = wakeFds[0];
    mWakeWritePipeFd = wakeFds[1];

    result = fcntl(mWakeReadPipeFd, F_SETFL, O_NONBLOCK);
    LOG_ALWAYS_FATAL_IF(result != 0, "Could not make wake read pipe non-blocking.  errno=%d",
                        errno);

    result = fcntl(mWakeWritePipeFd, F_SETFL, O_NONBLOCK);
    LOG_ALWAYS_FATAL_IF(result != 0, "Could not make wake write pipe non-blocking.  errno=%d",
                        errno);

    eventItem.data.fd = mWakeReadPipeFd;
    result = epoll_ctl(mEpollFd, EPOLL_CTL_ADD, mWakeReadPipeFd, &eventItem);
    LOG_ALWAYS_FATAL_IF(result != 0, "Could not add wake read pipe to epoll instance.  errno=%d",
                        errno);
}

EventHub::~EventHub(void) {
    if (mTracer) {
        mTracer->deregisterIncrementalStateClearedCallback(this);
    }

    closeAllDevicesLocked();

    ::close(mEpollFd);
    ::close(mINotifyFd);
    ::close(mWakeReadPipeFd);
    ::close(mWakeWritePipeFd);
}

/**
 * On devices that don't have any input devices (like some development boards), the /dev/input
 * directory will be absent. However, the user may still plug in an input device at a later time.
 * Add watch for contents of /dev/input only when /dev/input appears.
 */
void EventHub::addDeviceInputInotify() {
    mDeviceInputWd = inotify_add_watch(mINotifyFd, DEVICE_INPUT_PATH, IN_DELETE | IN_CREATE);
    LOG_ALWAYS_FATAL_IF(mDeviceInputWd < 0, "Could not register INotify for %s: %s",
                        DEVICE_INPUT_PATH, strerror(errno));
}

void EventHub::addDeviceInotify() {
    mDeviceWd = inotify_add_watch(mINotifyFd, DEVICE_PATH, IN_DELETE | IN_CREATE);
    LOG_ALWAYS_FATAL_IF(mDeviceWd < 0, "Could not register INotify for %s: %s", DEVICE_PATH,
                        strerror(errno));
}

void EventHub::setTracer(std::shared_ptr<InputReaderTracer> tracer) {
    if (mTracer) {
        mTracer->deregisterIncrementalStateClearedCallback(this);
    }
    mTracer = std::move(tracer);
    if (mTracer) {
        mTracer->registerIncrementalStateClearedCallback(this, [this]() {
            onTraceIncrementalStateCleared();
        });
    }
}

void EventHub::onTraceIncrementalStateCleared() {
    if (mTracer == nullptr) {
        return;
    }
    std::unique_ptr<std::vector<input_trace::TracedEvdevDevice>> devices =
            std::make_unique<std::vector<input_trace::TracedEvdevDevice>>();
    { // acquire lock
        std::scoped_lock _l(mLock);
        devices->reserve(mDevices.size());
        for (const auto& [id, device] : mDevices) {
            // The virtual keyboard device isn't technically an evdev device (meaning it won't have
            // a valid device number) and doesn't have anything interesting in its descriptor
            // anyway, so skip it.
            if (!device->isVirtual) {
                devices->push_back(device->toTracedEvdevDevice());
            }
        }
    }
    mTracer->traceDevicesSnapshot(systemTime(SYSTEM_TIME_MONOTONIC), std::move(devices));
}

InputDeviceIdentifier EventHub::getDeviceIdentifier(RawDeviceId deviceId) const {
    std::scoped_lock _l(mLock);
    Device* device = getDeviceLocked(deviceId);
    return device != nullptr ? device->identifier : InputDeviceIdentifier();
}

ftl::Flags<InputDeviceClass> EventHub::getDeviceClasses(RawDeviceId deviceId) const {
    std::scoped_lock _l(mLock);
    Device* device = getDeviceLocked(deviceId);
    return device != nullptr ? device->classes : ftl::Flags<InputDeviceClass>(0);
}

int32_t EventHub::getDeviceControllerNumber(RawDeviceId deviceId) const {
    std::scoped_lock _l(mLock);
    Device* device = getDeviceLocked(deviceId);
    return device != nullptr ? device->controllerNumber : 0;
}

std::optional<PropertyMap> EventHub::getConfiguration(RawDeviceId deviceId) const {
    std::scoped_lock _l(mLock);
    Device* device = getDeviceLocked(deviceId);
    if (device == nullptr || device->configuration == nullptr) {
        return {};
    }
    return *device->configuration;
}

std::optional<RawAbsoluteAxisInfo> EventHub::getAbsoluteAxisInfo(RawDeviceId deviceId,
                                                                 int axis) const {
    if (axis < 0 || axis > ABS_MAX) {
        return std::nullopt;
    }
    std::scoped_lock _l(mLock);
    const Device* device = getDeviceLocked(deviceId);
    if (device == nullptr) {
        LOG(ERROR) << "Couldn't find device with ID " << deviceId
                   << ", so returning null axis info for axis "
                   << InputEventLookup::getLinuxEvdevLabel(EV_ABS, axis, 0).code;
        return std::nullopt;
    }
    // We can read the RawAbsoluteAxisInfo even if the device is disabled and doesn't have a valid
    // fd, because the info is populated once when the device is first opened, and it doesn't change
    // throughout the device lifecycle.
    auto it = device->absState.find(axis);
    if (it == device->absState.end()) {
        return std::nullopt;
    }
    return it->second.info;
}

bool EventHub::hasRelativeAxis(RawDeviceId deviceId, int axis) const {
    if (axis >= 0 && axis <= REL_MAX) {
        std::scoped_lock _l(mLock);
        Device* device = getDeviceLocked(deviceId);
        return device != nullptr ? device->relBitmask.test(axis) : false;
    }
    return false;
}

bool EventHub::hasInputProperty(RawDeviceId deviceId, int property) const {
    std::scoped_lock _l(mLock);

    Device* device = getDeviceLocked(deviceId);
    return property >= 0 && property <= INPUT_PROP_MAX && device != nullptr
            ? device->propBitmask.test(property)
            : false;
}

bool EventHub::hasMscEvent(RawDeviceId deviceId, int mscEvent) const {
    std::scoped_lock _l(mLock);

    Device* device = getDeviceLocked(deviceId);
    return mscEvent >= 0 && mscEvent <= MSC_MAX && device != nullptr
            ? device->mscBitmask.test(mscEvent)
            : false;
}

int32_t EventHub::getScanCodeState(RawDeviceId deviceId, int32_t scanCode) const {
    if (scanCode < 0 || scanCode > KEY_MAX) {
        return AKEY_STATE_UNKNOWN;
    }
    std::scoped_lock _l(mLock);
    const Device* device = getDeviceLocked(deviceId);
    if (device == nullptr || !device->hasValidFd() || !device->keyBitmask.test(scanCode)) {
        return AKEY_STATE_UNKNOWN;
    }
    return device->keyState.test(scanCode) ? AKEY_STATE_DOWN : AKEY_STATE_UP;
}

int32_t EventHub::getKeyCodeState(RawDeviceId deviceId, int32_t keyCode) const {
    std::scoped_lock _l(mLock);
    const Device* device = getDeviceLocked(deviceId);
    if (device == nullptr || !device->hasValidFd() || !device->keyMap.haveKeyLayout()) {
        return AKEY_STATE_UNKNOWN;
    }
    const std::vector<int32_t> scanCodes =
            device->keyMap.keyLayoutMap->findScanCodesForKey(keyCode);
    if (scanCodes.empty()) {
        return AKEY_STATE_UNKNOWN;
    }
    return std::any_of(scanCodes.begin(), scanCodes.end(),
                       [&device](const int32_t sc) {
                           return sc >= 0 && sc <= KEY_MAX && device->keyState.test(sc);
                       })
            ? AKEY_STATE_DOWN
            : AKEY_STATE_UP;
}

int32_t EventHub::getKeyCodeForKeyLocation(RawDeviceId deviceId, int32_t locationKeyCode) const {
    std::scoped_lock _l(mLock);

    Device* device = getDeviceLocked(deviceId);
    if (device == nullptr || !device->hasValidFd() || device->keyMap.keyCharacterMap == nullptr ||
        device->keyMap.keyLayoutMap == nullptr) {
        return AKEYCODE_UNKNOWN;
    }

    Device* virtualKeyboard = getDeviceLocked(VIRTUAL_KEYBOARD_ID);
    if (virtualKeyboard == nullptr || virtualKeyboard->keyMap.keyLayoutMap == nullptr) {
        return AKEYCODE_UNKNOWN;
    }
    // Find scancode for key location by lookup into standard QWERTY layout
    std::vector<int32_t> scanCodes =
            virtualKeyboard->keyMap.keyLayoutMap->findScanCodesForKey(locationKeyCode);
    if (scanCodes.empty()) {
        LOG(WARNING) << "Failed to get key code for key location: no scan code maps to key code "
                     << locationKeyCode << " for inputdevice " << deviceId;
        return AKEYCODE_UNKNOWN;
    }
    if (scanCodes.size() > 1) {
        LOG(WARNING) << "Multiple scan codes map to the same key code " << locationKeyCode
                     << ", returning only the first match";
    }
    int32_t outKeyCode;
    status_t result = NAME_NOT_FOUND;
    if (!device->getKeyCharacterMap()->mapKey(scanCodes[0], /*usageCode=*/0, &outKeyCode)) {
        result = NO_ERROR;
    }
    ftl::Flags<PolicyFlag> outFlags;
    // key character map doesn't re-map this scanCode, use key layout file instead
    if (result != NO_ERROR && !device->keyMap.keyLayoutMap->mapKey(scanCodes[0], /*usageCode=*/0,
                                                                   &outKeyCode, &outFlags)) {
        result = NO_ERROR;
    }
    if (result != NO_ERROR) {
        return AKEYCODE_UNKNOWN;
    }
    // Remap if there is a Key remapping added to the KCM and return the remapped key
    outKeyCode = device->getKeyCharacterMap()->applyKeyRemapping(outKeyCode);
    return outKeyCode;
}

int32_t EventHub::getSwitchState(RawDeviceId deviceId, int32_t sw) const {
    if (sw < 0 || sw > SW_MAX) {
        return AKEY_STATE_UNKNOWN;
    }
    std::scoped_lock _l(mLock);
    const Device* device = getDeviceLocked(deviceId);
    if (device == nullptr || !device->hasValidFd() || !device->swBitmask.test(sw)) {
        return AKEY_STATE_UNKNOWN;
    }
    return device->swState.test(sw) ? AKEY_STATE_DOWN : AKEY_STATE_UP;
}

std::optional<int32_t> EventHub::getAbsoluteAxisValue(RawDeviceId deviceId, int32_t axis) const {
    if (axis < 0 || axis > ABS_MAX) {
        return std::nullopt;
    }
    std::scoped_lock _l(mLock);
    const Device* device = getDeviceLocked(deviceId);
    if (device == nullptr || !device->hasValidFd()) {
        return std::nullopt;
    }
    const auto it = device->absState.find(axis);
    if (it == device->absState.end()) {
        return std::nullopt;
    }
    return it->second.value;
}

base::Result<std::vector<int32_t>> EventHub::getMtSlotValues(RawDeviceId deviceId, int32_t axis,
                                                             size_t slotCount) const {
    std::scoped_lock _l(mLock);
    const Device* device = getDeviceLocked(deviceId);
    if (device == nullptr) {
        return base::Error() << "device ID " << deviceId << " not found";
    }
    if (!device->hasValidFd()) {
        return base::Error() << "invalid FD";
    }
    if (!device->absBitmask.test(axis)) {
        return base::Error() << "axis not supported";
    }
    std::vector<int32_t> outValues(slotCount + 1);
    outValues[0] = axis;
    const size_t bufferSize = outValues.size() * sizeof(int32_t);
    if (ioctl(device->fd, EVIOCGMTSLOTS(bufferSize), outValues.data()) != OK) {
        return base::ErrnoError();
    }
    return std::move(outValues);
}

bool EventHub::markSupportedKeyCodes(RawDeviceId deviceId, const std::vector<int32_t>& keyCodes,
                                     uint8_t* outFlags) const {
    std::scoped_lock _l(mLock);

    Device* device = getDeviceLocked(deviceId);
    if (device != nullptr && device->keyMap.haveKeyLayout()) {
        for (size_t codeIndex = 0; codeIndex < keyCodes.size(); codeIndex++) {
            if (device->hasKeycodeLocked(keyCodes[codeIndex])) {
                outFlags[codeIndex] = 1;
            }
        }
        return true;
    }
    return false;
}

void EventHub::setKeyRemapping(RawDeviceId deviceId,
                               const std::unordered_map<int32_t, int32_t>& keyRemapping) {
    std::scoped_lock _l(mLock);
    Device* device = getDeviceLocked(deviceId);
    if (device == nullptr) {
        return;
    }
    const std::shared_ptr<KeyCharacterMap> kcm = device->getKeyCharacterMap();
    if (kcm) {
        kcm->setKeyRemapping(keyRemapping);
    }
}

void EventHub::setAxisRemapping(RawDeviceId deviceId,
                                const std::unordered_map<int32_t, int32_t>& axisRemapping) {
    std::scoped_lock _l(mLock);
    Device* device = getDeviceLocked(deviceId);

    if (device == nullptr) {
        LOG(ERROR) << "Invalid device id=" << deviceId << " provided to " << __func__;
        return;
    }
    if (!device->keyMap.haveKeyLayout()) {
        LOG(WARNING) << "Device " << deviceId
                     << " does not have a key layout, cannot set axis remapping.";
        return;
    }
    device->keyMap.keyLayoutMap->setAxisRemapping(axisRemapping);
}

std::optional<MappedKey> EventHub::mapKey(RawDeviceId deviceId, int32_t scanCode, int32_t usageCode,
                                          int32_t metaState) const {
    std::scoped_lock _l(mLock);
    Device* device = getDeviceLocked(deviceId);
    status_t status = NAME_NOT_FOUND;

    int32_t outKeycode = 0;
    ftl::Flags<PolicyFlag> outFlags;
    KeyCode outOriginalKeyCode = KeyCode::UNKNOWN;
    int32_t outMetaState = metaState;

    if (device != nullptr) {
        // Check the key character map first.
        const std::shared_ptr<KeyCharacterMap> kcm = device->getKeyCharacterMap();
        if (kcm) {
            if (!kcm->mapKey(scanCode, usageCode, &outKeycode)) {
                outFlags = {};
                status = NO_ERROR;
            }
        }

        // Check the key layout next.
        if (status != NO_ERROR && device->keyMap.haveKeyLayout()) {
            if (!device->keyMap.keyLayoutMap->mapKey(scanCode, usageCode, &outKeycode, &outFlags)) {
                status = NO_ERROR;
            }
        }

        if (status == NO_ERROR) {
            if (kcm) {
                // Remap keys based on user-defined key remappings and key behavior defined in the
                // corresponding kcm file
                outOriginalKeyCode = static_cast<KeyCode>(outKeycode);
                outKeycode = kcm->applyKeyRemapping(outKeycode);

                // Remap keys based on Key behavior defined in KCM file
                std::tie(outKeycode, outMetaState) = kcm->applyKeyBehavior(outKeycode, metaState);
            } else {
                outMetaState = metaState;
            }
        }
    }

    if (status != NO_ERROR) {
        return std::nullopt;
    }

    return MappedKey{
            .keyCode = outKeycode,
            .originalKeyCode = outOriginalKeyCode,
            .metaState = outMetaState,
            .flags = ftl::Flags<PolicyFlag>(outFlags),
    };
}

status_t EventHub::mapAxis(RawDeviceId deviceId, int32_t scanCode, AxisInfo* outAxisInfo) const {
    std::scoped_lock _l(mLock);
    Device* device = getDeviceLocked(deviceId);

    if (device == nullptr || !device->keyMap.haveKeyLayout()) {
        return NAME_NOT_FOUND;
    }
    std::optional<AxisInfo> info = device->keyMap.keyLayoutMap->mapAxis(scanCode);
    if (!info.has_value()) {
        return NAME_NOT_FOUND;
    }
    *outAxisInfo = *info;
    return NO_ERROR;
}

base::Result<std::pair<InputDeviceSensorType, int32_t>> EventHub::mapSensor(RawDeviceId deviceId,
                                                                            int32_t absCode) const {
    std::scoped_lock _l(mLock);
    Device* device = getDeviceLocked(deviceId);

    if (device != nullptr && device->keyMap.haveKeyLayout()) {
        return device->keyMap.keyLayoutMap->mapSensor(absCode);
    }
    return Errorf("Device not found or device has no key layout.");
}

// Gets the battery info map from battery ID to RawBatteryInfo of the miscellaneous device
// associated with the device ID. Returns an empty map if no miscellaneous device found.
const std::unordered_map<int32_t, RawBatteryInfo>& EventHub::getBatteryInfoLocked(
        RawDeviceId deviceId) const {
    static const std::unordered_map<int32_t, RawBatteryInfo> EMPTY_BATTERY_INFO = {};
    Device* device = getDeviceLocked(deviceId);
    if (device == nullptr || !device->associatedDevice) {
        return EMPTY_BATTERY_INFO;
    }
    return device->associatedDevice->batteryInfos;
}

std::vector<int32_t> EventHub::getRawBatteryIds(RawDeviceId deviceId) const {
    std::scoped_lock _l(mLock);
    std::vector<int32_t> batteryIds;

    for (const auto& [id, info] : getBatteryInfoLocked(deviceId)) {
        batteryIds.push_back(id);
    }

    return batteryIds;
}

std::optional<RawBatteryInfo> EventHub::getRawBatteryInfo(RawDeviceId deviceId,
                                                          int32_t batteryId) const {
    std::scoped_lock _l(mLock);

    const auto infos = getBatteryInfoLocked(deviceId);

    auto it = infos.find(batteryId);
    if (it != infos.end()) {
        return it->second;
    }

    return std::nullopt;
}

// Gets the light info map from light ID to RawLightInfo of the miscellaneous device associated
// with the device ID. Returns an empty map if no miscellaneous device found.
const std::unordered_map<int32_t, RawLightInfo>& EventHub::getLightInfoLocked(
        RawDeviceId deviceId) const {
    static const std::unordered_map<int32_t, RawLightInfo> EMPTY_LIGHT_INFO = {};
    Device* device = getDeviceLocked(deviceId);
    if (device == nullptr || !device->associatedDevice) {
        return EMPTY_LIGHT_INFO;
    }
    return device->associatedDevice->lightInfos;
}

std::vector<int32_t> EventHub::getRawLightIds(RawDeviceId deviceId) const {
    std::scoped_lock _l(mLock);
    std::vector<int32_t> lightIds;

    for (const auto& [id, info] : getLightInfoLocked(deviceId)) {
        lightIds.push_back(id);
    }

    return lightIds;
}

std::optional<RawLightInfo> EventHub::getRawLightInfo(RawDeviceId deviceId, int32_t lightId) const {
    std::scoped_lock _l(mLock);

    const auto infos = getLightInfoLocked(deviceId);

    auto it = infos.find(lightId);
    if (it != infos.end()) {
        return it->second;
    }

    return std::nullopt;
}

std::optional<int32_t> EventHub::getLightBrightness(RawDeviceId deviceId, int32_t lightId) const {
    std::scoped_lock _l(mLock);

    const auto infos = getLightInfoLocked(deviceId);
    auto it = infos.find(lightId);
    if (it == infos.end()) {
        return std::nullopt;
    }
    std::string buffer;
    if (!base::ReadFileToString(it->second.path / LIGHT_NODES.at(InputLightClass::BRIGHTNESS),
                                &buffer)) {
        return std::nullopt;
    }
    return std::stoi(buffer);
}

std::optional<std::unordered_map<LightColor, int32_t>> EventHub::getLightIntensities(
        RawDeviceId deviceId, int32_t lightId) const {
    std::scoped_lock _l(mLock);

    const auto infos = getLightInfoLocked(deviceId);
    auto lightIt = infos.find(lightId);
    if (lightIt == infos.end()) {
        return std::nullopt;
    }

    auto ret =
            getColorIndexArray(lightIt->second.path / LIGHT_NODES.at(InputLightClass::MULTI_INDEX));

    if (!ret.has_value()) {
        return std::nullopt;
    }
    std::array<LightColor, COLOR_NUM> colors = ret.value();

    std::string intensityStr;
    if (!base::ReadFileToString(lightIt->second.path /
                                        LIGHT_NODES.at(InputLightClass::MULTI_INTENSITY),
                                &intensityStr)) {
        return std::nullopt;
    }

    // Intensity node outputs 3 color values
    std::regex intensityPattern("([0-9]+)\\s([0-9]+)\\s([0-9]+)[\\n]");
    std::smatch results;

    if (!std::regex_match(intensityStr, results, intensityPattern)) {
        return std::nullopt;
    }
    std::unordered_map<LightColor, int32_t> intensities;
    for (size_t i = 1; i < results.size(); i++) {
        int value = std::stoi(results[i].str());
        intensities.emplace(colors[i - 1], value);
    }
    return intensities;
}

void EventHub::setLightBrightness(RawDeviceId deviceId, int32_t lightId, int32_t brightness) {
    std::scoped_lock _l(mLock);

    const auto infos = getLightInfoLocked(deviceId);
    auto lightIt = infos.find(lightId);
    if (lightIt == infos.end()) {
        LOG(ERROR) << __func__ << " lightId " << lightId << " not found ";
        return;
    }

    if (!base::WriteStringToFile(std::to_string(brightness),
                                 lightIt->second.path /
                                         LIGHT_NODES.at(InputLightClass::BRIGHTNESS))) {
        LOG(ERROR) << "Can not write to file, error: " << strerror(errno);
    }
}

void EventHub::setLightIntensities(RawDeviceId deviceId, int32_t lightId,
                                   std::unordered_map<LightColor, int32_t> intensities) {
    std::scoped_lock _l(mLock);

    const auto infos = getLightInfoLocked(deviceId);
    auto lightIt = infos.find(lightId);
    if (lightIt == infos.end()) {
        LOG(ERROR) << "Light Id " << lightId << " does not exist.";
        return;
    }

    auto ret =
            getColorIndexArray(lightIt->second.path / LIGHT_NODES.at(InputLightClass::MULTI_INDEX));

    if (!ret.has_value()) {
        return;
    }
    std::array<LightColor, COLOR_NUM> colors = ret.value();

    std::string rgbStr;
    for (size_t i = 0; i < COLOR_NUM; i++) {
        auto it = intensities.find(colors[i]);
        if (it != intensities.end()) {
            rgbStr += std::to_string(it->second);
            // Insert space between colors
            if (i < COLOR_NUM - 1) {
                rgbStr += " ";
            }
        }
    }
    // Append new line
    rgbStr += "\n";

    if (!base::WriteStringToFile(rgbStr,
                                 lightIt->second.path /
                                         LIGHT_NODES.at(InputLightClass::MULTI_INTENSITY))) {
        LOG(ERROR) << "Can not write to file, error: " << strerror(errno);
    }
}

std::optional<RawLayoutInfo> EventHub::getRawLayoutInfo(RawDeviceId deviceId) const {
    std::scoped_lock _l(mLock);
    Device* device = getDeviceLocked(deviceId);
    if (device == nullptr || !device->associatedDevice) {
        return std::nullopt;
    }
    return device->associatedDevice->layoutInfo;
}

void EventHub::setExcludedDevices(const std::vector<std::string>& devices) {
    std::scoped_lock _l(mLock);

    mExcludedDevices = devices;
}

bool EventHub::hasScanCode(RawDeviceId deviceId, int32_t scanCode) const {
    std::scoped_lock _l(mLock);
    Device* device = getDeviceLocked(deviceId);
    if (device != nullptr && scanCode >= 0 && scanCode <= KEY_MAX) {
        return device->keyBitmask.test(scanCode);
    }
    return false;
}

bool EventHub::hasKeyCode(RawDeviceId deviceId, int32_t keyCode) const {
    std::scoped_lock _l(mLock);
    Device* device = getDeviceLocked(deviceId);
    if (device != nullptr) {
        return device->hasKeycodeLocked(keyCode);
    }
    return false;
}

bool EventHub::hasLed(RawDeviceId deviceId, int32_t led) const {
    std::scoped_lock _l(mLock);
    Device* device = getDeviceLocked(deviceId);
    int32_t sc;
    if (device != nullptr && device->mapLed(led, &sc) == NO_ERROR) {
        return device->ledBitmask.test(sc);
    }
    return false;
}

void EventHub::setLedState(RawDeviceId deviceId, int32_t led, bool on) {
    std::scoped_lock _l(mLock);
    Device* device = getDeviceLocked(deviceId);
    if (device != nullptr && device->hasValidFd()) {
        device->setLedStateLocked(led, on);
    }
}

void EventHub::getVirtualKeyDefinitions(RawDeviceId deviceId,
                                        std::vector<VirtualKeyDefinition>& outVirtualKeys) const {
    outVirtualKeys.clear();

    std::scoped_lock _l(mLock);
    Device* device = getDeviceLocked(deviceId);
    if (device != nullptr && device->virtualKeyMap) {
        const std::vector<VirtualKeyDefinition> virtualKeys =
                device->virtualKeyMap->getVirtualKeys();
        outVirtualKeys.insert(outVirtualKeys.end(), virtualKeys.begin(), virtualKeys.end());
    }
}

const std::shared_ptr<KeyCharacterMap> EventHub::getKeyCharacterMap(RawDeviceId deviceId) const {
    std::scoped_lock _l(mLock);
    Device* device = getDeviceLocked(deviceId);
    if (device != nullptr) {
        return device->getKeyCharacterMap();
    }
    return nullptr;
}

// If provided map is null, it will reset key character map to default KCM.
bool EventHub::setKeyboardLayoutOverlay(RawDeviceId deviceId,
                                        std::shared_ptr<KeyCharacterMap> map) {
    std::scoped_lock _l(mLock);
    Device* device = getDeviceLocked(deviceId);
    if (device == nullptr || device->keyMap.keyCharacterMap == nullptr) {
        return false;
    }
    if (map == nullptr) {
        device->keyMap.keyCharacterMap->clearLayoutOverlay();
        return true;
    }
    device->keyMap.keyCharacterMap->combine(*map);
    return true;
}

static std::string generateDescriptor(InputDeviceIdentifier& identifier) {
    std::string rawDescriptor;
    rawDescriptor += std::format(":{:04x}:{:04x}:", identifier.vendor, identifier.product);
    // TODO add handling for USB devices to not uniqueify kbs that show up twice
    if (!identifier.uniqueId.empty()) {
        rawDescriptor += "uniqueId:";
        rawDescriptor += identifier.uniqueId;
    }
    if (identifier.nonce != 0) {
        rawDescriptor += std::format("nonce:{:04x}", identifier.nonce);
    }

    if (identifier.vendor == 0 && identifier.product == 0) {
        // If we don't know the vendor and product id, then the device is probably
        // built-in so we need to rely on other information to uniquely identify
        // the input device.  Usually we try to avoid relying on the device name or
        // location but for built-in input device, they are unlikely to ever change.
        if (!identifier.name.empty()) {
            rawDescriptor += "name:";
            rawDescriptor += identifier.name;
        } else if (!identifier.location.empty()) {
            rawDescriptor += "location:";
            rawDescriptor += identifier.location;
        }
    }
    identifier.descriptor = sha1(rawDescriptor);
    return rawDescriptor;
}

void EventHub::assignDescriptorLocked(InputDeviceIdentifier& identifier) {
    // Compute a device descriptor that uniquely identifies the device.
    // The descriptor is assumed to be a stable identifier.  Its value should not
    // change between reboots, reconnections, firmware updates or new releases
    // of Android. In practice we sometimes get devices that cannot be uniquely
    // identified. In this case we enforce uniqueness between connected devices.
    // Ideally, we also want the descriptor to be short and relatively opaque.
    // Note that we explicitly do not use the path or location for external devices
    // as their path or location will change as they are plugged/unplugged or moved
    // to different ports. We do fallback to using name and location in the case of
    // internal devices which are detected by the vendor and product being 0 in
    // generateDescriptor. If two identical descriptors are detected we will fallback
    // to using a 'nonce' and incrementing it until the new descriptor no longer has
    // a match with any existing descriptors.

    identifier.nonce = 0;
    std::string rawDescriptor = generateDescriptor(identifier);
    // Enforce that the generated descriptor is unique.
    while (hasDeviceWithDescriptorLocked(identifier.descriptor)) {
        identifier.nonce++;
        rawDescriptor = generateDescriptor(identifier);
    }
    LOG(VERBOSE) << "Created descriptor: raw=" << rawDescriptor
                 << ", cooked=" << identifier.descriptor;
}

std::shared_ptr<const EventHub::AssociatedDevice> EventHub::obtainAssociatedDeviceLocked(
        const std::filesystem::path& devicePath, const std::shared_ptr<PropertyMap>& config) const {
    const std::optional<std::filesystem::path> sysfsRootPathOpt =
            getSysfsRootForEvdevDevicePath(devicePath.c_str());
    if (!sysfsRootPathOpt) {
        return nullptr;
    }

    const auto& path = *sysfsRootPathOpt;

    std::shared_ptr<const AssociatedDevice> associatedDevice;
    for (const auto& [id, dev] : mDevices) {
        if (!dev->associatedDevice || dev->associatedDevice->sysfsRootPath != path) {
            continue;
        }
        if (!associatedDevice) {
            // Found matching associated device for the first time.
            associatedDevice = dev->associatedDevice;
            // Reload this associated device if needed.  Use the base device
            // config.  Note that this will essentially arbitrarily pick one
            // Device as the base for the AssociatedDevice configuration.  If
            // there are multiple Device's that have a configuration for the
            // AssociatedDevice, only one configuration will be chosen and will
            // be used for all other AssociatedDevices for the same sysfs path.
            const auto reloadedDevice = AssociatedDevice(path, associatedDevice->baseDevConfig);
            if (reloadedDevice != *dev->associatedDevice) {
                LOG(INFO) << "The AssociatedDevice changed for path '" << path
                          << "'. Using new AssociatedDevice: " << associatedDevice->dump();
                associatedDevice = std::make_shared<AssociatedDevice>(std::move(reloadedDevice));
            }
        }
        // Update the associatedDevice.
        dev->associatedDevice = associatedDevice;
    }

    if (!associatedDevice) {
        // No existing associated device found for this path, so create a new one.
        associatedDevice = std::make_shared<AssociatedDevice>(path, config);
    }

    return associatedDevice;
}

EventHub::AssociatedDevice::AssociatedDevice(const std::filesystem::path& sysfsRootPath,
                                             std::shared_ptr<PropertyMap> config)
      : sysfsRootPath(sysfsRootPath),
        baseDevConfig(std::move(config)),
        batteryInfos(readBatteryConfiguration(sysfsRootPath)),
        lightInfos(readLightsConfiguration(sysfsRootPath, baseDevConfig)),
        layoutInfo(readLayoutConfiguration(sysfsRootPath)),
        kernelWakeupEventCountPath(findWakeupEventCountPath(sysfsRootPath)) {}

std::string EventHub::AssociatedDevice::dump() const {
    return std::format("path={}, numBatteries={}, numLight={}", sysfsRootPath.c_str(),
                       batteryInfos.size(), lightInfos.size());
}

std::optional<int32_t> EventHub::registerHapticWaveform(RawDeviceId deviceId, int32_t hidUsage,
                                                        uint16_t intensity) {
    // FF_HAPTIC is a force feedback effect type introduced in Linux kernel v6.17 for
    // haptic touchpads. This guard ensures compilation compatibility with older kernel headers.
#if defined(FF_HAPTIC)
    std::scoped_lock _l(mLock);
    Device* device = getDeviceLocked(deviceId);
    if (device == nullptr || !device->hasValidFd()) {
        ALOGE("Failed to register FF_HAPTIC: Invalid device or fd");
        return std::nullopt;
    }

    struct ff_effect effect = {};
    effect.type = FF_HAPTIC;
    effect.id = -1;
    effect.u.haptic.hid_usage = hidUsage;
    effect.u.haptic.intensity = intensity;

    if (ioctl(device->fd, EVIOCSFF, &effect) < 0) {
        ALOGE("Failed to register FF_HAPTIC effect via ioctl: %s", strerror(errno));
        return std::nullopt;
    }
    ALOGI("Successfully registered FF_HAPTIC effect via ioctl, effectId=%d", effect.id);
    return effect.id;
#else
    ALOGE("Failed to register FF_HAPTIC: Kernel headers do not support FF_HAPTIC");
    return std::nullopt;
#endif
}

void EventHub::vibrate(RawDeviceId deviceId, const VibrationElement& element) {
    std::scoped_lock _l(mLock);
    Device* device = getDeviceLocked(deviceId);
    if (device != nullptr && device->hasValidFd()) {
        ff_effect effect;
        memset(&effect, 0, sizeof(effect));

        if (element.isHapticPrimitive()) {
            // FF_HAPTIC is a force feedback effect type introduced in Linux kernel v6.17 for
            // haptic touchpads. This guard ensures compilation compatibility with older kernel
            // headers.
#if defined(FF_HAPTIC)
            effect.type = FF_HAPTIC;
            effect.id = element.effectId.value_or(-1);
            if (element.primitive == VibrationElement::Primitive::PRESS) {
                effect.u.haptic.hid_usage = VibrationElement::WAVEFORM_PRESS;
            } else if (element.primitive == VibrationElement::Primitive::RELEASE) {
                effect.u.haptic.hid_usage = VibrationElement::WAVEFORM_RELEASE;
            }
            effect.u.haptic.intensity = element.magnitude;
#else
            ALOGE("Failed to vibrate FF_HAPTIC: Kernel headers do not support FF_HAPTIC");
            return;
#endif
        } else {
            effect.type = FF_RUMBLE;
            effect.id = device->ffEffectId;
            // evdev FF_RUMBLE effect only supports two channels of vibration.
            effect.u.rumble.strong_magnitude =
                    element.getMagnitude(FF_STRONG_MAGNITUDE_CHANNEL_IDX);
            effect.u.rumble.weak_magnitude = element.getMagnitude(FF_WEAK_MAGNITUDE_CHANNEL_IDX);
            effect.replay.length = element.duration.count();
            effect.replay.delay = 0;
        }

        if (ioctl(device->fd, EVIOCSFF, &effect)) {
            LOG(WARNING) << "Could not upload force feedback effect to device "
                         << device->identifier.name << " due to error " << errno << ".";
            return;
        }
        if (!element.isHapticPrimitive()) {
            device->ffEffectId = effect.id;
        }

        struct input_event ev;
        ev.input_event_sec = 0;
        ev.input_event_usec = 0;
        ev.type = EV_FF;
        if (element.isHapticPrimitive()) {
            ev.code = element.effectId.value_or(-1);
        } else {
            ev.code = device->ffEffectId;
        }
        ev.value = 1;
        if (write(device->fd, &ev, sizeof(ev)) != sizeof(ev)) {
            LOG(WARNING) << "Could not start force feedback effect on device "
                         << device->identifier.name << " due to error " << errno << ".";
            return;
        }
        device->ffEffectPlaying = true;
    }
}

void EventHub::cancelVibrate(RawDeviceId deviceId) {
    std::scoped_lock _l(mLock);
    Device* device = getDeviceLocked(deviceId);
    if (device != nullptr && device->hasValidFd()) {
        if (device->ffEffectPlaying) {
            device->ffEffectPlaying = false;

            struct input_event ev;
            ev.input_event_sec = 0;
            ev.input_event_usec = 0;
            ev.type = EV_FF;
            ev.code = device->ffEffectId;
            ev.value = 0;
            if (write(device->fd, &ev, sizeof(ev)) != sizeof(ev)) {
                LOG(WARNING) << "Could not stop force feedback effect on device "
                             << device->identifier.name << " due to error " << errno << ".";
                return;
            }
        }
    }
}

std::vector<int32_t> EventHub::getVibratorIds(RawDeviceId deviceId) const {
    std::scoped_lock _l(mLock);
    std::vector<int32_t> vibrators;
    Device* device = getDeviceLocked(deviceId);
    if (device != nullptr && device->hasValidFd() &&
        device->classes.test(InputDeviceClass::VIBRATOR)) {
        vibrators.push_back(FF_STRONG_MAGNITUDE_CHANNEL_IDX);
        vibrators.push_back(FF_WEAK_MAGNITUDE_CHANNEL_IDX);
    }
    return vibrators;
}

/**
 * Checks both mDevices and mOpeningDevices for a device with the descriptor passed.
 */
bool EventHub::hasDeviceWithDescriptorLocked(const std::string& descriptor) const {
    for (const auto& device : mOpeningDevices) {
        if (descriptor == device->identifier.descriptor) {
            return true;
        }
    }

    for (const auto& [id, device] : mDevices) {
        if (descriptor == device->identifier.descriptor) {
            return true;
        }
    }
    return false;
}

EventHub::Device* EventHub::getDeviceLocked(RawDeviceId deviceId) const {
    if (deviceId == ReservedInputDeviceId::BUILT_IN_KEYBOARD_ID) {
        deviceId = mBuiltInKeyboardId;
    }
    const auto& it = mDevices.find(deviceId);
    return it != mDevices.end() ? it->second.get() : nullptr;
}

EventHub::Device* EventHub::getDeviceByPathLocked(const std::string& devicePath) const {
    for (const auto& [id, device] : mDevices) {
        if (device->path == devicePath) {
            return device.get();
        }
    }
    return nullptr;
}

/**
 * The file descriptor could be either input device, or a video device (associated with a
 * specific input device). Check both cases here, and return the device that this event
 * belongs to. Caller can compare the fd's once more to determine event type.
 * Looks through all input devices, and only attached video devices. Unattached video
 * devices are ignored.
 */
EventHub::Device* EventHub::getDeviceByFdLocked(int fd) const {
    for (const auto& [id, device] : mDevices) {
        if (device->fd == fd) {
            // This is an input device event
            return device.get();
        }
        if (device->videoDevice && device->videoDevice->getFd() == fd) {
            // This is a video device event
            return device.get();
        }
    }
    // We do not check mUnattachedVideoDevices here because they should not participate in epoll,
    // and therefore should never be looked up by fd.
    return nullptr;
}

std::optional<int32_t> EventHub::getBatteryCapacity(RawDeviceId deviceId, int32_t batteryId) const {
    std::filesystem::path batteryPath;
    {
        // Do not read the sysfs node to get the battery state while holding
        // the EventHub lock. For some peripheral devices, reading battery state
        // can be broken and take 5+ seconds. Holding the lock in this case would
        // block all other event processing during this time. For now, we assume this
        // call never happens on the InputReader thread and read the sysfs node outside
        // the lock to prevent event processing from being blocked by this call.
        std::scoped_lock _l(mLock);

        const auto& infos = getBatteryInfoLocked(deviceId);
        auto it = infos.find(batteryId);
        if (it == infos.end()) {
            return std::nullopt;
        }
        batteryPath = it->second.path;
    } // release lock

    std::string buffer;

    // Some devices report battery capacity as an integer through the "capacity" file
    if (base::ReadFileToString(batteryPath / BATTERY_NODES.at(InputBatteryClass::CAPACITY),
                               &buffer)) {
        return std::stoi(base::Trim(buffer));
    }

    // Other devices report capacity as an enum value POWER_SUPPLY_CAPACITY_LEVEL_XXX
    // These values are taken from kernel source code include/linux/power_supply.h
    if (base::ReadFileToString(batteryPath / BATTERY_NODES.at(InputBatteryClass::CAPACITY_LEVEL),
                               &buffer)) {
        // Remove any white space such as trailing new line
        const auto levelIt = BATTERY_LEVEL.find(base::Trim(buffer));
        if (levelIt != BATTERY_LEVEL.end()) {
            return levelIt->second;
        }
    }

    return std::nullopt;
}

std::optional<int32_t> EventHub::getBatteryStatus(RawDeviceId deviceId, int32_t batteryId) const {
    std::filesystem::path batteryPath;
    {
        // Do not read the sysfs node to get the battery state while holding
        // the EventHub lock. For some peripheral devices, reading battery state
        // can be broken and take 5+ seconds. Holding the lock in this case would
        // block all other event processing during this time. For now, we assume this
        // call never happens on the InputReader thread and read the sysfs node outside
        // the lock to prevent event processing from being blocked by this call.
        std::scoped_lock _l(mLock);

        const auto& infos = getBatteryInfoLocked(deviceId);
        auto it = infos.find(batteryId);
        if (it == infos.end()) {
            return std::nullopt;
        }
        batteryPath = it->second.path;
    } // release lock

    std::string buffer;

    if (!base::ReadFileToString(batteryPath / BATTERY_NODES.at(InputBatteryClass::STATUS),
                                &buffer)) {
        LOG(ERROR) << "Failed to read sysfs battery info: " << strerror(errno);
        return std::nullopt;
    }

    // Remove white space like trailing new line
    const auto statusIt = BATTERY_STATUS.find(base::Trim(buffer));
    if (statusIt != BATTERY_STATUS.end()) {
        return statusIt->second;
    }

    return std::nullopt;
}

std::vector<RawEvent> EventHub::getEvents(int timeoutMillis) {
    std::scoped_lock _l(mLock);

    std::array<input_event, EVENT_BUFFER_SIZE> readBuffer;

    std::vector<RawEvent> events;
    bool awoken = false;
    for (;;) {
        nsecs_t now = systemTime(SYSTEM_TIME_MONOTONIC);

        handleSysfsNodeChangeNotificationsLocked();

        handleDeviceChangesLocked(events, now);

        if (events.size() == EVENT_BUFFER_SIZE) {
            break;
        }

        // Grab the next input event.
        bool deviceChanged = false;
        while (mPendingEventIndex < mPendingEventCount) {
            const struct epoll_event& eventItem = mPendingEventItems[mPendingEventIndex++];
            if (eventItem.data.fd == mINotifyFd) {
                if (eventItem.events & EPOLLIN) {
                    mPendingINotify = true;
                } else {
                    LOG(WARNING) << std::format("Received unexpected epoll event 0x{:08x}",
                                                eventItem.events)
                                 << " for INotify.";
                }
                continue;
            }

            if (eventItem.data.fd == mWakeReadPipeFd) {
                if (eventItem.events & EPOLLIN) {
                    LOG(VERBOSE) << "awoken after wake()";
                    awoken = true;
                    char wakeReadBuffer[16];
                    ssize_t nRead;
                    do {
                        nRead = read(mWakeReadPipeFd, wakeReadBuffer, sizeof(wakeReadBuffer));
                    } while ((nRead == -1 && errno == EINTR) || nRead == sizeof(wakeReadBuffer));
                } else {
                    LOG(WARNING) << std::format("Received unexpected epoll event 0x{:08x}",
                                                eventItem.events)
                                 << " for wake read pipe.";
                }
                continue;
            }

            Device* device = getDeviceByFdLocked(eventItem.data.fd);
            if (device == nullptr) {
                LOG(ERROR) << std::format("Received unexpected epoll event 0x{:08x}",
                                          eventItem.events)
                           << " for unknown fd " << eventItem.data.fd << ".";
                ALOG_ASSERT(!DEBUG);
                continue;
            }
            if (device->videoDevice && eventItem.data.fd == device->videoDevice->getFd()) {
                if (eventItem.events & EPOLLIN) {
                    size_t numFrames = device->videoDevice->readAndQueueFrames();
                    if (numFrames == 0) {
                        LOG(ERROR)
                                << "Received epoll event for video device "
                                << device->videoDevice->getName() << ", but could not read frame";
                    }
                } else if (eventItem.events & EPOLLHUP) {
                    // TODO(b/121395353) - consider adding EPOLLRDHUP
                    LOG(INFO) << "Removing video device " << device->videoDevice->getName()
                              << " due to epoll hang-up event.";
                    unregisterVideoDeviceFromEpollLocked(*device->videoDevice);
                    device->videoDevice = nullptr;
                } else {
                    LOG(WARNING) << std::format("Received unexpected epoll event 0x{:08x}",
                                                eventItem.events)
                                 << " for device " << device->videoDevice->getName() << ".";
                    ALOG_ASSERT(!DEBUG);
                }
                continue;
            }
            // This must be an input event
            if (eventItem.events & EPOLLIN) {
                int32_t readSize =
                        read(device->fd, readBuffer.data(),
                             sizeof(decltype(readBuffer)::value_type) * readBuffer.size());
                if (readSize == 0 || (readSize < 0 && errno == ENODEV)) {
                    // Device was removed before INotify noticed.
                    LOG(WARNING) << "could not get event, removed? (fd: " << device->fd
                                 << " size: " << readSize << " capacity: " << readBuffer.size()
                                 << " errno: " << errno << ")\n";
                    deviceChanged = true;
                    closeDeviceLocked(*device);
                } else if (readSize < 0) {
                    if (errno != EAGAIN && errno != EINTR) {
                        LOG(WARNING) << "could not get event (errno=" << errno << ")";
                    }
                } else if ((readSize % sizeof(struct input_event)) != 0) {
                    LOG(ERROR) << "could not get event (wrong size: " << readSize << ")";
                } else {
                    const RawDeviceId deviceId = device->id == mBuiltInKeyboardId ? 0 : device->id;

                    const size_t count = size_t(readSize) / sizeof(struct input_event);
                    for (size_t i = 0; i < count; i++) {
                        struct input_event& iev = readBuffer[i];
                        device->trackInputEvent(iev);
                        RawEvent& ev = events.emplace_back(RawEvent{
                                .when = processEventTimestamp(iev),
                                .readTime = systemTime(SYSTEM_TIME_MONOTONIC),
                                .deviceId = deviceId,
                                .type = iev.type,
                                .code = iev.code,
                                .value = iev.value,
                        });
                        if (mTracer) {
                            mTracer->traceRawEvent(ev);
                        }
                        const nsecs_t readDeltaNs = events.back().readTime - events.back().when;
                        if (readDeltaNs >= SLOW_READ_LOG_THRESHOLD_NS) {
                            LOG(WARNING)
                                    << "Slow read detected for device '" << device->identifier.name
                                    << "', eventTime: " << ns2ms(events.back().when)
                                    << "ms, readDelta: " << ns2ms(readDeltaNs)
                                    << " ms (over the threshold of "
                                    << ns2ms(SLOW_READ_LOG_THRESHOLD_NS) << " ms)";
                        }
                    }
                    if (events.size() >= EVENT_BUFFER_SIZE) {
                        // The result buffer is full.  Reset the pending event index
                        // so we will try to read the device again on the next iteration.
                        mPendingEventIndex -= 1;
                        break;
                    }
                }
            } else if (eventItem.events & EPOLLHUP) {
                LOG(INFO) << "Removing device " << device->identifier.name
                          << " due to epoll hang-up event.";
                deviceChanged = true;
                closeDeviceLocked(*device);
            } else {
                LOG(WARNING) << std::format("Received unexpected epoll event 0x{:08x}",
                                            eventItem.events)
                             << " for device " << device->identifier.name << ".";
            }
        }

        // readNotify() will modify the list of devices so this must be done after
        // processing all other events to ensure that we read all remaining events
        // before closing the devices.
        if (mPendingINotify && mPendingEventIndex >= mPendingEventCount) {
            mPendingINotify = false;
            const auto res = readNotifyLocked();
            if (!res.has_value()) {
                LOG(WARNING) << "Failed to read from inotify: " << res.error().message();
            }
            deviceChanged = true;
        }

        // Report added or removed devices immediately.
        if (deviceChanged) {
            continue;
        }

        // Return now if we have collected any events or if we were explicitly awoken.
        if (!events.empty() || awoken) {
            break;
        }

        // Poll for events.
        // When a device driver has pending (unread) events, it acquires
        // a kernel wake lock.  Once the last pending event has been read, the device
        // driver will release the kernel wake lock, but the epoll will hold the wakelock,
        // since we are using EPOLLWAKEUP. The wakelock is released by the epoll when epoll_wait
        // is called again for the same fd that produced the event.
        // Thus the system can only sleep if there are no events pending or
        // currently being processed.
        //
        // The timeout is advisory only.  If the device is asleep, it will not wake just to
        // service the timeout.
        mPendingEventIndex = 0;

        mLock.unlock(); // release lock before poll

        int pollResult = epoll_wait(mEpollFd, mPendingEventItems, EPOLL_MAX_EVENTS, timeoutMillis);

        mLock.lock(); // reacquire lock after poll

        if (pollResult == 0) {
            // Timed out.
            mPendingEventCount = 0;
            break;
        }

        if (pollResult < 0) {
            // An error occurred.
            mPendingEventCount = 0;

            // Sleep after errors to avoid locking up the system.
            // Hopefully the error is transient.
            if (errno != EINTR) {
                LOG(WARNING) << "poll failed (errno=" << errno << ")\n";
                usleep(100000);
            }
        } else {
            // Some events occurred.
            mPendingEventCount = size_t(pollResult);
        }
    }

    // All done, return the number of events we read.
    return events;
}

void EventHub::handleDeviceChangesLocked(std::vector<RawEvent>& events, nsecs_t now) {
    // Use a do-while loop to ensure that we drain the closing and opening devices
    // at least once, even if there are no devices to re-open.
    do {
        if (!mDeviceIdsToReopen.empty()) {
            // If there are devices that need to be re-opened, ensure that we re-open them
            // one at a time to send the DEVICE_REMOVED and DEVICE_ADDED notifications for
            // each before moving on to the next. This is to avoid notifying all device
            // removals and additions in one batch, which could cause additional unnecessary
            // device added/removed notifications for merged InputDevices from InputReader.
            const RawDeviceId deviceId = mDeviceIdsToReopen.back();
            mDeviceIdsToReopen.erase(mDeviceIdsToReopen.end() - 1);
            if (auto it = mDevices.find(deviceId); it != mDevices.end()) {
                LOG(INFO) << "Reopening input device: id=" << it->second->id
                          << ", name=" << it->second->identifier.name;
                const auto path = it->second->path;
                closeDeviceLocked(*it->second);
                openDeviceLocked(path);
            }
        }

        // Report any devices that had last been added/removed.
        for (auto it = mClosingDevices.begin(); it != mClosingDevices.end();) {
            std::unique_ptr<Device> device = std::move(*it);
            LOG(VERBOSE) << "Reporting device closed: id=" << device->id
                         << ", name=" << device->path << "\n";
            const RawDeviceId deviceId = (device->id == mBuiltInKeyboardId)
                    ? ReservedInputDeviceId::BUILT_IN_KEYBOARD_ID
                    : device->id;
            events.push_back({
                    .when = now,
                    .deviceId = deviceId,
                    .type = DEVICE_REMOVED,
            });
            it = mClosingDevices.erase(it);
            if (events.size() == EVENT_BUFFER_SIZE) {
                break;
            }
        }

        if (mNeedToScanDevices) {
            mNeedToScanDevices = false;
            scanDevicesLocked();
        }

        while (!mOpeningDevices.empty()) {
            std::unique_ptr<Device> device = std::move(*mOpeningDevices.rbegin());
            mOpeningDevices.pop_back();
            LOG(VERBOSE) << "Reporting device opened: id=" << device->id
                         << ", name=" << device->path << "\n";
            const RawDeviceId deviceId = device->id == mBuiltInKeyboardId ? 0 : device->id;
            events.push_back({
                    .when = now,
                    .deviceId = deviceId,
                    .type = DEVICE_ADDED,
            });

            // Try to find a matching video device by comparing device names
            for (auto it = mUnattachedVideoDevices.begin(); it != mUnattachedVideoDevices.end();
                 it++) {
                std::unique_ptr<TouchVideoDevice>& videoDevice = *it;
                if (tryAddVideoDeviceLocked(*device, videoDevice)) {
                    // videoDevice was transferred to 'device'
                    it = mUnattachedVideoDevices.erase(it);
                    break;
                }
            }

            auto [dev_it, inserted] = mDevices.insert_or_assign(device->id, std::move(device));
            if (!inserted) {
                LOG(WARNING) << "Device id " << device->id << " exists, replaced.";
            }
            if (events.size() == EVENT_BUFFER_SIZE) {
                break;
            }
        }

        // Perform this loop of re-opening devices so that we re-open one device at a time.
    } while (!mDeviceIdsToReopen.empty());
}

std::vector<TouchVideoFrame> EventHub::getVideoFrames(RawDeviceId deviceId) {
    std::scoped_lock _l(mLock);

    Device* device = getDeviceLocked(deviceId);
    if (device == nullptr || !device->videoDevice) {
        return {};
    }
    return device->videoDevice->consumeFrames();
}

void EventHub::wake() {
    LOG(VERBOSE) << "wake() called";

    ssize_t nWrite;
    do {
        nWrite = write(mWakeWritePipeFd, "W", 1);
    } while (nWrite == -1 && errno == EINTR);

    if (nWrite != 1 && errno != EAGAIN) {
        LOG(WARNING) << "Could not write wake signal: " << strerror(errno);
    }
}

void EventHub::scanDevicesLocked() {
    std::error_code errorCode;

    if (std::filesystem::exists(DEVICE_INPUT_PATH, errorCode)) {
        scanDirLocked(DEVICE_INPUT_PATH);
    } else {
        if (errorCode) {
            LOG(WARNING) << "Could not run filesystem::exists() due to error " << errorCode.value()
                         << " : " << errorCode.message() << ".";
        }
    }
    if (isV4lScanningEnabled()) {
        scanVideoDirLocked(DEVICE_PATH);
    }
    if (mDevices.find(ReservedInputDeviceId::VIRTUAL_KEYBOARD_ID) == mDevices.end()) {
        createVirtualKeyboardLocked();
    }
}

// ----------------------------------------------------------------------------

status_t EventHub::registerFdForEpoll(int fd) {
    // TODO(b/121395353) - consider adding EPOLLRDHUP
    struct epoll_event eventItem = {};
    eventItem.events = EPOLLIN | EPOLLWAKEUP;
    eventItem.data.fd = fd;
    if (epoll_ctl(mEpollFd, EPOLL_CTL_ADD, fd, &eventItem)) {
        LOG(ERROR) << "Could not add fd to epoll instance: " << strerror(errno);
        return -errno;
    }
    return OK;
}

status_t EventHub::unregisterFdFromEpoll(int fd) {
    if (epoll_ctl(mEpollFd, EPOLL_CTL_DEL, fd, nullptr)) {
        LOG(WARNING) << "Could not remove fd from epoll instance: " << strerror(errno);
        return -errno;
    }
    return OK;
}

status_t EventHub::registerDeviceForEpollLocked(Device& device) {
    status_t result = registerFdForEpoll(device.fd);
    if (result != OK) {
        LOG(ERROR) << std::format("Could not add input device fd to epoll for device {}",
                                  device.id);
        return result;
    }
    if (device.videoDevice) {
        registerVideoDeviceForEpollLocked(*device.videoDevice);
    }
    return result;
}

void EventHub::registerVideoDeviceForEpollLocked(const TouchVideoDevice& videoDevice) {
    status_t result = registerFdForEpoll(videoDevice.getFd());
    if (result != OK) {
        LOG(ERROR) << "Could not add video device " << videoDevice.getName() << " to epoll";
    }
}

status_t EventHub::unregisterDeviceFromEpollLocked(Device& device) {
    if (device.hasValidFd()) {
        status_t result = unregisterFdFromEpoll(device.fd);
        if (result != OK) {
            LOG(WARNING) << std::format("Could not remove input device fd from epoll for device {}",
                                        device.id);
            return result;
        }
    }
    if (device.videoDevice) {
        unregisterVideoDeviceFromEpollLocked(*device.videoDevice);
    }
    return OK;
}

void EventHub::unregisterVideoDeviceFromEpollLocked(const TouchVideoDevice& videoDevice) {
    if (videoDevice.hasValidFd()) {
        status_t result = unregisterFdFromEpoll(videoDevice.getFd());
        if (result != OK) {
            LOG(WARNING) << "Could not remove video device fd from epoll for device: "
                         << videoDevice.getName();
        }
    }
}

void EventHub::reportDeviceAddedForStatisticsLocked(const InputDeviceIdentifier& identifier,
                                                    ftl::Flags<InputDeviceClass> classes) {
    SHA256_CTX ctx;
    SHA256_Init(&ctx);
    SHA256_Update(&ctx, reinterpret_cast<const uint8_t*>(identifier.uniqueId.c_str()),
                  identifier.uniqueId.size());
    std::array<uint8_t, SHA256_DIGEST_LENGTH> digest;
    SHA256_Final(digest.data(), &ctx);

    std::string obfuscatedId;
    for (size_t i = 0; i < OBFUSCATED_LENGTH; i++) {
        obfuscatedId += std::format("{:02x}", digest[i]);
    }

    android::inputflinger::stats::stats_write(android::inputflinger::stats::INPUTDEVICE_REGISTERED,
                                              identifier.name.c_str(), identifier.vendor,
                                              identifier.product, identifier.version,
                                              identifier.bus, obfuscatedId.c_str(), classes.get());
}

void EventHub::openDeviceLocked(const std::string& devicePath) {
    // If an input device happens to register around the time when EventHub's constructor runs, it
    // is possible that the same input event node (for example, /dev/input/event3) will be noticed
    // in both 'inotify' callback and also in the 'scanDirLocked' pass. To prevent duplicate devices
    // from getting registered, ensure that this path is not already covered by an existing device.
    for (const auto& [deviceId, device] : mDevices) {
        if (device->path == devicePath) {
            return; // device was already registered
        }
    }

    for (const auto& device : mOpeningDevices) {
        if (device->path == devicePath) {
            return; // device is being registered
        }
    }

    char buffer[80];

    LOG(VERBOSE) << "Opening device: " << devicePath;

    int fd = open(devicePath.c_str(), O_RDWR | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        LOG(ERROR) << "could not open " << devicePath << ", " << strerror(errno) << "\n";
        return;
    }

    InputDeviceIdentifier identifier;

    // Get device name.
    if (ioctl(fd, EVIOCGNAME(sizeof(buffer) - 1), &buffer) < 1) {
        LOG(ERROR) << "Could not get device name for " << devicePath << ": " << strerror(errno);
    } else {
        buffer[sizeof(buffer) - 1] = '\0';
        identifier.name = buffer;
    }

    // Check to see if the device is on our excluded list
    for (size_t i = 0; i < mExcludedDevices.size(); i++) {
        const std::string& item = mExcludedDevices[i];
        if (identifier.name == item) {
            LOG(INFO) << "ignoring event id " << devicePath << " driver " << item << "\n";
            close(fd);
            return;
        }
    }

    // Get device driver version.
    int driverVersion;
    if (ioctl(fd, EVIOCGVERSION, &driverVersion)) {
        LOG(ERROR) << "could not get driver version for " << devicePath << ", " << strerror(errno)
                   << "\n";
        close(fd);
        return;
    }

    // Get device identifier.
    struct input_id inputId;
    if (ioctl(fd, EVIOCGID, &inputId)) {
        LOG(ERROR) << "could not get device input id for " << devicePath << ", " << strerror(errno)
                   << "\n";
        close(fd);
        return;
    }
    identifier.bus = inputId.bustype;
    identifier.product = inputId.product;
    identifier.vendor = inputId.vendor;
    identifier.version = inputId.version;

    // Get device physical location.
    if (ioctl(fd, EVIOCGPHYS(sizeof(buffer) - 1), &buffer) < 1) {
        // fprintf(stderr, "could not get location for %s, %s\n", devicePath, strerror(errno));
    } else {
        buffer[sizeof(buffer) - 1] = '\0';
        identifier.location = buffer;
    }

    // Get device unique id.
    if (ioctl(fd, EVIOCGUNIQ(sizeof(buffer) - 1), &buffer) < 1) {
        // fprintf(stderr, "could not get idstring for %s, %s\n", devicePath, strerror(errno));
    } else {
        buffer[sizeof(buffer) - 1] = '\0';
        identifier.uniqueId = buffer;
    }

    // Attempt to get the bluetooth address of an input device from the uniqueId.
    if (identifier.bus == BUS_BLUETOOTH &&
        std::regex_match(identifier.uniqueId,
                         std::regex("^[A-Fa-f0-9]{2}(?::[A-Fa-f0-9]{2}){5}$"))) {
        identifier.bluetoothAddress = identifier.uniqueId;
        // The Bluetooth stack requires alphabetic characters to be uppercase in a valid address.
        for (auto& c : *identifier.bluetoothAddress) {
            c = ::toupper(c);
        }
    }

    // Fill in the descriptor.
    assignDescriptorLocked(identifier);

    // Load the configuration file for the device.
    std::shared_ptr<PropertyMap> configuration = nullptr;
    std::string configFile;
    auto propertyMapResult = loadConfiguration(identifier);
    if (!propertyMapResult.has_value()) {
        // Most devices don't specify an input device configuration file, therefore suppress those
        // prints.
        ALOGE_IF(propertyMapResult.error().code() != ENOENT,
                 "Error loading input device configuration file for device '%s'. "
                 "Using default configuration. Error: %s",
                 identifier.name.c_str(), propertyMapResult.error().message().c_str());
    } else {
        configuration = propertyMapResult.value();
        configFile = propertyMapResult.value()->getString("configurationFile").value_or("<none>");
    }

    // Allocate device.  (The device object takes ownership of the fd at this point.)
    RawDeviceId deviceId = mNextDeviceId++;
    std::unique_ptr<Device> device =
            std::make_unique<Device>(fd, deviceId, devicePath, identifier, configuration);

    LOG(VERBOSE) << "add device " << deviceId << ": " << devicePath << "\n";
    LOG(VERBOSE) << std::format("  bus:        {:04x}\n"
                                "  vendor      {:04x}\n"
                                "  product     {:04x}\n"
                                "  version     {:04x}\n",
                                identifier.bus, identifier.vendor, identifier.product,
                                identifier.version);
    LOG(VERBOSE) << "  name:       \"" << identifier.name << "\"\n";
    LOG(VERBOSE) << "  location:   \"" << identifier.location << "\"\n";
    LOG(VERBOSE) << "  unique id:  \"" << identifier.uniqueId << "\"\n";
    LOG(VERBOSE) << "  descriptor: \"" << identifier.descriptor << "\"\n";
    LOG(VERBOSE) << "  driver:     v" << (driverVersion >> 16) << "."
                 << ((driverVersion >> 8) & 0xff) << "." << (driverVersion & 0xff) << "\n";

    // Obtain the associated device, if any.
    device->associatedDevice = obtainAssociatedDeviceLocked(devicePath, device->configuration);

    // Figure out the kinds of events the device reports.
    device->readDeviceBitMask(EVIOCGBIT(EV_KEY, 0), device->keyBitmask);
    device->readDeviceBitMask(EVIOCGBIT(EV_ABS, 0), device->absBitmask);
    device->readDeviceBitMask(EVIOCGBIT(EV_REL, 0), device->relBitmask);
    device->readDeviceBitMask(EVIOCGBIT(EV_SW, 0), device->swBitmask);
    device->readDeviceBitMask(EVIOCGBIT(EV_LED, 0), device->ledBitmask);
    device->readDeviceBitMask(EVIOCGBIT(EV_FF, 0), device->ffBitmask);
    device->readDeviceBitMask(EVIOCGBIT(EV_MSC, 0), device->mscBitmask);
    device->readDeviceBitMask(EVIOCGPROP(0), device->propBitmask);

    // See if this is a device with keys. This could be full keyboard, or other devices like
    // gamepads, joysticks, and styluses with buttons that should generate key presses.
    bool haveKeyboardKeys =
            device->keyBitmask.any(0, BTN_MISC) || device->keyBitmask.any(BTN_WHEEL, KEY_MAX + 1);
    bool haveGamepadButtons = device->keyBitmask.any(BTN_MISC, BTN_MOUSE) ||
            device->keyBitmask.any(BTN_JOYSTICK, BTN_DIGI);
    bool haveStylusButtons = device->keyBitmask.test(BTN_STYLUS) ||
            device->keyBitmask.test(BTN_STYLUS2) || device->keyBitmask.test(BTN_STYLUS3);
    if (haveKeyboardKeys || haveGamepadButtons || haveStylusButtons) {
        device->classes |= InputDeviceClass::KEYBOARD;
    }

    // See if this is a cursor device such as a trackball or mouse.
    if (device->keyBitmask.test(BTN_MOUSE) && device->relBitmask.test(REL_X) &&
        device->relBitmask.test(REL_Y)) {
        device->classes |= InputDeviceClass::CURSOR;
    }

    // See if the device is specially configured to be of a certain type.
    if (device->configuration) {
        std::string deviceType = device->configuration->getString("device.type").value_or("");
        if (deviceType == "rotaryEncoder") {
            device->classes |= InputDeviceClass::ROTARY_ENCODER;
        } else if (deviceType == "externalStylus") {
            device->classes |= InputDeviceClass::EXTERNAL_STYLUS;
        }
    }

    // See if this is a touch pad.
    // Is this a new modern multi-touch driver?
    if (device->absBitmask.test(ABS_MT_POSITION_X) && device->absBitmask.test(ABS_MT_POSITION_Y)) {
        // Some joysticks such as the PS3 controller report axes that conflict
        // with the ABS_MT range.  Try to confirm that the device really is
        // a touch screen.
        if (device->keyBitmask.test(BTN_TOUCH) || !haveGamepadButtons) {
            device->classes |= (InputDeviceClass::TOUCH | InputDeviceClass::TOUCH_MT);
            if (device->propBitmask.test(INPUT_PROP_POINTER) &&
                !device->keyBitmask.any(BTN_TOOL_PEN, BTN_TOOL_FINGER) && !haveStylusButtons) {
                device->classes |= InputDeviceClass::TOUCHPAD;
            }
        }
        // Is this an old style single-touch driver?
    } else if (device->keyBitmask.test(BTN_TOUCH) && device->absBitmask.test(ABS_X) &&
               device->absBitmask.test(ABS_Y)) {
        device->classes |= InputDeviceClass::TOUCH;
        // Is this a stylus that reports contact/pressure independently of touch coordinates?
    } else if ((device->absBitmask.test(ABS_PRESSURE) || device->keyBitmask.test(BTN_TOUCH)) &&
               !device->absBitmask.test(ABS_X) && !device->absBitmask.test(ABS_Y)) {
        device->classes |= InputDeviceClass::EXTERNAL_STYLUS;
    }

    // See if this device is a joystick.
    // Assumes that joysticks always have gamepad buttons in order to distinguish them
    // from other devices such as accelerometers that also have absolute axes.
    if (haveGamepadButtons) {
        auto assumedClasses = device->classes | InputDeviceClass::JOYSTICK;
        for (int i = 0; i <= ABS_MAX; i++) {
            if (device->absBitmask.test(i) &&
                (getAbsAxisUsage(i, assumedClasses).test(InputDeviceClass::JOYSTICK))) {
                device->classes = assumedClasses;
                break;
            }
        }
    }

    // Check whether this device is an accelerometer.
    if (device->propBitmask.test(INPUT_PROP_ACCELEROMETER)) {
        device->classes |= InputDeviceClass::SENSOR;
    }

    // Check whether this device has switches.
    for (int i = 0; i <= SW_MAX; i++) {
        if (device->swBitmask.test(i)) {
            device->classes |= InputDeviceClass::SWITCH;
            break;
        }
    }

    // Check whether this device supports the vibrator.
    if (device->ffBitmask.test(FF_RUMBLE)) {
        device->classes |= InputDeviceClass::VIBRATOR;
    }
    if (device->ffBitmask.test(FF_HAPTIC) &&
        com::android::input::flags::enable_host_controlled_touchpad_haptics()) {
        device->classes |= InputDeviceClass::VIBRATOR;
    }

    // Configure virtual keys.
    if ((device->classes.test(InputDeviceClass::TOUCH))) {
        // Load the virtual keys for the touch screen, if any.
        // We do this now so that we can make sure to load the keymap if necessary.
        bool success = device->loadVirtualKeyMapLocked();
        if (success) {
            device->classes |= InputDeviceClass::KEYBOARD;
        }
    }

    // Load the key map.
    // We need to do this for joysticks too because the key layout may specify axes, and for
    // sensor as well because the key layout may specify the axes to sensor data mapping.
    status_t keyMapStatus = NAME_NOT_FOUND;
    if (device->classes.any(InputDeviceClass::KEYBOARD | InputDeviceClass::JOYSTICK |
                            InputDeviceClass::SENSOR)) {
        // Load the keymap for the device.
        keyMapStatus = device->loadKeyMapLocked();
    }

    // Configure the keyboard, gamepad or virtual keyboard.
    if (device->classes.test(InputDeviceClass::KEYBOARD)) {
        // Register the keyboard as a built-in keyboard if it is eligible.
        if (!keyMapStatus && mBuiltInKeyboardId == NO_BUILT_IN_KEYBOARD &&
            isEligibleBuiltInKeyboard(device->identifier, device->configuration.get(),
                                      &device->keyMap)) {
            mBuiltInKeyboardId = device->id;
        }

        // 'Q' key support = cheap test of whether this is an alpha-capable kbd
        if (device->hasKeycodeLocked(AKEYCODE_Q)) {
            device->classes |= InputDeviceClass::ALPHAKEY;
        }

        // See if this device has a D-pad.
        if (std::all_of(DPAD_REQUIRED_KEYCODES.begin(), DPAD_REQUIRED_KEYCODES.end(),
                        [&](int32_t keycode) { return device->hasKeycodeLocked(keycode); })) {
            device->classes |= InputDeviceClass::DPAD;
        }

        // See if this device has a gamepad.
        if (std::any_of(GAMEPAD_KEYCODES.begin(), GAMEPAD_KEYCODES.end(),
                        [&](int32_t keycode) { return device->hasKeycodeLocked(keycode); })) {
            device->classes |= InputDeviceClass::GAMEPAD;
        }

        // See if this device has any stylus buttons that we would want to fuse with touch data.
        if (!device->classes.any(InputDeviceClass::TOUCH | InputDeviceClass::TOUCH_MT) &&
            !device->classes.any(InputDeviceClass::ALPHAKEY) &&
            std::any_of(STYLUS_BUTTON_KEYCODES.begin(), STYLUS_BUTTON_KEYCODES.end(),
                        [&](int32_t keycode) { return device->hasKeycodeLocked(keycode); })) {
            device->classes |= InputDeviceClass::EXTERNAL_STYLUS;
        }
    }

    // See if the device is a rotary encoder with a single scroll axis and nothing else.
    if (device->classes == ftl::Flags<InputDeviceClass>(0) &&
        device->relBitmask.test(REL_WHEEL) && !device->relBitmask.test(REL_HWHEEL)) {
        device->classes |= InputDeviceClass::ROTARY_ENCODER;
    }

    // If the device isn't recognized as something we handle, don't monitor it.
    if (device->classes == ftl::Flags<InputDeviceClass>(0)) {
        LOG(VERBOSE) << "Dropping device: id=" << deviceId << ", path='" << devicePath
                     << "', name='" << device->identifier.name << "'";
        return;
    }

    // Classify InputDeviceClass::BATTERY.
    if (device->associatedDevice && !device->associatedDevice->batteryInfos.empty()) {
        device->classes |= InputDeviceClass::BATTERY;
    }

    // Classify InputDeviceClass::LIGHT.
    if (device->associatedDevice && !device->associatedDevice->lightInfos.empty()) {
        device->classes |= InputDeviceClass::LIGHT;
    }

    // Determine whether the device has a mic.
    if (device->deviceHasMicLocked()) {
        device->classes |= InputDeviceClass::MIC;
    }

    // Determine whether the device is external or internal.
    if (device->isExternalDeviceLocked()) {
        device->classes |= InputDeviceClass::EXTERNAL;
    }

    if (device->classes.any(InputDeviceClass::JOYSTICK | InputDeviceClass::DPAD) &&
        device->classes.test(InputDeviceClass::GAMEPAD)) {
        device->controllerNumber = getNextControllerNumberLocked(device->identifier.name);
        device->setLedForControllerLocked();
    }

    if (registerDeviceForEpollLocked(*device) != OK) {
        return;
    }

    if (!device->configureFd()) {
        // The device may have been removed since we queried its bitmasks earlier in this method. In
        // that case, the absolute axis info may not have been cached correctly, leading to us
        // trying to create mappers that depend on axis information we don't have. For example, we
        // may have decided on InputDeviceClass::TOUCH because ABS_MT_POSITION_X and _Y are in
        // device->absBitmask, but when we then query them in an input mapper they'll be missing,
        // causing a crash. To prevent this, return early without adding the device.
        LOG(ERROR) << "Device '" << device->identifier.name << "' (" << devicePath
                   << ") was removed while opening. Dropping it.";
        return;
    }

    LOG(INFO) << "New device: id=" << deviceId << ", fd=" << fd << ", path='" << devicePath
              << "', name='" << device->identifier.name << "', classes=" << device->classes.string()
              << ", configuration='" << configFile << "', keyLayout='"
              << device->keyMap.keyLayoutFile << "', keyCharacterMap='"
              << device->keyMap.keyCharacterMapFile
              << "', builtinKeyboard=" << toString(mBuiltInKeyboardId == deviceId) << ", ";

    if (mTracer) {
        mTracer->traceDeviceAddition(systemTime(SYSTEM_TIME_MONOTONIC),
                                     device->toTracedEvdevDevice());
    }

    addDeviceLocked(std::move(device));
}

void EventHub::openVideoDeviceLocked(const std::string& devicePath) {
    std::unique_ptr<TouchVideoDevice> videoDevice = TouchVideoDevice::create(devicePath);
    if (!videoDevice) {
        LOG(ERROR) << "Could not create touch video device for " << devicePath << ". Ignoring";
        return;
    }
    // Transfer ownership of this video device to a matching input device
    for (const auto& [id, device] : mDevices) {
        if (tryAddVideoDeviceLocked(*device, videoDevice)) {
            return; // 'device' now owns 'videoDevice'
        }
    }

    // Couldn't find a matching input device, so just add it to a temporary holding queue.
    // A matching input device may appear later.
    LOG(INFO) << "Adding video device " << videoDevice->getName()
              << " to list of unattached video devices";
    mUnattachedVideoDevices.push_back(std::move(videoDevice));
}

bool EventHub::tryAddVideoDeviceLocked(EventHub::Device& device,
                                       std::unique_ptr<TouchVideoDevice>& videoDevice) {
    if (videoDevice->getName() != device.identifier.name) {
        return false;
    }
    device.videoDevice = std::move(videoDevice);
    if (device.enabled) {
        registerVideoDeviceForEpollLocked(*device.videoDevice);
    }
    return true;
}

bool EventHub::isDeviceEnabled(RawDeviceId deviceId) const {
    std::scoped_lock _l(mLock);
    Device* device = getDeviceLocked(deviceId);
    if (device == nullptr) {
        LOG(ERROR) << "Invalid device id=" << deviceId << " provided to " << __func__;
        return false;
    }
    return device->enabled;
}

status_t EventHub::enableDevice(RawDeviceId deviceId) {
    std::scoped_lock _l(mLock);
    Device* device = getDeviceLocked(deviceId);
    if (device == nullptr) {
        LOG(ERROR) << "Invalid device id=" << deviceId << " provided to " << __func__;
        return BAD_VALUE;
    }
    if (device->enabled) {
        LOG(WARNING) << "Duplicate call to " << __func__ << ", input device " << deviceId
                     << " already enabled";
        return OK;
    }
    status_t result = device->enable();
    if (result != OK) {
        LOG(ERROR) << std::format("Failed to enable device {}", deviceId);
        return result;
    }

    device->configureFd();

    return registerDeviceForEpollLocked(*device);
}

status_t EventHub::disableDevice(RawDeviceId deviceId) {
    std::scoped_lock _l(mLock);
    Device* device = getDeviceLocked(deviceId);
    if (device == nullptr) {
        LOG(ERROR) << "Invalid device id=" << deviceId << " provided to " << __func__;
        return BAD_VALUE;
    }
    if (!device->enabled) {
        LOG(WARNING) << "Duplicate call to " << __func__ << ", input device already disabled";
        return OK;
    }
    unregisterDeviceFromEpollLocked(*device);
    return device->disable();
}

std::filesystem::path EventHub::getSysfsRootPath(RawDeviceId deviceId) const {
    std::scoped_lock _l(mLock);
    Device* device = getDeviceLocked(deviceId);
    if (device == nullptr) {
        LOG(ERROR) << "Invalid device id=" << deviceId << " provided to " << __func__;
        return {};
    }

    return device->associatedDevice ? device->associatedDevice->sysfsRootPath
                                    : std::filesystem::path{};
}

// TODO(b/274755573): Shift to uevent handling on native side and remove this method
// Currently using Java UEventObserver to trigger this which uses UEvent infrastructure that uses a
// NETLINK socket to observe UEvents. We can create similar infrastructure on Eventhub side to
// directly observe UEvents instead of triggering from Java side.
void EventHub::sysfsNodeChanged(const std::string& sysfsNodePath) {
    mChangedSysfsNodeNotifications.emplace(sysfsNodePath);
}

void EventHub::handleSysfsNodeChangeNotificationsLocked() {
    // Use a set to de-dup any repeated notifications.
    std::set<std::string> changedNodes;
    while (true) {
        auto node = mChangedSysfsNodeNotifications.popWithTimeout(std::chrono::nanoseconds(0));
        if (!node.has_value()) break;
        changedNodes.emplace(*node);
    }
    if (changedNodes.empty()) {
        return;
    }

    // Testing whether a sysfs node changed involves several syscalls, so use a cache to avoid
    // testing the same node multiple times.
    // TODO(b/281822656): Notify InputReader separately when an AssociatedDevice changes,
    //  instead of needing to re-open all of Devices that are associated with it.
    std::map<std::shared_ptr<const AssociatedDevice>, bool /*changed*/> testedDevices;
    auto shouldReopenDevice = [&testedDevices, &changedNodes](const Device& dev) {
        if (!dev.associatedDevice) {
            return false;
        }
        if (auto testedIt = testedDevices.find(dev.associatedDevice);
            testedIt != testedDevices.end()) {
            return testedIt->second;
        }
        // Cache miss
        const bool anyNodesChanged =
                std::any_of(changedNodes.begin(), changedNodes.end(), [&](const std::string& node) {
                    return node.find(dev.associatedDevice->sysfsRootPath.string()) !=
                            std::string::npos;
                });
        if (!anyNodesChanged) {
            testedDevices.emplace(dev.associatedDevice, false);
            return false;
        }
        auto reloadedDevice = AssociatedDevice(dev.associatedDevice->sysfsRootPath,
                                               dev.associatedDevice->baseDevConfig);
        const bool changed = *dev.associatedDevice != reloadedDevice;
        if (changed) {
            LOG(INFO) << "sysfsNodeChanged: Identified change in sysfs nodes for device: "
                      << dev.identifier.name;
        }
        testedDevices.emplace(dev.associatedDevice, changed);
        return changed;
    };

    // Check in opening devices. These can be re-opened directly because we have not yet notified
    // the Reader about these devices.
    if (com::android::input::flags::prevent_eventhub_iterator_invalidation()) {
        std::vector<std::pair<int32_t, std::string>> devicesToReopen;
        for (const auto& dev : mOpeningDevices) {
            if (shouldReopenDevice(*dev)) {
                devicesToReopen.push_back({dev->id, dev->path});
            }
        }
        for (const auto& [id, path] : devicesToReopen) {
            auto it = std::find_if(mOpeningDevices.begin(), mOpeningDevices.end(),
                                   [id](const auto& d) { return d->id == id; });
            LOG_ALWAYS_FATAL_IF(it == mOpeningDevices.end(),
                                "Couldn't find device with ID %d to reopen", id);
            LOG(INFO) << "Reopening input device from mOpeningDevices: id=" << id
                      << ", name=" << (*it)->identifier.name;
            closeDeviceLocked(**it);
            openDeviceLocked(path);
        }
    } else {
        for (const auto& dev : mOpeningDevices) {
            if (shouldReopenDevice(*dev)) {
                LOG(INFO) << "Reopening input device from mOpeningDevices: id=" << dev->id
                          << ", name=" << dev->identifier.name;
                const auto path = dev->path;
                closeDeviceLocked(*dev); // The Device object is deleted by this function.
                openDeviceLocked(path);
            }
        }
    }

    // Check in already added devices. Add them to the re-opening list so they can be
    // re-opened serially.
    for (const auto& [id, dev] : mDevices) {
        if (shouldReopenDevice(*dev)) {
            mDeviceIdsToReopen.emplace_back(dev->id);
        }
    }
}

void EventHub::createVirtualKeyboardLocked() {
    InputDeviceIdentifier identifier;
    identifier.name = "Virtual";
    identifier.uniqueId = "<virtual>";
    assignDescriptorLocked(identifier);

    std::unique_ptr<Device> device =
            std::make_unique<Device>(-1, ReservedInputDeviceId::VIRTUAL_KEYBOARD_ID, "<virtual>",
                                     identifier, /*associatedDevice=*/nullptr);
    device->classes = InputDeviceClass::KEYBOARD | InputDeviceClass::ALPHAKEY |
            InputDeviceClass::DPAD | InputDeviceClass::VIRTUAL;
    device->loadKeyMapLocked();
    addDeviceLocked(std::move(device));
}

void EventHub::addDeviceLocked(std::unique_ptr<Device> device) {
    reportDeviceAddedForStatisticsLocked(device->identifier, device->classes);
    mOpeningDevices.push_back(std::move(device));
}

int32_t EventHub::getNextControllerNumberLocked(const std::string& name) {
    if (mControllerNumbers.isFull()) {
        LOG(INFO)
                << "Maximum number of controllers reached, assigning controller number 0 to device "
                << name;
        return 0;
    }
    // Since the controller number 0 is reserved for non-controllers, translate all numbers up by
    // one
    return static_cast<int32_t>(mControllerNumbers.markFirstUnmarkedBit() + 1);
}

void EventHub::releaseControllerNumberLocked(int32_t num) {
    if (num > 0) {
        mControllerNumbers.clearBit(static_cast<uint32_t>(num - 1));
    }
}

void EventHub::closeDeviceByPathLocked(const std::string& devicePath) {
    Device* device = getDeviceByPathLocked(devicePath);
    if (device != nullptr) {
        closeDeviceLocked(*device);
        return;
    }
    LOG(VERBOSE) << "Remove device: " << devicePath
                 << " not found, device may already have been removed.";
}

/**
 * Find the video device by filename, and close it.
 * The video device is closed by path during an inotify event, where we don't have the
 * additional context about the video device fd, or the associated input device.
 */
void EventHub::closeVideoDeviceByPathLocked(const std::string& devicePath) {
    // A video device may be owned by an existing input device, or it may be stored in
    // the mUnattachedVideoDevices queue. Check both locations.
    for (const auto& [id, device] : mDevices) {
        if (device->videoDevice && device->videoDevice->getPath() == devicePath) {
            unregisterVideoDeviceFromEpollLocked(*device->videoDevice);
            device->videoDevice = nullptr;
            return;
        }
    }
    std::erase_if(mUnattachedVideoDevices,
                  [&devicePath](const std::unique_ptr<TouchVideoDevice>& videoDevice) {
                      return videoDevice->getPath() == devicePath;
                  });
}

void EventHub::closeAllDevicesLocked() {
    mUnattachedVideoDevices.clear();
    while (!mDevices.empty()) {
        closeDeviceLocked(*(mDevices.begin()->second));
    }
}

void EventHub::closeDeviceLocked(Device& device) {
    LOG(INFO) << "Removed device: path=" << device.path << " name=" << device.identifier.name
              << " id=" << device.id << " fd=" << device.fd
              << " classes=" << device.classes.string();

    if (device.id == mBuiltInKeyboardId) {
        LOG(WARNING) << "built-in keyboard device " << device.path << " (id=" << mBuiltInKeyboardId
                     << ") is closing! the apps will not like this";
        mBuiltInKeyboardId = NO_BUILT_IN_KEYBOARD;
    }

    unregisterDeviceFromEpollLocked(device);
    if (device.videoDevice) {
        // This must be done after the video device is removed from epoll
        mUnattachedVideoDevices.push_back(std::move(device.videoDevice));
    }

    releaseControllerNumberLocked(device.controllerNumber);
    device.controllerNumber = 0;
    device.close();

    if (mTracer) {
        mTracer->traceDeviceRemoval(systemTime(SYSTEM_TIME_MONOTONIC), device.id);
    }

    // Try to remove this device from mDevices.
    if (auto it = mDevices.find(device.id); it != mDevices.end()) {
        mClosingDevices.push_back(std::move(mDevices[device.id]));
        mDevices.erase(device.id);
        return;
    }

    // Try to remove this device from mOpeningDevices.
    if (auto it = std::find_if(mOpeningDevices.begin(), mOpeningDevices.end(),
                               [&device](auto& d) { return d->id == device.id; });
        it != mOpeningDevices.end()) {
        mOpeningDevices.erase(it);
        return;
    }

    LOG_ALWAYS_FATAL("%s: Device with id %d was not found!", __func__, device.id);
}

base::Result<void> EventHub::readNotifyLocked() {
    static constexpr auto EVENT_SIZE = static_cast<ssize_t>(sizeof(inotify_event));
    uint8_t eventBuffer[512];
    ssize_t sizeRead;

    LOG(VERBOSE) << "EventHub::readNotify nfd: " << mINotifyFd << "\n";
    do {
        sizeRead = read(mINotifyFd, eventBuffer, sizeof(eventBuffer));
    } while (sizeRead < 0 && errno == EINTR);

    if (sizeRead < EVENT_SIZE) return Errorf("could not get event, %s", strerror(errno));

    for (ssize_t eventPos = 0; sizeRead >= EVENT_SIZE;) {
        const inotify_event* event;
        event = (const inotify_event*)(eventBuffer + eventPos);
        if (event->len == 0) continue;

        handleNotifyEventLocked(*event);

        const ssize_t eventSize = EVENT_SIZE + event->len;
        sizeRead -= eventSize;
        eventPos += eventSize;
    }
    return {};
}

void EventHub::handleNotifyEventLocked(const inotify_event& event) {
    if (event.wd == mDeviceInputWd) {
        std::string filename = std::string(DEVICE_INPUT_PATH) + "/" + event.name;
        if (event.mask & IN_CREATE) {
            openDeviceLocked(filename);
        } else {
            LOG(INFO) << "Removing device '" << filename << "' due to inotify event\n";
            closeDeviceByPathLocked(filename);
        }
    } else if (event.wd == mDeviceWd) {
        if (isV4lTouchNode(event.name)) {
            std::string filename = std::string(DEVICE_PATH) + "/" + event.name;
            if (event.mask & IN_CREATE) {
                openVideoDeviceLocked(filename);
            } else {
                LOG(INFO) << "Removing video device '" << filename << "' due to inotify event";
                closeVideoDeviceByPathLocked(filename);
            }
        } else if (strcmp(event.name, "input") == 0 && event.mask & IN_CREATE) {
            addDeviceInputInotify();
        }
    } else {
        LOG_ALWAYS_FATAL("Unexpected inotify event, wd = %i", event.wd);
    }
}

void EventHub::scanDirLocked(const std::string& dirname) {
    std::error_code errorCode;
    auto iter = std::filesystem::directory_iterator(dirname, errorCode);
    LOG_ALWAYS_FATAL_IF(errorCode.value() != 0, "Could not open directory %s: %s", dirname.c_str(),
                        errorCode.message().c_str());
    while (iter != std::filesystem::directory_iterator()) {
        openDeviceLocked(iter->path());
        iter.increment(errorCode);
        LOG_ALWAYS_FATAL_IF(errorCode.value() != 0, "Error iterating directory %s: %s",
                            dirname.c_str(), errorCode.message().c_str());
    }
}

/**
 * Look for all dirname/v4l-touch* devices, and open them.
 */
void EventHub::scanVideoDirLocked(const std::string& dirname) {
    std::error_code errorCode;
    auto iter = std::filesystem::directory_iterator(dirname, errorCode);
    LOG_ALWAYS_FATAL_IF(errorCode.value() != 0, "Could not open video directory %s: %s",
                        dirname.c_str(), errorCode.message().c_str());
    while (iter != std::filesystem::directory_iterator()) {
        if (isV4lTouchNode(iter->path())) {
            LOG(INFO) << "Found touch video device " << iter->path();
            openVideoDeviceLocked(iter->path());
        }
        iter.increment(errorCode);
        LOG_ALWAYS_FATAL_IF(errorCode.value() != 0, "Error iterating directory %s: %s",
                            dirname.c_str(), errorCode.message().c_str());
    }
}

bool EventHub::setKernelWakeEnabled(RawDeviceId deviceId, bool enabled) {
    std::scoped_lock _l(mLock);
    std::string enabledStr = enabled ? "enabled" : "disabled";
    Device* device = getDeviceLocked(deviceId);
    if (device == nullptr) {
        LOG(ERROR) << "Device Id " << deviceId << " does not exist for setting power wakeup";
        return false;
    }
    if (device->associatedDevice == nullptr) {
        return false;
    }
    std::filesystem::path currentPath = device->associatedDevice->sysfsRootPath;
    while (!currentPath.empty() && currentPath != "/") {
        std::error_code errorCode;
        std::string nodePath = currentPath / "power/wakeup";
        if (std::filesystem::exists(nodePath, errorCode)) {
            if (base::WriteStringToFile(enabledStr, nodePath)) {
                return true;

            }
            // No need to continue searching in parent directories as power/wakeup nodes
            // higher up may control other subdevices.
            LOG(WARNING) << "Failed to set power/wakeup node at " << nodePath;
            return false;
        } else if (errorCode) {
            LOG(WARNING) << "Could not run filesystem::exists() on " << nodePath << " due to error "
                         << errorCode.value() << " : " << errorCode.message() << ".";
        }
        currentPath = currentPath.parent_path();
    }
    return false;
}

std::optional<int64_t> EventHub::getKernelWakeupEventCount(RawDeviceId deviceId) const {
    std::optional<std::filesystem::path> eventCountPath;
    {
        std::scoped_lock _l(mLock);
        Device* device = getDeviceLocked(deviceId);
        if (device == nullptr) {
            LOG(ERROR) << "Device Id " << deviceId
                       << " does not exist for getting wakeup event_count";
            return std::nullopt;
        }
        if (device->associatedDevice == nullptr) {
            LOG(ERROR) << "Device Id " << deviceId
                       << " has no associated sysfs path for getting wakeup event_count";
            return std::nullopt;
        }
        eventCountPath = device->associatedDevice->kernelWakeupEventCountPath;
    } // release lock

    if (eventCountPath) {
        std::string content;
        if (base::ReadFileToString(*eventCountPath, &content)) {
            int64_t count;
            if (android::base::ParseInt(base::Trim(content), &count)) {
                return count;
            } else {
                LOG(ERROR) << "Failed to parse event_count content: " << content;
            }
        }
    }
    return std::nullopt;
}

void EventHub::dump(std::string& dump) const {
    dump += "Event Hub State:\n";

    { // acquire lock
        std::scoped_lock _l(mLock);

        dump += std::format(INDENT "BuiltInKeyboardId: {}\n", mBuiltInKeyboardId);

        dump += INDENT "Devices:\n";

        for (const auto& [id, device] : mDevices) {
            if (mBuiltInKeyboardId == device->id) {
                dump += std::format(INDENT2 "{}: {} (aka device 0 - built-in keyboard)\n",
                                    device->id, device->identifier.name.c_str());
            } else {
                dump += std::format(INDENT2 "{}: {}\n", device->id,
                                    device->identifier.name.c_str());
            }
            dump += INDENT3 "Classes: " + device->classes.string() + "\n";
            dump += INDENT3 "Path: " + device->path + "\n";
            dump += INDENT3 "Enabled: " + constToString(device->enabled) + "\n";
            dump += INDENT3 "Descriptor: " + device->identifier.descriptor + "\n";
            dump += INDENT3 "Location: " + device->identifier.location + "\n";
            dump += std::format(INDENT3 "ControllerNumber: {}\n", device->controllerNumber);
            dump += INDENT3 "UniqueId: " + device->identifier.uniqueId + "\n";
            dump += std::format(INDENT3 "Identifier: bus=0x{:04x}, vendor=0x{:04x}, "
                                        "product=0x{:04x}, version=0x{:04x}, bluetoothAddress={}\n",
                                device->identifier.bus, device->identifier.vendor,
                                device->identifier.product, device->identifier.version,
                                toString(device->identifier.bluetoothAddress));
            dump += INDENT3 "KeyLayoutFile: " + device->keyMap.keyLayoutFile + "\n";
            dump += INDENT3 "KeyCharacterMapFile: " + device->keyMap.keyCharacterMapFile + "\n";
            if (device->associatedDevice && device->associatedDevice->layoutInfo) {
                dump += INDENT3 "LanguageTag: " +
                        device->associatedDevice->layoutInfo->languageTag + "\n";
                dump += INDENT3 "LayoutType: " + device->associatedDevice->layoutInfo->layoutType +
                        "\n";
            }
            dump += INDENT3 "ConfigurationFile: " +
                    (device->configuration ? device->configuration->getString("configurationFile")
                                                     .value_or("<none>")
                                           : "<none>") +
                    "\n";
            dump += INDENT3 "VideoDevice: " +
                    (device->videoDevice ? device->videoDevice->dump() : "<none>") + "\n";
            dump += INDENT3 "SysfsDevicePath: " +
                    (device->associatedDevice ? device->associatedDevice->sysfsRootPath.string()
                                              : "<none>") +
                    "\n";
            if (device->associatedDevice && device->associatedDevice->kernelWakeupEventCountPath) {
                dump += INDENT3 "KernelWakeupEventCountPath: " +
                        device->associatedDevice->kernelWakeupEventCountPath->string() + "\n";
            }
            if (device->keyBitmask.any(0, KEY_MAX + 1)) {
                const auto pressedKeys = device->keyState.dumpSetIndices(", ", [](int i) {
                    return InputEventLookup::getLinuxEvdevLabel(EV_KEY, i, 1).code;
                });
                dump += INDENT3 "KeyState (pressed): " + pressedKeys + "\n";
            }
            if (device->swBitmask.any(0, SW_MAX + 1)) {
                const auto pressedSwitches = device->swState.dumpSetIndices(", ", [](int i) {
                    return InputEventLookup::getLinuxEvdevLabel(EV_SW, i, 1).code;
                });
                dump += INDENT3 "SwState (pressed): " + pressedSwitches + "\n";
            }
            if (!device->absState.empty()) {
                std::string axisValues;
                for (const auto& [axis, state] : device->absState) {
                    if (!axisValues.empty()) {
                        axisValues += ", ";
                    }
                    axisValues += std::format("{}={}",
                                              InputEventLookup::getLinuxEvdevLabel(EV_ABS, axis, 0)
                                                      .code.c_str(),
                                              state.value);
                }
                dump += INDENT3 "AbsState: " + axisValues + "\n";
            }
        }

        dump += INDENT "Unattached video devices:\n";
        for (const std::unique_ptr<TouchVideoDevice>& videoDevice : mUnattachedVideoDevices) {
            dump += INDENT2 + videoDevice->dump() + "\n";
        }
        if (mUnattachedVideoDevices.empty()) {
            dump += INDENT2 "<none>\n";
        }
    } // release lock
}

void EventHub::monitor() const {
    // Acquire and release the lock to ensure that the event hub has not deadlocked.
    std::unique_lock<std::mutex> lock(mLock);
}

} // namespace android
