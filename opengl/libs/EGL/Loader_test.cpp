/*
 ** Copyright 2026, The Android Open Source Project
 **
 ** Licensed under the Apache License, Version 2.0 (the "License");
 ** you may not use this file except in compliance with the License.
 ** You may obtain a copy of the License at
 **
 **     http://www.apache.org/licenses/LICENSE-2.0
 **
 ** Unless required by applicable law or agreed to in writing, software
 ** distributed under the License is distributed on an "AS IS" BASIS,
 ** WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 ** See the License for the specific language governing permissions and
 ** limitations under the License.
 */
#include "Loader.h"
#include <bionic/dlext_namespaces.h>
#include <com_android_graphics_egl_flags.h>
#include <flag_macros.h>
#include <graphicsenv/GraphicsEnv.h>
#include <gtest/gtest.h>
#include "egldefs.h"

#define EGL_ACONFIG_FLAGS com::android::graphics::egl::flags

namespace android {

// Stubs to satisfy the linker for symbols referenced in Loader.cpp and egldefs.h
extern "C" void gl_unimplemented() {}
extern "C" void gl_noop() {}
char const* const gl_names[] = {nullptr};
char const* const gl_names_1[] = {nullptr};
char const* const egl_names[] = {nullptr};
char const* const platform_names[] = {nullptr};
EGLFuncPointer FindPlatformImplAddr(const char*) {
    return nullptr;
}

// Stub implementations for FeatureOverrides virtual methods
// Forward declare Parcel
class Parcel;
status_t FeatureOverrides::writeToParcel(Parcel* /*parcel*/) const {
    return 0; // OK
}
status_t FeatureOverrides::readFromParcel(const Parcel* /*parcel*/) {
    return 0; // OK
}
std::string FeatureOverrides::toString() const {
    return "";
}

// For GraphicsEnv::get*() methods that are called in should_unload_system_driver(), we stub the
// returned results with the following static variables They are used in Loader_test.cpp module
// only, place them within an anonymous namespace
namespace {
static bool sFakeShouldUseAngle = false;
static bool sFakeShouldUseSystemAngle = false;
static bool sFakeShouldUseNativeDriver = false;
static android_namespace_t* sFakeAngleNamespace = nullptr;
static android_namespace_t* sFakeDriverNamespace = nullptr;

void setFakeShouldUseAngle(bool val) {
    sFakeShouldUseAngle = val;
}
void setFakeShouldUseSystemAngle(bool val) {
    sFakeShouldUseSystemAngle = val;
}
void setFakeShouldUseNativeDriver(bool val) {
    sFakeShouldUseNativeDriver = val;
}
void setFakeAngleNamespace(android_namespace_t* ns) {
    sFakeAngleNamespace = ns;
}
void setFakeDriverNamespace(android_namespace_t* ns) {
    sFakeDriverNamespace = ns;
}

void resetFakeGraphicsEnv() {
    sFakeShouldUseAngle = false;
    sFakeShouldUseSystemAngle = false;
    sFakeShouldUseNativeDriver = false;
    sFakeAngleNamespace = nullptr;
    sFakeDriverNamespace = nullptr;
}
} // anonymous namespace

// stubbed GraphicsEnv functions used by Loader.cpp to satisfy linker.
bool GraphicsEnv::shouldUseAngle() {
    return sFakeShouldUseAngle;
}
bool GraphicsEnv::shouldUseSystemAngle() {
    return sFakeShouldUseSystemAngle;
}
bool GraphicsEnv::shouldUseNativeDriver() {
    return sFakeShouldUseNativeDriver;
}
android_namespace_t* GraphicsEnv::getAngleNamespace() {
    return sFakeAngleNamespace;
}
android_namespace_t* GraphicsEnv::getDriverNamespace() {
    return sFakeDriverNamespace;
}

GraphicsEnv& GraphicsEnv::getInstance() {
    static GraphicsEnv env;
    return env;
}

std::string GraphicsEnv::getDriverPath() const {
    return "";
}

void GraphicsEnv::setDriverToLoad(GpuStatsInfo::Driver /*driver*/) {}

void GraphicsEnv::setDriverLoaded(GpuStatsInfo::Api /*api*/, bool /*isDriverLoaded*/,
                                  int64_t /*driverLoadingTime*/) {}

void GraphicsEnv::updateAngleFeatureOverrides() {}

bool GraphicsEnv::isZygoteDisableGlPreload() {
    return false;
}

bool GraphicsEnv::linkDriverNamespaceLocked(android_namespace_t* /*destNamespace*/,
                                            android_namespace_t* /*vndkNamespace*/,
                                            const std::string& /*sharedSphalLibraries*/) {
    return false;
}
bool GraphicsEnv::readyToSendGpuStatsLocked() {
    return false;
}
void GraphicsEnv::sendGpuStatsLocked(GpuStatsInfo::Api /*api*/, bool /*isDriverLoaded*/,
                                     int64_t /*driverLoadingTime*/) {}
GraphicsEnv::GraphicsEnv() {}

class EGLLoaderDriverUnloadLogicTest : public ::testing::Test {
protected:
    void resetCnx() { mCnx = {}; }

    enum class QueryAngleChoice {
        DEFAULT,
        NATIVE,
        ANGLE,
    };

    struct GraphicsEnvMock {
        bool shouldUseAngle;
        bool shouldUseSystemAngle;
        bool shouldUseNativeDriver;
        android_namespace_t* angleNamespace;
        android_namespace_t* updatedDriverNamespace;
    };
    void mockZygotePreload(const char* roHardwareEGL, const char* persistGraphicsEGL) {
        if (strcmp(persistGraphicsEGL, "") != 0) {
            if (strcmp(persistGraphicsEGL, "angle") == 0) {
                mCnx.angleLoaded = true;
            } else if (strcmp(persistGraphicsEGL, "vendorangle") == 0) {
                mCnx.angleLoaded = true;
            } else {
                mCnx.angleLoaded = false;
            }
            mCnx.driverLoadedSuffix = persistGraphicsEGL;
        } else if (strcmp(roHardwareEGL, "") != 0) {
            if (strcmp(roHardwareEGL, "angle") == 0) {
                mCnx.angleLoaded = true;
            } else if (strcmp(roHardwareEGL, "vendorangle") == 0) {
                mCnx.angleLoaded = true;
            } else {
                mCnx.angleLoaded = false;
            }
            mCnx.driverLoadedSuffix = roHardwareEGL;
        } else {
            FAIL() << "ro.hardware.egl cannot be empty string";
        }
    }

    // Simulate GraphicsEnvironment::setup(Context context, Bundle coreSettings)
    GraphicsEnvMock mockAppRequest(QueryAngleChoice queryAngleChoice, const char* roHardwareEGL,
                                   const char* persistGraphicsEGL, bool isAngleApkAvailable,
                                   bool isUpdatableDriverRequested) {
        GraphicsEnvMock graphicsEnvMock = {};
        switch (queryAngleChoice) {
            case QueryAngleChoice::DEFAULT:
                if (strcmp(persistGraphicsEGL, "") != 0) {
                    if (strcmp(persistGraphicsEGL, "angle") == 0) {
                        graphicsEnvMock.shouldUseAngle = true;
                        if (isAngleApkAvailable) {
                            graphicsEnvMock.angleNamespace =
                                    android_create_namespace("ANGLE", "test_apk_angle",
                                                             "test_apk_angle",
                                                             ANDROID_NAMESPACE_TYPE_SHARED_ISOLATED,
                                                             nullptr, nullptr);
                        } else {
                            graphicsEnvMock.shouldUseSystemAngle = true;
                        }
                    }
                } else {
                    if (strcmp(roHardwareEGL, "angle") == 0) {
                        graphicsEnvMock.shouldUseAngle = true;
                        if (isAngleApkAvailable) {
                            graphicsEnvMock.angleNamespace =
                                    android_create_namespace("ANGLE", "test_apk_angle",
                                                             "test_apk_angle",
                                                             ANDROID_NAMESPACE_TYPE_SHARED_ISOLATED,
                                                             nullptr, nullptr);
                        } else {
                            graphicsEnvMock.shouldUseSystemAngle = true;
                        }
                    }
                }
                break;
            case QueryAngleChoice::NATIVE:
                graphicsEnvMock.shouldUseNativeDriver = true;
                if (strcmp(roHardwareEGL, "angle") == 0) {
                    graphicsEnvMock.shouldUseAngle = true;
                    if (isAngleApkAvailable) {
                        graphicsEnvMock.angleNamespace =
                                android_create_namespace("ANGLE", "test_apk_angle",
                                                         "test_apk_angle",
                                                         ANDROID_NAMESPACE_TYPE_SHARED_ISOLATED,
                                                         nullptr, nullptr);
                    } else {
                        graphicsEnvMock.shouldUseSystemAngle = true;
                    }
                }
                break;
            case QueryAngleChoice::ANGLE:
                graphicsEnvMock.shouldUseAngle = true;
                if (isAngleApkAvailable) {
                    graphicsEnvMock.angleNamespace =
                            android_create_namespace("ANGLE", "test_apk_angle", "test_apk_angle",
                                                     ANDROID_NAMESPACE_TYPE_SHARED_ISOLATED,
                                                     nullptr, nullptr);
                } else {
                    graphicsEnvMock.shouldUseSystemAngle = true;
                }
                break;
            default:
                ADD_FAILURE() << "Invalid driver choice";
                break;
        }

        if (isUpdatableDriverRequested) {
            graphicsEnvMock.updatedDriverNamespace =
                    android_create_namespace("updatable gfx driver",
                                             "test_apk_updatable", // ld_library_path
                                             "test_apk_updatable", // default_library_path
                                             ANDROID_NAMESPACE_TYPE_ISOLATED,
                                             nullptr, // permitted_when_isolated_path
                                             nullptr);
        }

        return graphicsEnvMock;
    }

    // Simulate void* Loader::open(egl_connection_t* cnx)
    void mockAppFirstLoad(const GraphicsEnvMock graphicsEnvMock, const char* roHardwareEGL,
                          const char* persistGraphicsEGL, const bool isAngleApkAvailable) {
        if (graphicsEnvMock.shouldUseAngle) {
            mCnx.angleLoaded = true;
            if (isAngleApkAvailable) {
                mCnx.driverInUpdatableApkLoaded = true;
            } else {
                mCnx.driverLoadedSuffix = "angle";
            }
        } else if (graphicsEnvMock.updatedDriverNamespace != nullptr) {
            mCnx.driverInUpdatableApkLoaded = true;
        } else if (graphicsEnvMock.shouldUseNativeDriver) {
            mCnx.driverLoadedSuffix = roHardwareEGL;
        } else if (strcmp(persistGraphicsEGL, "") != 0) {
            mCnx.driverLoadedSuffix = persistGraphicsEGL;
        } else {
            mCnx.driverLoadedSuffix = roHardwareEGL;
        }
    }

protected:
    void SetUp() override {
        resetCnx();
        resetFakeGraphicsEnv();
    }
    void TearDown() override {
        resetCnx();
        resetFakeGraphicsEnv();
    }
    egl_connection_t mCnx;
};

// Test on device with zygote preload enabled:
// ro.hardware.egl = "notangle"
// persist.graphics.egl = ""
// app requests default driver
// On a device with zygote preload enabled, app should not unload the driver zygote preloaded
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_NotANGLE_NativeDriver_NotAngle_App_Requests_Default_ZygotePreload) {
    const char* roHardwareEgl = "notangle";
    const char* persistGraphicsEgl = "";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = false;
    mockZygotePreload(roHardwareEgl, persistGraphicsEgl);
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::DEFAULT, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);
    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);

    EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload disabled:
// ro.hardware.egl = "notangle"
// persist.graphics.egl = ""
// app requests default driver
// should_unload_system_driver() should return false.
// On a device with zygote preload disabled, after app loads the driver once, it should not
// trigger unload afterwards.
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_NotANGLE_NativeDriver_NotAngle_App_Requests_Default_NoZygotePreload) {
    const char* roHardwareEgl = "notangle";
    const char* persistGraphicsEgl = "";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = false;
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::DEFAULT, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);
    mockAppFirstLoad(graphicsEnvMock, roHardwareEgl, persistGraphicsEgl, isAngleApkAvailable);
    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload enabled:
// ro.hardware.egl = "notangle"
// persist.graphics.egl = ""
// app requests angle driver in apk
// On a device with zygote preload enabled, app should unload the driver zygote preloaded
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_NotANGLE_NativeDriver_NotAngle_App_Requests_ANGLE_apk_ZygotePreload) {
    const char* roHardwareEgl = "notangle";
    const char* persistGraphicsEgl = "";
    const bool isAngleApkAvailable = true;
    const bool isUpdatableDriverRequested = false;
    mockZygotePreload(roHardwareEgl, persistGraphicsEgl);
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::ANGLE, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);

    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_TRUE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload disabled:
// ro.hardware.egl = "notangle"
// persist.graphics.egl = ""
// app requests angle driver in apk
// should_unload_system_driver() should return false.
// On a device with zygote preload disabled, after app loads the driver once, it should not
// trigger unload afterwards.
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_NotANGLE_NativeDriver_NotAngle_App_Requests_ANGLE_apk_NoZygotePreload) {
    const char* roHardwareEgl = "notangle";
    const char* persistGraphicsEgl = "";
    const bool isAngleApkAvailable = true;
    const bool isUpdatableDriverRequested = false;
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::ANGLE, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);
    mockAppFirstLoad(graphicsEnvMock, roHardwareEgl, persistGraphicsEgl, isAngleApkAvailable);
    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload enabled:
// ro.hardware.egl = "notangle"
// persist.graphics.egl = ""
// app requests updated driver
// On a device with zygote preload enabled, app should unload the driver zygote preloaded
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_NotANGLE_NativeDriver_NotAngle_App_Requests_Updated_Driver_ZygotePreload) {
    const char* roHardwareEgl = "notangle";
    const char* persistGraphicsEgl = "";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = true;
    mockZygotePreload(roHardwareEgl, persistGraphicsEgl);
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::DEFAULT, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);

    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_TRUE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload disabled:
// ro.hardware.egl = "notangle"
// persist.graphics.egl = ""
// app requests updated driver
// should_unload_system_driver() should return false.
// On a device with zygote preload disabled, after app loads the driver once, it should not
// trigger unload afterwards.
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_NotANGLE_NativeDriver_NotAngle_App_Requests_Updated_Driver_NoZygotePreload) {
    const char* roHardwareEgl = "notangle";
    const char* persistGraphicsEgl = "";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = true;
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::DEFAULT, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);
    mockAppFirstLoad(graphicsEnvMock, roHardwareEgl, persistGraphicsEgl, isAngleApkAvailable);
    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload enabled:
// ro.hardware.egl = "notangle"
// persist.graphics.egl = ""
// app requests ANGLE in system partition
// On a device with zygote preload enabled, app should unload the driver zygote preloaded
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_NotANGLE_NativeDriver_NotAngle_App_Requests_ANGLE_In_System_ZygotePreload) {
    const char* roHardwareEgl = "notangle";
    const char* persistGraphicsEgl = "";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = false;
    mockZygotePreload(roHardwareEgl, persistGraphicsEgl);
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::ANGLE, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);

    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_TRUE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload disabled:
// ro.hardware.egl = "notangle"
// persist.graphics.egl = ""
// app requests ANGLE in system partition
// should_unload_system_driver() should return false.
// On a device with zygote preload disabled, after app loads the driver once, it should not
// trigger unload afterwards.
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_NotANGLE_NativeDriver_NotAngle_App_Requests_ANGLE_In_System_NoZygotePreload) {
    const char* roHardwareEgl = "notangle";
    const char* persistGraphicsEgl = "";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = false;
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::ANGLE, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);
    mockAppFirstLoad(graphicsEnvMock, roHardwareEgl, persistGraphicsEgl, isAngleApkAvailable);
    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload enabled:
// ro.hardware.egl = "notangle"
// persist.graphics.egl = ""
// app requests native
// On a device with zygote preload enabled, app should not unload the driver zygote preloaded
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_NotANGLE_NativeDriver_NotAngle_App_Requests_Native_ZygotePreload) {
    const char* roHardwareEgl = "notangle";
    const char* persistGraphicsEgl = "";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = false;
    mockZygotePreload(roHardwareEgl, persistGraphicsEgl);
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::NATIVE, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);

    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload disabled:
// ro.hardware.egl = "notangle"
// persist.graphics.egl = ""
// app requests native
// should_unload_system_driver() should return false.
// On a device with zygote preload disabled, after app loads the driver once, it should not
// trigger unload afterwards.
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_NotANGLE_NativeDriver_NotAngle_App_Requests_Native_NoZygotePreload) {
    const char* roHardwareEgl = "notangle";
    const char* persistGraphicsEgl = "";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = false;
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::NATIVE, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);
    mockAppFirstLoad(graphicsEnvMock, roHardwareEgl, persistGraphicsEgl, isAngleApkAvailable);
    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload enabled:
// ro.hardware.egl = "notangle"
// persist.graphics.egl = "angle"
// app requests default
// On a device with zygote preload enabled, app should not unload the driver zygote preloaded
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_ANGLE_NativeDriver_NotANGLE_App_Requests_Default_ZygotePreload) {
    const char* roHardwareEgl = "notangle";
    const char* persistGraphicsEgl = "angle";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = false;
    mockZygotePreload(roHardwareEgl, persistGraphicsEgl);
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::DEFAULT, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);

    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload disabled:
// ro.hardware.egl = "notangle"
// persist.graphics.egl = "angle"
// app requests default
// should_unload_system_driver() should return false.
// On a device with zygote preload disabled, after app loads the driver once, it should not
// trigger unload afterwards.
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_ANGLE_NativeDriver_NotANGLE_App_Requests_Default_NoZygotePreload) {
    const char* roHardwareEgl = "notangle";
    const char* persistGraphicsEgl = "angle";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = false;
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::DEFAULT, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);
    mockAppFirstLoad(graphicsEnvMock, roHardwareEgl, persistGraphicsEgl, isAngleApkAvailable);
    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload enabled:
// ro.hardware.egl = "notangle"
// persist.graphics.egl = "angle"
// app requests angle driver in apk
// On a device with zygote preload enabled, app should unload the driver zygote preloaded
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_ANGLE_NativeDriver_NotANGLE_App_Requests_ANGLE_apk_ZygotePreload) {
    const char* roHardwareEgl = "notangle";
    const char* persistGraphicsEgl = "angle";
    const bool isAngleApkAvailable = true;
    const bool isUpdatableDriverRequested = false;
    mockZygotePreload(roHardwareEgl, persistGraphicsEgl);
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::ANGLE, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);

    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_TRUE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload disabled:
// ro.hardware.egl = "notangle"
// persist.graphics.egl = "angle"
// app requests angle driver in apk
// should_unload_system_driver() should return false.
// On a device with zygote preload disabled, after app loads the driver once, it should not
// trigger unload afterwards.
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_ANGLE_NativeDriver_NotANGLE_App_Requests_ANGLE_apk_NoZygotePreload) {
    const char* roHardwareEgl = "notangle";
    const char* persistGraphicsEgl = "angle";
    const bool isAngleApkAvailable = true;
    const bool isUpdatableDriverRequested = false;
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::ANGLE, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);
    mockAppFirstLoad(graphicsEnvMock, roHardwareEgl, persistGraphicsEgl, isAngleApkAvailable);
    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload enabled:
// ro.hardware.egl = "notangle"
// persist.graphics.egl = "angle"
// app requests updated driver in apk
// On a device with zygote preload enabled, app should unload the driver zygote preloaded
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_ANGLE_NativeDriver_NotANGLE_App_Requests_Updated_apk_ZygotePreload) {
    const char* roHardwareEgl = "notangle";
    const char* persistGraphicsEgl = "angle";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = true;
    mockZygotePreload(roHardwareEgl, persistGraphicsEgl);
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::DEFAULT, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);

    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_TRUE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// TODO: Following case is not supported now. We need to figure out what to do if an app requests
// updated driver on a device where ANGLE is default driver. Right now updated driver on these
// devices will not work because we prioritize ANGLE over updated driver. Test on device with:
// ro.hardware.egl = "notangle"
// persist.graphics.egl = "angle"
// app requests updated driver in apk
// should_unload_system_driver() should return false
// we only allow a process to load driver once
// // without zygote preload
// TEST_F(EGLLoaderDriverUnloadLogicTest,
//        SystemDriver_ANGLE_NativeDriver_NotANGLE_App_Requests_Updated_apk_NoZygotePreload) {
//     const char* roHardwareEgl = "notangle";
//     const char* persistGraphicsEgl = "angle";
//     const bool isAngleApkAvailable = false;
//     const bool isUpdatableDriverRequested = true;
//     GraphicsEnvMock graphicsEnvMock =
//             mockAppRequest(QueryAngleChoice::DEFAULT, roHardwareEgl, persistGraphicsEgl,
//                            isAngleApkAvailable, isUpdatableDriverRequested);
//     mockAppFirstLoad(graphicsEnvMock, roHardwareEgl, persistGraphicsEgl, isAngleApkAvailable);
//     setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
//     setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
//     setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
//     setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
//     setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
//     EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
// }

// Test on device with zygote preload enabled:
// ro.hardware.egl = "notangle"
// persist.graphics.egl = "angle"
// app requests ANGLE in system partition
// On a device with zygote preload enabled, app should not unload the driver zygote preloaded
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_ANGLE_NativeDriver_NotANGLE_App_Requests_ANGLE_In_System_ZygotePreload) {
    const char* roHardwareEgl = "notangle";
    const char* persistGraphicsEgl = "angle";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = false;
    mockZygotePreload(roHardwareEgl, persistGraphicsEgl);
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::ANGLE, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);

    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload disabled:
// ro.hardware.egl = "notangle"
// persist.graphics.egl = "angle"
// app requests ANGLE in system partition
// should_unload_system_driver() should return false.
// On a device with zygote preload disabled, after app loads the driver once, it should not
// trigger unload afterwards.
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_ANGLE_NativeDriver_NotANGLE_App_Requests_ANGLE_In_System_NoZygotePreload) {
    const char* roHardwareEgl = "notangle";
    const char* persistGraphicsEgl = "angle";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = false;
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::ANGLE, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);
    mockAppFirstLoad(graphicsEnvMock, roHardwareEgl, persistGraphicsEgl, isAngleApkAvailable);
    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload enabled:
// ro.hardware.egl = "notangle"
// persist.graphics.egl = "angle"
// app requests native
// On a device with zygote preload enabled, app should unload the driver zygote preloaded
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_ANGLE_NativeDriver_NotANGLE_App_Requests_Native_ZygotePreload) {
    const char* roHardwareEgl = "notangle";
    const char* persistGraphicsEgl = "angle";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = false;
    mockZygotePreload(roHardwareEgl, persistGraphicsEgl);
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::NATIVE, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);

    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_TRUE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload disabled:
// ro.hardware.egl = "notangle"
// persist.graphics.egl = "angle"
// app requests native
// should_unload_system_driver() should return false.
// On a device with zygote preload disabled, after app loads the driver once, it should not
// trigger unload afterwards.
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_ANGLE_NativeDriver_NotANGLE_App_Requests_Native_NoZygotePreload) {
    const char* roHardwareEgl = "notangle";
    const char* persistGraphicsEgl = "angle";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = false;
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::NATIVE, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);
    mockAppFirstLoad(graphicsEnvMock, roHardwareEgl, persistGraphicsEgl, isAngleApkAvailable);
    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload enabled:
// ro.hardware.egl = "angle"
// persist.graphics.egl = ""
// app requests default
// On a device with zygote preload enabled, app should not unload the driver zygote preloaded
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_ANGLE_NativeDriver_ANGLE_App_Requests_Default_ZygotePreload) {
    const char* roHardwareEgl = "angle";
    const char* persistGraphicsEgl = "";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = false;
    mockZygotePreload(roHardwareEgl, persistGraphicsEgl);
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::DEFAULT, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);

    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload disabled:
// ro.hardware.egl = "angle"
// persist.graphics.egl = ""
// app requests default
// should_unload_system_driver() should return false.
// On a device with zygote preload disabled, after app loads the driver once, it should not
// trigger unload afterwards.
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_ANGLE_NativeDriver_ANGLE_App_Requests_Default_NoZygotePreload) {
    const char* roHardwareEgl = "angle";
    const char* persistGraphicsEgl = "";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = false;
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::DEFAULT, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);
    mockAppFirstLoad(graphicsEnvMock, roHardwareEgl, persistGraphicsEgl, isAngleApkAvailable);
    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload enabled:
// ro.hardware.egl = "angle"
// persist.graphics.egl = ""
// app requests angle driver in apk
// On a device with zygote preload enabled, app should unload the driver zygote preloaded
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_ANGLE_NativeDriver_ANGLE_App_Requests_ANGLE_Apk_ZygotePreload) {
    const char* roHardwareEgl = "angle";
    const char* persistGraphicsEgl = "";
    const bool isAngleApkAvailable = true;
    const bool isUpdatableDriverRequested = false;
    mockZygotePreload(roHardwareEgl, persistGraphicsEgl);
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::ANGLE, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);

    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_TRUE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload disabled:
// ro.hardware.egl = "angle"
// persist.graphics.egl = ""
// app requests angle driver in apk
// should_unload_system_driver() should return false.
// On a device with zygote preload disabled, after app loads the driver once, it should not
// trigger unload afterwards.
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_ANGLE_NativeDriver_ANGLE_App_Requests_ANGLE_Apk_NoZygotePreload) {
    const char* roHardwareEgl = "angle";
    const char* persistGraphicsEgl = "";
    const bool isAngleApkAvailable = true;
    const bool isUpdatableDriverRequested = false;
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::ANGLE, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);
    mockAppFirstLoad(graphicsEnvMock, roHardwareEgl, persistGraphicsEgl, isAngleApkAvailable);
    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload enabled:
// ro.hardware.egl = "angle"
// persist.graphics.egl = ""
// app requests updated driver in apk
// On a device with zygote preload enabled, app should unload the driver zygote preloaded
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_ANGLE_NativeDriver_ANGLE_App_Requests_Updated_Apk_ZygotePreload) {
    const char* roHardwareEgl = "angle";
    const char* persistGraphicsEgl = "";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = true;
    mockZygotePreload(roHardwareEgl, persistGraphicsEgl);
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::DEFAULT, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);

    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_TRUE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// TODO: Following case is not supported now. We need to figure out what to do if an app requests
// updated driver on a device where ANGLE is native driver. Right now updated driver on these
// devices will not work because we prioritize ANGLE over updated driver. Test on device with:
// ro.hardware.egl = "angle"
// persist.graphics.egl = ""
// app requests updated driver in apk
// should_unload_system_driver() should return false
// we only allow a process to load driver once
// // without zygote preload
// TEST_F(EGLLoaderDriverUnloadLogicTest,
//        SystemDriver_ANGLE_NativeDriver_ANGLE_App_Requests_Updated_Apk_NoZygotePreload) {
//     const char* roHardwareEgl = "angle";
//     const char* persistGraphicsEgl = "";
//     const bool isAngleApkAvailable = false;
//     const bool isUpdatableDriverRequested = true;
//     GraphicsEnvMock graphicsEnvMock =
//             mockAppRequest(QueryAngleChoice::DEFAULT, roHardwareEgl, persistGraphicsEgl,
//                            isAngleApkAvailable, isUpdatableDriverRequested);
//     mockAppFirstLoad(graphicsEnvMock, roHardwareEgl, persistGraphicsEgl, isAngleApkAvailable);
//     setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
//     setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
//     setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
//     setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
//     setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
//     EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
// }

// Test on device with zygote preload enabled:
// ro.hardware.egl = "angle"
// persist.graphics.egl = ""
// app requests ANGLE in system partition
// On a device with zygote preload enabled, app should not unload the driver zygote preloaded
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_ANGLE_NativeDriver_ANGLE_App_Requests_ANGLE_In_System_ZygotePreload) {
    const char* roHardwareEgl = "angle";
    const char* persistGraphicsEgl = "";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = false;
    mockZygotePreload(roHardwareEgl, persistGraphicsEgl);
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::ANGLE, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);

    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload disabled:
// ro.hardware.egl = "angle"
// persist.graphics.egl = ""
// app requests ANGLE in system partition
// should_unload_system_driver() should return false.
// On a device with zygote preload disabled, after app loads the driver once, it should not
// trigger unload afterwards.
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_ANGLE_NativeDriver_ANGLE_App_Requests_ANGLE_In_System_NoZygotePreload) {
    const char* roHardwareEgl = "angle";
    const char* persistGraphicsEgl = "";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = false;
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::ANGLE, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);
    mockAppFirstLoad(graphicsEnvMock, roHardwareEgl, persistGraphicsEgl, isAngleApkAvailable);
    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload enabled:
// ro.hardware.egl = "angle"
// persist.graphics.egl = ""
// app requests native
// On a device with zygote preload enabled, app should not unload the driver zygote preloaded
TEST_F_WITH_FLAGS(EGLLoaderDriverUnloadLogicTest,
                  SystemDriver_ANGLE_NativeDriver_ANGLE_App_Requests_Native_ZygotePreload,
                  REQUIRES_FLAGS_ENABLED(ACONFIG_FLAG(EGL_ACONFIG_FLAGS,
                                                      egl_loader_cache_loaded_driver_suffix))) {
    const char* roHardwareEgl = "angle";
    const char* persistGraphicsEgl = "";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = false;
    mockZygotePreload(roHardwareEgl, persistGraphicsEgl);
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::NATIVE, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);

    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload disabled:
// ro.hardware.egl = "angle"
// persist.graphics.egl = ""
// app requests native
// should_unload_system_driver() should return false.
// On a device with zygote preload disabled, after app loads the driver once, it should not
// trigger unload afterwards.
TEST_F_WITH_FLAGS(EGLLoaderDriverUnloadLogicTest,
                  SystemDriver_ANGLE_NativeDriver_ANGLE_App_Requests_Native_NoZygotePreload,
                  REQUIRES_FLAGS_ENABLED(ACONFIG_FLAG(EGL_ACONFIG_FLAGS,
                                                      egl_loader_cache_loaded_driver_suffix))) {
    const char* roHardwareEgl = "angle";
    const char* persistGraphicsEgl = "";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = false;
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::NATIVE, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);
    mockAppFirstLoad(graphicsEnvMock, roHardwareEgl, persistGraphicsEgl, isAngleApkAvailable);
    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload enabled:
// ro.hardware.egl = "vendorangle"
// persist.graphics.egl = ""
// app requests default
// On a device with zygote preload enabled, app should not unload the driver zygote preloaded
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_ANGLEVendor_NativeDriver_ANGLEVendor_App_Requests_Default_ZygotePreload) {
    const char* roHardwareEgl = "vendorangle";
    const char* persistGraphicsEgl = "";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = false;
    mockZygotePreload(roHardwareEgl, persistGraphicsEgl);
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::DEFAULT, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);

    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload disabled:
// ro.hardware.egl = "vendorangle"
// persist.graphics.egl = ""
// app requests default
// should_unload_system_driver() should return false.
// On a device with zygote preload disabled, after app loads the driver once, it should not
// trigger unload afterwards.
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_ANGLEVendor_NativeDriver_ANGLEVendor_App_Requests_Default_NoZygotePreload) {
    const char* roHardwareEgl = "vendorangle";
    const char* persistGraphicsEgl = "";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = false;
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::DEFAULT, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);
    mockAppFirstLoad(graphicsEnvMock, roHardwareEgl, persistGraphicsEgl, isAngleApkAvailable);
    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload enabled:
// ro.hardware.egl = "vendorangle"
// persist.graphics.egl = ""
// app requests angle driver in apk
// On a device with zygote preload enabled, app should unload the driver zygote preloaded
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_ANGLEVendor_NativeDriver_ANGLEVendor_App_Requests_ANGLE_apk_ZygotePreload) {
    const char* roHardwareEgl = "vendorangle";
    const char* persistGraphicsEgl = "";
    const bool isAngleApkAvailable = true;
    const bool isUpdatableDriverRequested = false;
    mockZygotePreload(roHardwareEgl, persistGraphicsEgl);
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::ANGLE, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);

    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_TRUE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload disabled:
// ro.hardware.egl = "vendorangle"
// persist.graphics.egl = ""
// app requests angle driver in apk
// should_unload_system_driver() should return false.
// On a device with zygote preload disabled, after app loads the driver once, it should not
// trigger unload afterwards.
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_ANGLEVendor_NativeDriver_ANGLEVendor_App_Requests_ANGLE_apk_NoZygotePreload) {
    const char* roHardwareEgl = "vendorangle";
    const char* persistGraphicsEgl = "";
    const bool isAngleApkAvailable = true;
    const bool isUpdatableDriverRequested = false;
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::ANGLE, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);
    mockAppFirstLoad(graphicsEnvMock, roHardwareEgl, persistGraphicsEgl, isAngleApkAvailable);
    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload enabled:
// ro.hardware.egl = "vendorangle"
// persist.graphics.egl = ""
// app requests updated driver in apk
// On a device with zygote preload enabled, app should unload the driver zygote preloaded
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_ANGLEVendor_NativeDriver_ANGLEVendor_App_Requests_Updated_apk_ZygotePreload) {
    const char* roHardwareEgl = "vendorangle";
    const char* persistGraphicsEgl = "";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = true;
    mockZygotePreload(roHardwareEgl, persistGraphicsEgl);
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::DEFAULT, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);

    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_TRUE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload disabled:
// ro.hardware.egl = "vendorangle"
// persist.graphics.egl = ""
// app requests updated driver in apk
// should_unload_system_driver() should return false.
// On a device with zygote preload disabled, after app loads the driver once, it should not
// trigger unload afterwards.
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_ANGLEVendor_NativeDriver_ANGLEVendor_App_Requests_Updated_apk_NoZygotePreload) {
    const char* roHardwareEgl = "vendorangle";
    const char* persistGraphicsEgl = "";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = true;
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::DEFAULT, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);
    mockAppFirstLoad(graphicsEnvMock, roHardwareEgl, persistGraphicsEgl, isAngleApkAvailable);
    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload enabled:
// ro.hardware.egl = "vendorangle"
// persist.graphics.egl = ""
// app requests ANGLE in system partition
// On a device with zygote preload enabled, app should unload the driver zygote preloaded
TEST_F_WITH_FLAGS(
        EGLLoaderDriverUnloadLogicTest,
        SystemDriver_ANGLEVendor_NativeDriver_ANGLEVendor_App_Requests_ANGLE_In_System_ZygotePreload,
        REQUIRES_FLAGS_ENABLED(ACONFIG_FLAG(EGL_ACONFIG_FLAGS,
                                            egl_loader_cache_loaded_driver_suffix))) {
    const char* roHardwareEgl = "vendorangle";
    const char* persistGraphicsEgl = "";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = false;
    mockZygotePreload(roHardwareEgl, persistGraphicsEgl);
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::ANGLE, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);

    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_TRUE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload disabled:
// ro.hardware.egl = "vendorangle"
// persist.graphics.egl = ""
// app requests ANGLE in system partition
// should_unload_system_driver() should return false.
// On a device with zygote preload disabled, after app loads the driver once, it should not
// trigger unload afterwards.
TEST_F_WITH_FLAGS(
        EGLLoaderDriverUnloadLogicTest,
        SystemDriver_ANGLEVendor_NativeDriver_ANGLEVendor_App_Requests_ANGLE_In_System_NoZygotePreload,
        REQUIRES_FLAGS_ENABLED(ACONFIG_FLAG(EGL_ACONFIG_FLAGS,
                                            egl_loader_cache_loaded_driver_suffix))) {
    const char* roHardwareEgl = "vendorangle";
    const char* persistGraphicsEgl = "";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = false;
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::ANGLE, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);
    mockAppFirstLoad(graphicsEnvMock, roHardwareEgl, persistGraphicsEgl, isAngleApkAvailable);
    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload enabled:
// ro.hardware.egl = "vendorangle"
// persist.graphics.egl = ""
// app requests native
// On a device with zygote preload enabled, app should not unload the driver zygote preloaded
TEST_F_WITH_FLAGS(
        EGLLoaderDriverUnloadLogicTest,
        SystemDriver_ANGLEVendor_NativeDriver_ANGLEVendor_App_Requests_Native_ZygotePreload,
        REQUIRES_FLAGS_ENABLED(ACONFIG_FLAG(EGL_ACONFIG_FLAGS,
                                            egl_loader_cache_loaded_driver_suffix))) {
    const char* roHardwareEgl = "vendorangle";
    const char* persistGraphicsEgl = "";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = false;
    mockZygotePreload(roHardwareEgl, persistGraphicsEgl);
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::NATIVE, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);

    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload disabled:
// ro.hardware.egl = "vendorangle"
// persist.graphics.egl = ""
// app requests native
// should_unload_system_driver() should return false.
// On a device with zygote preload disabled, after app loads the driver once, it should not
// trigger unload afterwards.
TEST_F_WITH_FLAGS(
        EGLLoaderDriverUnloadLogicTest,
        SystemDriver_ANGLEVendor_NativeDriver_ANGLEVendor_App_Requests_Native_NoZygotePreload,
        REQUIRES_FLAGS_ENABLED(ACONFIG_FLAG(EGL_ACONFIG_FLAGS,
                                            egl_loader_cache_loaded_driver_suffix))) {
    const char* roHardwareEgl = "vendorangle";
    const char* persistGraphicsEgl = "";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = false;
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::NATIVE, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);
    mockAppFirstLoad(graphicsEnvMock, roHardwareEgl, persistGraphicsEgl, isAngleApkAvailable);
    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload enabled:
// ro.hardware.egl = "angle"
// persist.graphics.egl = "notangle"
// app requests default
// On a device with zygote preload enabled, app should not unload the driver zygote preloaded
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_NonANGLE_NativeDriver_ANGLE_App_Requests_Default_ZygotePreload) {
    const char* roHardwareEgl = "angle";
    const char* persistGraphicsEgl = "notangle";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = false;
    mockZygotePreload(roHardwareEgl, persistGraphicsEgl);
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::DEFAULT, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);

    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload disabled:
// ro.hardware.egl = "angle"
// persist.graphics.egl = "notangle"
// app requests default
// should_unload_system_driver() should return false.
// On a device with zygote preload disabled, after app loads the driver once, it should not
// trigger unload afterwards.
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_NonANGLE_NativeDriver_ANGLE_App_Requests_Default_NoZygotePreload) {
    const char* roHardwareEgl = "angle";
    const char* persistGraphicsEgl = "notangle";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = false;
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::DEFAULT, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);
    mockAppFirstLoad(graphicsEnvMock, roHardwareEgl, persistGraphicsEgl, isAngleApkAvailable);
    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload enabled:
// ro.hardware.egl = "angle"
// persist.graphics.egl = "notangle"
// app requests ANGLE apk
// On a device with zygote preload enabled, app should unload the driver zygote preloaded
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_NonANGLE_NativeDriver_ANGLE_App_Requests_ANGLE_apk_ZygotePreload) {
    const char* roHardwareEgl = "angle";
    const char* persistGraphicsEgl = "notangle";
    const bool isAngleApkAvailable = true;
    const bool isUpdatableDriverRequested = false;
    mockZygotePreload(roHardwareEgl, persistGraphicsEgl);
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::ANGLE, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);

    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_TRUE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload disabled:
// ro.hardware.egl = "angle"
// persist.graphics.egl = "notangle"
// app requests ANGLE apk
// should_unload_system_driver() should return false.
// On a device with zygote preload disabled, after app loads the driver once, it should not
// trigger unload afterwards.
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_NonANGLE_NativeDriver_ANGLE_App_Requests_ANGLE_apk_NoZygotePreload) {
    const char* roHardwareEgl = "angle";
    const char* persistGraphicsEgl = "notangle";
    const bool isAngleApkAvailable = true;
    const bool isUpdatableDriverRequested = false;
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::ANGLE, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);
    mockAppFirstLoad(graphicsEnvMock, roHardwareEgl, persistGraphicsEgl, isAngleApkAvailable);
    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload enabled:
// ro.hardware.egl = "angle"
// persist.graphics.egl = "notangle"
// app requests updated driver in apk
// On a device with zygote preload enabled, app should unload the driver zygote preloaded
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_NonANGLE_NativeDriver_ANGLE_App_Requests_Updated_apk_ZygotePreload) {
    const char* roHardwareEgl = "angle";
    const char* persistGraphicsEgl = "notangle";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = true;
    mockZygotePreload(roHardwareEgl, persistGraphicsEgl);
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::DEFAULT, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);

    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_TRUE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload disabled:
// ro.hardware.egl = "angle"
// persist.graphics.egl = "notangle"
// app requests updated driver in apk
// should_unload_system_driver() should return false.
// On a device with zygote preload disabled, after app loads the driver once, it should not
// trigger unload afterwards.
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_NonANGLE_NativeDriver_ANGLE_App_Requests_Updated_apk_NoZygotePreload) {
    const char* roHardwareEgl = "angle";
    const char* persistGraphicsEgl = "notangle";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = true;
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::DEFAULT, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);
    mockAppFirstLoad(graphicsEnvMock, roHardwareEgl, persistGraphicsEgl, isAngleApkAvailable);
    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload enabled:
// ro.hardware.egl = "angle"
// persist.graphics.egl = "notangle"
// app requests ANGLE in system partition
// On a device with zygote preload enabled, app should unload the driver zygote preloaded
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_NonANGLE_NativeDriver_ANGLE_App_Requests_ANGLE_In_System_ZygotePreload) {
    const char* roHardwareEgl = "angle";
    const char* persistGraphicsEgl = "notangle";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = false;
    mockZygotePreload(roHardwareEgl, persistGraphicsEgl);
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::ANGLE, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);

    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_TRUE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload disabled:
// ro.hardware.egl = "angle"
// persist.graphics.egl = "notangle"
// app requests ANGLE in system partition
// should_unload_system_driver() should return false.
// On a device with zygote preload disabled, after app loads the driver once, it should not
// trigger unload afterwards.
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_NonANGLE_NativeDriver_ANGLE_App_Requests_ANGLE_In_System_NoZygotePreload) {
    const char* roHardwareEgl = "angle";
    const char* persistGraphicsEgl = "notangle";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = false;
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::ANGLE, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);
    mockAppFirstLoad(graphicsEnvMock, roHardwareEgl, persistGraphicsEgl, isAngleApkAvailable);
    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload enabled:
// ro.hardware.egl = "angle"
// persist.graphics.egl = "notangle"
// app requests native
// On a device with zygote preload enabled, app should unload the driver zygote preloaded
TEST_F(EGLLoaderDriverUnloadLogicTest,
       SystemDriver_NonANGLE_NativeDriver_ANGLE_App_Requests_Native_ZygotePreload) {
    const char* roHardwareEgl = "angle";
    const char* persistGraphicsEgl = "notangle";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = false;
    mockZygotePreload(roHardwareEgl, persistGraphicsEgl);
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::NATIVE, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);

    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_TRUE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

// Test on device with zygote preload disabled:
// ro.hardware.egl = "angle"
// persist.graphics.egl = "notangle"
// app requests native
// should_unload_system_driver() should return false.
// On a device with zygote preload disabled, after app loads the driver once, it should not
// trigger unload afterwards.
TEST_F_WITH_FLAGS(EGLLoaderDriverUnloadLogicTest,
                  SystemDriver_NonANGLE_NativeDriver_ANGLE_App_Requests_Native_NoZygotePreload,
                  REQUIRES_FLAGS_ENABLED(ACONFIG_FLAG(EGL_ACONFIG_FLAGS,
                                                      egl_loader_cache_loaded_driver_suffix))) {
    const char* roHardwareEgl = "angle";
    const char* persistGraphicsEgl = "notangle";
    const bool isAngleApkAvailable = false;
    const bool isUpdatableDriverRequested = false;
    GraphicsEnvMock graphicsEnvMock =
            mockAppRequest(QueryAngleChoice::NATIVE, roHardwareEgl, persistGraphicsEgl,
                           isAngleApkAvailable, isUpdatableDriverRequested);
    mockAppFirstLoad(graphicsEnvMock, roHardwareEgl, persistGraphicsEgl, isAngleApkAvailable);
    setFakeAngleNamespace(graphicsEnvMock.angleNamespace);
    setFakeDriverNamespace(graphicsEnvMock.updatedDriverNamespace);
    setFakeShouldUseAngle(graphicsEnvMock.shouldUseAngle);
    setFakeShouldUseSystemAngle(graphicsEnvMock.shouldUseSystemAngle);
    setFakeShouldUseNativeDriver(graphicsEnvMock.shouldUseNativeDriver);
    EXPECT_FALSE(Loader::should_unload_system_driver(&mCnx, roHardwareEgl));
}

} // namespace android
