/*
 * Copyright (C) 2011 The Android Open Source Project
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

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/vfs.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <android-base/logging.h>
#include <android-base/scopeguard.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <private/android_filesystem_config.h>
#include <private/android_projectid_config.h>

#include "InstalldNativeService.h"
#include "MatchExtensionGen.h"
#include "globals.h"
#include "utils.h"

#undef LOG_TAG
#define LOG_TAG "utils_test"

#define TEST_DATA_DIR "/data/"
#define TEST_ROOT_DIR "/system/"
#define TEST_APP_DIR "/data/app/"
#define TEST_APP_PRIVATE_DIR "/data/app-private/"
#define TEST_APP_EPHEMERAL_DIR "/data/app-ephemeral/"
#define TEST_ASEC_DIR "/mnt/asec/"
#define TEST_EXPAND_DIR "/mnt/expand/00000000-0000-0000-0000-000000000000/"

#define TEST_SYSTEM_DIR1 "/system/app/"
#define TEST_SYSTEM_DIR2 "/vendor/app/"

#define TEST_PROFILE_DIR "/data/misc/profiles"

namespace android {
namespace installd {

using ::testing::UnorderedElementsAre;

class UtilsTest : public testing::Test {
protected:
    virtual void SetUp() {
        setenv("ANDROID_LOG_TAGS", "*:v", 1);
        android::base::InitLogging(nullptr);

        init_globals_from_data_and_root(TEST_DATA_DIR, TEST_ROOT_DIR);
    }

    virtual void TearDown() {
    }

    std::string create_too_long_path(const std::string& seed) {
        std::string result = seed;
        for (size_t i = seed.size(); i < PKG_PATH_MAX; i++) {
            result += "a";
        }
        return result;
    }
};

TEST_F(UtilsTest, IsPathNormalized) {
    EXPECT_TRUE(is_path_normalized("/data/user/0/com.foo/bar"));
    EXPECT_TRUE(is_path_normalized("/"));
    EXPECT_TRUE(is_path_normalized(""));
    EXPECT_TRUE(is_path_normalized("foo..test.txt"));
    EXPECT_TRUE(is_path_normalized(".foo"));
    EXPECT_TRUE(is_path_normalized("..foo"));
    EXPECT_TRUE(is_path_normalized("foo."));
    EXPECT_TRUE(is_path_normalized("foo.."));

    EXPECT_FALSE(is_path_normalized(".."));
    EXPECT_FALSE(is_path_normalized("../foo"));
    EXPECT_FALSE(is_path_normalized("/data/../foo"));
    EXPECT_FALSE(is_path_normalized("/data/foo/.."));
    EXPECT_FALSE(is_path_normalized("/data/foo/../bar"));

    EXPECT_FALSE(is_path_normalized("."));
    EXPECT_FALSE(is_path_normalized("./foo"));
    EXPECT_FALSE(is_path_normalized("/data/./foo"));
    EXPECT_FALSE(is_path_normalized("/data/foo/."));
    EXPECT_FALSE(is_path_normalized("/data/foo/./bar"));

    EXPECT_FALSE(is_path_normalized("//"));
    EXPECT_FALSE(is_path_normalized("/data//foo"));
    EXPECT_FALSE(is_path_normalized("/data/foo//"));

    EXPECT_FALSE(is_path_normalized("/data/foo/"));
    EXPECT_FALSE(is_path_normalized("foo/"));
}

TEST_F(UtilsTest, IsValidApkPath_BadPrefix) {
    // Bad prefixes directories
    const char *badprefix1 = "/etc/passwd";
    EXPECT_EQ(-1, validate_apk_path(badprefix1))
            << badprefix1 << " should not be allowed as a valid path";

    const char *badprefix2 = "../.." TEST_APP_DIR "../../../blah";
    EXPECT_EQ(-1, validate_apk_path(badprefix2))
            << badprefix2 << " should not be allowed as a valid path";

    const char *badprefix3 = "init.rc";
    EXPECT_EQ(-1, validate_apk_path(badprefix3))
            << badprefix3 << " should not be allowed as a valid path";

    const char *badprefix4 = "/init.rc";
    EXPECT_EQ(-1, validate_apk_path(badprefix4))
            << badprefix4 << " should not be allowed as a valid path";
}

TEST_F(UtilsTest, IsValidApkPath_Internal) {
    // Internal directories
    const char *internal1 = TEST_APP_DIR "example.apk";
    EXPECT_EQ(0, validate_apk_path(internal1))
            << internal1 << " should be allowed as a valid path";

    // b/16888084
    const char *path2 = TEST_APP_DIR "example.com/example.apk";
    EXPECT_EQ(0, validate_apk_path(path2))
            << path2 << " should be allowed as a valid path";

    const char* path3 = TEST_APP_DIR "..example..com../example.apk";
    EXPECT_EQ(0, validate_apk_path(path3)) << path3 << " should be allowed as a valid path";

    const char *badint1 = TEST_APP_DIR "../example.apk";
    EXPECT_EQ(-1, validate_apk_path(badint1))
            << badint1 << " should be rejected as a invalid path";

    const char *badint2 = TEST_APP_DIR "/../example.apk";
    EXPECT_EQ(-1, validate_apk_path(badint2))
            << badint2 << " should be rejected as a invalid path";

    // Should not have more than two sub directories
    const char *bad_path3 = TEST_APP_DIR "random/example.com/subdir/pkg.apk";
    EXPECT_EQ(-1, validate_apk_path(bad_path3))
            << bad_path3 << " should be rejected as a invalid path";

    const char *bad_path4 = TEST_APP_DIR "random/example.com/subdir/pkg.apk";
    EXPECT_EQ(-1, validate_apk_path(bad_path4))
            << bad_path4 << " should be rejected as a invalid path";

    const char *bad_path5 = TEST_APP_DIR "example.com1/../example.com2/pkg.apk";
    EXPECT_EQ(-1, validate_apk_path(bad_path5))
            << bad_path5 << " should be rejected as a invalid path";
}

TEST_F(UtilsTest, IsValidApkPath_TopDir) {
    EXPECT_EQ(0, validate_apk_path(TEST_DATA_DIR "app/com.example"));
    EXPECT_EQ(0, validate_apk_path(TEST_DATA_DIR "app/random/com.example"));
    EXPECT_EQ(0, validate_apk_path(TEST_EXPAND_DIR "app/com.example"));
    EXPECT_EQ(-1, validate_apk_path(TEST_DATA_DIR "data/com.example"));
    EXPECT_EQ(-1, validate_apk_path(TEST_EXPAND_DIR "data/com.example"));
}

TEST_F(UtilsTest, IsValidApkPath_TopFile) {
    EXPECT_EQ(0, validate_apk_path(TEST_DATA_DIR "app/com.example/base.apk"));
    EXPECT_EQ(0, validate_apk_path(TEST_DATA_DIR "app/random/com.example/base.apk"));
    EXPECT_EQ(0, validate_apk_path(TEST_EXPAND_DIR "app/com.example/base.apk"));
    EXPECT_EQ(-1, validate_apk_path(TEST_DATA_DIR "data/com.example/base.apk"));
    EXPECT_EQ(-1, validate_apk_path(TEST_EXPAND_DIR "data/com.example/base.apk"));
}

TEST_F(UtilsTest, IsValidApkPath_OatDir) {
    EXPECT_EQ(0, validate_apk_path_subdirs(TEST_DATA_DIR "app/com.example/oat"));
    EXPECT_EQ(0, validate_apk_path_subdirs(TEST_DATA_DIR "app/random/com.example/oat"));
    EXPECT_EQ(0, validate_apk_path_subdirs(TEST_EXPAND_DIR "app/com.example/oat"));
    EXPECT_EQ(-1, validate_apk_path_subdirs(TEST_DATA_DIR "data/com.example/oat"));
    EXPECT_EQ(-1, validate_apk_path_subdirs(TEST_EXPAND_DIR "data/com.example/oat"));
}

TEST_F(UtilsTest, IsValidApkPath_OatDirDir) {
    EXPECT_EQ(0, validate_apk_path_subdirs(TEST_DATA_DIR "app/com.example/oat/arm64"));
    EXPECT_EQ(0, validate_apk_path_subdirs(TEST_DATA_DIR "app/random/com.example/oat/arm64"));
    EXPECT_EQ(0, validate_apk_path_subdirs(TEST_EXPAND_DIR "app/com.example/oat/arm64"));
    EXPECT_EQ(-1, validate_apk_path_subdirs(TEST_DATA_DIR "data/com.example/oat/arm64"));
    EXPECT_EQ(-1, validate_apk_path_subdirs(TEST_EXPAND_DIR "data/com.example/oat/arm64"));
}

TEST_F(UtilsTest, IsValidApkPath_OatDirDirFile) {
    EXPECT_EQ(0, validate_apk_path_subdirs(TEST_DATA_DIR "app/com.example/oat/arm64/base.odex"));
    EXPECT_EQ(0, validate_apk_path_subdirs(TEST_DATA_DIR "app/random/com.example/oat/arm64/base.odex"));
    EXPECT_EQ(0, validate_apk_path_subdirs(TEST_EXPAND_DIR "app/com.example/oat/arm64/base.odex"));
    EXPECT_EQ(-1, validate_apk_path_subdirs(TEST_DATA_DIR "data/com.example/oat/arm64/base.odex"));
    EXPECT_EQ(-1, validate_apk_path_subdirs(TEST_EXPAND_DIR "data/com.example/oat/arm64/base.odex"));
}

TEST_F(UtilsTest, IsValidApkPath_Private) {
    // Internal directories
    const char *private1 = TEST_APP_PRIVATE_DIR "example.apk";
    EXPECT_EQ(0, validate_apk_path(private1))
            << private1 << " should be allowed as a valid path";

    // b/16888084
    const char *path2 = TEST_APP_DIR "example.com/example.apk";
    EXPECT_EQ(0, validate_apk_path(path2))
            << path2 << " should be allowed as a valid path";

    const char *path3 = TEST_APP_DIR "random/example.com/example.apk";
    EXPECT_EQ(0, validate_apk_path(path3))
            << path3 << " should be allowed as a valid path";

    const char *badpriv1 = TEST_APP_PRIVATE_DIR "../example.apk";
    EXPECT_EQ(-1, validate_apk_path(badpriv1))
            << badpriv1 << " should be rejected as a invalid path";

    const char *badpriv2 = TEST_APP_PRIVATE_DIR "/../example.apk";
    EXPECT_EQ(-1, validate_apk_path(badpriv2))
            << badpriv2 << " should be rejected as a invalid path";

    // Only one or two subdir should be allowed.
    const char *bad_path3 = TEST_APP_PRIVATE_DIR "random/example.com/subdir/pkg.apk";
    EXPECT_EQ(-1, validate_apk_path(bad_path3))
            << bad_path3 << " should be rejected as a invalid path";

    const char *bad_path4 = TEST_APP_PRIVATE_DIR "random/example.com/subdir/../pkg.apk";
    EXPECT_EQ(-1, validate_apk_path(bad_path4))
            << bad_path4 << " should be rejected as a invalid path";

    const char *bad_path5 = TEST_APP_PRIVATE_DIR "random/example.com1/../example.com2/pkg.apk";
    EXPECT_EQ(-1, validate_apk_path(bad_path5))
            << bad_path5 << " should be rejected as a invalid path";
}


TEST_F(UtilsTest, IsValidApkPath_AsecGood1) {
    const char *asec1 = TEST_ASEC_DIR "example.apk";
    EXPECT_EQ(0, validate_apk_path(asec1))
            << asec1 << " should be allowed as a valid path";
}

TEST_F(UtilsTest, IsValidApkPath_AsecGood2) {
    const char *asec2 = TEST_ASEC_DIR "com.example.asec/pkg.apk";
    EXPECT_EQ(0, validate_apk_path(asec2))
            << asec2 << " should be allowed as a valid path";
}

TEST_F(UtilsTest, IsValidApkPath_EscapeFail) {
    const char *badasec1 = TEST_ASEC_DIR "../example.apk";
    EXPECT_EQ(-1, validate_apk_path(badasec1))
            << badasec1 << " should be rejected as a invalid path";
}

TEST_F(UtilsTest, IsValidApkPath_SubdirEscapeFail) {
    const char *badasec3 = TEST_ASEC_DIR "com.example.asec/../../../pkg.apk";
    EXPECT_EQ(-1, validate_apk_path(badasec3))
            << badasec3  << " should be rejected as a invalid path";
}

TEST_F(UtilsTest, IsValidApkPath_SlashEscapeFail) {
    const char *badasec4 = TEST_ASEC_DIR "/../example.apk";
    EXPECT_EQ(-1, validate_apk_path(badasec4))
            << badasec4 << " should be rejected as a invalid path";
}

TEST_F(UtilsTest, IsValidApkPath_CrazyDirFail) {
    const char *badasec5 = TEST_ASEC_DIR ".//../..";
    EXPECT_EQ(-1, validate_apk_path(badasec5))
            << badasec5 << " should be rejected as a invalid path";
}

TEST_F(UtilsTest, IsValidApkPath_SubdirEscapeSingleFail) {
    const char *badasec6 = TEST_ASEC_DIR "com.example.asec/../pkg.apk";
    EXPECT_EQ(-1, validate_apk_path(badasec6))
            << badasec6 << " should be rejected as a invalid path";
}

TEST_F(UtilsTest, IsValidApkPath_TwoSubdir) {
    const char *badasec7 = TEST_ASEC_DIR "random/com.example.asec/pkg.apk";
    EXPECT_EQ(0, validate_apk_path(badasec7))
            << badasec7 << " should be allowed as a valid path";
}

TEST_F(UtilsTest, IsValidApkPath_ThreeSubdirFail) {
    const char *badasec8 = TEST_ASEC_DIR "random/com.example.asec/subdir/pkg.apk";
    EXPECT_EQ(-1, validate_apk_path(badasec8))
            << badasec8 << " should be rejcted as an invalid path";
}

TEST_F(UtilsTest, CreateDataPath) {
    EXPECT_EQ("/data", create_data_path(nullptr));
    EXPECT_EQ("/mnt/expand/57f8f4bc-abf4-655f-bf67-946fc0f9f25b",
            create_data_path("57f8f4bc-abf4-655f-bf67-946fc0f9f25b"));
}

TEST_F(UtilsTest, CreateDataAppPath) {
    EXPECT_EQ("/data/app", create_data_app_path(nullptr));

    EXPECT_EQ("/mnt/expand/57f8f4bc-abf4-655f-bf67-946fc0f9f25b/app",
            create_data_app_path("57f8f4bc-abf4-655f-bf67-946fc0f9f25b"));
}

TEST_F(UtilsTest, CreateDataUserPath) {
    EXPECT_EQ("/data/data", create_data_user_ce_path(nullptr, 0));
    EXPECT_EQ("/data/user/10", create_data_user_ce_path(nullptr, 10));

    EXPECT_EQ("/mnt/expand/57f8f4bc-abf4-655f-bf67-946fc0f9f25b/user/0",
            create_data_user_ce_path("57f8f4bc-abf4-655f-bf67-946fc0f9f25b", 0));
    EXPECT_EQ("/mnt/expand/57f8f4bc-abf4-655f-bf67-946fc0f9f25b/user/10",
            create_data_user_ce_path("57f8f4bc-abf4-655f-bf67-946fc0f9f25b", 10));
}

TEST_F(UtilsTest, CreateDataMediaPath) {
    EXPECT_EQ("/data/media/0", create_data_media_path(nullptr, 0));
    EXPECT_EQ("/data/media/10", create_data_media_path(nullptr, 10));

    EXPECT_EQ("/mnt/expand/57f8f4bc-abf4-655f-bf67-946fc0f9f25b/media/0",
            create_data_media_path("57f8f4bc-abf4-655f-bf67-946fc0f9f25b", 0));
    EXPECT_EQ("/mnt/expand/57f8f4bc-abf4-655f-bf67-946fc0f9f25b/media/10",
            create_data_media_path("57f8f4bc-abf4-655f-bf67-946fc0f9f25b", 10));
}

TEST_F(UtilsTest, CreateDataUserPackagePath) {
    EXPECT_EQ("/data/data/com.example", create_data_user_ce_package_path(nullptr, 0, "com.example"));
    EXPECT_EQ("/data/user/10/com.example", create_data_user_ce_package_path(nullptr, 10, "com.example"));

    EXPECT_EQ("/mnt/expand/57f8f4bc-abf4-655f-bf67-946fc0f9f25b/user/0/com.example",
            create_data_user_ce_package_path("57f8f4bc-abf4-655f-bf67-946fc0f9f25b", 0, "com.example"));
    EXPECT_EQ("/mnt/expand/57f8f4bc-abf4-655f-bf67-946fc0f9f25b/user/10/com.example",
            create_data_user_ce_package_path("57f8f4bc-abf4-655f-bf67-946fc0f9f25b", 10, "com.example"));
}

TEST_F(UtilsTest, IsValidPackageName) {
    EXPECT_EQ(true, is_valid_package_name("android"));
    EXPECT_EQ(true, is_valid_package_name("com.example"));
    EXPECT_EQ(true, is_valid_package_name("com.example-1"));
    EXPECT_EQ(true, is_valid_package_name("com.example-1024"));
    EXPECT_EQ(true, is_valid_package_name("com.example.foo---KiJFj4a_tePVw95pSrjg=="));
    EXPECT_EQ(true, is_valid_package_name("really_LONG.a1234.package_name"));

    EXPECT_EQ(false, is_valid_package_name("1234.package"));
    EXPECT_EQ(false, is_valid_package_name("com.1234.package"));
    EXPECT_EQ(false, is_valid_package_name(""));
    EXPECT_EQ(false, is_valid_package_name("."));
    EXPECT_EQ(false, is_valid_package_name(".."));
    EXPECT_EQ(false, is_valid_package_name("../"));
    EXPECT_EQ(false, is_valid_package_name("com.example/../com.evil/"));
    EXPECT_EQ(false, is_valid_package_name("com.example-1/../com.evil/"));
    EXPECT_EQ(false, is_valid_package_name("/com.evil"));
}

TEST_F(UtilsTest, CreateDataUserProfilePath) {
    EXPECT_EQ("/data/misc/profiles/cur/0", create_primary_cur_profile_dir_path(0));
    EXPECT_EQ("/data/misc/profiles/cur/1", create_primary_cur_profile_dir_path(1));
}

TEST_F(UtilsTest, CreateDataUserProfilePackagePath) {
    EXPECT_EQ("/data/misc/profiles/cur/0/com.example",
            create_primary_current_profile_package_dir_path(0, "com.example"));
    EXPECT_EQ("/data/misc/profiles/cur/1/com.example",
            create_primary_current_profile_package_dir_path(1, "com.example"));
}

TEST_F(UtilsTest, CreateDataRefProfilePath) {
    EXPECT_EQ("/data/misc/profiles/ref", create_primary_ref_profile_dir_path());
}

TEST_F(UtilsTest, CreateDataRefProfilePackagePath) {
    EXPECT_EQ("/data/misc/profiles/ref/com.example",
        create_primary_reference_profile_package_dir_path("com.example"));
}

TEST_F(UtilsTest, ValidateApkPath) {
    EXPECT_EQ(0, validate_apk_path("/data/app/com.example"));
    EXPECT_EQ(0, validate_apk_path("/data/app/com.example/file"));
    EXPECT_EQ(0, validate_apk_path("/data/app/com.example//file"));
    EXPECT_EQ(0, validate_apk_path("/data/app/random/com.example/"));
    EXPECT_EQ(0, validate_apk_path("/data/app/random/com.example/file"));
    EXPECT_NE(0, validate_apk_path("/data/app/com.example/dir/dir/file"));
    EXPECT_NE(0, validate_apk_path("/data/app/com.example/dir/dir//file"));
    EXPECT_NE(0, validate_apk_path("/data/app/com.example/dir/dir/dir/file"));
    EXPECT_NE(0, validate_apk_path("/data/app/com.example/dir/dir/dir//file"));
}

TEST_F(UtilsTest, ValidateApkPathSubdirs) {
    EXPECT_EQ(0, validate_apk_path_subdirs("/data/app/com.example"));
    EXPECT_EQ(0, validate_apk_path_subdirs("/data/app/com.example/file"));
    EXPECT_EQ(0, validate_apk_path_subdirs("/data/app/com.example//file"));
    EXPECT_EQ(0, validate_apk_path_subdirs("/data/app/com.example/dir/"));
    EXPECT_EQ(0, validate_apk_path_subdirs("/data/app/com.example/dir/file"));
    EXPECT_EQ(0, validate_apk_path_subdirs("/data/app/com.example/dir/dir/file"));
    EXPECT_EQ(0, validate_apk_path_subdirs("/data/app/com.example/dir/dir//file"));
    EXPECT_EQ(0, validate_apk_path_subdirs("/data/app/com.example/dir/dir/dir/file"));
    EXPECT_EQ(0, validate_apk_path_subdirs("/data/app/com.example/dir/dir/dir//file"));
    EXPECT_NE(0, validate_apk_path_subdirs("/data/app/com.example/dir/dir/dir/dir/file"));
    EXPECT_NE(0, validate_apk_path_subdirs("/data/app/com.example/dir/dir/dir/dir//file"));
}

TEST_F(UtilsTest, MatchExtension_Valid) {
    EXPECT_EQ(AID_MEDIA_VIDEO, MatchExtension("mpg"));
    EXPECT_EQ(AID_MEDIA_VIDEO, MatchExtension("mpeg"));
    EXPECT_EQ(AID_MEDIA_VIDEO, MatchExtension("mPeG"));
    EXPECT_EQ(AID_MEDIA_VIDEO, MatchExtension("MPEG"));
}

TEST_F(UtilsTest, MatchExtension_Invalid) {
    EXPECT_EQ(0, MatchExtension("log"));
    EXPECT_EQ(0, MatchExtension("3amp"));
    EXPECT_EQ(0, MatchExtension("fpe"));
    EXPECT_EQ(0, MatchExtension("docx"));
}

TEST_F(UtilsTest, TestIsRenamedDeletedDir) {
    EXPECT_FALSE(is_renamed_deleted_dir(""));
    EXPECT_FALSE(is_renamed_deleted_dir("1"));
    EXPECT_FALSE(is_renamed_deleted_dir("="));
    EXPECT_FALSE(is_renamed_deleted_dir("=="));
    EXPECT_FALSE(is_renamed_deleted_dir("d=="));
    EXPECT_FALSE(is_renamed_deleted_dir("ed=="));
    EXPECT_FALSE(is_renamed_deleted_dir("ted=="));
    EXPECT_FALSE(is_renamed_deleted_dir("eted=="));
    EXPECT_FALSE(is_renamed_deleted_dir("leted=="));
    EXPECT_FALSE(is_renamed_deleted_dir("eleted=="));
    EXPECT_FALSE(is_renamed_deleted_dir("deleted=="));
    EXPECT_FALSE(is_renamed_deleted_dir("=deleted=="));
    EXPECT_TRUE(is_renamed_deleted_dir("==deleted=="));
    EXPECT_TRUE(is_renamed_deleted_dir("123==deleted=="));
    EXPECT_TRUE(is_renamed_deleted_dir("5b14b6458a44==deleted=="));
}

TEST_F(UtilsTest, TestRollbackPaths) {
    EXPECT_EQ("/data/misc_ce/0/rollback/239/com.foo",
            create_data_misc_ce_rollback_package_path(nullptr, 0, 239, "com.foo"));
    EXPECT_EQ("/data/misc_ce/10/rollback/37/com.foo",
            create_data_misc_ce_rollback_package_path(nullptr, 10, 37, "com.foo"));

    EXPECT_EQ("/data/misc_de/0/rollback/73/com.foo",
            create_data_misc_de_rollback_package_path(nullptr, 0, 73, "com.foo"));
    EXPECT_EQ("/data/misc_de/10/rollback/13/com.foo",
            create_data_misc_de_rollback_package_path(nullptr, 10, 13, "com.foo"));

    EXPECT_EQ("/data/misc_ce/0/rollback/57",
            create_data_misc_ce_rollback_path(nullptr, 0, 57));
    EXPECT_EQ("/data/misc_ce/10/rollback/1543",
            create_data_misc_ce_rollback_path(nullptr, 10, 1543));

    EXPECT_EQ("/data/misc_de/0/rollback/43",
            create_data_misc_de_rollback_path(nullptr, 0, 43));
    EXPECT_EQ("/data/misc_de/10/rollback/41",
            create_data_misc_de_rollback_path(nullptr, 10, 41));

    EXPECT_EQ("/data/misc_ce/0/rollback/17/com.foo",
            create_data_misc_ce_rollback_package_path(nullptr, 0, 17, "com.foo", 0));
    EXPECT_EQ("/data/misc_ce/0/rollback/19/com.foo",
            create_data_misc_ce_rollback_package_path(nullptr, 0, 19, "com.foo", 239));

    auto rollback_ce_path = create_data_misc_ce_rollback_path(nullptr, 0, 53);
    auto rollback_ce_package_path = create_data_misc_ce_rollback_package_path(nullptr, 0, 53,
            "com.foo");
    auto deleter = [&rollback_ce_path]() {
        delete_dir_contents_and_dir(rollback_ce_path, true /* ignore_if_missing */);
    };
    auto scope_guard = android::base::make_scope_guard(deleter);

    EXPECT_NE(-1, mkdir(rollback_ce_path.c_str(), 700));
    EXPECT_NE(-1, mkdir(rollback_ce_package_path.c_str(), 700));

    ino_t ce_data_inode;
    EXPECT_EQ(0, get_path_inode(rollback_ce_package_path, &ce_data_inode));

    EXPECT_EQ("/data/misc_ce/0/rollback/53/com.foo",
            create_data_misc_ce_rollback_package_path(nullptr, 0, 53, "com.foo", ce_data_inode));
    // Check that path defined by inode is picked even if it's not the same as
    // the fallback one.
    EXPECT_EQ("/data/misc_ce/0/rollback/53/com.foo",
            create_data_misc_ce_rollback_package_path(nullptr, 0, 53, "com.bar", ce_data_inode));

    // These last couple of cases are never exercised in production because we
    // only snapshot apps in the primary data partition. Exercise them here for
    // the sake of completeness.
    EXPECT_EQ("/mnt/expand/57f8f4bc-abf4-655f-bf67-946fc0f9f25b/misc_ce/0/rollback/7/com.example",
            create_data_misc_ce_rollback_package_path("57f8f4bc-abf4-655f-bf67-946fc0f9f25b", 0, 7,
                    "com.example"));
    EXPECT_EQ("/mnt/expand/57f8f4bc-abf4-655f-bf67-946fc0f9f25b/misc_de/0/rollback/11/com.example",
            create_data_misc_de_rollback_package_path("57f8f4bc-abf4-655f-bf67-946fc0f9f25b", 0, 11,
                    "com.example"));
}

TEST_F(UtilsTest, TestCreateDirIfNeeded) {
    system("mkdir -p /data/local/tmp/user/0");

    auto deleter = [&]() {
        delete_dir_contents_and_dir("/data/local/tmp/user/0", true /* ignore_if_missing */);
    };
    auto scope_guard = android::base::make_scope_guard(deleter);

    // Create folder and check it's permissions.
    ASSERT_EQ(0, create_dir_if_needed("/data/local/tmp/user/0/foo", 0700));
    struct stat st;
    ASSERT_EQ(0, stat("/data/local/tmp/user/0/foo", &st));
    ASSERT_EQ(0700, st.st_mode & ALLPERMS);

    // Check that create_dir_if_needed is no-op if folder already exists with
    // correct permissions.
    ASSERT_EQ(0, create_dir_if_needed("/data/local/tmp/user/0/foo", 0700));

    // Check -1 is returned if folder exists but with different permissions.
    ASSERT_EQ(-1, create_dir_if_needed("/data/local/tmp/user/0/foo", 0750));

    // Check that call fails if parent doesn't exist.
    ASSERT_NE(0, create_dir_if_needed("/data/local/tmp/user/0/bar/baz", 0700));
}

TEST_F(UtilsTest, TestForEachSubdir) {
    auto deleter = [&]() {
        delete_dir_contents_and_dir("/data/local/tmp/user/0", true /* ignore_if_missing */);
    };
    auto scope_guard = android::base::make_scope_guard(deleter);

    system("mkdir -p /data/local/tmp/user/0/com.foo");
    system("mkdir -p /data/local/tmp/user/0/com.bar");
    system("touch /data/local/tmp/user/0/some-file");

    std::vector<std::string> result;
    foreach_subdir("/data/local/tmp/user/0",
                   [&](const std::string &filename) { result.push_back(filename); });

    EXPECT_THAT(result, UnorderedElementsAre("com.foo", "com.bar"));
}

TEST_F(UtilsTest, TestSdkSandboxDataPaths) {
    // Ce data paths
    EXPECT_EQ("/data/misc_ce/0/sdksandbox",
              create_data_misc_sdk_sandbox_path(nullptr, /*isCeData=*/true, 0));
    EXPECT_EQ("/data/misc_ce/10/sdksandbox", create_data_misc_sdk_sandbox_path(nullptr, true, 10));

    EXPECT_EQ("/data/misc_ce/0/sdksandbox/com.foo",
              create_data_misc_sdk_sandbox_package_path(nullptr, true, 0, "com.foo"));
    EXPECT_EQ("/data/misc_ce/10/sdksandbox/com.foo",
              create_data_misc_sdk_sandbox_package_path(nullptr, true, 10, "com.foo"));

    EXPECT_EQ("/data/misc_ce/0/sdksandbox/com.foo/shared",
              create_data_misc_sdk_sandbox_sdk_path(nullptr, true, 0, "com.foo", "shared"));
    EXPECT_EQ("/data/misc_ce/10/sdksandbox/com.foo/shared",
              create_data_misc_sdk_sandbox_sdk_path(nullptr, true, 10, "com.foo", "shared"));
    EXPECT_EQ("/data/misc_ce/10/sdksandbox/com.foo/bar@random",
              create_data_misc_sdk_sandbox_sdk_path(nullptr, true, 10, "com.foo", "bar@random"));

    // De data paths
    EXPECT_EQ("/data/misc_de/0/sdksandbox",
              create_data_misc_sdk_sandbox_path(nullptr, /*isCeData=*/false, 0));
    EXPECT_EQ("/data/misc_de/10/sdksandbox", create_data_misc_sdk_sandbox_path(nullptr, false, 10));

    EXPECT_EQ("/data/misc_de/0/sdksandbox/com.foo",
              create_data_misc_sdk_sandbox_package_path(nullptr, false, 0, "com.foo"));
    EXPECT_EQ("/data/misc_de/10/sdksandbox/com.foo",
              create_data_misc_sdk_sandbox_package_path(nullptr, false, 10, "com.foo"));

    EXPECT_EQ("/data/misc_de/0/sdksandbox/com.foo/shared",
              create_data_misc_sdk_sandbox_sdk_path(nullptr, false, 0, "com.foo", "shared"));
    EXPECT_EQ("/data/misc_de/10/sdksandbox/com.foo/shared",
              create_data_misc_sdk_sandbox_sdk_path(nullptr, false, 10, "com.foo", "shared"));
    EXPECT_EQ("/data/misc_de/10/sdksandbox/com.foo/bar@random",
              create_data_misc_sdk_sandbox_sdk_path(nullptr, false, 10, "com.foo", "bar@random"));
}

TEST_F(UtilsTest, GetProjectId) {
    EXPECT_EQ(PROJECT_ID_APP_START, get_project_id(AID_APP_START, PROJECT_ID_APP_START));
    EXPECT_EQ(PROJECT_ID_APP_CACHE_START,
              get_project_id(AID_APP_START, PROJECT_ID_APP_CACHE_START));
}

TEST_F(UtilsTest, GetPccProjectId) {
    EXPECT_EQ(PROJECT_ID_PCC_START,
              get_pcc_project_id(AID_PCC_COMPONENT_PROCESS_START, PROJECT_ID_PCC_START));
    EXPECT_EQ(PROJECT_ID_PCC_CACHE_START,
              get_pcc_project_id(AID_PCC_COMPONENT_PROCESS_START, PROJECT_ID_PCC_CACHE_START));
}

TEST_F(UtilsTest, TestDeleteDirContents_SymlinkBlocked) {
    // Ensure clean state before starting
    delete_dir_contents_and_dir("/data/local/tmp/test_dir", true /* ignore_if_missing */);
    delete_dir_contents_and_dir("/data/local/tmp/target_dir", true /* ignore_if_missing */);

    auto deleter = [&]() {
        delete_dir_contents_and_dir("/data/local/tmp/test_dir", true /* ignore_if_missing */);
        delete_dir_contents_and_dir("/data/local/tmp/target_dir", true /* ignore_if_missing */);
    };
    auto scope_guard = android::base::make_scope_guard(deleter);

    // Create a target directory and a dummy file in it
    ASSERT_EQ(0, mkdir("/data/local/tmp/target_dir", 0700));
    int fd = open("/data/local/tmp/target_dir/safe_file", O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC,
                  0600);
    ASSERT_GE(fd, 0);
    close(fd);

    // Create the directory containing the symlink
    ASSERT_EQ(0, mkdir("/data/local/tmp/test_dir", 0700));
    ASSERT_EQ(0, symlink("/data/local/tmp/target_dir", "/data/local/tmp/test_dir/symlink_dir"));

    // Call delete_dir_contents on the symlink. It should fail due to O_NOFOLLOW.
    int res = delete_dir_contents("/data/local/tmp/test_dir/symlink_dir", 1, nullptr);

    // It should return -ELOOP or -ENOTDIR
    EXPECT_TRUE(res == -ELOOP || res == -ENOTDIR);

    // Verify the target file was NOT deleted
    struct stat st;
    EXPECT_EQ(0, stat("/data/local/tmp/target_dir/safe_file", &st));
}

TEST_F(UtilsTest, CalculateTreeSize_SymlinkNotFollowed) {
    std::string test_dir = "/data/local/tmp/test_calc_size_symlink";
    std::string target_dir = "/data/local/tmp/test_calc_size_target";

    // Clean up first
    delete_dir_contents_and_dir(test_dir, true);
    delete_dir_contents_and_dir(target_dir, true);

    auto deleter = [&]() {
        delete_dir_contents_and_dir(test_dir, true);
        delete_dir_contents_and_dir(target_dir, true);
    };
    auto scope_guard = android::base::make_scope_guard(deleter);

    // Create target dir and a large-ish file inside it
    ASSERT_EQ(0, mkdir(target_dir.c_str(), 0700));
    std::string target_file = target_dir + "/large_file.txt";
    int fd = open(target_file.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    ASSERT_GE(fd, 0);

    // Write 10KB of data
    std::string data(10240, 'a');
    ASSERT_EQ(static_cast<ssize_t>(data.size()), write(fd, data.data(), data.size()));
    close(fd);

    // Create test dir
    ASSERT_EQ(0, mkdir(test_dir.c_str(), 0700));

    // Create a symlink inside test dir pointing to target dir
    std::string symlink_path = test_dir + "/symlink_subdir";
    ASSERT_EQ(0, symlink(target_dir.c_str(), symlink_path.c_str()));

    // Measure size of target dir directly (should be at least 10KB)
    int64_t target_size = 0;
    ASSERT_EQ(0, calculate_tree_size(target_dir, &target_size));
    EXPECT_GE(target_size, 10240);

    // Measure size of test dir (should NOT follow the symlink, so size should be very small, e.g. <
    // 8192)
    int64_t test_size = 0;
    ASSERT_EQ(0, calculate_tree_size(test_dir, &test_size));
    EXPECT_LT(test_size, 8192);
}

TEST_F(UtilsTest, PrepareAppCacheDir_SymlinkNotFollowed) {
    std::string test_dir = "/data/local/tmp/test_prepare_cache";
    std::string target_file = "/data/local/tmp/test_prepare_target.txt";

    // Clean up first
    delete_dir_contents_and_dir(test_dir, true);
    unlink(target_file.c_str());

    auto deleter = [&]() {
        delete_dir_contents_and_dir(test_dir, true);
        unlink(target_file.c_str());
    };
    auto scope_guard = android::base::make_scope_guard(deleter);

    // Create target file with restrictive permissions (0000)
    int fd = open(target_file.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0000);
    ASSERT_GE(fd, 0);
    close(fd);

    // Verify initial permissions of target file are indeed 0000
    struct stat st_target;
    ASSERT_EQ(0, stat(target_file.c_str(), &st_target));
    ASSERT_EQ(0, st_target.st_mode & (S_IRWXU | S_IRWXG | S_IRWXO));

    // Create test dir (the cache dir to prepare)
    uid_t uid = getuid();
    gid_t gid = getgid();
    std::string parent = "/data/local/tmp";
    std::string name = "test_prepare_cache";

    // Create the directory first with wrong mode (0777) so prepare_app_cache_dir triggers the
    // update walk
    ASSERT_EQ(0, mkdir(test_dir.c_str(), 0777));

    // Create symlink inside test_dir pointing to target_file
    std::string symlink_path = test_dir + "/symlink_file";
    ASSERT_EQ(0, symlink(target_file.c_str(), symlink_path.c_str()));

    // Run prepare_app_cache_dir. It should walk the directory to fix permissions,
    // but it should NOT follow the symlink to target_file.
    ASSERT_EQ(0, prepare_app_cache_dir(parent, name.c_str(), 0700, uid, gid));

    // Verify that target_file's permissions are STILL 0000 (not changed to 0700)
    ASSERT_EQ(0, stat(target_file.c_str(), &st_target));
    EXPECT_EQ(0, st_target.st_mode & (S_IRWXU | S_IRWXG | S_IRWXO))
            << "Target file permissions were modified! Symlink was followed.";
}

TEST_F(UtilsTest, CalculateTreeSize_XDev) {
    std::string test_dir = "/data/local/tmp/test_calc_size_xdev";
    std::string mount_point = test_dir + "/mount_point";

    // Clean up first
    umount2(mount_point.c_str(), MNT_FORCE); // Just in case it was left mounted
    delete_dir_contents_and_dir(test_dir, true);

    auto deleter = [&]() {
        umount2(mount_point.c_str(), MNT_FORCE);
        delete_dir_contents_and_dir(test_dir, true);
    };
    auto scope_guard = android::base::make_scope_guard(deleter);

    // Create test dir and the mount point subdirectory
    ASSERT_EQ(0, mkdir(test_dir.c_str(), 0700));
    ASSERT_EQ(0, mkdir(mount_point.c_str(), 0700));

    // Mount a tmpfs on the mount point. This creates a different filesystem (device boundary).
    ASSERT_EQ(0, mount("tmpfs", mount_point.c_str(), "tmpfs", 0, nullptr))
            << "Failed to mount tmpfs. Test must run as root.";

    // Create a file inside the mounted tmpfs (different device)
    std::string file_in_mount = mount_point + "/file_in_tmpfs.txt";
    int fd = open(file_in_mount.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    ASSERT_GE(fd, 0);
    std::string data(10240, 'a'); // 10KB
    ASSERT_EQ(static_cast<ssize_t>(data.size()), write(fd, data.data(), data.size()));
    close(fd);

    // Create a file in the base directory (same device as root)
    std::string file_in_base = test_dir + "/file_in_base.txt";
    fd = open(file_in_base.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    ASSERT_GE(fd, 0);
    ASSERT_EQ(static_cast<ssize_t>(data.size()), write(fd, data.data(), data.size()));
    close(fd);

    // Measure size of test dir.
    // It should count file_in_base.txt (10KB), but should NOT descend into mount_point
    // and therefore should NOT count file_in_tmpfs.txt (another 10KB).
    int64_t size = 0;
    ASSERT_EQ(0, calculate_tree_size(test_dir, &size));

    // We expect the size to be roughly 10KB (from file_in_base.txt) + directory overhead,
    // but strictly less than 20KB (which would happen if we descended into tmpfs).
    EXPECT_GE(size, 10240);
    EXPECT_LT(size, 20480);
}

TEST_F(UtilsTest, PrepareAppCacheDir_XDev) {
    std::string test_dir = "/data/local/tmp/test_prepare_xdev";
    std::string mount_point = test_dir + "/mount_point";
    std::string file_in_mount = mount_point + "/file_in_tmpfs.txt";

    // Clean up first
    umount2(mount_point.c_str(), MNT_FORCE);
    delete_dir_contents_and_dir(test_dir, true);

    auto deleter = [&]() {
        umount2(mount_point.c_str(), MNT_FORCE);
        delete_dir_contents_and_dir(test_dir, true);
    };
    auto scope_guard = android::base::make_scope_guard(deleter);

    // Create test dir (cache dir) with wrong mode to force fixup walk
    uid_t uid = getuid();
    gid_t gid = getgid();
    std::string parent = "/data/local/tmp";
    std::string name = "test_prepare_xdev";

    ASSERT_EQ(0, mkdir(test_dir.c_str(), 0777));
    ASSERT_EQ(0, mkdir(mount_point.c_str(), 0777));

    // Mount tmpfs on the mount point
    ASSERT_EQ(0, mount("tmpfs", mount_point.c_str(), "tmpfs", 0, nullptr))
            << "Failed to mount tmpfs. Test must run as root.";

    // Create a file in the mount with restrictive permissions (0000)
    int fd = open(file_in_mount.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0000);
    ASSERT_GE(fd, 0);
    close(fd);

    struct stat st_file;
    ASSERT_EQ(0, stat(file_in_mount.c_str(), &st_file));
    ASSERT_EQ(0, st_file.st_mode & (S_IRWXU | S_IRWXG | S_IRWXO));

    // Run prepare_app_cache_dir. It should fix test_dir and mount_point (the directory itself),
    // but should NOT descend into mount_point to fix file_in_mount!
    ASSERT_EQ(0, prepare_app_cache_dir(parent, name.c_str(), 0700, uid, gid));

    // Verify that the file inside the mount point STILL has 0000 permissions (not changed to 0700)
    ASSERT_EQ(0, stat(file_in_mount.c_str(), &st_file));
    EXPECT_EQ(0, st_file.st_mode & (S_IRWXU | S_IRWXG | S_IRWXO))
            << "File inside the mount was modified! XDEV boundary was violated.";
}

TEST_F(UtilsTest, TestIsTmpfs) {
    // Invalid path should return false
    EXPECT_FALSE(is_tmpfs("/path/does/not/exist"));

    // /data/local/tmp is typically ext4/f2fs, not tmpfs
    EXPECT_FALSE(is_tmpfs("/data/local/tmp"));

    // /proc is procfs, not tmpfs
    EXPECT_FALSE(is_tmpfs("/proc"));

    // /dev is usually tmpfs on Android. We check if it is indeed tmpfs
    // in this environment before asserting, to avoid test flakiness in weird environments.
    struct statfs st;
    // 0x01021994 is TMPFS_MAGIC from <linux/magic.h>
    if (statfs("/dev", &st) == 0 && st.f_type == 0x01021994) {
        EXPECT_TRUE(is_tmpfs("/dev"));
    }
}

TEST_F(UtilsTest, RestoreconInProgress_Lifecycle) {
    std::string testPath = "/data/local/tmp/test_restorecon_in_progress";
    unlink(testPath.c_str());
    rmdir(testPath.c_str());
    ASSERT_EQ(0, mkdir(testPath.c_str(), 0700));
    auto guard = android::base::make_scope_guard([&]() { rmdir(testPath.c_str()); });

    EXPECT_FALSE(getRestoreconInProgress(testPath));

    {
        RestoreconInProgress fence(testPath);
        bool inProgress = false;
        if (getxattr(testPath.c_str(), kXattrRestoreconInProgress, &inProgress,
                     sizeof(inProgress)) != static_cast<ssize_t>(sizeof(inProgress))) {
            if (errno == ENOTSUP || errno == EPERM || errno == EACCES) {
                GTEST_SKIP() << "Filesystem or permissions do not support trusted.* xattrs";
            } else {
                FAIL() << "Unexpected getxattr failure: " << strerror(errno);
            }
        } else {
            EXPECT_TRUE(getRestoreconInProgress(testPath));
        }
    }
    EXPECT_FALSE(getRestoreconInProgress(testPath));
}

}  // namespace installd
}  // namespace android
