/*
**
** Copyright 2008, The Android Open Source Project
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

#ifndef UTILS_H_
#define UTILS_H_

#include <functional>
#include <string>
#include <vector>

#include <dirent.h>
#include <inttypes.h>
#include <unistd.h>
#include <utime.h>

#include <android-base/unique_fd.h>
#include <cutils/multiuser.h>

#include <installd_constants.h>

#define MEASURE_DEBUG 0
#define FIXUP_DEBUG 0
#define SDK_DEBUG 1

#define BYPASS_QUOTA 0
#define BYPASS_SDCARDFS 0

#define APPLY_HARD_QUOTAS 0

namespace android {
namespace installd {

constexpr const char* kXattrInodeCache = "user.inode_cache";
constexpr const char* kXattrInodeCodeCache = "user.inode_code_cache";
constexpr const char* kXattrCacheGroup = "user.cache_group";
constexpr const char* kXattrCacheTombstone = "user.cache_tombstone";
constexpr const char* kXattrRestoreconInProgress = "trusted.restorecon_in_progress";

bool getRestoreconInProgress(const std::string& path);

struct RestoreconInProgress {
    explicit RestoreconInProgress(const std::string& path);
    ~RestoreconInProgress();

    RestoreconInProgress(const RestoreconInProgress&) = delete;
    RestoreconInProgress& operator=(const RestoreconInProgress&) = delete;

private:
    // Stored by value to prevent dangling references if constructed with a temporary string.
    const std::string mPath;
};

std::string create_data_path(const char* volume_uuid);

std::string create_data_app_path(const char* volume_uuid);

std::string create_data_user_ce_path(const char* volume_uuid, userid_t userid);
std::string create_data_user_de_path(const char* volume_uuid, userid_t userid);

std::string create_data_user_ce_package_path(const char* volume_uuid,
        userid_t user, const char* package_name);
std::string create_data_user_ce_package_path(const char* volume_uuid,
        userid_t user, const char* package_name, ino_t ce_data_inode);
std::string create_data_user_de_package_path(const char* volume_uuid,
        userid_t user, const char* package_name);
std::string create_data_user_ce_package_path_as_user_link(
        const char* volume_uuid, userid_t userid, const char* package_name);

std::string create_data_misc_sdk_sandbox_path(const char* volume_uuid, bool isCeData,
                                              userid_t userid);
std::string create_data_misc_sdk_sandbox_package_path(const char* volume_uuid, bool isCeData,
                                                      userid_t userid, const char* package_name);
std::string create_data_misc_sdk_sandbox_sdk_path(const char* volume_uuid, bool isCeData,
                                                  userid_t userid, const char* package_name,
                                                  const char* sub_dir_name);

std::string create_data_misc_ce_rollback_base_path(const char* volume_uuid, userid_t user);
std::string create_data_misc_de_rollback_base_path(const char* volume_uuid, userid_t user);
std::string create_data_misc_ce_rollback_path(const char* volume_uuid, userid_t user,
        int32_t snapshot_id);
std::string create_data_misc_de_rollback_path(const char* volume_uuid, userid_t user,
        int32_t snapshot_id);
std::string create_data_misc_ce_rollback_package_path(const char* volume_uuid,
        userid_t user, int32_t snapshot_id, const char* package_name);
std::string create_data_misc_ce_rollback_package_path(const char* volume_uuid,
        userid_t user, int32_t snapshot_id, const char* package_name, ino_t ce_rollback_inode);
std::string create_data_misc_de_rollback_package_path(const char* volume_uuid,
        userid_t user, int32_t snapshot_id, const char* package_name);

std::string create_data_media_path(const char* volume_uuid, userid_t userid);
std::string create_data_media_package_path(const char* volume_uuid, userid_t userid,
        const char* data_type, const char* package_name);

std::string create_data_misc_legacy_path(userid_t userid);

std::string create_data_dalvik_cache_path();

std::string create_system_user_ce_path(userid_t userId);

std::string create_system_user_ce_package_path(userid_t userId, const char* package_name);

std::string create_primary_cur_profile_dir_path(userid_t userid);
std::string create_primary_current_profile_package_dir_path(
        userid_t user, const std::string& package_name);

std::string create_primary_ref_profile_dir_path();
std::string create_primary_reference_profile_package_dir_path(const std::string& package_name);

std::vector<userid_t> get_known_users(const char* volume_uuid);

/**
 * Recursively calculates the size of a directory tree or a single file.
 *
 * This function safely traverses the directory tree using file-descriptor-based
 * operations (mitigating TOCTOU symlink swapping attacks). It aggregates the
 * disk space occupied by files (in bytes, based on block allocation).
 *
 * @param path The root path of the tree or file to measure.
 * @param size Pointer to accumulate the calculated size (in bytes).
 * @param include_gid If not -1, only files matching this GID are counted.
 * @param exclude_gid If not -1, files matching this GID are excluded from counting.
 * @param exclude_apps If true, skips traversing and measuring any directories
 *                     owned by application UIDs or cache/shared GIDs.
 * @return 0 on success, or -1 on error.
 */
int calculate_tree_size(const std::string& path, int64_t* size,
        int32_t include_gid = -1, int32_t exclude_gid = -1, bool exclude_apps = false);

int create_user_config_path(char path[PKG_PATH_MAX], userid_t userid);

bool is_valid_filename(const std::string& name);
bool is_tmpfs(const std::string& path);
bool is_valid_package_name(const std::string& packageName);

int create_dir_if_needed(const std::string& pathname, mode_t mode);

int delete_dir_contents(const std::string& pathname, bool ignore_if_missing = false);
int delete_dir_contents_and_dir(const std::string& pathname, bool ignore_if_missing = false);

bool is_renamed_deleted_dir(const std::string& path);
int rename_delete_dir_contents_and_dir(const std::string& pathname, bool ignore_if_missing = true);

int foreach_subdir(const std::string& pathname, std::function<void(const std::string&)> fn);

void cleanup_invalid_package_dirs_under_path(const std::string& pathname);

int delete_dir_contents(const char *pathname,
                        int also_delete_dir,
                        int (*exclusion_predicate)(const char *name, const int is_dir),
                        bool ignore_if_missing = false);

int delete_dir_contents_fd(int dfd, const char *name);

int rm_package_dir(const std::string& package_dir);

int copy_dir_files(const char *srcname, const char *dstname, uid_t owner, gid_t group);

int64_t data_disk_free(const std::string& data_path);

int get_path_inode(const std::string& path, ino_t *inode);

int write_path_inode(const std::string& parent, const char* name, const char* inode_xattr);
std::string read_path_inode(const std::string& parent, const char* name, const char* inode_xattr);
void remove_path_xattr(const std::string& path, const char* inode_xattr);

int validate_apk_path(const char *path);
int validate_apk_path_subdirs(const char *path);

int ensure_config_user_dirs(userid_t userid);

/**
 * Prepares an app cache directory, creating it if missing or fixing its
 * ownership (GID) and permissions (mode) if they mismatch (e.g., during a platform upgrade).
 *
 * This function secures the directory against TOCTOU (Time-of-Check to Time-of-Use)
 * symlink swapping attacks by using file-descriptor-based recursive traversal. It
 * ensures that permission and ownership changes are only applied to actual files and
 * directories owned by the app, never following attacker-controlled symlinks.
 *
 * @param parent The parent directory path.
 * @param name The name of the cache directory to prepare (path will be parent/name).
 * @param target_mode The target directory permissions mode.
 * @param uid The expected owner UID. Mismatched UID on an existing directory is fatal.
 * @param gid The target GID to apply to the directory and its contents.
 * @return 0 on success, or -1 on error.
 */
int prepare_app_cache_dir(const std::string& parent, const char* name, mode_t target_mode,
        uid_t uid, gid_t gid);

bool supports_sdcardfs();
long get_project_id(uid_t uid, long start_project_id_range);
long get_pcc_project_id(uid_t uid, long start_project_id_range);
int set_quota_project_id(const std::string& path, long project_id, bool set_inherit);
int64_t get_occupied_app_space_external(const std::string& uuid, int32_t userId, int32_t appId);
int64_t get_occupied_app_cache_space_external(const std::string& uuid, int32_t userId, int32_t appId);

// Recursively chown the given fd and all its children. Does not follow symlinks.
void chown_recursive(int fd, uid_t uid, gid_t gid, const std::string& absolute_path,
                     std::vector<std::string>* failed_files);

// Checks whether the passed in path is normalized
bool is_path_normalized(std::string_view path);

// Splits an app data path into a 'root' and it's package-specific component
std::pair<std::string, std::string> split_app_data_path(const char* uuid, userid_t userId,
                                                        const std::string& path);
// Copies a file from src_fd to dst_fd
bool copy_simple_file(int src_fd, int dst_fd, uid_t uid, gid_t gid, mode_t mode, size_t size,
                      std::function<void(const char* msg)> errorHandler);

// Safely opens a path by starting from root, then traversing it
// component-by-component with O_NOFOLLOW.
android::base::unique_fd open_path_recursive(const std::string& path, const std::string& root);

// Safely opens the parent directory of a path by starting from root, then
// traversing it with O_NOFOLLOW.
android::base::unique_fd open_parent_recursive(const std::string& path, const std::string& root,
                                               std::string* basename);

// Recursively creates directories, starting from root
android::base::unique_fd mkdirs_recursive(const std::string& path, const std::string& root,
                                          uid_t uid, gid_t gid, mode_t mode);
}  // namespace installd
}  // namespace android

#endif  // UTILS_H_
