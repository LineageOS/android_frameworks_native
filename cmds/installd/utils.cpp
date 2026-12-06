/*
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

#include "utils.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/vfs.h>
#include <sys/xattr.h>
#include <uuid/uuid.h>

#include <android-base/file.h>
#include <android-base/logging.h>
#include <android-base/stringprintf.h>
#include <android-base/strings.h>
#include <android-base/unique_fd.h>
#include <cutils/fs.h>
#include <cutils/properties.h>
#include <linux/fs.h>
#include <log/log.h>
#include <private/android_filesystem_config.h>
#include <private/android_projectid_config.h>

#include "globals.h"  // extern variables.
#include "QuotaUtils.h"
#include "SysTrace.h"

#ifndef LOG_TAG
#define LOG_TAG "installd"
#endif

/**
 * Redefining TMPFS_MAGIC.
 * Redefined here instead of solely relying on <linux/magic.h> to ensure
 * compilation safety when backporting this security fix to older Android
 * branches, which may have different kernel headers.
 */
#ifndef TMPFS_MAGIC
#define TMPFS_MAGIC 0x01021994
#endif

#define DEBUG_XATTRS 0

using android::base::Dirname;
using android::base::Fdopendir;
using android::base::Split;
using android::base::StartsWith;
using android::base::StringPrintf;
using android::base::unique_fd;

namespace android {
namespace installd {

using namespace std::literals;

static constexpr auto deletedSuffix = "==deleted=="sv;

/**
 * Check that given string is valid filename, and that it attempts no
 * parent or child directory traversal.
 */
bool is_valid_filename(const std::string& name) {
    if (name.empty() || (name == ".") || (name == "..") || (name.find('/') != std::string::npos) ||
        (name.find('\0') != std::string::npos)) {
        return false;
    } else {
        return true;
    }
}

/**
 * Checks if the given path resides on a tmpfs filesystem.
 *
 * This is used as a safety check before recursively deleting directories in
 * areas that are expected to be tmpfs mount points (like /data_mirror).
 * If the path is still mounted to a persistent filesystem (like ext4 or f2fs)
 * due to a failed unmount, this check will return false, preventing accidental
 * data destruction on the persistent volume.
 */
bool is_tmpfs(const std::string& path) {
    unique_fd fd(TEMP_FAILURE_RETRY(
            open(path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)));
    if (fd.get() < 0) {
        // If we can't open it, it might not exist or we don't have permission.
        // In either case, we cannot safely assume it is tmpfs.
        PLOG(ERROR) << "Failed to open " << path << " for tmpfs check";
        return false;
    }
    struct statfs st;
    if (fstatfs(fd.get(), &st) != 0) {
        PLOG(ERROR) << "Failed to fstatfs " << path;
        return false;
    }
    return (st.f_type == TMPFS_MAGIC);
}

static void check_package_name(const char* package_name) {
    CHECK(is_valid_filename(package_name));
    CHECK(is_valid_package_name(package_name));
}

static std::string resolve_ce_path_by_inode_or_fallback(const std::string& root_path,
        ino_t ce_data_inode, const std::string& fallback) {
    if (ce_data_inode != 0) {
        DIR* dir = opendir(root_path.c_str());
        if (dir == nullptr) {
            PLOG(ERROR) << "Failed to opendir " << root_path;
            return fallback;
        }

        struct dirent* ent;
        while ((ent = readdir(dir))) {
            if (ent->d_ino == ce_data_inode) {
                auto resolved = StringPrintf("%s/%s", root_path.c_str(), ent->d_name);
                if (resolved != fallback) {
                    LOG(DEBUG) << "Resolved path " << resolved << " for inode " << ce_data_inode
                            << " instead of " << fallback;
                }
                closedir(dir);
                return resolved;
            }
        }
        LOG(WARNING) << "Failed to resolve inode " << ce_data_inode << "; using " << fallback;
        closedir(dir);
        return fallback;
    } else {
        return fallback;
    }
}

/**
 * Create the path name where package data should be stored for the given
 * volume UUID, package name, and user ID. An empty UUID is assumed to be
 * internal storage.
 */
std::string create_data_user_ce_package_path(const char* volume_uuid,
        userid_t user, const char* package_name) {
    check_package_name(package_name);
    return StringPrintf("%s/%s",
            create_data_user_ce_path(volume_uuid, user).c_str(), package_name);
}

/**
 * Create the path name where package data should be stored for the given
 * volume UUID, package name, and user ID. An empty UUID is assumed to be
 * internal storage.
 * Compared to create_data_user_ce_package_path this method always return the
 * ".../user/..." directory.
 */
std::string create_data_user_ce_package_path_as_user_link(
        const char* volume_uuid, userid_t userid, const char* package_name) {
    check_package_name(package_name);
    std::string data(create_data_path(volume_uuid));
    return StringPrintf("%s/user/%u/%s", data.c_str(), userid, package_name);
}

std::string create_data_user_ce_package_path(const char* volume_uuid, userid_t user,
        const char* package_name, ino_t ce_data_inode) {
    // For testing purposes, rely on the inode when defined; this could be
    // optimized to use access() in the future.
    auto fallback = create_data_user_ce_package_path(volume_uuid, user, package_name);
    auto user_path = create_data_user_ce_path(volume_uuid, user);
    return resolve_ce_path_by_inode_or_fallback(user_path, ce_data_inode, fallback);
}

std::string create_data_user_de_package_path(const char* volume_uuid,
        userid_t user, const char* package_name) {
    check_package_name(package_name);
    return StringPrintf("%s/%s",
            create_data_user_de_path(volume_uuid, user).c_str(), package_name);
}

std::string create_data_path(const char* volume_uuid) {
    auto trace_name = StringPrintf("create_data_path volume_uuid=%s",
                                   volume_uuid ? volume_uuid : "null");
    ScopedTrace tracer(trace_name.c_str());
    if (volume_uuid == nullptr) {
        return "/data";
    } else if (!strcmp(volume_uuid, "TEST")) {
        CHECK(property_get_bool("ro.debuggable", false));
        return "/data/local/tmp";
    } else if (!strcmp(volume_uuid, "TEST_2")) {
        CHECK(property_get_bool("ro.debuggable", false));
        return "/data/local/tmp/test_2";
    } else {
        CHECK(is_valid_filename(volume_uuid));
        return StringPrintf("/mnt/expand/%s", volume_uuid);
    }
}

/**
 * Create the path name for app data.
 */
std::string create_data_app_path(const char* volume_uuid) {
    return StringPrintf("%s/app", create_data_path(volume_uuid).c_str());
}

/**
 * Create the path name for user data for a certain userid.
 * Keep same implementation as vold to minimize path walking overhead
 */
std::string create_data_user_ce_path(const char* volume_uuid, userid_t userid) {
    std::string data(create_data_path(volume_uuid));
    if (volume_uuid == nullptr && userid == 0) {
        std::string legacy = StringPrintf("%s/data", data.c_str());
        struct stat sb;
        if (lstat(legacy.c_str(), &sb) == 0 && S_ISDIR(sb.st_mode)) {
            /* /data/data is dir, return /data/data for legacy system */
            return legacy;
        }
    }
    return StringPrintf("%s/user/%u", data.c_str(), userid);
}

/**
 * Create the path name for device encrypted user data for a certain userid.
 */
std::string create_data_user_de_path(const char* volume_uuid, userid_t userid) {
    std::string data(create_data_path(volume_uuid));
    return StringPrintf("%s/user_de/%u", data.c_str(), userid);
}

/**
 * Create the path name where sdk_sandbox data for all apps will be stored.
 * E.g. /data/misc_ce/0/sdksandbox
 */
std::string create_data_misc_sdk_sandbox_path(const char* uuid, bool isCeData, userid_t user) {
    std::string data(create_data_path(uuid));
    if (isCeData) {
        return StringPrintf("%s/misc_ce/%d/sdksandbox", data.c_str(), user);
    } else {
        return StringPrintf("%s/misc_de/%d/sdksandbox", data.c_str(), user);
    }
}

/**
 * Create the path name where code data for all codes in a particular app will be stored.
 * E.g. /data/misc_ce/0/sdksandbox/<package-name>
 */
std::string create_data_misc_sdk_sandbox_package_path(const char* volume_uuid, bool isCeData,
                                                      userid_t user, const char* package_name) {
    check_package_name(package_name);
    return StringPrintf("%s/%s",
                        create_data_misc_sdk_sandbox_path(volume_uuid, isCeData, user).c_str(),
                        package_name);
}

/**
 * Create the path name where sdk data for a particular sdk will be stored.
 * E.g. /data/misc_ce/0/sdksandbox/<package-name>/com.foo@randomstrings
 */
std::string create_data_misc_sdk_sandbox_sdk_path(const char* volume_uuid, bool isCeData,
                                                  userid_t user, const char* package_name,
                                                  const char* sub_dir_name) {
    CHECK(is_valid_filename(sub_dir_name));
    return StringPrintf("%s/%s",
                        create_data_misc_sdk_sandbox_package_path(volume_uuid, isCeData, user,
                                                                  package_name)
                                .c_str(),
                        sub_dir_name);
}

std::string create_data_misc_ce_rollback_base_path(const char* volume_uuid, userid_t user) {
    return StringPrintf("%s/misc_ce/%u/rollback", create_data_path(volume_uuid).c_str(), user);
}

std::string create_data_misc_de_rollback_base_path(const char* volume_uuid, userid_t user) {
    return StringPrintf("%s/misc_de/%u/rollback", create_data_path(volume_uuid).c_str(), user);
}

std::string create_data_misc_ce_rollback_path(const char* volume_uuid, userid_t user,
        int32_t snapshot_id) {
    return StringPrintf("%s/%d", create_data_misc_ce_rollback_base_path(volume_uuid, user).c_str(),
          snapshot_id);
}

std::string create_data_misc_de_rollback_path(const char* volume_uuid, userid_t user,
        int32_t snapshot_id) {
    return StringPrintf("%s/%d", create_data_misc_de_rollback_base_path(volume_uuid, user).c_str(),
          snapshot_id);
}

std::string create_data_misc_ce_rollback_package_path(const char* volume_uuid,
        userid_t user, int32_t snapshot_id, const char* package_name) {
    return StringPrintf("%s/%s",
           create_data_misc_ce_rollback_path(volume_uuid, user, snapshot_id).c_str(), package_name);
}

std::string create_data_misc_ce_rollback_package_path(const char* volume_uuid,
        userid_t user, int32_t snapshot_id, const char* package_name, ino_t ce_rollback_inode) {
    auto fallback = create_data_misc_ce_rollback_package_path(volume_uuid, user, snapshot_id,
            package_name);
    auto user_path = create_data_misc_ce_rollback_path(volume_uuid, user, snapshot_id);
    return resolve_ce_path_by_inode_or_fallback(user_path, ce_rollback_inode, fallback);
}

std::string create_data_misc_de_rollback_package_path(const char* volume_uuid,
        userid_t user, int32_t snapshot_id, const char* package_name) {
    return StringPrintf("%s/%s",
           create_data_misc_de_rollback_path(volume_uuid, user, snapshot_id).c_str(), package_name);
}

/**
 * Create the path name for media for a certain userid.
 */
std::string create_data_media_path(const char* volume_uuid, userid_t userid) {
    return StringPrintf("%s/media/%u", create_data_path(volume_uuid).c_str(), userid);
}

std::string create_data_media_package_path(const char* volume_uuid, userid_t userid,
        const char* data_type, const char* package_name) {
    return StringPrintf("%s/Android/%s/%s", create_data_media_path(volume_uuid, userid).c_str(),
            data_type, package_name);
}

std::string create_data_misc_legacy_path(userid_t userid) {
    return StringPrintf("%s/misc/user/%u", create_data_path(nullptr).c_str(), userid);
}

std::string create_primary_cur_profile_dir_path(userid_t userid) {
    return StringPrintf("%s/cur/%u", android_profiles_dir.c_str(), userid);
}

std::string create_primary_current_profile_package_dir_path(userid_t user,
        const std::string& package_name) {
    check_package_name(package_name.c_str());
    return StringPrintf("%s/%s",
            create_primary_cur_profile_dir_path(user).c_str(), package_name.c_str());
}

std::string create_primary_ref_profile_dir_path() {
    return StringPrintf("%s/ref", android_profiles_dir.c_str());
}

std::string create_primary_reference_profile_package_dir_path(const std::string& package_name) {
    check_package_name(package_name.c_str());
    return StringPrintf("%s/ref/%s", android_profiles_dir.c_str(), package_name.c_str());
}

std::string create_data_dalvik_cache_path() {
    return "/data/dalvik-cache";
}

std::string create_system_user_ce_path(userid_t userId) {
    return StringPrintf("%s/system_ce/%u", create_data_path(nullptr).c_str(), userId);
}

std::string create_system_user_ce_package_path(userid_t userId, const char* package_name) {
    check_package_name(package_name);
    return StringPrintf("%s/%s", create_system_user_ce_path(userId).c_str(), package_name);
}

std::vector<userid_t> get_known_users(const char* volume_uuid) {
    std::vector<userid_t> users;

    // We always have an owner
    users.push_back(0);

    std::string path(create_data_path(volume_uuid) + "/" + SECONDARY_USER_PREFIX);
    DIR* dir = opendir(path.c_str());
    if (dir == nullptr) {
        // Unable to discover other users, but at least return owner
        PLOG(ERROR) << "Failed to opendir " << path;
        return users;
    }

    struct dirent* ent;
    while ((ent = readdir(dir))) {
        if (ent->d_type != DT_DIR) {
            continue;
        }

        char* end;
        userid_t user = strtol(ent->d_name, &end, 10);
        if (*end == '\0' && user != 0) {
            LOG(DEBUG) << "Found valid user " << user;
            users.push_back(user);
        }
    }
    closedir(dir);

    return users;
}

long get_project_id(uid_t uid, long start_project_id_range) {
    return uid - AID_APP_START + start_project_id_range;
}

long get_pcc_project_id(uid_t uid, long start_project_id_range) {
    return uid - AID_PCC_COMPONENT_PROCESS_START + start_project_id_range;
}

bool IsLegacyUserdata(const std::string& path) {
    struct statfs s;
    if (statfs(path.c_str(), &s) != 0) {
        PLOG(WARNING) << "statfs failed for " << path;
        return false;
    }
    return (s.f_type == EXT4_SUPER_MAGIC);
}

int set_quota_project_id(const std::string& path, long project_id, bool set_inherit) {
    struct fsxattr fsx;
    android::base::unique_fd fd(TEMP_FAILURE_RETRY(open(path.c_str(), O_RDONLY | O_CLOEXEC)));
    if (fd == -1) {
        PLOG(ERROR) << "Failed to open " << path << " to set project id.";
        return -1;
    }

    if (ioctl(fd, FS_IOC_FSGETXATTR, &fsx) == -1) {
        PLOG(ERROR) << "Failed to get extended attributes for " << path << " to get project id.";
        return -1;
    }

    fsx.fsx_projid = project_id;
    if (ioctl(fd, FS_IOC_FSSETXATTR, &fsx) == -1) {
        int err = errno;
        if (IsLegacyUserdata(path) && (err == EINVAL || err == ENOTTY || err == EOPNOTSUPP)){
            LOG(WARNING) << "Project quota not supported on " << path
                         << " (errno=" << err << "), skipping for legacy userdata";
            return 0; // swallow
        }
        PLOG(ERROR) << "Failed to set project id on " << path;
        return -1;
    }
    if (set_inherit) {
        unsigned int flags;
        if (ioctl(fd, FS_IOC_GETFLAGS, &flags) == -1) {
            PLOG(ERROR) << "Failed to get flags for " << path << " to set project id inheritance.";
            return -1;
        }

        flags |= FS_PROJINHERIT_FL;

        if (ioctl(fd, FS_IOC_SETFLAGS, &flags) == -1) {
            PLOG(ERROR) << "Failed to set flags for " << path << " to set project id inheritance.";
            return -1;
        }
    }
    return 0;
}

namespace {

/**
 * Action to be taken by the directory walker after visiting an entry.
 */
enum class WalkAction {
    /// Continue normal traversal.
    CONTINUE,
    /// If the entry is a directory, do not recurse into it.
    SKIP_CHILDREN,
    /// Abort the entire traversal immediately.
    ABORT
};

/**
 * Represents a visited directory entry during traversal.
 */
struct WalkEntry {
    /// File descriptor of the parent directory containing this entry.
    int parent_fd;
    /// Relative name of the entry within the parent directory.
    const char* name;
    /// Cached stat information of the entry, obtained via fstatat(..., AT_SYMLINK_NOFOLLOW).
    const struct stat& stat;
};

/**
 * Recursively traverses a directory tree starting from a safely opened directory file descriptor.
 *
 * This helper mitigates TOCTOU (Time-of-Check to Time-of-Use) symlink attacks by operating
 * entirely on file descriptors (`openat`, `fstatat`, `fdopendir`) instead of path strings.
 * It never follows symlinks during traversal.
 *
 * It also enforces the XDEV boundary, preventing descent into different filesystems.
 *
 * @param dfd File descriptor of the directory to traverse. The function takes ownership
 *            of this file descriptor and will close it (via Fdopendir/closedir).
 * @param callback A callable object (lambda or functor) invoked for each entry.
 *                 It must match the signature: `WalkAction(const WalkEntry& entry, int subfd)`
 *                 Where `subfd` is a safely opened file descriptor to the entry if it is a
 *                 directory (or -1 otherwise). The callback does NOT own `subfd` and must
 *                 not close it.
 * @param base_dev The device ID (st_dev) of the root directory. Traversal will not descend
 *                 into any subdirectory residing on a different device (XDEV check).
 * @return true if the entire traversal completed successfully, or false if an error occurred.
 */
template <typename F>
bool traverse_dir_recursive(int dfd, const F& callback, dev_t base_dev) {
    // Wrap the raw file descriptor in unique_fd to ensure it is automatically
    // closed when we exit this scope.
    android::base::unique_fd dir_fd(dfd);

    // Fdopendir takes ownership of dir_fd. If it fails, Fdopendir closes
    // the file descriptor. If it succeeds, closedir(d) will close it.
    DIR* d = Fdopendir(std::move(dir_fd));
    if (d == nullptr) {
        PLOG(ERROR) << "Failed to fdopendir";
        return false;
    }

    struct dirent* de;
    bool success = true;
    while ((de = readdir(d))) {
        const char* name = de->d_name;
        if (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0'))) {
            continue;
        }

        // AT_SYMLINK_NOFOLLOW ensures we query the symlink itself, not its target.
        struct stat st;
        if (fstatat(dirfd(d), name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            PLOG(WARNING) << "Failed to stat " << name;
            continue;
        }

        WalkEntry entry{dirfd(d), name, st};

        if (S_ISDIR(st.st_mode)) {
            // O_NOFOLLOW prevents following symlinks if the directory was swapped
            // with a symlink after our fstatat check.
            int subfd = openat(dirfd(d), name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (subfd < 0) {
                PLOG(WARNING) << "Failed to openat " << name;
                continue;
            }

            // XDEV check: Do not descend into a different filesystem (mount point).
            if (st.st_dev != base_dev) {
                close(subfd);
                continue;
            }

            WalkAction action = callback(entry, subfd);
            if (action == WalkAction::ABORT) {
                close(subfd);
                success = false;
                break;
            } else if (action == WalkAction::SKIP_CHILDREN) {
                close(subfd);
                continue;
            }

            // traverse_dir_recursive takes ownership of subfd and will close it.
            if (!traverse_dir_recursive(subfd, callback, base_dev)) {
                success = false;
            }
        } else {
            WalkAction action = callback(entry, -1);
            if (action == WalkAction::ABORT) {
                success = false;
                break;
            }
        }
    }
    closedir(d); // Closes the underlying directory file descriptor safely.
    return success;
}

} // namespace

// Recursively calculates the size of a directory tree or a single file.
int calculate_tree_size(const std::string& path, int64_t* size, int32_t include_gid,
                        int32_t exclude_gid, bool exclude_apps) {
    int64_t matchedSize = 0;

    // Helper lambda to determine if an entry should be excluded from measurement
    // based on application UID/GID ranges.
    auto should_exclude = [&](int32_t uid, int32_t gid) {
        int32_t user_uid = multiuser_get_app_id(uid);
        int32_t user_gid = multiuser_get_app_id(gid);
        return exclude_apps &&
                ((user_uid >= AID_APP_START && user_uid <= AID_APP_END) ||
                 (user_gid >= AID_CACHE_GID_START && user_gid <= AID_CACHE_GID_END) ||
                 (user_gid >= AID_SHARED_GID_START && user_gid <= AID_SHARED_GID_END));
    };

    // Helper lambda to determine if an entry's GID matches our inclusion/exclusion filters.
    auto should_count = [&](int32_t gid) {
        if (include_gid != -1 && gid != include_gid) return false;
        if (exclude_gid != -1 && gid == exclude_gid) return false;
        return true;
    };

    // Open the root path. O_NOFOLLOW prevents following if the root itself is a symlink.
    android::base::unique_fd fd(open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
    if (fd.get() < 0) {
        if (errno == ELOOP) {
            // Root is a symlink. We cannot open it with O_NOFOLLOW, but we can safely
            // lstat it directly since we only measure it and do not traverse it.
            struct stat s;
            if (lstat(path.c_str(), &s) == 0) {
                if (should_exclude(s.st_uid, s.st_gid)) return 0;
                if (should_count(s.st_gid)) matchedSize += (s.st_blocks * 512);
                *size += matchedSize;
                return 0;
            }
        }
        if (errno != ENOENT) {
            PLOG(ERROR) << "Failed to open " << path;
        }
        return -1;
    }

    struct stat s;
    if (fstat(fd.get(), &s) != 0) {
        PLOG(ERROR) << "Failed to fstat " << path;
        return -1;
    }

    // Process the root entry itself.
    if (should_exclude(s.st_uid, s.st_gid)) {
        return 0;
    }
    if (should_count(s.st_gid)) {
        matchedSize += (s.st_blocks * 512);
    }

    // If the root is a directory, recursively walk and measure its contents.
    if (S_ISDIR(s.st_mode)) {
        auto callback = [&](const WalkEntry& entry, int) {
            if (should_exclude(entry.stat.st_uid, entry.stat.st_gid)) {
                // If excluded, skip traversing its children and do not measure it.
                return WalkAction::SKIP_CHILDREN;
            }
            if (should_count(entry.stat.st_gid)) {
                matchedSize += (entry.stat.st_blocks * 512);
            }
            return WalkAction::CONTINUE;
        };

        // Pass the root device ID to enforce the XDEV same-filesystem boundary.
        if (!traverse_dir_recursive(fd.release(), callback, s.st_dev)) {
            return -1;
        }
    }
#if MEASURE_DEBUG
    if ((include_gid == -1) && (exclude_gid == -1)) {
        LOG(DEBUG) << "Measured " << path << " size " << matchedSize;
    } else {
        LOG(DEBUG) << "Measured " << path << " size " << matchedSize << "; include " << include_gid
                   << " exclude " << exclude_gid;
    }
#endif
    *size += matchedSize;
    return 0;
}

/**
 * Checks whether the package name is valid. Returns -1 on error and
 * 0 on success.
 */
bool is_valid_package_name(const std::string& packageName) {
    // This logic is borrowed from PackageParser.java
    bool front = true;

    auto it = packageName.begin();
    for (; it != packageName.end() && *it != '-'; it++) {
        char c = *it;
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
            front = false;
            continue;
        }
        if (!front) {
            if ((c >= '0' && c <= '9') || c == '_') {
                continue;
            }
        }
        if (c == '.') {
            front = true;
            continue;
        }
        LOG(WARNING) << "Bad package character " << c << " in " << packageName;
        return false;
    }

    if (front) {
        LOG(WARNING) << "Missing separator in " << packageName;
        return false;
    }

    for (; it != packageName.end(); it++) {
        char c = *it;
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) continue;
        if ((c >= '0' && c <= '9') || c == '_' || c == '-' || c == '=') continue;
        LOG(WARNING) << "Bad suffix character " << c << " in " << packageName;
        return false;
    }

    return true;
}

static int _delete_dir_contents(DIR *d,
                                int (*exclusion_predicate)(const char *name, const int is_dir))
{
    int result = 0;
    struct dirent *de;
    int dfd;

    dfd = dirfd(d);

    if (dfd < 0) return -1;

    while ((de = readdir(d))) {
        const char *name = de->d_name;

            /* check using the exclusion predicate, if provided */
        if (exclusion_predicate && exclusion_predicate(name, (de->d_type == DT_DIR))) {
            continue;
        }

        if (de->d_type == DT_DIR) {
            int subfd;
            DIR *subdir;

                /* always skip "." and ".." */
            if (name[0] == '.') {
                if (name[1] == 0) continue;
                if ((name[1] == '.') && (name[2] == 0)) continue;
            }

            subfd = openat(dfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (subfd < 0) {
                ALOGE("Couldn't openat %s: %s\n", name, strerror(errno));
                result = -1;
                continue;
            }
            subdir = fdopendir(subfd);
            if (subdir == nullptr) {
                ALOGE("Couldn't fdopendir %s: %s\n", name, strerror(errno));
                close(subfd);
                result = -1;
                continue;
            }
            if (_delete_dir_contents(subdir, exclusion_predicate)) {
                result = -1;
            }
            closedir(subdir);
            if (unlinkat(dfd, name, AT_REMOVEDIR) < 0) {
                ALOGE("Couldn't unlinkat %s: %s\n", name, strerror(errno));
                result = -1;
            }
        } else {
            if (unlinkat(dfd, name, 0) < 0) {
                ALOGE("Couldn't unlinkat %s: %s\n", name, strerror(errno));
                result = -1;
            }
        }
    }

    return result;
}

int create_dir_if_needed(const std::string& pathname, mode_t perms) {
    struct stat st;

    int rc;
    if ((rc = stat(pathname.c_str(), &st)) != 0) {
        if (errno == ENOENT) {
            return mkdir(pathname.c_str(), perms);
        } else {
            return rc;
        }
    } else if (!S_ISDIR(st.st_mode)) {
        LOG(DEBUG) << pathname << " is not a folder";
        return -1;
    }

    mode_t actual_perms = st.st_mode & ALLPERMS;
    if (actual_perms != perms) {
        LOG(WARNING) << pathname << " permissions " << actual_perms << " expected " << perms;
        return -1;
    }

    return 0;
}

int delete_dir_contents(const std::string& pathname, bool ignore_if_missing) {
    return delete_dir_contents(pathname.c_str(), 0, nullptr, ignore_if_missing);
}

int delete_dir_contents_and_dir(const std::string& pathname, bool ignore_if_missing) {
    return delete_dir_contents(pathname.c_str(), 1, nullptr, ignore_if_missing);
}

/**
 * @brief Deletes the contents of a directory, and optionally the directory itself.
 *
 * This function safely opens the specified directory, iterates through its
 * contents, and deletes them. It uses `open()` with `O_NOFOLLOW` and `O_DIRECTORY`
 * to prevent Time-of-Check to Time-of-Use (TOCTOU) symlink traversal attacks,
 * ensuring the target is a genuine directory at the exact moment it is accessed.
 *
 * @param pathname The absolute path to the directory to be cleared.
 * @param also_delete_dir If non-zero, attempts to delete the directory itself
 *                        (via `rmdir`) after successfully emptying its contents.
 * @param exclusion_predicate A pointer to a callback function evaluated against
 *                            each item in the directory. If the predicate returns
 *                            a non-zero value for an item, that item is skipped.
 *                            Pass `nullptr` to delete everything.
 * @param ignore_if_missing If `true`, the function returns `0` (success)
 *                          silently if the target directory does not exist.
 *
 * @return `0` on success. On failure, returns a negative `errno` value
 *         (e.g., `-EACCES` for permission denied, `-ENOTDIR` if the target
 *         is not a directory or is a symlink).
 */
int delete_dir_contents(const char* pathname, int also_delete_dir,
                        int (*exclusion_predicate)(const char*, const int),
                        bool ignore_if_missing) {
    auto trace_name = StringPrintf("delete_dir_contents path=%s", pathname ? pathname : "null");
    ScopedTrace tracer(trace_name.c_str());

    int res = 0;
    DIR* d;

    // Protect against time-of-check to time-of-use by not following symlinks and enforcing
    // directories.
    int fd = open(pathname, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    d = (fd >= 0) ? fdopendir(fd) : nullptr;

    if (d == nullptr) {
        // Immediately save errno before making any other system calls that might modify it.
        int saved_errno = errno;

        if (fd >= 0) {
            close(fd); // Since fdopendir failed, close the original fd to avoid leaking it.
        }

        if (ignore_if_missing && (saved_errno == ENOENT)) {
            return 0;
        }
        ALOGE("Couldn't opendir %s: %s\n", pathname, strerror(saved_errno));
        return -saved_errno;
    }
    res = _delete_dir_contents(d, exclusion_predicate);
    closedir(d); // This also closes the consumed fd from the original open().

    if (also_delete_dir) {
        if (rmdir(pathname)) {
            ALOGE("Couldn't rmdir %s: %s\n", pathname, strerror(errno));
            res = -1;
        }
    }
    return res;
}

static std::string make_unique_name(std::string_view suffix) {
    static constexpr auto uuidStringSize = 36;

    uuid_t guid;
    uuid_generate(guid);

    std::string name;
    const auto suffixSize = suffix.size();
    name.reserve(uuidStringSize + suffixSize);

    name.resize(uuidStringSize);
    uuid_unparse(guid, name.data());
    name.append(suffix);

    return name;
}

static int rename_delete_dir_contents(const std::string& pathname,
                                      int (*exclusion_predicate)(const char*, const int),
                                      bool ignore_if_missing) {
    auto temp_dir_name = make_unique_name(deletedSuffix);
    auto temp_dir_path =
            base::StringPrintf("%s/%s", Dirname(pathname).c_str(), temp_dir_name.c_str());

    auto dir_to_delete = temp_dir_path.c_str();
    if (::rename(pathname.c_str(), dir_to_delete)) {
        if (ignore_if_missing && (errno == ENOENT)) {
            return 0;
        }
        ALOGE("Couldn't rename %s -> %s: %s \n", pathname.c_str(), dir_to_delete, strerror(errno));
        dir_to_delete = pathname.c_str();
    }

    return delete_dir_contents(dir_to_delete, 1, exclusion_predicate, ignore_if_missing);
}

bool is_renamed_deleted_dir(const std::string& path) {
    if (path.size() < deletedSuffix.size()) {
        return false;
    }
    std::string_view pathSuffix{path.c_str() + path.size() - deletedSuffix.size()};
    return pathSuffix == deletedSuffix;
}

int rename_delete_dir_contents_and_dir(const std::string& pathname, bool ignore_if_missing) {
    return rename_delete_dir_contents(pathname, nullptr, ignore_if_missing);
}

static auto open_dir(const char* dir) {
    struct DirCloser {
        void operator()(DIR* d) const noexcept { ::closedir(d); }
    };
    return std::unique_ptr<DIR, DirCloser>(::opendir(dir));
}

// Collects filename of subdirectories of given directory and passes it to the function
int foreach_subdir(const std::string& pathname, const std::function<void(const std::string&)> fn) {
    auto dir = open_dir(pathname.c_str());
    if (!dir) return -1;

    int dfd = dirfd(dir.get());
    if (dfd < 0) {
        ALOGE("Couldn't dirfd %s: %s\n", pathname.c_str(), strerror(errno));
        return -1;
    }

    struct dirent* de;
    while ((de = readdir(dir.get()))) {
        if (de->d_type != DT_DIR) {
            continue;
        }

        std::string name{de->d_name};
        // always skip "." and ".."
        if (name == "." || name == "..") {
            continue;
        }
        fn(name);
    }

    return 0;
}

void cleanup_invalid_package_dirs_under_path(const std::string& pathname) {
    auto dir = open_dir(pathname.c_str());
    if (!dir) {
        return;
    }
    int dfd = dirfd(dir.get());
    if (dfd < 0) {
        ALOGE("Couldn't dirfd %s: %s\n", pathname.c_str(), strerror(errno));
        return;
    }

    struct dirent* de;
    while ((de = readdir(dir.get()))) {
        if (de->d_type != DT_DIR) {
            continue;
        }

        std::string name{de->d_name};
        // always skip "." and ".."
        if (name == "." || name == "..") {
            continue;
        }

        if (is_renamed_deleted_dir(name) || !is_valid_filename(name) ||
            !is_valid_package_name(name)) {
            ALOGI("Deleting renamed or invalid data directory: %s\n", name.c_str());
            // Deleting the content.
            delete_dir_contents_fd(dfd, name.c_str());
            // Deleting the directory
            if (unlinkat(dfd, name.c_str(), AT_REMOVEDIR) < 0) {
                ALOGE("Couldn't unlinkat %s: %s\n", name.c_str(), strerror(errno));
            }
        }
    }
}

int delete_dir_contents_fd(int dfd, const char *name)
{
    int fd, res;
    DIR *d;

    fd = openat(dfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        ALOGE("Couldn't openat %s: %s\n", name, strerror(errno));
        return -1;
    }
    d = fdopendir(fd);
    if (d == nullptr) {
        ALOGE("Couldn't fdopendir %s: %s\n", name, strerror(errno));
        close(fd);
        return -1;
    }
    res = _delete_dir_contents(d, nullptr);
    closedir(d);
    return res;
}

static int _copy_owner_permissions(int srcfd, int dstfd)
{
    struct stat st;
    if (fstat(srcfd, &st) != 0) {
        return -1;
    }
    if (fchmod(dstfd, st.st_mode) != 0) {
        return -1;
    }
    return 0;
}

static int _copy_dir_files(int sdfd, int ddfd, uid_t owner, gid_t group)
{
    int result = 0;
    if (_copy_owner_permissions(sdfd, ddfd) != 0) {
        ALOGE("_copy_dir_files failed to copy dir permissions\n");
    }
    if (fchown(ddfd, owner, group) != 0) {
        ALOGE("_copy_dir_files failed to change dir owner\n");
    }

    DIR *ds = fdopendir(sdfd);
    if (ds == nullptr) {
        ALOGE("Couldn't fdopendir: %s\n", strerror(errno));
        return -1;
    }
    struct dirent *de;
    while ((de = readdir(ds))) {
        if (de->d_type != DT_REG) {
            continue;
        }

        const char *name = de->d_name;
        int fsfd = openat(sdfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        int fdfd = openat(ddfd, name, O_WRONLY | O_NOFOLLOW | O_CLOEXEC | O_CREAT, 0600);
        if (fsfd == -1 || fdfd == -1) {
            ALOGW("Couldn't copy %s: %s\n", name, strerror(errno));
        } else {
            if (_copy_owner_permissions(fsfd, fdfd) != 0) {
                ALOGE("Failed to change file permissions\n");
            }
            if (fchown(fdfd, owner, group) != 0) {
                ALOGE("Failed to change file owner\n");
            }

            char buf[8192];
            ssize_t size;
            while ((size = read(fsfd, buf, sizeof(buf))) > 0) {
                write(fdfd, buf, size);
            }
            if (size < 0) {
                ALOGW("Couldn't copy %s: %s\n", name, strerror(errno));
                result = -1;
            }
        }
        close(fdfd);
        close(fsfd);
    }

    return result;
}

int copy_dir_files(const char *srcname,
                   const char *dstname,
                   uid_t owner,
                   uid_t group)
{
    int res = 0;
    DIR *ds = nullptr;
    DIR *dd = nullptr;

    ds = opendir(srcname);
    if (ds == nullptr) {
        ALOGE("Couldn't opendir %s: %s\n", srcname, strerror(errno));
        return -errno;
    }

    mkdir(dstname, 0600);
    dd = opendir(dstname);
    if (dd == nullptr) {
        ALOGE("Couldn't opendir %s: %s\n", dstname, strerror(errno));
        closedir(ds);
        return -errno;
    }

    int sdfd = dirfd(ds);
    int ddfd = dirfd(dd);
    if (sdfd != -1 && ddfd != -1) {
        res = _copy_dir_files(sdfd, ddfd, owner, group);
    } else {
        res = -errno;
    }
    closedir(dd);
    closedir(ds);
    return res;
}

int64_t data_disk_free(const std::string& data_path) {
    struct statvfs sfs;
    if (statvfs(data_path.c_str(), &sfs) == 0) {
        return static_cast<int64_t>(sfs.f_bavail) * sfs.f_frsize;
    } else {
        PLOG(ERROR) << "Couldn't statvfs " << data_path;
        return -1;
    }
}

int get_path_inode(const std::string& path, ino_t *inode) {
    struct stat buf;
    memset(&buf, 0, sizeof(buf));
    if (stat(path.c_str(), &buf) != 0) {
        PLOG(WARNING) << "Failed to stat " << path;
        return -1;
    } else {
        *inode = buf.st_ino;
        return 0;
    }
}

/**
 * Write the inode of a specific child file into the given xattr on the
 * parent directory. This allows you to find the child later, even if its
 * name is encrypted.
 */
int write_path_inode(const std::string& parent, const char* name, const char* inode_xattr) {
    ino_t inode = 0;
    uint64_t inode_raw = 0;
    auto path = StringPrintf("%s/%s", parent.c_str(), name);

    if (get_path_inode(path, &inode) != 0) {
        // Path probably doesn't exist yet; ignore
        return 0;
    }

    // Check to see if already set correctly
    if (getxattr(parent.c_str(), inode_xattr, &inode_raw, sizeof(inode_raw)) == sizeof(inode_raw)) {
        if (inode_raw == inode) {
            // Already set correctly; skip writing
            return 0;
        } else {
            PLOG(WARNING) << "Mismatched inode value; found " << inode
                    << " on disk but marked value was " << inode_raw << "; overwriting";
        }
    }

    inode_raw = inode;
    if (setxattr(parent.c_str(), inode_xattr, &inode_raw, sizeof(inode_raw), 0) != 0 && errno != EOPNOTSUPP) {
        PLOG(ERROR) << "Failed to write xattr " << inode_xattr << " at " << parent;
        return -1;
    } else {
        return 0;
    }
}

/**
 * @brief Resolves the path of a specific child directory by reading its inode
 *        from the parent directory's extended attributes (xattrs).
 *
 * This is primarily used to quickly locate directories like "cache" or "code_cache"
 * whose actual filesystem names might be scrambled by File-Based Encryption (FBE).
 * By storing the original inode in an xattr on the parent, the system can scan
 * the parent directory and find the matching child regardless of its encrypted name.
 *
 * @note **Security Mitigation:** This function includes protections against
 * inode-reuse symlink attacks. While iterating through the parent directory,
 * it explicitly ignores symbolic links (`DT_LNK`). This ensures that if the
 * original cache directory is deleted and an attacker immediately replaces it
 * with a malicious symlink that happens to be assigned the same recycled inode
 * by the filesystem, this function will safely ignore it and use the fallback.
 *
 * @param parent The absolute path of the parent directory.
 * @param name The plaintext name of the target child directory (e.g., "cache").
 *             This is used to construct a fallback path if inode resolution fails.
 * @param inode_xattr The specific extended attribute key containing the target
 *                    inode (e.g., kXattrInodeCache).
 *
 * @return std::string The successfully resolved path matching the inode. If the
 *         inode cannot be read, the directory cannot be opened, or the inode
 *         is not found, it returns a constructed fallback path ("parent/name").
 */
std::string read_path_inode(const std::string& parent, const char* name, const char* inode_xattr) {
    ino_t inode = 0;
    uint64_t inode_raw = 0;
    auto fallback = StringPrintf("%s/%s", parent.c_str(), name);

    // Lookup the inode value written earlier
    if (getxattr(parent.c_str(), inode_xattr, &inode_raw, sizeof(inode_raw)) == sizeof(inode_raw)) {
        inode = inode_raw;
    }

    // For testing purposes, rely on the inode when defined; this could be
    // optimized to use access() in the future.
    if (inode != 0) {
        DIR* dir = opendir(parent.c_str());
        if (dir == nullptr) {
            PLOG(ERROR) << "Failed to opendir " << parent;
            return fallback;
        }

        struct dirent* ent;
        while ((ent = readdir(dir))) {
            // Always skip the current and parent directories
            if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;

            // Defense in depth: we are looking for a directory, so skip symlinks.
            // This prevents false positives if the filesystem reuses a freed inode
            // for a newly created malicious symlink.
            if (ent->d_type == DT_LNK) continue;

            if (ent->d_ino == inode) {
                auto resolved = StringPrintf("%s/%s", parent.c_str(), ent->d_name);
#if DEBUG_XATTRS
                if (resolved != fallback) {
                    LOG(DEBUG) << "Resolved path " << resolved << " for inode " << inode
                               << " instead of " << fallback;
                }
#endif
                closedir(dir);
                return resolved;
            }
        }
        LOG(WARNING) << "Failed to resolve inode " << inode << "; using " << fallback;
        closedir(dir);
        return fallback;
    } else {
        return fallback;
    }
}

void remove_path_xattr(const std::string& path, const char* inode_xattr) {
    if (removexattr(path.c_str(), inode_xattr) && errno != ENODATA) {
        PLOG(ERROR) << "Failed to remove xattr " << inode_xattr << " at " << path;
    }
}

bool getRestoreconInProgress(const std::string& path) {
    bool inProgress = false;
    // getxattr returns signed ssize_t; cast sizeof to ssize_t to prevent -Wsign-compare warnings.
    ssize_t size =
            getxattr(path.c_str(), kXattrRestoreconInProgress, &inProgress, sizeof(inProgress));
    if (size != static_cast<ssize_t>(sizeof(inProgress))) {
        if (size < 0 && errno != ENODATA) {
            PLOG(ERROR) << "Failed to check in-progress restorecon for " << path;
        } else if (size >= 0) {
            LOG(ERROR) << "Unexpected size for in-progress restorecon flag on " << path;
        }
        return false;
    }
    return inProgress;
}

RestoreconInProgress::RestoreconInProgress(const std::string& path) : mPath(path) {
    bool inProgress = true;
    if (setxattr(mPath.c_str(), kXattrRestoreconInProgress, &inProgress, sizeof(inProgress), 0) !=
        0) {
        PLOG(ERROR) << "Failed to set in-progress restorecon for " << path;
    }
}

RestoreconInProgress::~RestoreconInProgress() {
    if (removexattr(mPath.c_str(), kXattrRestoreconInProgress) < 0 && errno != ENODATA) {
        PLOG(ERROR) << "Failed to clear in-progress restorecon for " << mPath;
    }
}

/**
 * Validate that the path is valid in the context of the provided directory.
 * The path is allowed to have at most one subdirectory and no indirections
 * to top level directories (i.e. have "..").
 */
static int validate_path(const std::string& dir, const std::string& path, int maxSubdirs) {
    // Argument check
    if (dir.find('/') != 0 || dir.rfind('/') != dir.size() - 1
            || dir.find("..") != std::string::npos) {
        LOG(ERROR) << "Invalid directory " << dir;
        return -1;
    }

    if (path.compare(0, dir.size(), dir) != 0) {
        // Common case, path isn't under directory
        return -1;
    }

    // Count number of subdirectories and invalidate ".." subdirectories
    auto last = dir.size();
    auto pos = path.find('/', last);
    int count = 0;
    while (pos != std::string::npos) {
        if (pos > last + 1) {
            count++;
        }
        if (path.substr(last, pos - last) == "..") {
            LOG(ERROR) << "Invalid path " << path;
            return -1;
        }
        last = pos + 1;
        pos = path.find('/', last);
    }
    if (path.substr(last, path.size() - last) == "..") {
        LOG(ERROR) << "Invalid path " << path;
        return -1;
    }

    if (count > maxSubdirs) {
        LOG(ERROR) << "Invalid path depth " << path << " when tested against " << dir;
        return -1;
    }

    return 0;
}

/**
 * Check whether path points to a valid path for an APK file. The path must
 * begin with a whitelisted prefix path and must be no deeper than |maxSubdirs| within
 * that path. Returns -1 when an invalid path is encountered and 0 when a valid path
 * is encountered.
 */
static int validate_apk_path_internal(const std::string& path, int maxSubdirs) {
    if (validate_path(android_app_dir, path, maxSubdirs) == 0) {
        return 0;
    } else if (validate_path(android_staging_dir, path, maxSubdirs) == 0) {
        return 0;
    } else if (validate_path(android_app_private_dir, path, maxSubdirs) == 0) {
        return 0;
    } else if (validate_path(android_app_ephemeral_dir, path, maxSubdirs) == 0) {
        return 0;
    } else if (validate_path(android_asec_dir, path, maxSubdirs) == 0) {
        return 0;
    } else if (android::base::StartsWith(path, android_mnt_expand_dir)) {
        // Rewrite the path as if it were on internal storage, and test that
        size_t end = path.find('/', android_mnt_expand_dir.size() + 1);
        if (end != std::string::npos) {
            auto modified = path;
            modified.replace(0, end + 1, android_data_dir);
            return validate_apk_path_internal(modified, maxSubdirs);
        }
    } else if (property_get_bool("ro.debuggable", false) &&
               validate_path("/data/local/tmp/", path, maxSubdirs + 2) == 0) {
        // Permit APK paths under /data/local/tmp/ on debuggable builds to support unit tests
        // and local testing environments.
        return 0;
    }
    return -1;
}

int validate_apk_path(const char* path) {
    return validate_apk_path_internal(path, 2 /* maxSubdirs */);
}

int validate_apk_path_subdirs(const char* path) {
    return validate_apk_path_internal(path, 4 /* maxSubdirs */);
}

int ensure_config_user_dirs(userid_t userid) {
    ScopedTrace tracer(StringPrintf("ensure_config_user_dirs userId=%d", userid).c_str());

    // writable by system, readable by any app within the same user
    const int uid = multiuser_get_uid(userid, AID_SYSTEM);
    const int gid = multiuser_get_uid(userid, AID_EVERYBODY);

    // Ensure /data/misc/user/<userid> exists
    auto path = create_data_misc_legacy_path(userid);

    ScopedTrace tracer_dir("fs_prepare_dir");
    return fs_prepare_dir(path.c_str(), 0750, uid, gid);
}

// Prepares an app cache directory, creating it if missing or fixing its
// ownership (GID) and permissions (mode) if they mismatch (e.g., during a platform upgrade).
int prepare_app_cache_dir(const std::string& parent, const char* name, mode_t target_mode,
                          uid_t uid, gid_t gid) {
    auto path = StringPrintf("%s/%s", parent.c_str(), name);
    struct stat st;
    if (stat(path.c_str(), &st) != 0) {
        if (errno == ENOENT) {
            // This is fine, just create it
            if (fs_prepare_dir_strict(path.c_str(), target_mode, uid, gid) != 0) {
                PLOG(ERROR) << "Failed to prepare " << path;
                return -1;
            } else {
                return 0;
            }
        } else {
            PLOG(ERROR) << "Failed to stat " << path;
            return -1;
        }
    }

    mode_t actual_mode = st.st_mode & (S_IRWXU | S_IRWXG | S_IRWXO | S_ISGID);
    if (st.st_uid != uid) {
        // Mismatched UID is real trouble; we can't recover
        LOG(ERROR) << "Mismatched UID at " << path << ": found " << st.st_uid
                << " but expected " << uid;
        return -1;
    } else if (st.st_gid == gid && actual_mode == target_mode) {
        // Everything looks good!
        return 0;
    } else {
        // Mismatched GID/mode is recoverable; fall through to update
        LOG(DEBUG) << "Mismatched cache GID/mode at " << path << ": found " << st.st_gid
                << "/" << actual_mode << " but expected " << gid << "/" << target_mode;
    }

    // Directory is owned correctly, but GID or mode mismatch means it's
    // probably a platform upgrade so we need to fix them
    // Open the cache directory safely. O_NOFOLLOW prevents following symlinks.
    // O_DIRECTORY ensures we fail immediately if the path is not a directory.
    android::base::unique_fd fd(
            open(path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (fd.get() < 0) {
        PLOG(ERROR) << "Failed to open " << path;
        return -1;
    }

    struct stat st_fd;
    if (fstat(fd.get(), &st_fd) != 0) {
        PLOG(ERROR) << "Failed to fstat " << path;
        return -1;
    }

    // Mismatched UID is fatal and cannot be safely recovered.
    if (st_fd.st_uid != uid) {
        LOG(ERROR) << "Mismatched UID at " << path << ": found " << st_fd.st_uid << " but expected "
                   << uid;
        return -1;
    }

    // Fix up the base directory's permissions and ownership first.
    if (fchmod(fd.get(), target_mode) != 0) {
        PLOG(WARNING) << "Failed to fchmod " << path;
    }
    if (fchown(fd.get(), -1, gid) != 0) {
        PLOG(WARNING) << "Failed to fchown " << path;
    }

    // Walk and fix up all contents recursively.
    auto callback = [&](const WalkEntry& entry, int subfd) {
        if (S_ISDIR(entry.stat.st_mode)) {
            // For subdirectories, apply chmod and chown to the safely opened file descriptor.
            if (fchmod(subfd, target_mode) != 0) {
                PLOG(WARNING) << "Failed to fchmod " << entry.name;
            }
            if (fchown(subfd, -1, gid) != 0) {
                PLOG(WARNING) << "Failed to fchown " << entry.name;
            }
        } else {
            // For non-directories (files, symlinks), use fchownat with AT_SYMLINK_NOFOLLOW
            // to ensure we change the ownership of the entry itself (e.g., the symlink),
            // and never follow it to a target outside the directory tree.
            if (fchownat(entry.parent_fd, entry.name, -1, gid, AT_SYMLINK_NOFOLLOW) != 0) {
                PLOG(WARNING) << "Failed to fchownat " << entry.name;
            }
        }
        return WalkAction::CONTINUE;
    };

    // Pass the root device ID to enforce the XDEV same-filesystem boundary.
    if (!traverse_dir_recursive(fd.release(), callback, st_fd.st_dev)) {
        return -1;
    }
    return 0;
}

static const char* kProcFilesystems = "/proc/filesystems";
bool supports_sdcardfs() {
    if (!property_get_bool("external_storage.sdcardfs.enabled", true))
        return false;
    std::string supported;
    if (!android::base::ReadFileToString(kProcFilesystems, &supported)) {
        PLOG(ERROR) << "Failed to read supported filesystems";
        return false;
    }
    return supported.find("sdcardfs\n") != std::string::npos;
}

int64_t get_occupied_app_space_external(const std::string& uuid, int32_t userId, int32_t appId) {
    static const bool supportsSdcardFs = supports_sdcardfs();

    if (supportsSdcardFs) {
        int extGid = multiuser_get_ext_gid(userId, appId);

        if (extGid == -1) {
            return -1;
        }

        return GetOccupiedSpaceForGid(uuid, extGid);
    } else {
        uid_t uid = multiuser_get_uid(userId, appId);
        long projectId = uid - AID_APP_START + PROJECT_ID_EXT_DATA_START;
        return GetOccupiedSpaceForProjectId(uuid, projectId);
    }
}
int64_t get_occupied_app_cache_space_external(const std::string& uuid, int32_t userId, int32_t appId) {
    static const bool supportsSdcardFs = supports_sdcardfs();

    if (supportsSdcardFs) {
        int extCacheGid = multiuser_get_ext_cache_gid(userId, appId);

        if (extCacheGid == -1) {
            return -1;
        }

        return GetOccupiedSpaceForGid(uuid, extCacheGid);
    } else {
        uid_t uid = multiuser_get_uid(userId, appId);
        long projectId = uid - AID_APP_START + PROJECT_ID_EXT_CACHE_START;
        return GetOccupiedSpaceForProjectId(uuid, projectId);
    }
}

bool is_path_normalized(std::string_view path) {
    if (path.empty()) return true;

    if (path.find("//") != std::string_view::npos) return false;

    if (path.size() > 1 && path.back() == '/') return false;

    size_t start = 0;
    while (start <= path.size()) {
        size_t end = path.find('/', start);
        size_t len = (end == std::string_view::npos) ? path.size() - start : end - start;
        std::string_view component = path.substr(start, len);

        if (component == "." || component == "..") {
            return false;
        }

        if (end == std::string_view::npos) break;
        start = end + 1;
    }

    return true;
}

// Splits an app data path into two sub-components: a trusted root path, and a package-specific path
// Eg '/data/user/0/com.foo/bar' will be split in `/data/user/0` and '/com.foo/bar'
std::pair<std::string, std::string> split_app_data_path(const char* uuid, userid_t userId,
                                                        const std::string& path) {
    if (!is_path_normalized(path)) {
        LOG(ERROR) << "Rejecting non-normalized path: " << path;
        return {};
    }

    std::vector<std::string> candidates = {
            create_data_user_ce_path(uuid, userId),
            create_data_user_de_path(uuid, userId),
    };
    if (userId == 0 && uuid == nullptr) {
        // For user 0 and internal, create_data_user_ce returns the legacy '/data/data' path
        candidates.push_back("/data/user/0");
    }

    std::string best_match;
    for (const auto& cand : candidates) {
        if (StartsWith(path, cand) && cand.length() > best_match.length()) {
            best_match = cand;
        }
    }
    if (best_match.empty()) {
        return {};
    }

    // Return the root and the substring starting immediately after the root
    return {best_match, path.substr(best_match.length())};
}

// Traverses a path recursively, starting from root. All components under root are
// traversed not following symlinks. Optionally, if `create` is set, directories
// under root that do not exist yet will be created.
static unique_fd traverse_path_recursive(const std::string& path, const std::string& root,
                                         bool create, mode_t mode, uid_t uid, gid_t gid,
                                         bool stop_at_parent, std::string* basename) {
    if (root.empty() || !StartsWith(path, root)) {
        errno = EINVAL;
        return unique_fd(-1);
    }

    unique_fd dfd(open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (dfd.get() < 0) return unique_fd(-1);

    std::string suffix = path.substr(root.length());
    if (suffix.empty() || suffix == "/") {
        if (basename) *basename = "";
        return dfd;
    }

    // Skip leading slash
    size_t start = (suffix[0] == '/') ? 1 : 0;
    std::vector<std::string> components = Split(suffix.substr(start), "/");
    size_t count = components.size();
    if (stop_at_parent) {
        if (count == 0) {
            errno = EINVAL;
            return unique_fd(-1);
        }
        if (basename) *basename = components.back();
        count--;
    }

    for (size_t i = 0; i < count; ++i) {
        const auto& component = components[i];
        if (component.empty()) continue;

        bool created = false;
        if (create) {
            if (mkdirat(dfd.get(), component.c_str(), mode) == 0) {
                created = true;
            } else if (errno != EEXIST) {
                return unique_fd(-1);
            }
        }

        unique_fd next_fd(openat(dfd.get(), component.c_str(),
                                 O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
        if (next_fd.get() < 0) return unique_fd(-1);

        if (created) {
            if (fchown(next_fd.get(), uid, gid) != 0) {
                PLOG(WARNING) << "Failed to fchown " << component;
            }
            if (fchmod(next_fd.get(), mode) != 0) {
                PLOG(WARNING) << "Failed to fchmod " << component;
            }
        }
        dfd = std::move(next_fd);
    }
    return dfd;
}

unique_fd open_path_recursive(const std::string& path, const std::string& root) {
    return traverse_path_recursive(path, root, false, 0, -1, -1, false, nullptr);
}

unique_fd open_parent_recursive(const std::string& path, const std::string& root,
                                std::string* basename) {
    return traverse_path_recursive(path, root, false, 0, -1, -1, true, basename);
}

// Recursively creates directories, starting from root
unique_fd mkdirs_recursive(const std::string& path, const std::string& root, uid_t uid, gid_t gid,
                           mode_t mode) {
    return traverse_path_recursive(path, root, true, mode, uid, gid, false, nullptr);
}

bool copy_simple_file(int src_fd, int dst_fd, uid_t uid, gid_t gid, mode_t mode, size_t size,
                      std::function<void(const char* msg)> errorHandler) {
    loff_t in_off = 0;
    loff_t out_off = 0;
    size_t remaining = size;
    while (remaining > 0) {
        ssize_t copied = copy_file_range(src_fd, &in_off, dst_fd, &out_off, remaining, 0);
        if (copied < 0) {
            errorHandler("Failed to copy_file_range");
            return false;
        }
        if (copied == 0) break;
        remaining -= copied;
    }

    if (fchown(dst_fd, uid, gid) != 0) {
        errorHandler("Failed to fchown dest");
        return false;
    }
    if (fchmod(dst_fd, mode & 07777) != 0) {
        errorHandler("Failed to fchmod dest");
        return false;
    }
    return true;
}

/**
 * Recursively chown the given fd and all its children.
 */
void chown_recursive(int fd, uid_t uid, gid_t gid, const std::string& absolute_path,
                     std::vector<std::string>* failed_files) {
    auto fail = [&](const std::string& path) { failed_files->push_back(path); };

    if (fchown(fd, uid, gid) != 0) {
        PLOG(WARNING) << "Failed to fchown fd " << fd << " at " << absolute_path;
        fail(absolute_path);
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISDIR(st.st_mode)) {
        return;
    }

    std::function<void(int, const std::string&)> chown_recursive_at;
    chown_recursive_at = [&](int dfd, const std::string& parent_path) {
        android::base::unique_fd dir_fd(dup(dfd));
        if (dir_fd.get() < 0) {
            PLOG(WARNING) << "dup failed";
            fail(parent_path);
            return;
        }
        DIR* d = Fdopendir(std::move(dir_fd));
        if (d == nullptr) {
            PLOG(WARNING) << "Failed to fdopendir";
            fail(parent_path);
            return;
        }

        struct dirent* de;
        while ((de = readdir(d))) {
            const char* name = de->d_name;
            if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) continue;

            std::string path = parent_path + "/" + name;
            struct stat st;
            if (fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
                PLOG(WARNING) << "Failed to stat " << name;
                fail(path);
                continue;
            }

            if (S_ISLNK(st.st_mode)) continue;

            if (fchownat(dfd, name, uid, gid, AT_SYMLINK_NOFOLLOW) != 0) {
                PLOG(WARNING) << "Failed to fchownat " << name;
                fail(path);
            }

            if (S_ISDIR(st.st_mode)) {
                android::base::unique_fd sub_fd(
                        openat(dfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
                if (sub_fd.get() != -1) {
                    chown_recursive_at(sub_fd.get(), path);
                } else {
                    PLOG(WARNING) << "Failed to openat " << name;
                    fail(path);
                }
            }
        }
        closedir(d);
    };

    chown_recursive_at(fd, absolute_path);
}

}  // namespace installd
}  // namespace android
