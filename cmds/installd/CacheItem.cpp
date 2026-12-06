/*
 * Copyright (C) 2017 The Android Open Source Project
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

#include "CacheItem.h"

#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <sys/xattr.h>

#include <android-base/logging.h>
#include <android-base/stringprintf.h>
#include <android-base/unique_fd.h>

#include "utils.h"

using android::base::StringPrintf;

namespace android {
namespace installd {

CacheItem::CacheItem(FTSENT* p, const std::string& root) : mRoot(root) {
    level = p->fts_level;
    directory = S_ISDIR(p->fts_statp->st_mode);
    size = p->fts_statp->st_blocks * 512;
    modified = p->fts_statp->st_mtime;

    mParent = static_cast<CacheItem*>(p->fts_parent->fts_pointer);
    if (mParent) {
        group = mParent->group;
        tombstone = mParent->tombstone;
        mName = p->fts_name;
        mName.insert(0, "/");
    } else {
        group = false;
        tombstone = false;
        mName = p->fts_path;
    }
}

CacheItem::~CacheItem() {
}

std::string CacheItem::toString() {
    return StringPrintf("%s size=%" PRId64 " mod=%ld", buildPath().c_str(), size, modified);
}

std::string CacheItem::buildPath() {
    std::string res = mName;
    CacheItem* parent = mParent;
    while (parent) {
        res.insert(0, parent->mName);
        parent = parent->mParent;
    }
    return res;
}

/**
 * Recursively and safely purges the contents of a directory.
 *
 * This function traverses the directory tree using file-descriptor-based
 * operations (openat, fstatat, unlinkat) to prevent TOCTOU symlink swapping
 * attacks. It does not follow symlinks during traversal.
 *
 * If `inherited_tombstone` is true, regular files are truncated to 0 bytes
 * (keeping the file as a tombstone) instead of being deleted. Directories
 * and symlinks are always deleted.
 *
 * If a subdirectory has the `user.cache_tombstone` xattr set, it and its
 * descendants will be treated as tombstoned.
 *
 * @param dfd File descriptor of the directory to purge. This function takes
 *            ownership of this file descriptor and will close it (via closedir).
 * @param inherited_tombstone True if parent directory was marked as tombstone.
 * @param base_dev The device ID of the root directory, used to enforce XDEV boundary.
 * @return 0 on success, or -1 if any error occurred during purging.
 */
static int safe_purge_dir(int dfd, bool inherited_tombstone, dev_t base_dev) {
    android::base::unique_fd dir_fd(dfd);
    DIR* d = android::base::Fdopendir(std::move(dir_fd));
    if (d == nullptr) {
        PLOG(WARNING) << "Failed to fdopendir";
        return -1;
    }

    int res = 0;
    struct dirent* de;
    while ((de = readdir(d))) {
        const char* name = de->d_name;
        if (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0'))) {
            continue;
        }

        struct stat st;
        if (fstatat(dirfd(d), name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            PLOG(WARNING) << "Failed to stat " << name;
            res = -1;
            continue;
        }

        if (S_ISDIR(st.st_mode)) {
            int subfd = openat(dirfd(d), name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (subfd < 0) {
                PLOG(WARNING) << "Failed to openat " << name;
                res = -1;
                continue;
            }

            if (st.st_dev != base_dev) {
                close(subfd);
                continue;
            }

            // Check if this directory is marked as tombstone
            bool tombstone = inherited_tombstone ||
                    (fgetxattr(subfd, kXattrCacheTombstone, nullptr, 0) >= 0);

            // safe_purge_dir takes ownership of subfd and will close it.
            if (safe_purge_dir(subfd, tombstone, base_dev) != 0) {
                res = -1;
            }

            if (!tombstone) {
                if (unlinkat(dirfd(d), name, AT_REMOVEDIR) != 0 && errno != ENOENT) {
                    PLOG(WARNING) << "Failed to rmdir " << name;
                    res = -1;
                }
            }
        } else if (S_ISREG(st.st_mode)) {
            if (inherited_tombstone) {
                // Open the file for truncation.
                // - O_NOFOLLOW: prevents following symlinks if the file was swapped
                //   with a symlink (mitigates path traversal).
                // - O_NONBLOCK: prevents blocking if the file was swapped with a
                //   FIFO (mitigates denial of service hang).
                int fd = openat(dirfd(d), name, O_WRONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
                if (fd >= 0) {
                    if (ftruncate(fd, 0) != 0) {
                        PLOG(WARNING) << "Failed to truncate " << name;
                        res = -1;
                    }
                    close(fd);
                } else {
                    // Ignore ENOENT (concurrent deletion), ELOOP (symlink encountered),
                    // and ENXIO (FIFO without reader when using O_NONBLOCK).
                    if (errno != ENOENT && errno != ELOOP && errno != ENXIO) {
                        PLOG(WARNING) << "Failed to open " << name;
                        res = -1;
                    }
                }
            } else {
                if (unlinkat(dirfd(d), name, 0) != 0 && errno != ENOENT) {
                    PLOG(WARNING) << "Failed to unlink " << name;
                    res = -1;
                }
            }
        } else {
            // Symlink or other special file.
            // We always unlink symlinks.
            if (unlinkat(dirfd(d), name, 0) != 0 && errno != ENOENT) {
                PLOG(WARNING) << "Failed to unlink " << name;
                res = -1;
            }
        }
    }
    closedir(d);
    return res;
}

int CacheItem::purge() {
    int res = 0;
    auto path = buildPath();
    if (directory) {
        android::base::unique_fd fd = open_path_recursive(path, mRoot);
        if (fd.get() < 0) {
            PLOG(WARNING) << "Failed to open " << path;
            return -1;
        }

        struct stat s;
        if (fstat(fd.get(), &s) != 0) {
            PLOG(WARNING) << "Failed to fstat " << path;
            return -1;
        }

        // safe_purge_dir takes ownership of fd, so we must release it.
        res = safe_purge_dir(fd.release(), tombstone, s.st_dev);

        if (res == 0 && !tombstone) {
            std::string basename;
            android::base::unique_fd parent_fd = open_parent_recursive(path, mRoot, &basename);
            if (parent_fd.get() >= 0) {
                if (unlinkat(parent_fd.get(), basename.c_str(), AT_REMOVEDIR) != 0 &&
                    errno != ENOENT) {
                    PLOG(WARNING) << "Failed to rmdir " << path;
                    res = -1;
                }
            } else {
                PLOG(WARNING) << "Failed to open parent of " << path << " for rmdir";
                res = -1;
            }
        }
    } else {
        std::string basename;
        android::base::unique_fd parent_fd = open_parent_recursive(path, mRoot, &basename);
        if (parent_fd.get() < 0) {
            PLOG(WARNING) << "Failed to open parent of " << path;
            return -1;
        }

        if (tombstone) {
            // Open the file for truncation.
            // - O_NOFOLLOW: prevents following symlinks (mitigates path traversal).
            // - O_NONBLOCK: prevents blocking if the file is a FIFO (mitigates DoS hang).
            int fd = openat(parent_fd.get(), basename.c_str(),
                            O_WRONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
            if (fd >= 0) {
                if (ftruncate(fd, 0) != 0) {
                    PLOG(WARNING) << "Failed to truncate " << path;
                    res = -1;
                }
                close(fd);
            } else {
                // Ignore ENOENT (concurrent deletion), ELOOP (symlink), and ENXIO (FIFO without
                // reader).
                if (errno != ENOENT && errno != ELOOP && errno != ENXIO) {
                    PLOG(WARNING) << "Failed to open " << path;
                    res = -1;
                }
            }
        } else {
            if (unlinkat(parent_fd.get(), basename.c_str(), 0) != 0 && errno != ENOENT) {
                PLOG(WARNING) << "Failed to unlink " << path;
                res = -1;
            }
        }
    }
    return res;
}

}  // namespace installd
}  // namespace android
