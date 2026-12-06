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

#include "RenderEngineTestUtils.h"

#include <dirent.h>
#include <errno.h>
#include <stdlib.h>
#include <unistd.h>

#include "log/log_main.h"

namespace android::renderengine::testutils {

namespace {

bool folder_exists(const std::string& folderName) {
    DIR* dir = opendir(folderName.c_str());
    if (dir) {
        closedir(dir);
        return true;
    }
    return false;
}

/**
 * Attempts to delete the given file, return true if either the deletion was successful or
 * the file did not exist.
 */
bool delete_file(const std::string& filePath) {
    int deleteResult = remove(filePath.c_str());
    return 0 == deleteResult || ENOENT == errno;
}

} // anonymous namespace

AutoTestCleaner::AutoTestCleaner(const std::string& fileName) {
    std::string externalStorageFolder = getenv("EXTERNAL_STORAGE");

    if (externalStorageFolder.empty() || fileName.empty()) {
        ALOGE("Incomplete test file name - %s %s",
              externalStorageFolder.empty() ? "*missing-folder*" : externalStorageFolder.c_str(),
              fileName.empty() ? "*missing-filename*" : fileName.c_str());
        return;
    }

    if (!folder_exists(externalStorageFolder)) {
        ALOGE("External storage folder is not available (%s)", externalStorageFolder.c_str());
        return;
    }

    mFullName = externalStorageFolder + fileName;
}

AutoTestCleaner::~AutoTestCleaner() {
    this->cleanUpTestDir();
}

bool AutoTestCleaner::cleanUpTestDir() const {
    if (mFullName.empty()) {
        return false;
    }

    // try to clean up the test file
    if (!delete_file(mFullName)) {
        ALOGE("File deletion failed (%s)", mFullName.c_str());
        return false;
    }
    return true;
}

bool AutoTestCleaner::fileExists() const {
    if (mFullName.empty()) {
        return false;
    }

    return 0 == access(mFullName.c_str(), F_OK);
}

bool AutoTestCleaner::fileDoesNotExist() const {
    if (mFullName.empty()) {
        return false;
    }

    if (access(mFullName.c_str(), F_OK) != 0) {
        if (errno == ENOENT) {
            return true;
        }
    }
    return false;
}

} // namespace android::renderengine::testutils