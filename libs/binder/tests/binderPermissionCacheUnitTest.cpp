#include <android_os_binder_flags.h>
#include <binder/IPermissionController.h>
#include <binder/IServiceManager.h>
#include <binder/PermissionCache.h>
#include <fakeservicemanager/FakeServiceManager.h>
#include <gtest/gtest.h>
#include <linux/memfd.h>
#include <sys/mman.h>
#include <syscall.h>
#include <unistd.h>
#include <utils/String16.h>
#include <atomic>
#include <cstdint>
#include <vector>

using namespace android;

class MockPermissionController : public BnPermissionController {
public:
    MockPermissionController() {
        fd = syscall(__NR_memfd_create, "permission_cache_test", MFD_CLOEXEC);
        if (fd >= 0) {
            ftruncate(fd, sizeof(std::atomic<uint32_t>));
            void* mem = mmap(nullptr, sizeof(std::atomic<uint32_t>), PROT_READ | PROT_WRITE,
                             MAP_SHARED, fd, 0);
            if (mem != MAP_FAILED) {
                invalidation_version = new (mem) std::atomic<uint32_t>(0);
            }
        }
    }

    ~MockPermissionController() {
        if (invalidation_version) {
            munmap(invalidation_version, sizeof(std::atomic<uint32_t>));
        }
        if (fd >= 0) {
            close(fd);
        }
    }

    // Binder interface implementations
    bool checkPermission(const String16& /*permission*/, int32_t /*pid*/,
                         int32_t /*uid*/) override {
        return mValueToReturn;
    }

    int32_t noteOp(const String16& /*op*/, int32_t /*uid*/,
                   const String16& /*packageName*/) override {
        return 0;
    }

    void getPackagesForUid(const uid_t /*uid*/, Vector<String16>& /*packages*/) override {}

    bool isRuntimePermission(const String16& /*permission*/) override { return false; }

    int getPackageUid(const String16& /*package*/, int /*flags*/) override { return 0; }

    int getPermissionInvalidationCacheFd() override {
        if (fd >= 0) {
            return dup(fd);
        }
        return -1;
    }

    // Test specific helpers
    void setPermissionResult(bool result) { mValueToReturn = result; }

    void incrementInvalidationVersion() {
        if (invalidation_version) {
            invalidation_version->fetch_add(1, std::memory_order_relaxed);
        }
    }

private:
    int fd = -1;
    std::atomic<uint32_t>* invalidation_version = nullptr;
    bool mValueToReturn = false;
};

class PermissionCacheUnitTest : public testing::Test {
protected:
    void SetUp() override {
        mFakeServiceManager = new FakeServiceManager();
        mPermissionController = new MockPermissionController();
        mFakeServiceManager->addService(String16("permission"), mPermissionController);

        // Ensure PermissionCache is reset
        PermissionCache::purgeCache();

        // Make defaultServiceManager() return our FakeServiceManager
        setDefaultServiceManager(mFakeServiceManager);
    }

    void TearDown() override {
        PermissionCache::purgeCache();
        mPermissionController.clear();
        mFakeServiceManager.clear();
    }

    sp<FakeServiceManager> mFakeServiceManager;
    sp<MockPermissionController> mPermissionController;
};

TEST_F(PermissionCacheUnitTest, CacheInvalidationViaSharedMemory) {
    if (!android::os::binder::flags::invalidate_permission_cache_fix()) {
        GTEST_SKIP() << "invalidate_permission_cache_fix flag is disabled";
    }

    String16 p("android.permission.READ_FRAME_BUFFER");

    // Initially grant the permission
    mPermissionController->setPermissionResult(true);

    // First check - should miss cache, query service, and cache the true result
    EXPECT_TRUE(PermissionCache::checkPermission(p, 1234, 10000));

    // Change service to return false.
    mPermissionController->setPermissionResult(false);

    // Second check - should hit cache and still return true because it is cached
    EXPECT_TRUE(PermissionCache::checkPermission(p, 1234, 10000));

    // Force invalidation via the shared memory fd!
    mPermissionController->incrementInvalidationVersion();

    // Third check - PermissionCache should notice the FD change, clear cache,
    // re-query the service, and correctly return false.
    EXPECT_FALSE(PermissionCache::checkPermission(p, 1234, 10000));
}
