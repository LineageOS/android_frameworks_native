/*
 * Copyright (C) 2021 The Android Open Source Project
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

#define DEBUG false  // STOPSHIP if true

#include "Log.h"

#include "StatsAidl.h"

#include <Counter.h>
#include <aidl/android/frameworks/stats/BnVendorPullAtomResultReceiver.h>
#include <android/permission_manager.h>
#include <com_android_server_stats_hal.h>
#include <log/log.h>
#include <stats_annotations.h>
#include <stats_event.h>
#include <stats_pull_atom_callback.h>

#include <chrono>
#include <condition_variable>
#include <map>
#include <mutex>

#include "PullResultReceiver.h"
#include "Utils.h"

namespace {
static const char* kRegisterStatsPullAtomPermission = "android.permission.REGISTER_STATS_PULL_ATOM";
}  // namespace

namespace aidl {
namespace android {
namespace frameworks {
namespace stats {

using ::aidl::android::frameworks::stats::IVendorPullAtomResultReceiver;
using ::android::expresslog::Counter;
using ndk::ScopedAStatus;

template <typename E>
constexpr typename std::underlying_type<E>::type to_underlying(E e) noexcept {
    return static_cast<typename std::underlying_type<E>::type>(e);
}

static bool write_annotation(AStatsEvent* event, const Annotation& annotation) {
    switch (annotation.value.getTag()) {
        case AnnotationValue::boolValue: {
            AStatsEvent_addBoolAnnotation(event, to_underlying(annotation.annotationId),
                                          annotation.value.get<AnnotationValue::boolValue>());
            break;
        }
        case AnnotationValue::intValue: {
            AStatsEvent_addInt32Annotation(event, to_underlying(annotation.annotationId),
                                           annotation.value.get<AnnotationValue::intValue>());
            break;
        }
        default: {
            return false;
        }
    }
    return true;
}

static bool write_atom_annotations(AStatsEvent* event,
                                   const std::vector<std::optional<Annotation>>& annotations) {
    for (const auto& atomAnnotation : annotations) {
        if (!atomAnnotation) {
            return false;
        }
        if (!write_annotation(event, *atomAnnotation)) {
            return false;
        }
    }
    return true;
}

static bool write_field_annotations(AStatsEvent* event,
                                    const std::vector<Annotation>& annotations) {
    for (const auto& fieldAnnotation : annotations) {
        if (!write_annotation(event, fieldAnnotation)) {
            return false;
        }
    }
    return true;
}

ScopedAStatus toAStatsEvent(const VendorAtom& vendorAtom, AStatsEvent* event) {
    AStatsEvent_setAtomId(event, vendorAtom.atomId);

    if (vendorAtom.atomAnnotations) {
        if (!write_atom_annotations(event, *vendorAtom.atomAnnotations)) {
            ALOGE("Atom ID %ld has incompatible atom level annotation", (long)vendorAtom.atomId);
            Counter::logIncrement(kAtomErrorMetricName);
            return ScopedAStatus::fromServiceSpecificErrorWithMessage(-1,
                                                                      "invalid atom annotation");
        }
    }

    // populate map for quicker access for VendorAtomValue associated annotations by value index
    std::map<int, int> fieldIndexToAnnotationSetMap;
    if (vendorAtom.valuesAnnotations) {
        const std::vector<std::optional<AnnotationSet>>& valuesAnnotations =
                *vendorAtom.valuesAnnotations;
        for (int i = 0; i < valuesAnnotations.size(); i++) {
            if (valuesAnnotations[i]) {
                fieldIndexToAnnotationSetMap[valuesAnnotations[i]->valueIndex] = i;
            }
        }
    }

    AStatsEvent_writeString(event, vendorAtom.reverseDomainName.c_str());
    size_t atomValueIdx = 0;
    for (const auto& atomValue : vendorAtom.values) {
        switch (atomValue.getTag()) {
            case VendorAtomValue::intValue:
                AStatsEvent_writeInt32(event, atomValue.get<VendorAtomValue::intValue>());
                break;
            case VendorAtomValue::longValue:
                AStatsEvent_writeInt64(event, atomValue.get<VendorAtomValue::longValue>());
                break;
            case VendorAtomValue::floatValue:
                AStatsEvent_writeFloat(event, atomValue.get<VendorAtomValue::floatValue>());
                break;
            case VendorAtomValue::stringValue:
                AStatsEvent_writeString(event,
                                        atomValue.get<VendorAtomValue::stringValue>().c_str());
                break;
            case VendorAtomValue::boolValue:
                AStatsEvent_writeBool(event, atomValue.get<VendorAtomValue::boolValue>());
                break;
            case VendorAtomValue::repeatedIntValue: {
                const std::optional<std::vector<int>>& repeatedIntValue =
                        atomValue.get<VendorAtomValue::repeatedIntValue>();
                if (!repeatedIntValue) {
                    AStatsEvent_writeInt32Array(event, {}, 0);
                    break;
                }
                AStatsEvent_writeInt32Array(event, repeatedIntValue->data(),
                                            repeatedIntValue->size());
                break;
            }
            case VendorAtomValue::repeatedLongValue: {
                const std::optional<std::vector<int64_t>>& repeatedLongValue =
                        atomValue.get<VendorAtomValue::repeatedLongValue>();
                if (!repeatedLongValue) {
                    AStatsEvent_writeInt64Array(event, {}, 0);
                    break;
                }
                AStatsEvent_writeInt64Array(event, repeatedLongValue->data(),
                                            repeatedLongValue->size());
                break;
            }
            case VendorAtomValue::repeatedFloatValue: {
                const std::optional<std::vector<float>>& repeatedFloatValue =
                        atomValue.get<VendorAtomValue::repeatedFloatValue>();
                if (!repeatedFloatValue) {
                    AStatsEvent_writeFloatArray(event, {}, 0);
                    break;
                }
                AStatsEvent_writeFloatArray(event, repeatedFloatValue->data(),
                                            repeatedFloatValue->size());
                break;
            }
            case VendorAtomValue::repeatedStringValue: {
                const std::optional<std::vector<std::optional<std::string>>>& repeatedStringValue =
                        atomValue.get<VendorAtomValue::repeatedStringValue>();
                if (!repeatedStringValue) {
                    AStatsEvent_writeStringArray(event, {}, 0);
                    break;
                }
                const std::vector<std::optional<std::string>>& repeatedStringVector =
                        *repeatedStringValue;
                const char* cStringArray[repeatedStringVector.size()];

                for (int i = 0; i < repeatedStringVector.size(); ++i) {
                    cStringArray[i] = repeatedStringVector[i].has_value()
                                              ? repeatedStringVector[i]->c_str()
                                              : "";
                }

                AStatsEvent_writeStringArray(event, cStringArray, repeatedStringVector.size());
                break;
            }
            case VendorAtomValue::repeatedBoolValue: {
                const std::optional<std::vector<bool>>& repeatedBoolValue =
                        atomValue.get<VendorAtomValue::repeatedBoolValue>();
                if (!repeatedBoolValue) {
                    AStatsEvent_writeBoolArray(event, {}, 0);
                    break;
                }
                const std::vector<bool>& repeatedBoolVector = *repeatedBoolValue;
                bool boolArray[repeatedBoolValue->size()];

                for (int i = 0; i < repeatedBoolVector.size(); ++i) {
                    boolArray[i] = repeatedBoolVector[i];
                }

                AStatsEvent_writeBoolArray(event, boolArray, repeatedBoolVector.size());
                break;
            }
            case VendorAtomValue::byteArrayValue: {
                const std::optional<std::vector<uint8_t>>& byteArrayValue =
                        atomValue.get<VendorAtomValue::byteArrayValue>();
                if (!byteArrayValue) {
                    AStatsEvent_writeByteArray(event, {}, 0);
                    break;
                }
                AStatsEvent_writeByteArray(event, byteArrayValue->data(), byteArrayValue->size());
                break;
            }
            default: {
                ALOGE("Atom ID %ld has invalid atomValue.getTag", (long)vendorAtom.atomId);
                Counter::logIncrement(kAtomErrorMetricName);
                return ScopedAStatus::fromServiceSpecificErrorWithMessage(
                        -1, "invalid atomValue.getTag");
                break;
            }
        }

        const auto& valueAnnotationIndex = fieldIndexToAnnotationSetMap.find(atomValueIdx);
        if (valueAnnotationIndex != fieldIndexToAnnotationSetMap.end()) {
            const std::vector<Annotation>& fieldAnnotations =
                    (*vendorAtom.valuesAnnotations)[valueAnnotationIndex->second]->annotations;
            VLOG("Atom ID %ld has %ld annotations for field #%ld", (long)vendorAtom.atomId,
                 (long)fieldAnnotations.size(), (long)atomValueIdx + 2);
            if (!write_field_annotations(event, fieldAnnotations)) {
                ALOGE("Atom ID %ld has incompatible field level annotation for field #%ld",
                      (long)vendorAtom.atomId, (long)atomValueIdx + 2);
                Counter::logIncrement(kAtomErrorMetricName);
                return ScopedAStatus::fromServiceSpecificErrorWithMessage(
                        -1, "invalid atom field annotation");
            }
        }
        atomValueIdx++;
    }
    return ScopedAStatus::ok();
}

ScopedAStatus StatsHal::reportVendorAtom(const VendorAtom& vendorAtom) {
    if (!isPushedVendorAtom(vendorAtom.atomId)) {
        ALOGE("Atom ID %ld is not a valid pushed vendor atom ID", (long)vendorAtom.atomId);
        Counter::logIncrement(kAtomErrorMetricName);
        return ScopedAStatus::fromServiceSpecificErrorWithMessage(
                -1, "Not a valid pushed vendor atom ID");
    }
    if (vendorAtom.reverseDomainName.length() > 50) {
        ALOGE("Vendor atom reverse domain name %s is too long.",
              vendorAtom.reverseDomainName.c_str());
        Counter::logIncrement(kAtomErrorMetricName);
        return ScopedAStatus::fromServiceSpecificErrorWithMessage(
                -1, "Vendor atom reverse domain name is too long");
    }
    using ScopedAStatsEvent = std::unique_ptr<AStatsEvent, void (*)(AStatsEvent*)>;
    ScopedAStatsEvent event = ScopedAStatsEvent(AStatsEvent_obtain(), AStatsEvent_release);
    ScopedAStatus conversionResult = toAStatsEvent(vendorAtom, event.get());
    if (!conversionResult.isOk()) {
        return conversionResult;
    }
    AStatsEvent_build(event.get());
    const int ret = AStatsEvent_write(event.get());
    if (ret <= 0) {
        ALOGE("Error writing Atom ID %ld. Result: %d", (long)vendorAtom.atomId, ret);
        Counter::logIncrement(kAtomErrorMetricName);
    }
    return ret <= 0 ? ScopedAStatus::fromServiceSpecificErrorWithMessage(ret, "report atom failed")
                    : ScopedAStatus::ok();
}

// TODO (b/447079434): consider to make this member of StatsHal for lifetime management
class CallbackMapStorage {
public:
    static CallbackMapStorage& getInstance() {
        static CallbackMapStorage instance;
        return instance;
    }

    using VendorCallback = std::shared_ptr<IVendorPullAtomCallback>;

    bool setCallback(int32_t atomTag, const VendorCallback& callback,
                     const std::optional<VendorPullAtomMetadata>& metadata, int32_t uid) {
        VLOG("CallbackMapStorage::setCallback for atom tag %d, uid %d", atomTag, uid);
        std::lock_guard lock(mMutex);

        auto it = mCallbackMap.find(atomTag);
        if (it != mCallbackMap.end()) {
            if (it->second.uid != uid) {
                ALOGE("CallbackMapStorage::setCallback failed: uid %d tried to update atom %d "
                      "owned by uid %d",
                      uid, atomTag, it->second.uid);
                return false;
            }
        }

        // From the metadata only timeout is important
        int64_t timeoutMillis = DEFAULT_TIMEOUT_MILLIS;
        if (metadata) {
            timeoutMillis = std::min(metadata->timeoutMillis, MAX_TIMEOUT_MILLIS);
        }

        mCallbackMap[atomTag] = {callback, timeoutMillis, uid};
        return true;
    }

    bool removeCallback(int32_t atomTag, int32_t uid) {
        VLOG("CallbackMapStorage::removeCallback for atom tag %d, uid %d", atomTag, uid);
        std::lock_guard lock(mMutex);

        auto it = mCallbackMap.find(atomTag);
        if (it != mCallbackMap.end()) {
            if (it->second.uid != uid) {
                ALOGE("CallbackMapStorage::removeCallback failed: uid %d tried to remove atom %d "
                      "owned by uid %d",
                      uid, atomTag, it->second.uid);
                return false;
            }
            mCallbackMap.erase(it);
            return true;
        }
        return false;
    }

    struct CallbackData {
        VendorCallback callback;
        int64_t timeoutMillis = DEFAULT_TIMEOUT_MILLIS;
        int32_t uid;
    };

    std::optional<CallbackData> getCallback(int32_t atomTag) const {
        VLOG("CallbackMapStorage::getCallback for atom tag %d (%d)", atomTag,
             (int)mCallbackMap.size());
        std::lock_guard lock(mMutex);

        auto it = mCallbackMap.find(atomTag);
        if (it != mCallbackMap.end()) {
            return it->second;
        }
        return std::nullopt;
    }

private:
    mutable std::mutex mMutex;

    std::map<int32_t, CallbackData> mCallbackMap;
};

static bool toAStatsEventList(const std::vector<VendorAtom>& vendorAtoms, AStatsEventList* output) {
    VLOG("pullAtomCallback received %d atoms", (int)vendorAtoms.size());
    for (const VendorAtom& vendorAtom : vendorAtoms) {
        AStatsEvent* event = AStatsEventList_addStatsEvent(output);
        ScopedAStatus conversionResult = toAStatsEvent(vendorAtom, event);
        if (!conversionResult.isOk()) {
            return false;
        }
        AStatsEvent_build(event);
    }
    return true;
}

// global callback to be used as a trampoline function to the callbacks from vendor processes
static AStatsManager_PullAtomCallbackReturn pullAtomCallback(int32_t atomTag, AStatsEventList* data,
                                                             void* /*cookie*/) {
    VLOG("pullAtomCallback for atom tag %d", atomTag);
    ALOGE_IF(data == nullptr, "pullAtomCallback data is null");

    std::optional<CallbackMapStorage::CallbackData> callback =
            CallbackMapStorage::getInstance().getCallback(atomTag);

    if (!callback) {
        VLOG("pullAtomCallback for atom tag %d not found", atomTag);
        return AStatsManager_PULL_SKIP;
    }

    struct PullState {
        std::condition_variable cv;
        bool callbackInvoked = false;
        bool timedOut = false;
        AStatsManager_PullAtomCallbackReturn pullResultCode = AStatsManager_PULL_SKIP;
        std::mutex mtx;
    };
    auto state = std::make_shared<PullState>();

    auto resultReceiver = ndk::SharedRefBase::make<
            PullResultReceiver>([state, data](int32_t atomTag, VendorPullAtomReturnCode returnCode,
                                              const std::vector<VendorAtom>& result) {
        VLOG("pullAtomCallback::pullFinished for atom tag %d with code %d and result size %d",
             atomTag, (int)returnCode, (int)result.size());
        {
            std::lock_guard<std::mutex> lck(state->mtx);
            // if callback is already timed out - skip processing the result
            // data pointer is potentially already freed by the caller
            if (state->timedOut || state->callbackInvoked) {
                VLOG("pullFinished called after timeout, ignoring");
                return;
            }
            if (returnCode == VendorPullAtomReturnCode::PULL_SUCCESS &&
                toAStatsEventList(result, data)) {
                state->pullResultCode = AStatsManager_PULL_SUCCESS;
            }
            state->callbackInvoked = true;
        }
        state->cv.notify_one();
    });

    // trigger callback in vendor process to pull data in async way
    ScopedAStatus status = (*callback).callback->onPullAtom(atomTag, resultReceiver);

    if (!status.isOk()) {
        // Binder died?
        if (status.getExceptionCode() == EX_TRANSACTION_FAILED &&
            status.getStatus() == STATUS_DEAD_OBJECT) {
            ALOGE("pullAtomCallback for atom tag %d failed: remote binder is dead", atomTag);
        } else {
            ALOGE("pullAtomCallback for atom tag %d failed", atomTag);
        }
        return AStatsManager_PULL_SKIP;
    }

    std::unique_lock<std::mutex> lck(state->mtx);
    state->cv.wait_for(lck, std::chrono::milliseconds((*callback).timeoutMillis),
                       [state] { return state->callbackInvoked; });
    if (!state->callbackInvoked) {
        state->timedOut = true;
        VLOG("pullAtomCallback for atom tag %d timed out", atomTag);
        return AStatsManager_PULL_SKIP;
    }
    VLOG("pullAtomCallback for atom tag %d done with result %d", atomTag, state->pullResultCode);
    return state->pullResultCode;
}

bool enforcePermission(const char* permission, int32_t pid, int32_t uid) {
    int32_t result = PERMISSION_MANAGER_PERMISSION_DENIED;
    int32_t permissionCheckResult =
            APermissionManager_checkPermission(permission, pid, uid, &result);
    if (permissionCheckResult != PERMISSION_MANAGER_STATUS_OK ||
        result != PERMISSION_MANAGER_PERMISSION_GRANTED) {
        ALOGE("enforcePermission %s failed for uid(%d)", permission, uid);
        return false;
    }
    return true;
}

// TODO (b/458758750): add vts to validate uid differentiation
ScopedAStatus StatsHal::setPullAtomCallback(
        int32_t atomTag, const std::optional<VendorPullAtomMetadata>& metadata,
        const std::shared_ptr<IVendorPullAtomCallback>& pullerCallback) {
    if (com_android_server_stats_hal_vendor_pulled_atoms_enabled()) {
        // check atom range
        if (!isPulledVendorAtom(atomTag)) {
            ALOGE("Atom ID %d is not a valid pulled vendor atom ID", atomTag);
            return ScopedAStatus::fromServiceSpecificErrorWithMessage(
                    1, "Not a valid pulled vendor atom ID");
        }

        // check permission
        int32_t pid = AIBinder_getCallingPid();
        int32_t uid = AIBinder_getCallingUid();
        if (!enforcePermission(kRegisterStatsPullAtomPermission, pid, uid)) {
            return ScopedAStatus::fromServiceSpecificErrorWithMessage(
                    1, "Missing permission: android.permission.REGISTER_STATS_PULL_ATOM");
        }

        VLOG("setPullAtomCallback for atom tag %d from uid(%d)", atomTag, uid);

        using ScopedAStatsManagerPullAtomMetadata =
                std::unique_ptr<AStatsManager_PullAtomMetadata,
                                void (*)(AStatsManager_PullAtomMetadata*)>;

        ScopedAStatsManagerPullAtomMetadata stats_metadata(nullptr,
                                                           AStatsManager_PullAtomMetadata_release);

        if (metadata) {
            stats_metadata =
                    ScopedAStatsManagerPullAtomMetadata(AStatsManager_PullAtomMetadata_obtain(),
                                                        AStatsManager_PullAtomMetadata_release);

            AStatsManager_PullAtomMetadata_setTimeoutMillis(stats_metadata.get(),
                                                            metadata->timeoutMillis);
            AStatsManager_PullAtomMetadata_setCoolDownMillis(stats_metadata.get(),
                                                             metadata->coolDownMillis);
            if (metadata->additiveFields) {
                auto additiveFields = *metadata->additiveFields;
                AStatsManager_PullAtomMetadata_setAdditiveFields(
                        stats_metadata.get(), additiveFields.data(),
                        static_cast<int32_t>(additiveFields.size()));
            }
        }

        if (!CallbackMapStorage::getInstance().setCallback(atomTag, pullerCallback, metadata,
                                                           uid)) {
            return ScopedAStatus::fromServiceSpecificErrorWithMessage(
                    1, "UID mismatch, cannot update callback");
        }

        AStatsManager_setPullAtomCallback(atomTag, stats_metadata.get(), &pullAtomCallback,
                                          nullptr);

        VLOG("setPullAtomCallback for atom tag %d done", atomTag);
        return ScopedAStatus::ok();
    }
    VLOG("setPullAtomCallback for atom tag %d failed", atomTag);
    return ScopedAStatus::fromServiceSpecificErrorWithMessage(1, "Feature is disabled");
}

ScopedAStatus StatsHal::clearPullAtomCallback(int32_t atomTag) {
    if (com_android_server_stats_hal_vendor_pulled_atoms_enabled()) {
        // check atom range
        if (!isPulledVendorAtom(atomTag)) {
            ALOGE("Atom ID %d is not a valid pulled vendor atom ID", atomTag);
            return ScopedAStatus::fromServiceSpecificErrorWithMessage(
                    1, "Not a valid pulled vendor atom ID");
        }

        // check permission
        int32_t pid = AIBinder_getCallingPid();
        int32_t uid = AIBinder_getCallingUid();
        if (!enforcePermission(kRegisterStatsPullAtomPermission, pid, uid)) {
            return ScopedAStatus::fromServiceSpecificErrorWithMessage(
                    1, "Missing permission: android.permission.REGISTER_STATS_PULL_ATOM");
        }

        VLOG("clearPullAtomCallback for atom tag %d", atomTag);

        if (!CallbackMapStorage::getInstance().removeCallback(atomTag, uid)) {
            return ScopedAStatus::fromServiceSpecificErrorWithMessage(1, "Cannot clear callback");
        }
        AStatsManager_clearPullAtomCallback(atomTag);

        return ScopedAStatus::ok();
    }
    VLOG("clearPullAtomCallback for atom tag %d failed", atomTag);
    return ScopedAStatus::fromServiceSpecificErrorWithMessage(1, "Feature is disabled");
}

}  // namespace stats
}  // namespace frameworks
}  // namespace android
}  // namespace aidl
