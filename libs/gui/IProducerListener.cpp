/*
 * Copyright 2014 The Android Open Source Project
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

#include <binder/Parcel.h>
#include <gui/bufferqueue/1.0/H2BProducerListener.h>
#include <gui/bufferqueue/2.0/H2BProducerListener.h>
#include <gui/IProducerListener.h>

namespace android {

enum {
    ON_BUFFER_RELEASED = IBinder::FIRST_CALL_TRANSACTION,
    NEEDS_RELEASE_NOTIFY,
    ON_BUFFERS_DISCARDED,
    ON_BUFFER_DETACHED,
    ON_BUFFER_ATTACHED,
    NEEDS_ATTACH_NOTIFY,
    ON_BUFFER_ACQUIRED,
    ON_BUFFER_DROPPED,
};

class BpProducerListener : public BpInterface<IProducerListener>
{
public:
    explicit BpProducerListener(const sp<IBinder>& impl)
        : BpInterface<IProducerListener>(impl) {}

    virtual ~BpProducerListener();

    virtual void onBufferReleased() {
        Parcel data, reply;
        data.writeInterfaceToken(IProducerListener::getInterfaceDescriptor());
        remote()->transact(ON_BUFFER_RELEASED, data, &reply, IBinder::FLAG_ONEWAY);
    }

    virtual bool needsReleaseNotify() {
        bool result;
        Parcel data, reply;
        data.writeInterfaceToken(IProducerListener::getInterfaceDescriptor());
        status_t err = remote()->transact(NEEDS_RELEASE_NOTIFY, data, &reply);
        if (err != NO_ERROR) {
            ALOGE("IProducerListener: binder call \'needsReleaseNotify\' failed");
            return true;
        }
        err = reply.readBool(&result);
        if (err != NO_ERROR) {
            ALOGE("IProducerListener: malformed binder reply");
            return true;
        }
        return result;
    }

    virtual void onBuffersDiscarded(const std::vector<int32_t>& discardedSlots,
                                    const std::vector<uint64_t>& discardedBufferIds) {
        Parcel data, reply;
        data.writeInterfaceToken(IProducerListener::getInterfaceDescriptor());
        data.writeInt32Vector(discardedSlots);
        data.writeUint64Vector(discardedBufferIds);
        remote()->transact(ON_BUFFERS_DISCARDED, data, &reply, IBinder::FLAG_ONEWAY);
    }

    virtual void onBufferAcquired(uint64_t bufferId, uint64_t frameNumber) {
        Parcel data, reply;
        data.writeInterfaceToken(IProducerListener::getInterfaceDescriptor());
        data.writeUint64(bufferId);
        data.writeUint64(frameNumber);
        remote()->transact(ON_BUFFER_ACQUIRED, data, &reply, IBinder::FLAG_ONEWAY);
    }

    virtual void onBufferDropped(uint64_t bufferId, uint64_t frameNumber) {
        Parcel data, reply;
        data.writeInterfaceToken(IProducerListener::getInterfaceDescriptor());
        data.writeUint64(bufferId);
        data.writeUint64(frameNumber);
        remote()->transact(ON_BUFFER_DROPPED, data, &reply, IBinder::FLAG_ONEWAY);
    }

    virtual void onBufferDetached(int slot, uint64_t bufferId) {
        Parcel data, reply;
        data.writeInterfaceToken(IProducerListener::getInterfaceDescriptor());
        data.writeInt32(slot);
        data.writeUint64(bufferId);
        remote()->transact(ON_BUFFER_DETACHED, data, &reply, IBinder::FLAG_ONEWAY);
    }

    virtual void onBufferAttached() {
        Parcel data, reply;
        data.writeInterfaceToken(IProducerListener::getInterfaceDescriptor());
        remote()->transact(ON_BUFFER_ATTACHED, data, &reply, IBinder::FLAG_ONEWAY);
    }

    virtual bool needsAttachNotify() {
        bool result;
        Parcel data, reply;
        data.writeInterfaceToken(IProducerListener::getInterfaceDescriptor());
        status_t err = remote()->transact(NEEDS_ATTACH_NOTIFY, data, &reply);
        if (err != NO_ERROR) {
            ALOGE("IProducerListener: binder call \'needsAttachNotify\' failed");
            return true;
        }
        err = reply.readBool(&result);
        if (err != NO_ERROR) {
            ALOGE("IProducerListener: malformed binder reply");
            return true;
        }
        return result;
    }
};

// Out-of-line virtual method definition to trigger vtable emission in this
// translation unit (see clang warning -Wweak-vtables)
BpProducerListener::~BpProducerListener() {}

class HpProducerListener : public HpInterface<
        BpProducerListener,
        hardware::graphics::bufferqueue::V1_0::utils::H2BProducerListener,
        hardware::graphics::bufferqueue::V2_0::utils::H2BProducerListener> {
public:
    explicit HpProducerListener(const sp<IBinder>& base) : PBase{base} {}

    virtual void onBufferReleased() override {
        mBase->onBufferReleased();
    }

    virtual bool needsReleaseNotify() override {
        return mBase->needsReleaseNotify();
    }

    virtual void onBuffersDiscarded(const std::vector<int32_t>& discardedSlots,
                                    const std::vector<uint64_t>& discardedBufferIds) override {
        return mBase->onBuffersDiscarded(discardedSlots, discardedBufferIds);
    }

    virtual void onBufferDetached(int slot, uint64_t bufferId) override {
        return mBase->onBufferDetached(slot, bufferId);
    }
};

IMPLEMENT_HYBRID_META_INTERFACE(ProducerListener,
        "android.gui.IProducerListener")

status_t BnProducerListener::onTransact(uint32_t code, const Parcel& data,
        Parcel* reply, uint32_t flags) {
    switch (code) {
        case ON_BUFFER_RELEASED:
            CHECK_INTERFACE(IProducerListener, data, reply);
            onBufferReleased();
            return NO_ERROR;
        case NEEDS_RELEASE_NOTIFY:
            CHECK_INTERFACE(IProducerListener, data, reply);
            reply->writeBool(needsReleaseNotify());
            return NO_ERROR;
        case ON_BUFFERS_DISCARDED: {
            CHECK_INTERFACE(IProducerListener, data, reply);
            std::vector<int32_t> discardedSlots;
            status_t result = data.readInt32Vector(&discardedSlots);
            if (result != NO_ERROR) {
                ALOGE("ON_BUFFERS_DISCARDED failed to read discardedSlots: %d", result);
                return result;
            }
            std::vector<uint64_t> discardedBufferIds;
            result = data.readUint64Vector(&discardedBufferIds);
            if (result != NO_ERROR) {
                ALOGE("ON_BUFFERS_DISCARDED failed to read discardedBufferIds: %d", result);
                return result;
            }
            onBuffersDiscarded(discardedSlots, discardedBufferIds);
            return NO_ERROR;
        }
        case ON_BUFFER_ACQUIRED: {
            CHECK_INTERFACE(IProducerListener, data, reply);
            uint64_t bufferId, frameNumber;
            status_t result = data.readUint64(&bufferId);
            result = (result != NO_ERROR) ? result : data.readUint64(&frameNumber);
            if (result != NO_ERROR) {
                ALOGE("ON_BUFFER_ACQUIRED failed to read long: %d", result);
                return result;
            }
            onBufferAcquired(bufferId, frameNumber);
            return NO_ERROR;
        }
        case ON_BUFFER_DROPPED: {
            CHECK_INTERFACE(IProducerListener, data, reply);
            uint64_t bufferId, frameNumber;
            status_t result = data.readUint64(&bufferId);
            result = (result != NO_ERROR) ? result : data.readUint64(&frameNumber);
            if (result != NO_ERROR) {
                ALOGE("ON_BUFFER_DROPPED failed to read long: %d", result);
                return result;
            }
            onBufferDropped(bufferId, frameNumber);
            return NO_ERROR;
        }
        case ON_BUFFER_DETACHED: {
            CHECK_INTERFACE(IProducerListener, data, reply);
            int slot;
            status_t result = data.readInt32(&slot);
            if (result != NO_ERROR) {
                ALOGE("ON_BUFFER_DETACHED failed to read slot: %d", result);
                return result;
            }
            uint64_t bufferId;
            result = data.readUint64(&bufferId);
            if (result != NO_ERROR) {
                ALOGE("ON_BUFFER_DETACHED failed to read bufferId: %d", result);
                return result;
            }
            onBufferDetached(slot, bufferId);
            return NO_ERROR;
        }
        case ON_BUFFER_ATTACHED:
            CHECK_INTERFACE(IProducerListener, data, reply);
            onBufferAttached();
            return NO_ERROR;
        case NEEDS_ATTACH_NOTIFY:
            CHECK_INTERFACE(IProducerListener, data, reply);
            reply->writeBool(needsAttachNotify());
            return NO_ERROR;
    }
    return BBinder::onTransact(code, data, reply, flags);
}

StubProducerListener::~StubProducerListener() = default;

bool BnProducerListener::needsReleaseNotify() {
    return true;
}

void BnProducerListener::onBuffersDiscarded(const std::vector<int32_t>& /*discardedSlots*/,
                                            const std::vector<uint64_t>& /*discardedBufferIds*/) {}

bool BnProducerListener::needsAttachNotify() {
    return true;
}

} // namespace android
