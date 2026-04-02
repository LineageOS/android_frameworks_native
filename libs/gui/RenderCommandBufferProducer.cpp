/*
 * Copyright (C) 2025 The Android Open Source Project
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

#include <cutils/ashmem.h>
#include <cutils/log.h>
#include <gui/RenderCommandBufferProducer.h>
#include <inttypes.h>

#include <sys/mman.h>

#include <private/gui/ParcelUtils.h>

#include <cstring>
#include <string>

namespace android {

bool createSharedMemoryRegion(int* fd, void** sharedMemory, size_t size) {
    // ALOGE("Initializing render command buffer producer shared memory region");
    *fd = ashmem_create_region("TODO(racarr): Add names", size);
    if (*fd < 0) {
        ALOGE("Failed to create shared memory region for RenderCommandBufferProducer");
        return false;
    }
    if (ashmem_set_prot_region(*fd, PROT_READ | PROT_WRITE) < 0) {
        ALOGE("RenderCommandBufferProducer: Failed ashmem_set_prot_region");
        return false;
    }
    *sharedMemory = ::mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED, *fd, 0);
    if (*sharedMemory == MAP_FAILED) {
        ALOGE("RenderCommandBufferProducer: Failed mmap");
        return false;
    }

    return true;
}

RenderCommandBufferProducer::RenderCommandBufferProducer() {
    if (!createSharedMemoryRegion(&mAshmemFdRenderRegion, (void**)(&(mRenderRegion)),
                                  sizeof(IpcRenderRegion))) {
        LOG_ALWAYS_FATAL("Failed to create shared memory region for RenderCommandBufferProducer");
    }
    mRenderRegion = new ((void*)mRenderRegion) IpcRenderRegion();
    if (!mRenderRegion->init(mAshmemFdRenderRegion)) {
        LOG_ALWAYS_FATAL(
                "Failed to initialize MagicRingBuffer mapping for RenderCommandBufferProducer");
    }
}

RenderCommandBufferProducer::~RenderCommandBufferProducer() {
    ::munmap(mRenderRegion, sizeof(IpcRenderRegion));
    close(mAshmemFdRenderRegion);
}

int RenderCommandBufferProducer::getFd() {
    return mAshmemFdRenderRegion;
}

constexpr uint64_t kMaxQueuedFrames = 5;

bool RenderCommandBufferProducer::startRecording(int width, int height) {
    if (mRenderRegion->mProducerFrameId >= mRenderRegion->mConsumerFrameId + kMaxQueuedFrames) {
        ALOGE("OOPR command buffer full producer=%" PRIu64 " consumer=%" PRIu64,
              mRenderRegion->mProducerFrameId, mRenderRegion->mConsumerFrameId);
        return false;
    }

    uint64_t frameId = mRenderRegion->mProducerFrameId + 1;
    IPCRenderCommandFrame* frame = mRenderRegion->mCmds.reserve<IPCRenderCommandFrame>();
    if (!frame) {
        return false;
    }
    frame->frameId = frameId;
    frame->mRecordingList = &frame->mDrawingOps;
    frame->mDrawingOps.clear();
    frame->mPreDrawOps.clear();
    frame->mPostDrawOps.clear();
    frame->mWidth = width;
    frame->mHeight = height;
    return true;
}

void RenderCommandBufferProducer::endRecording() {
    mRenderRegion->mCmds.commit();
    mRenderRegion->mProducerFrameId++;
}

status_t RenderCommandBufferProducer::writeToParcel(Parcel* parcel) const {
    SAFE_PARCEL(parcel->writeDupFileDescriptor, mAshmemFdRenderRegion);
    return NO_ERROR;
}

} // namespace android
