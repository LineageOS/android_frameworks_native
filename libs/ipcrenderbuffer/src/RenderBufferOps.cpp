/*
 * Copyright (C) 2024 The Android Open Source Project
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

#define LOG_TAG "RenderBufferOps OOPR"

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-parameter"

#define ATRACE_TAG ATRACE_TAG_GRAPHICS
#include <SkColorFilter.h>
#include <SkPixelRef.h>
#include <SkSurface.h>
#include <gui/TraceUtils.h>
#include <include/core/SkPath.h>
#include <include/core/SkPathBuilder.h>
#include <include/gpu/ganesh/SkImageGanesh.h>
#include <include/pathops/SkPathOps.h>
#include <optional>
#if defined(SK_GRAPHITE)
#include <include/gpu/graphite/Image.h>
#include <include/gpu/graphite/Recorder.h>
#endif
#include <src/image/SkSurface_Raster.h>

#include "SkFontScanner_FreeType.h"
#include "src/core/SkCanvasPriv.h"
#include "src/core/SkReadBuffer.h"
// #include "src/core/SkVerticesPriv.h"
#include "src/core/SkWriteBuffer.h"

#include <android/ipcrenderbuffer/RenderBufferOps.h>

#define IPCRENDERBUFFER_UNIMPLEMENTED_IS_FATAL 0
#ifdef IPCRENDERRBUFFER_UNIMPLEMENTED_IS_FATAL
#define IPCRENDERBUFFER_UNIMPLEMENTED \
    LOG_ALWAYS_FATAL("Not implemented %s at %s:%d", __PRETTY_FUNCTION__, __FILE__, __LINE__)
#else
#define IPCRENDERBUFFER_UNIMPLEMENTED \
    ALOGE("Not implemented %s at %s:%d", __PRETTY_FUNCTION__, __FILE__, __LINE__)
#endif

// #define TRACE_IPC_CANVAS 1

#define OOPR_TRACE_CALL() ATRACE_FORMAT("OOPR_%s", __func__)

#ifndef TRACE_IPC_CANVAS
#define IPC_CANVAS_TRACE_CALL (void)0
#else
#define IPC_CANVAS_TRACE_CALL OOPR_TRACE_CALL()
#endif

namespace android {

constexpr bool DUMP_OPS = false;

std::string to_string(OoprNodeHandle handle) {
    return "Node(" + std::to_string(handle.id) + ")";
}

std::string to_string(OoprBitmapHandle handle) {
    return "Bitmap(" + std::to_string(handle.id) + ")";
}

std::string to_string(OoprNodeImageHandle image) {
    return "{handle=" + to_string(image.handle) + ", index=" + std::to_string(image.index) + "}";
}

std::string to_string(OoprImageRef ref) {
    if (ref.kind == OoprImageRefKind::NodeImage) {
        return to_string(ref.nodeImage);
    } else {
        return to_string(ref.bitmap);
    }
}

OoprNodeProxy* findProxy(OoprClientCache* cache, OoprNodeHandle handle) {
    auto it = cache->nodes.find(handle);
    if (it == cache->nodes.end()) {
        ALOGE("failed: handle %s not found in client cache", to_string(handle).c_str());
        return nullptr;
    }
    return &it->second;
}

sk_sp<SkSurface> OoprClientCache::setNodeSurface(OoprNodeHandle handle, int32_t width,
                                                 int32_t height) {
    OOPR_TRACE_CALL();
    std::lock_guard<std::mutex> lock(mLock);
    OoprNodeProxy* node = findProxy(this, handle);
    if (!node) return nullptr;

    static uint32_t sDummyBuffer[1];
    SkImageInfo info = SkImageInfo::MakeN32Premul(width, height);

    // We use a dummy PixelRef wrapping a tiny buffer to avoid physical memory allocation.
    // By setting the PixelRef to immutable and using the SkSurface_Raster constructor
    // that takes a PixelRef, we signal to Skia that the surface "owns" the pixels.
    // This allows makeImageSnapshot() to share the PixelRef instead of performing a
    // deep copy, which avoids the SIGSEGV that would occur if it tried to copy the
    // full dimensions from our tiny buffer.
    auto pr = sk_make_sp<SkPixelRef>(width, height, sDummyBuffer, info.minRowBytes());
    pr->setImmutable();
    node->mSurface = sk_make_sp<SkSurface_Raster>(info, std::move(pr), nullptr);

    node->flags |= OoprNodeProxy::eSurfaceDirty;
    return node->mSurface;
}
void OoprClientCache::setNodeSurfaceFilter(OoprNodeHandle handle, const SkIRect& subset,
                                           const SkIRect& clipBounds, const SkPaint& paint) {
    OOPR_TRACE_CALL();
    std::lock_guard<std::mutex> lock(mLock);
    OoprNodeProxy* node = findProxy(this, handle);
    if (!node) return;

    node->subset = subset;
    node->clipBounds = clipBounds;
    node->paint = paint;
    node->flags |= OoprNodeProxy::eSurfaceFilterDirty;
}

void OoprClientCache::createNode(OoprNodeHandle handle) {
    OOPR_TRACE_CALL();
    std::lock_guard<std::mutex> lock(mLock);
    nodes[handle] = {
            .flags = OoprNodeProxy::eShouldCreate,
    };
    if constexpr (DUMP_OPS) {
        ALOGI("Creating node proxy, handle=%s", to_string(handle).c_str());
    }
}

void OoprClientCache::createBitmap(OoprBitmapHandle bitmap) {
    std::lock_guard<std::mutex> lg(mLock);
    OoprBitmapProxy& bmpProxy = bitmaps[bitmap];
    bmpProxy.flags |= OoprBitmapProxy::eShouldCreate;
}

void OoprClientCache::destroyBitmap(OoprBitmapHandle bitmap) {
    std::lock_guard<std::mutex> lg(mLock);
    OoprBitmapProxy& bmpProxy = bitmaps[bitmap];
    bmpProxy.flags |= OoprBitmapProxy::eShouldErase;
}

void OoprClientCache::setBitmapHeapBitmap(OoprBitmapHandle bitmap, const SkBitmap& skBitmap) {
    std::lock_guard<std::mutex> lg(mLock);
    OoprBitmapProxy& bmpProxy = bitmaps[bitmap];
    bmpProxy.mHeapBitmap = skBitmap;
    bmpProxy.flags |= OoprBitmapProxy::eHeapBitmapDirty;
}

void OoprClientCache::setBitmapGraphicBuffer(OoprBitmapHandle bitmap,
                                             const sp<GraphicBuffer>& buffer) {
    std::lock_guard<std::mutex> lg(mLock);
    OoprBitmapProxy& bmpProxy = bitmaps[bitmap];
    bmpProxy.mBuffer = buffer;
    bmpProxy.flags |= OoprBitmapProxy::eBufferDirty;
}

void OoprClientCache::bindSkImage(sk_sp<SkImage> from, OoprBitmapHandle to) {
    std::lock_guard<std::mutex> lg(mLock);
    OoprBitmapProxy& bmpProxy = bitmaps[to];
    mappings[from->uniqueID()] = OoprImageRef{.kind = OoprImageRefKind::Bitmap, .bitmap = to};
    bmpProxy.boundImage = from->uniqueID();
}

void OoprClientCache::eraseBitmapMappings(const OoprBitmapProxy& proxy) {
    if (proxy.boundImage != 0) {
        mappings.erase(proxy.boundImage);
    }
}

void OoprClientCache::flushToCanvasAndBuildTransaction(IPCRecordingCanvas* canvas,
                                                       gui::OoprTransaction& outTransaction) {
    std::lock_guard<std::mutex> lg(mLock);

    if (mToken != nullptr) {
        outTransaction.renderResourceToken = mToken;
    }

    for (auto&& [handle, bmpProxy] : bitmaps) {
        if (bmpProxy.flags & OoprBitmapProxy::eShouldCreate) {
            canvas->createBitmap(handle);
        }
        if (bmpProxy.flags & OoprBitmapProxy::eShouldErase) {
            canvas->destroyBitmap(handle);
        }
        if (bmpProxy.flags & OoprBitmapProxy::eBufferDirty) {
            if (bmpProxy.mBuffer) {
                gui::OoprTransaction::HardwareBitmapBinding binding;
                binding.id = handle.id;
                binding.buffer = bmpProxy.mBuffer;
                outTransaction.bitmapBindings.push_back(binding);
            } else {
                ALOGE("flushToCanvasAndBuildTransaction: buffer is null for bitmap %s",
                      to_string(handle).c_str());
            }
            canvas->setBitmapGraphicBuffer(handle);
        }
        if (bmpProxy.flags & OoprBitmapProxy::eHeapBitmapDirty) {
            canvas->setBitmapHeapBitmap(handle, bmpProxy.mHeapBitmap);
        }
        bmpProxy.flags &= OoprBitmapProxy::eShouldErase;
    }

    std::erase_if(bitmaps, [this](const auto& pair) {
        if (pair.second.flags & OoprBitmapProxy::eShouldErase) {
            this->eraseBitmapMappings(pair.second);
            return true;
        }
        return false;
    });

    for (auto&& [handle, nodeProxy] : nodes) {
        if (nodeProxy.flags & OoprNodeProxy::eShouldCreate) {
            canvas->createNode(handle);
        }
        if (nodeProxy.flags & OoprNodeProxy::eShouldErase) {
            canvas->destroyNode(handle);
        }
        if (nodeProxy.flags & OoprNodeProxy::eSurfaceDirty) {
            if (nodeProxy.mSurface) {
                canvas->setNodeSurface(handle, nodeProxy.mSurface->width(),
                                       nodeProxy.mSurface->height());
            }
        }
        if (nodeProxy.flags & OoprNodeProxy::eSurfaceFilterDirty) {
            canvas->setNodeSurfaceFilter(handle, nodeProxy.subset, nodeProxy.clipBounds,
                                         nodeProxy.paint);
        }
        nodeProxy.flags &= OoprNodeProxy::eShouldErase;
    }

    std::erase_if(nodes, [this](const auto& pair) {
        if (pair.second.flags & OoprNodeProxy::eShouldErase) {
            this->eraseNodeMappings(pair.second);
            return true;
        }
        return false;
    });
}

void OoprClientCache::destroyNode(OoprNodeHandle handle) {
    OOPR_TRACE_CALL();
    std::lock_guard<std::mutex> lock(mLock);
    OoprNodeProxy& node = nodes[handle];
    node.flags |= OoprNodeProxy::eShouldErase;
    if constexpr (DUMP_OPS) {
        ALOGI("Flagging node proxy for erase, handle=%s", to_string(handle).c_str());
    }
};

void OoprClientCache::bindSkImage(sk_sp<SkImage> from, OoprNodeImageHandle to) {
    ATRACE_CALL();
    std::lock_guard<std::mutex> lock(mLock);
    OoprNodeProxy& node = nodes[to.handle];
    uint32_t prevBoundImage = node.boundImages[to.index];
    if (prevBoundImage) {
        mappings.erase(prevBoundImage);
    }
    mappings[from->uniqueID()] = OoprImageRef{.kind = OoprImageRefKind::NodeImage, .nodeImage = to};
    nodes[to.handle].boundImages[to.index] = from->uniqueID();
    if constexpr (DUMP_OPS) {
        ALOGI("Bound SkImage to node proxy, image.uniqueID=%u  node.handle=%s", from->uniqueID(),
              to_string(to).c_str());
    }
}

void OoprClientCache::eraseNodeMappings(const OoprNodeProxy& node) {
    for (uint32_t i = 0; i < kOoprNodeImageIndex_Count; i++) {
        uint32_t img = node.boundImages[i];
        if (img) {
            mappings.erase(img);
        }
    }
}

struct ShmemPaint {
    RSpan<uint8_t> data;
};

std::string rectToString(const SkRect& rect);
std::string skmatrixToString(const SkM44& matrix);
std::string shmemPaintToString(const ShmemPaint& paint);
std::string opToString(const IPCRenderBufferOp* op);
std::string opTypeToString(uint32_t type);

struct NodeImageResolveResult {
    sk_sp<SkImage> image;
    SkIRect filterSubset = SkIRect::MakeEmpty(); // Keep for offset tracking
    SkIPoint filterOffset = SkIPoint::Make(0, 0);
};

static NodeImageResolveResult resolveImageRef(OoprImageRef ref, OoprServerCache* cache) {
    NodeImageResolveResult result;
    if (ref.kind == OoprImageRefKind::Bitmap) {
        auto it = cache->bitmaps.find(ref.bitmap);
        if (it != cache->bitmaps.end()) {
            if (it->second.graphicBuffer) {
                result.image = cache->funcs.getOrCreateBackendTexture(it->second.graphicBuffer);
                if (!result.image) {
                    ALOGE("resolveImageRef failed: getOrCreateBackendTexture returned null for "
                          "graphicBuffer of %s",
                          to_string(ref.bitmap).c_str());
                }
            } else if (!it->second.heapBitmap.drawsNothing()) {
                result.image = SkImages::PinnableRasterFromBitmap(it->second.heapBitmap);
                if (!result.image) {
                    ALOGE("resolveImageRef failed: PinnableRasterFromBitmap returned null for "
                          "heapBitmap of %s",
                          to_string(ref.bitmap).c_str());
                }
            } else {
                ALOGE("resolveImageRef failed: %s has neither graphicBuffer nor valid heapBitmap",
                      to_string(ref.bitmap).c_str());
            }
        } else {
            ALOGE("resolveImageRef failed: %s not found in server cache",
                  to_string(ref.bitmap).c_str());
        }
    } else if (ref.kind == OoprImageRefKind::NodeImage) {
        auto it = cache->nodes.find(ref.nodeImage.handle);
        if (it != cache->nodes.end()) {
            if (ref.nodeImage.index < kOoprNodeImageIndex_Count) {
                result.image = it->second.images[ref.nodeImage.index];
                if (!result.image) {
                    ALOGE("resolveImageRef failed: image at index %u is null for %s",
                          ref.nodeImage.index, to_string(ref.nodeImage.handle).c_str());
                }
                result.filterSubset = it->second.filterSubset;
                result.filterOffset = it->second.filterOffset;
            } else {
                ALOGE("resolveImageRef failed: index %u out of bounds (max %u) for %s",
                      ref.nodeImage.index, kOoprNodeImageIndex_Count,
                      to_string(ref.nodeImage.handle).c_str());
            }
        } else {
            ALOGE("resolveImageRef failed: %s not found in server cache",
                  to_string(ref.nodeImage.handle).c_str());
        }
    } else {
        ALOGE("resolveImageRef failed: unknown OoprImageRefKind %u",
              static_cast<uint32_t>(ref.kind));
    }
    return result;
}

SkPaint fromShmemPaint(const ShmemPaint& paint, OoprServerCache* cache) {
    if (!paint.data.data) {
        return SkPaint();
    }
    SkReadBuffer reader(paint.data.data.get(), paint.data.size);
    reader.setAllowSkSL(true);
    SkDeserialProcs procs;
    procs.fImageCtx = cache;
    procs.fImageDataProc =
            [](sk_sp<SkData> data, std::optional<SkAlphaType>, void* ctx) -> sk_sp<SkImage> {
        if (!data || data->size() != sizeof(OoprImageRef)) {
            return nullptr;
        }
        OoprImageRef nodeImage;
        memcpy(&nodeImage, data->data(), sizeof(nodeImage));
        auto* cache = static_cast<OoprServerCache*>(ctx);

        // TODO: do we need to compose a shader to apply the image filter offset?
        NodeImageResolveResult result = resolveImageRef(nodeImage, cache);

        return result.image;
    };
    reader.setDeserialProcs(procs);
    return SkPaintPriv::Unflatten(reader);
}

bool toShmemPaint(RenderCommandBuffer& region, const SkPaint& paint, ShmemPaint& outPaint,
                  OoprClientCache* clientCache) {
    SkSerialProcs procs;
    procs.fImageCtx = clientCache;
    procs.fImageProc = [](SkImage* img, void* ctx) -> sk_sp<const SkData> {
        OoprImageRef nodeImage = {};
        OoprClientCache* cache = static_cast<OoprClientCache*>(ctx);
        auto it = cache->mappings.find(img->uniqueID());
        if (it != cache->mappings.end()) {
            nodeImage = it->second;
        }
        return SkData::MakeWithCopy(&nodeImage, sizeof(nodeImage));
    };
    SkBinaryWriteBuffer writer(procs);
    SkPaintPriv::Flatten(paint, writer);
    sk_sp<SkData> data = writer.snapshotAsData();

    if (!data) {
        ALOGE("Failed to snapshot SkData from SkPaint");
        return false;
    }

    if (!SetRSpan(outPaint.data, region, (const uint8_t*)nullptr, data->size())) {
        return false;
    }
    if (data->size() > 0) {
        memcpy(outPaint.data.data.get(), data->data(), data->size());
    }
    return true;
}

#define X(ty)                                              \
    struct ty;                                             \
    void setOpType(ty* op) {                               \
        ((IPCRenderBufferOp*)op)->type = kOoprOpType_##ty; \
    }
OOPR_OP_TYPES
#undef X

template <typename T>
T* allocOp(RenderCommandBuffer& region) {
    T* op = region.alloc<T>();
    if (!op) {
        ALOGE("command buffer full: failed to allocate %zu bytes. ", sizeof(T));
        return nullptr;
    }
    setOpType(op);
    region.getWritePtr()->mRecordingList->pushBack(op);
    return op;
}

#define OP_REQUIRE(expr)                                                                      \
    ({                                                                                        \
        if (!(expr)) {                                                                        \
            ALOGE("%s:%s:%d: Expression was false: %s", __FILE__, __func__, __LINE__, #expr); \
            return nullptr;                                                                   \
        }                                                                                     \
    })

struct SaveOp : IPCRenderBufferOp {
    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) { c->save(); }

    std::string toString() const { return std::string("SaveOp"); }
};
SaveOp* createSaveOp(RenderCommandBuffer& region) {
    SaveOp* op = allocOp<SaveOp>(region);
    OP_REQUIRE(op);
    return op;
}

struct RestoreOp : IPCRenderBufferOp {
    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        c->restore();
    }

    std::string toString() const { return std::string("RestoreOp"); }
};
RestoreOp* createRestoreOp(RenderCommandBuffer& region) {
    RestoreOp* op = allocOp<RestoreOp>(region);
    OP_REQUIRE(op);
    return op;
}

struct SaveLayerOp : IPCRenderBufferOp {
    SkRect bounds;
    ShmemPaint paint;
    bool hasBounds;
    bool hasPaint;

    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        const SkRect* boundsPtr = hasBounds ? &bounds : nullptr;
        SkPaint p;
        const SkPaint* paintPtr = hasPaint ? &(p = fromShmemPaint(paint, cache)) : nullptr;
        c->saveLayer(boundsPtr, paintPtr);
    }

    std::string toString() const { return std::string("SaveLayerOp"); }
};
SaveLayerOp* createSaveLayerOp(RenderCommandBuffer& region, const SkRect* bounds,
                               const SkPaint* paint, OoprClientCache* clientCache) {
    SaveLayerOp* op = allocOp<SaveLayerOp>(region);
    OP_REQUIRE(op);
    if (bounds) {
        op->bounds = *bounds;
        op->hasBounds = true;
    } else {
        op->hasBounds = false;
    }
    if (paint) {
        OP_REQUIRE(toShmemPaint(region, *paint, op->paint, clientCache));
        op->hasPaint = true;
    } else {
        op->hasPaint = false;
    }
    return op;
}

struct SaveBehindOp : IPCRenderBufferOp {
    SkRect subset;

    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        SkAndroidFrameworkUtils::SaveBehind(c, subset.isEmpty() ? nullptr : &subset);
    }

    std::string toString() const {
        return std::string("SaveBehindOp subset: ") + rectToString(subset);
    }
};
SaveBehindOp* createSaveBehindOp(RenderCommandBuffer& region, const SkRect& subset) {
    SaveBehindOp* op = allocOp<SaveBehindOp>(region);
    OP_REQUIRE(op);
    if (subset.isEmpty()) {
        op->subset.setEmpty();
    } else {
        op->subset = subset;
    }
    return op;
}

struct ConcatOp : IPCRenderBufferOp {
    SkM44 matrix;

    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        c->concat(matrix);
    }

    std::string toString() const {
        return std::string("ConcatOp matrix: ") + skmatrixToString(matrix);
    }
};
ConcatOp* createConcatOp(RenderCommandBuffer& region, const SkM44& matrix) {
    ConcatOp* op = allocOp<ConcatOp>(region);
    OP_REQUIRE(op);
    op->matrix = matrix;
    return op;
}

struct SetMatrixOp : IPCRenderBufferOp {
    SkM44 matrix;

    void execute(SkCanvas* c, const SkMatrix& original, const SkRect&, OoprServerCache* cache) {
        c->setMatrix(SkM44(original) * matrix);
    }

    std::string toString() const {
        return std::string("SetMatrixOp matrix: ") + skmatrixToString(matrix);
    }
};
SetMatrixOp* createSetMatrixOp(RenderCommandBuffer& region, const SkM44& matrix) {
    SetMatrixOp* op = allocOp<SetMatrixOp>(region);
    OP_REQUIRE(op);
    op->matrix = matrix;
    return op;
}

struct ScaleOp : IPCRenderBufferOp {
    SkScalar sx, sy;

    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        c->scale(sx, sy);
    }

    std::string toString() const {
        return std::string("ScaleOp sx: ") + std::to_string(sx) + std::string(" sy: ") +
                std::to_string(sy);
    }
};
ScaleOp* createScaleOp(RenderCommandBuffer& region, SkScalar sx, SkScalar sy) {
    ScaleOp* op = allocOp<ScaleOp>(region);
    OP_REQUIRE(op);
    op->sx = sx;
    op->sy = sy;
    return op;
}

struct TranslateOp : IPCRenderBufferOp {
    SkScalar dx, dy;

    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        c->translate(dx, dy);
    }

    std::string toString() const {
        return std::string("TranslateOp dx: ") + std::to_string(dx) + std::string(" dy: ") +
                std::to_string(dy);
    }
};
TranslateOp* createTranslateOp(RenderCommandBuffer& region, SkScalar dx, SkScalar dy) {
    TranslateOp* op = allocOp<TranslateOp>(region);
    OP_REQUIRE(op);
    op->dx = dx;
    op->dy = dy;
    return op;
}

struct ClipPathOp : IPCRenderBufferOp {
    SkClipOp op;
    bool aa;
    RSpan<uint8_t> pathData;

    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        const SkPath path =
                SkPath::ReadFromMemory(pathData.data.get(), pathData.size).value_or(SkPath());
        c->clipPath(path, op, aa);
    }

    std::string toString() const { return "ClipPathOp"; }
};
ClipPathOp* createClipPathOp(RenderCommandBuffer& region, const SkPath& path, SkClipOp op,
                             bool aa) {
    ClipPathOp* opData = allocOp<ClipPathOp>(region);
    OP_REQUIRE(opData);
    size_t pathSize = path.writeToMemory(nullptr);
    OP_REQUIRE(SetRSpan<uint8_t>(opData->pathData, region, nullptr, pathSize));
    path.writeToMemory(opData->pathData.data.get());
    opData->op = op;
    opData->aa = aa;
    return opData;
}

struct ClipRectOp : IPCRenderBufferOp {
    SkRect rect;
    SkClipOp op;
    bool aa;

    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        c->clipRect(rect, op, aa);
    }

    std::string toString() const {
        return std::string("ClipRectOp: rect: ") + rectToString(rect) + std::string(" op: ") +
                std::to_string((int)op) + std::string(" aa: ") + std::to_string(aa);
    }
};
ClipRectOp* createClipRectOp(RenderCommandBuffer& region, const SkRect& rect, SkClipOp op,
                             bool aa) {
    ClipRectOp* opData = allocOp<ClipRectOp>(region);
    OP_REQUIRE(opData);
    opData->rect = rect;
    opData->op = op;
    opData->aa = aa;
    return opData;
}

struct ClipRRectOp : IPCRenderBufferOp {
    SkRRect rrect;
    SkClipOp op;
    bool aa;

    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        c->clipRRect(rrect, op, aa);
    }

    std::string toString() const {
        std::string rectAsString = std::string(rrect.dumpToString(false).c_str());
        return std::string("ClipRRectOp: rrect: ") + rectAsString + std::string(" op: ") +
                std::to_string((int)op) + std::string(" aa: ") + std::to_string(aa);
    }
};
ClipRRectOp* createClipRRectOp(RenderCommandBuffer& region, const SkRRect& rrect, SkClipOp op,
                               bool aa) {
    ClipRRectOp* opData = allocOp<ClipRRectOp>(region);
    OP_REQUIRE(opData);
    opData->rrect = rrect;
    opData->op = op;
    opData->aa = aa;
    return opData;
}

struct ClipRegionOp : IPCRenderBufferOp {
    SkClipOp op;
    RSpan<uint8_t> regionData;

    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        SkRegion region;
        region.readFromMemory(regionData.data.get(), regionData.size);
        c->clipRegion(region, op);
    }

    std::string toString() const { return "ClipRegionOp"; }
};
ClipRegionOp* createClipRegionOp(RenderCommandBuffer& region, const SkRegion& r, SkClipOp op) {
    IPCRENDERBUFFER_UNIMPLEMENTED;
    return nullptr;
}

struct ClipShaderOp : IPCRenderBufferOp {
    SkClipOp op;

    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        IPCRENDERBUFFER_UNIMPLEMENTED;
    }

    std::string toString() const { return "ClipShaderOp"; }
};
ClipShaderOp* createClipShaderOp(RenderCommandBuffer& region, const sk_sp<SkShader>& /*shader*/,
                                 SkClipOp op) {
    IPCRENDERBUFFER_UNIMPLEMENTED;
    return nullptr;
}

struct ResetClipOp : IPCRenderBufferOp {
    void execute(SkCanvas* c, const SkMatrix&, const SkRect& initialClip, OoprServerCache* cache) {
        SkAndroidFrameworkUtils::ResetClip(c);
        if (!initialClip.isEmpty()) {
            SkMatrix ctm = c->getTotalMatrix();
            c->setMatrix(SkMatrix::I());
            c->clipRect(initialClip, SkClipOp::kIntersect, false);
            c->setMatrix(ctm);
        }
    }

    std::string toString() const { return "ResetClipOp"; }
};
ResetClipOp* createResetClipOp(RenderCommandBuffer& region) {
    ResetClipOp* op = allocOp<ResetClipOp>(region);
    OP_REQUIRE(op);
    return op;
}

struct DrawPaintOp : IPCRenderBufferOp {
    ShmemPaint paint;

    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        c->drawPaint(fromShmemPaint(paint, cache));
    }

    std::string toString() const { return "DrawPaintOp" + shmemPaintToString(paint); }
};
DrawPaintOp* createDrawPaintOp(RenderCommandBuffer& region, const SkPaint& p,
                               OoprClientCache* clientCache) {
    DrawPaintOp* op = allocOp<DrawPaintOp>(region);
    OP_REQUIRE(op);
    OP_REQUIRE(toShmemPaint(region, p, op->paint, clientCache));
    return op;
}

struct DrawBehindOp : IPCRenderBufferOp {
    ShmemPaint paint;

    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        SkCanvasPriv::DrawBehind(c, fromShmemPaint(paint, cache));
    }
    std::string toString() const { return "DrawBehindOp"; }
};
DrawBehindOp* createDrawBehindOp(RenderCommandBuffer& region, const SkPaint& p,
                                 OoprClientCache* clientCache) {
    DrawBehindOp* op = allocOp<DrawBehindOp>(region);
    OP_REQUIRE(op);
    OP_REQUIRE(toShmemPaint(region, p, op->paint, clientCache));
    return op;
}

struct DrawShadowRecOp : IPCRenderBufferOp {
    RSpan<uint8_t> pathData;
    SkDrawShadowRec rec;

    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        const SkPath path =
                SkPath::ReadFromMemory(pathData.data.get(), pathData.size).value_or(SkPath());
        c->private_draw_shadow_rec(path, rec);
    }

    std::string toString() const { return "DrawShadowRecOp"; }
};
DrawShadowRecOp* createDrawShadowRecOp(RenderCommandBuffer& region, const SkPath& path,
                                       const SkDrawShadowRec& rec) {
    DrawShadowRecOp* op = allocOp<DrawShadowRecOp>(region);
    OP_REQUIRE(op);
    size_t pathSize = path.writeToMemory(nullptr);
    OP_REQUIRE(SetRSpan<uint8_t>(op->pathData, region, nullptr, pathSize));
    path.writeToMemory(op->pathData.data.get());
    op->rec = rec;
    return op;
}

struct DrawPathOp : IPCRenderBufferOp {
    ShmemPaint paint;
    RSpan<uint8_t> pathData;

    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        const SkPath path =
                SkPath::ReadFromMemory(pathData.data.get(), pathData.size).value_or(SkPath());
        c->drawPath(path, fromShmemPaint(paint, cache));
    }
    std::string toString() const { return "DrawPathOp"; }
};
DrawPathOp* createDrawPathOp(RenderCommandBuffer& region, const SkPath& path, const SkPaint& p,
                             OoprClientCache* clientCache) {
    DrawPathOp* op = allocOp<DrawPathOp>(region);
    OP_REQUIRE(op);
    size_t pathSize = path.writeToMemory(nullptr);
    OP_REQUIRE(SetRSpan<uint8_t>(op->pathData, region, nullptr, pathSize));
    path.writeToMemory(op->pathData.data.get());
    OP_REQUIRE(toShmemPaint(region, p, op->paint, clientCache));
    return op;
}

struct DrawRectOp : IPCRenderBufferOp {
    SkRect rect;
    ShmemPaint paint;

    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        SkPaint deserializedPaint = fromShmemPaint(paint, cache);
        c->drawRect(rect, deserializedPaint);
    }

    std::string toString() const {
        return std::string("DrawRectOp rect(") + rectToString(rect) + ") " +
                std::string(" paint: ") + shmemPaintToString(paint);
    }
};
DrawRectOp* createDrawRectOp(RenderCommandBuffer& region, const SkRect& r, const SkPaint& p,
                             OoprClientCache* clientCache) {
    DrawRectOp* op = allocOp<DrawRectOp>(region);
    OP_REQUIRE(op);
    op->rect = r;
    OP_REQUIRE(toShmemPaint(region, p, op->paint, clientCache));
    return op;
}

struct DrawRegionOp : IPCRenderBufferOp {
    RSpan<uint8_t> regionData;
    ShmemPaint paint;

    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        SkRegion region;
        region.readFromMemory(regionData.data.get(), regionData.size);
        c->drawRegion(region, fromShmemPaint(paint, cache));
    }

    std::string toString() const { return "DrawRegionOp"; }
};
DrawRegionOp* createDrawRegionOp(RenderCommandBuffer& region, const SkRegion& r, const SkPaint& p,
                                 OoprClientCache* clientCache) {
    DrawRegionOp* op = allocOp<DrawRegionOp>(region);
    OP_REQUIRE(op);
    size_t regionSize = r.writeToMemory(nullptr);
    OP_REQUIRE(SetRSpan<uint8_t>(op->regionData, region, nullptr, regionSize));
    r.writeToMemory(op->regionData.data.get());
    OP_REQUIRE(toShmemPaint(region, p, op->paint, clientCache));
    return op;
}

struct DrawOvalOp : IPCRenderBufferOp {
    SkRect oval;
    ShmemPaint paint;

    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        c->drawOval(oval, fromShmemPaint(paint, cache));
    }
    std::string toString() const { return std::string("DrawOvalOp") + rectToString(oval); }
};
DrawOvalOp* createDrawOvalOp(RenderCommandBuffer& region, const SkRect& o, const SkPaint& p,
                             OoprClientCache* clientCache) {
    DrawOvalOp* op = allocOp<DrawOvalOp>(region);
    OP_REQUIRE(op);
    op->oval = o;
    OP_REQUIRE(toShmemPaint(region, p, op->paint, clientCache));
    return op;
}

struct DrawArcOp : IPCRenderBufferOp {
    SkRect oval;
    SkScalar startAngle;
    SkScalar sweepAngle;
    bool useCenter;
    ShmemPaint paint;

    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        c->drawArc(oval, startAngle, sweepAngle, useCenter, fromShmemPaint(paint, cache));
    }
    std::string toString() const {
        return std::string("DrawArcOp") + rectToString(oval) + std::string(" startAngle: ") +
                std::to_string(startAngle) + std::string(" sweepAngle: ") +
                std::to_string(sweepAngle) + std::string(" useCenter: ") +
                std::to_string(useCenter);
    }
};
DrawArcOp* createDrawArcOp(RenderCommandBuffer& region, const SkRect& oval, SkScalar startAngle,
                           SkScalar sweepAngle, bool useCenter, const SkPaint& paint,
                           OoprClientCache* clientCache) {
    DrawArcOp* op = allocOp<DrawArcOp>(region);
    OP_REQUIRE(op);
    OP_REQUIRE(toShmemPaint(region, paint, op->paint, clientCache));
    op->oval = oval;
    op->startAngle = startAngle;
    op->sweepAngle = sweepAngle;
    op->useCenter = useCenter;
    return op;
}

struct DrawRRectOp : IPCRenderBufferOp {
    SkRRect rrect;
    ShmemPaint paint;

    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        c->drawRRect(rrect, fromShmemPaint(paint, cache));
    }
    std::string toString() const {
        return std::string("DrawRRectOp") + std::string(rrect.dumpToString(false).c_str());
    }
};
DrawRRectOp* createDrawRRectOp(RenderCommandBuffer& region, const SkRRect& rr, const SkPaint& p,
                               OoprClientCache* clientCache) {
    DrawRRectOp* op = allocOp<DrawRRectOp>(region);
    OP_REQUIRE(op);
    OP_REQUIRE(toShmemPaint(region, p, op->paint, clientCache));
    op->rrect = rr;
    return op;
}

struct DrawAnnotationOp : IPCRenderBufferOp {
    SkRect rect;
    RSpan<char> key;
    RSpan<uint8_t> value;

    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        sk_sp<SkData> data;
        if (value.size > 0) {
            data = SkData::MakeWithCopy(value.data.get(), value.size);
        }
        c->drawAnnotation(rect, key.data.get(), data.get());
    }
    std::string toString() const { return "DrawAnnotationOp"; }
};

DrawAnnotationOp* createDrawAnnotationOp(RenderCommandBuffer& region, const SkRect& rect,
                                         const char* key, SkData* data) {
    DrawAnnotationOp* op = allocOp<DrawAnnotationOp>(region);
    OP_REQUIRE(op);
    op->rect = rect;
    size_t keyLen = key ? strlen(key) + 1 : 0;
    OP_REQUIRE(SetRSpan(op->key, region, key, keyLen));

    if (data) {
        OP_REQUIRE(SetRSpan(op->value, region, (const uint8_t*)data->data(), data->size()));
    } else {
        op->value.size = 0;
        op->value.data = nullptr;
    }
    return op;
}

struct DrawDrawableOp : IPCRenderBufferOp {
    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        IPCRENDERBUFFER_UNIMPLEMENTED;
    }
    std::string toString() const { return "DrawDrawableOp"; }
};
DrawDrawableOp* createDrawDrawableOp(RenderCommandBuffer& region, SkDrawable* drawable,
                                     const SkMatrix* matrix) {
    DrawDrawableOp* op = allocOp<DrawDrawableOp>(region);
    OP_REQUIRE(op);
    IPCRENDERBUFFER_UNIMPLEMENTED;
    return op;
}

struct DrawPictureOp : IPCRenderBufferOp {
    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        IPCRENDERBUFFER_UNIMPLEMENTED;
    }
    std::string toString() const { return "DrawPictureOp"; }
};
DrawPictureOp* createDrawPictureOp(RenderCommandBuffer& region, const SkPicture* picture,
                                   const SkMatrix* matrix, const SkPaint* paint) {
    DrawPictureOp* op = allocOp<DrawPictureOp>(region);
    OP_REQUIRE(op);
    IPCRENDERBUFFER_UNIMPLEMENTED;
    return op;
}

struct DrawImageOp : IPCRenderBufferOp {
    OoprImageRef nodeImage;
    SkScalar x;
    SkScalar y;
    SkSamplingOptions sampling;
    ShmemPaint paint;
    bool hasPaint;

    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        NodeImageResolveResult result = resolveImageRef(nodeImage, cache);
        if (!result.image) {
            return;
        }

        SkScalar drawX = x;
        SkScalar drawY = y;

        if (nodeImage.nodeImage.index == kOoprNodeImageIndex_Filter) {
            drawX = result.filterOffset.x();
            drawY = result.filterOffset.y();
        }

        SkPaint p;
        const SkPaint* paintPtr = hasPaint ? &(p = fromShmemPaint(paint, cache)) : nullptr;
        c->drawImage(result.image, drawX, drawY, sampling, paintPtr);
    }
    std::string toString() const { return "DrawImageOp"; }
};
std::optional<OoprImageRef> findImageRef(const SkImage* image, OoprClientCache* cache) {
    if (!image) return std::nullopt;
    std::lock_guard<std::mutex> lock(cache->mLock);
    auto it = cache->mappings.find(image->uniqueID());
    if (it == cache->mappings.end()) {
        return std::nullopt;
    }
    return it->second;
}

DrawImageOp* createDrawImageOp(RenderCommandBuffer& region, const SkImage* image, SkScalar x,
                               SkScalar y, const SkSamplingOptions& sampling, const SkPaint* paint,
                               OoprClientCache* clientCache) {
    std::optional<OoprImageRef> optImageRef = findImageRef(image, clientCache);
    if (!optImageRef) return nullptr;

    DrawImageOp* op = allocOp<DrawImageOp>(region);
    OP_REQUIRE(op);
    op->nodeImage = *optImageRef;
    op->x = x;
    op->y = y;
    op->sampling = sampling;
    if (paint) {
        OP_REQUIRE(toShmemPaint(region, *paint, op->paint, clientCache));
        op->hasPaint = true;
    } else {
        op->hasPaint = false;
    }
    return op;
}

// TODO(b/448196792): Implement hardware bitmap support
struct DrawImageRectOp : IPCRenderBufferOp {
    OoprImageRef nodeImage;
    SkRect src;
    SkRect dst;
    SkSamplingOptions sampling;
    ShmemPaint paint;
    bool hasPaint;
    SkCanvas::SrcRectConstraint constraint;

    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        NodeImageResolveResult result = resolveImageRef(nodeImage, cache);
        if (!result.image) {
            return;
        }

        SkRect drawSrc = src;
        SkRect drawDst = dst;

        if (nodeImage.nodeImage.index == kOoprNodeImageIndex_Filter) {
            drawSrc = SkRect::Make(result.filterSubset);
            drawDst = SkRect::MakeXYWH(result.filterOffset.x(), result.filterOffset.y(),
                                       drawSrc.width(), drawSrc.height());
        }

        SkPaint p;
        const SkPaint* paintPtr = hasPaint ? &(p = fromShmemPaint(paint, cache)) : nullptr;
        c->drawImageRect(result.image, drawSrc, drawDst, sampling, paintPtr, constraint);
    }
    std::string toString() const { return "DrawImageRectOp"; }
};
DrawImageRectOp* createDrawImageRectOp(RenderCommandBuffer& region, const SkImage* image,
                                       const SkRect& src, const SkRect& dst,
                                       const SkSamplingOptions& sampling, const SkPaint* paint,
                                       SkCanvas::SrcRectConstraint constraint,
                                       OoprClientCache* clientCache) {
    std::optional<OoprImageRef> optImageRef = findImageRef(image, clientCache);
    if (!optImageRef) return nullptr;

    DrawImageRectOp* op = allocOp<DrawImageRectOp>(region);
    OP_REQUIRE(op);
    op->nodeImage = *optImageRef;
    op->src = src;
    op->dst = dst;
    op->sampling = sampling;
    if (paint) {
        OP_REQUIRE(toShmemPaint(region, *paint, op->paint, clientCache));
        op->hasPaint = true;
    } else {
        op->hasPaint = false;
    }
    op->constraint = constraint;
    return op;
}

struct UploadTypefaceOp : IPCRenderBufferOp {
    uint32_t fontId;
    RSpan<uint8_t> data;

    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        if (data.data.get() && data.size > 0) {
            SkMemoryStream stream(data.data.get(), data.size);
            sk_sp<SkTypeface> tf = SkTypeface::MakeDeserialize(&stream, nullptr);
            if (tf) {
                cache->typefaces[fontId] = tf;
            } else {
                ALOGE("Failed to deserialize Typeface for font id %u", fontId);
            }
        }
    }

    std::string toString() const {
        return std::string("UploadTypefaceOp id=") + std::to_string(fontId) +
                std::string(" size=") + std::to_string(data.size);
    }
};
UploadTypefaceOp* createUploadTypefaceOp(RenderCommandBuffer& region, uint32_t fontId,
                                         const SkData* data) {
    UploadTypefaceOp* op = region.alloc<UploadTypefaceOp>();
    OP_REQUIRE(op);
    region.getWritePtr()->mUpdateOps.pushBack(op);
    setOpType(op);
    op->fontId = fontId;
    OP_REQUIRE(SetRSpan(op->data, region, (const uint8_t*)data->data(), data->size()));
    return op;
}

struct ShmemTypeface {
    RSpan<char> name;
    int weight;
    int width;
    SkFontStyle::Slant slant;
};

struct SerializeTypefaceContext {
    RenderCommandBuffer& region;
    OoprClientCache* cache;
};

SkSerialReturnType serializeTypeFace(SkTypeface* tf, void* ctx) {
    SerializeTypefaceContext* stc = reinterpret_cast<SerializeTypefaceContext*>(ctx);
    RenderCommandBuffer& region = stc->region;
    OoprClientCache* cache = stc->cache;

    uint32_t id = tf->uniqueID();
    if (cache->typefaces.count(id) == 0) {
        cache->typefaces.insert(id);
        auto data = tf->serialize(SkTypeface::SerializeBehavior::kDoIncludeData);
        if (data) {
            createUploadTypefaceOp(region, id, data.get());
        }
    }

    return SkData::MakeWithCopy(&id, sizeof(id));
}

sk_sp<SkTypeface> deserializeTypeFace(SkStream& stream, void* ctx) {
    auto* cache = reinterpret_cast<OoprServerCache*>(ctx);
    if (!cache) {
        ALOGE("Trying to draw text with no resource cache!");
        return nullptr;
    }

    uint32_t id;
    if (stream.read(&id, sizeof(id)) != sizeof(id)) {
        return nullptr;
    }

    auto it = cache->typefaces.find(id);
    if (it != cache->typefaces.end()) {
        return it->second;
    }

    ALOGE("Typeface id %u expected to be cached but not found", id);
    return nullptr;
}

struct DrawTextBlobOp : IPCRenderBufferOp {
    ShmemPaint paint;
    SkScalar x;
    SkScalar y;
    RSpan<uint8_t> blobData;

    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        SkDeserialProcs procs;
        procs.fTypefaceCtx = cache;
        procs.fTypefaceStreamProc = deserializeTypeFace;
        sk_sp<SkTextBlob> blob = SkTextBlob::Deserialize(blobData.data.get(), blobData.size, procs);
        if (blob) {
            c->drawTextBlob(blob, x, y, fromShmemPaint(paint, cache));
        } else {
            ALOGE("Failed to deserialize text blob");
        }
    }
    std::string toString() const { return "DrawTextBlobOp"; }
};
DrawTextBlobOp* createDrawTextBlobOp(RenderCommandBuffer& region, const SkTextBlob* blob,
                                     SkScalar x_in, SkScalar y_in, const SkPaint& p,
                                     OoprClientCache* cache) {
    SkSerialProcs procs;

    SerializeTypefaceContext ctx = {region, cache};
    procs.fTypefaceCtx = &ctx;
    procs.fTypefaceProc = serializeTypeFace;

    auto data = blob->serialize(procs);
    OP_REQUIRE(data);

    DrawTextBlobOp* op = allocOp<DrawTextBlobOp>(region);
    OP_REQUIRE(op);

    OP_REQUIRE(toShmemPaint(region, p, op->paint, cache));
    op->x = x_in;
    op->y = y_in;

    OP_REQUIRE(SetRSpan<uint8_t>(op->blobData, region, (const uint8_t*)data->data(), data->size()));

    return op;
}

struct DrawPatchOp : IPCRenderBufferOp {
    RSpan<SkPoint> points;
    RSpan<SkColor> colors;
    RSpan<SkPoint> texCoords;
    SkBlendMode mode;
    ShmemPaint paint;

    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        c->drawPatch(points.data.get(), colors.data.get(), texCoords.data.get(), mode,
                     fromShmemPaint(paint, cache));
    }
    std::string toString() const { return "DrawPatchOp"; }
};
DrawPatchOp* createDrawPatchOp(RenderCommandBuffer& region, const SkPoint inPoints[12],
                               const SkColor inColors[4], const SkPoint inTexCoords[4],
                               SkBlendMode inMode, const SkPaint& inPaint,
                               OoprClientCache* clientCache) {
    DrawPatchOp* op = allocOp<DrawPatchOp>(region);
    OP_REQUIRE(op);
    op->mode = inMode;
    OP_REQUIRE(toShmemPaint(region, inPaint, op->paint, clientCache));

    OP_REQUIRE(SetRSpan(op->points, region, inPoints, 12));
    OP_REQUIRE(SetRSpan(op->colors, region, inColors, 4));
    OP_REQUIRE(SetRSpan(op->texCoords, region, inTexCoords, 4));
    return op;
}

struct DrawPointsOp : IPCRenderBufferOp {
    SkCanvas::PointMode mode;
    RSpan<SkPoint> points;
    ShmemPaint paint;

    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        c->drawPoints(mode, {points.data.get(), points.size}, fromShmemPaint(paint, cache));
    }
    std::string toString() const { return "DrawPointsOp"; }
};
DrawPointsOp* createDrawPointsOp(RenderCommandBuffer& region, SkCanvas::PointMode mode,
                                 size_t count, const SkPoint* points, const SkPaint& paint,
                                 OoprClientCache* clientCache) {
    DrawPointsOp* op = allocOp<DrawPointsOp>(region);
    OP_REQUIRE(op);
    op->mode = mode;
    OP_REQUIRE(toShmemPaint(region, paint, op->paint, clientCache));
    OP_REQUIRE(SetRSpan(op->points, region, points, count));
    return op;
}

struct DrawVerticesOp : IPCRenderBufferOp {
    SkBlendMode mode;
    ShmemPaint paint;
    RSpan<uint8_t> verticesData;

    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        IPCRENDERBUFFER_UNIMPLEMENTED;
#if 0
    SkReadBuffer readBuffer(verticesData.data.get(), verticesData.size);
    sk_sp<SkVertices> vertices = SkVerticesPriv::Decode(readBuffer);
    if (vertices) {
    c->drawVertices(vertices, mode, fromShmemPaint(paint, cache));
    }
#endif
    }
    std::string toString() const { return "DrawVerticesOp"; }
};
DrawVerticesOp* createDrawVerticesOp(RenderCommandBuffer& region, const SkVertices* vertices,
                                     SkBlendMode mode, const SkPaint& paint,
                                     OoprClientCache* clientCache) {
    IPCRENDERBUFFER_UNIMPLEMENTED;
    return nullptr;

#if 0
    DrawVerticesOp* op = allocOp<DrawVerticesOp>(region);
    OP_REQUIRE(op);
    op->mode = mode;
    OP_REQUIRE(toShmemPaint(region, paint, op->paint, clientCache));
    SkBinaryWriteBuffer writeBuffer(SkSerialProcs{});
    vertices->priv().encode(writeBuffer);
    auto data = writeBuffer.snapshotAsData();
    OP_REQUIRE(SetRSpan<uint8_t>(op->verticesData, region,
                 reinterpret_cast<const uint8_t*>(data->data()), data->size()));
    return op;
#endif
}

/*struct DrawMeshOp {
  DrawMeshOp(const Mesh& mesh, const SkPaint& paint) {
    ALOGE("Not implemented %s", __FUNCTION__);
  }
};*/

struct DrawSkMeshOp : IPCRenderBufferOp {
    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        IPCRENDERBUFFER_UNIMPLEMENTED;
    }
    std::string toString() const { return "DrawSkMeshOp"; }
};
DrawSkMeshOp* createDrawSkMeshOp(RenderCommandBuffer& region, const SkMesh& mesh,
                                 sk_sp<SkBlender> blender, const SkPaint& paint,
                                 OoprClientCache* clientCache) {
    DrawSkMeshOp* op = allocOp<DrawSkMeshOp>(region);
    OP_REQUIRE(op);
    IPCRENDERBUFFER_UNIMPLEMENTED;
    return op;
}

struct DrawAtlasOp : IPCRenderBufferOp {
    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        IPCRENDERBUFFER_UNIMPLEMENTED;
    }
    std::string toString() const { return "DrawAtlasOp"; }
};
DrawAtlasOp* createDrawAtlasOp(RenderCommandBuffer& region, const SkImage* atlas,
                               const SkRSXform* xform, const SkRect* tex, const SkColor* colors,
                               int count, SkBlendMode mode, const SkSamplingOptions& sampling,
                               const SkRect* cull, const SkPaint* paint) {
    DrawAtlasOp* op = allocOp<DrawAtlasOp>(region);
    OP_REQUIRE(op);
    IPCRENDERBUFFER_UNIMPLEMENTED;
    return op;
}

struct DrawProxySurfaceControlOp : IPCRenderBufferOp {
    int proxyId;

    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        IPCRENDERBUFFER_UNIMPLEMENTED;
    }

    std::string toString() const { return "DrawProxySurfaceControlOp"; }
};
DrawProxySurfaceControlOp* createDrawProxySurfaceControlOp(RenderCommandBuffer& region, int id) {
    DrawProxySurfaceControlOp* op = allocOp<DrawProxySurfaceControlOp>(region);
    OP_REQUIRE(op);
    op->proxyId = id;
    return op;
}

struct BeginRenderTargetOp : IPCRenderBufferOp {
    OoprNodeHandle handle;

    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {}

    std::string toString() const { return "BeginRenderTargetOp handle=" + to_string(handle); }
};
BeginRenderTargetOp* createBeginRenderTargetOp(RenderCommandBuffer& region, OoprNodeHandle handle) {
    BeginRenderTargetOp* op = allocOp<BeginRenderTargetOp>(region);
    OP_REQUIRE(op);
    op->handle = handle;
    return op;
}

struct EndRenderTargetOp : IPCRenderBufferOp {
    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {}

    std::string toString() const { return "EndRenderTargetOp"; }
};
EndRenderTargetOp* createEndRenderTargetOp(RenderCommandBuffer& region) {
    EndRenderTargetOp* op = allocOp<EndRenderTargetOp>(region);
    OP_REQUIRE(op);
    return op;
}

struct CreateNodeOp : IPCRenderBufferOp {
    OoprNodeHandle handle;

    void execute(SkCanvas*, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        cache->nodes.try_emplace(handle);
    }

    std::string toString() const { return std::string("CreateNodeOp handle=") + to_string(handle); }
};
CreateNodeOp* createCreateNodeOp(RenderCommandBuffer& region, OoprNodeHandle handle) {
    CreateNodeOp* op = region.alloc<CreateNodeOp>();
    OP_REQUIRE(op);
    region.getWritePtr()->mUpdateOps.pushBack(op);
    setOpType(op);
    op->handle = handle;
    return op;
}

struct SetNodeSurfaceOp : IPCRenderBufferOp {
    OoprNodeHandle handle;
    int32_t width;
    int32_t height;

    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        sk_sp<SkSurface> surface = cache->funcs.createHardwareSurface(width, height);

        if (!surface) {
            SkImageInfo info = SkImageInfo::MakeN32Premul(width, height);
            surface = SkSurfaces::Raster(info);
        }

        if (!surface) {
            ALOGE("Failed to create surface for SetNodeSurfaceOp handle=%s",
                  to_string(handle).c_str());
            return;
        }

        OoprNode& node = cache->nodes[handle];
        node.surface = surface;
    }

    std::string toString() const {
        return std::string("SetNodeSurfaceOp handle=") + to_string(handle) +
                " w=" + std::to_string(width) + " h=" + std::to_string(height);
    }
};
SetNodeSurfaceOp* createSetNodeSurfaceOp(RenderCommandBuffer& region, OoprNodeHandle handle,
                                         int32_t width, int32_t height) {
    SetNodeSurfaceOp* op = region.alloc<SetNodeSurfaceOp>();
    OP_REQUIRE(op);
    region.getWritePtr()->mUpdateOps.pushBack(op);
    setOpType(op);
    op->handle = handle;
    op->width = width;
    op->height = height;
    return op;
}

struct SetNodeSurfaceFilterOp : IPCRenderBufferOp {
    OoprNodeHandle handle;
    SkIRect subset;
    SkIRect clipBounds;
    ShmemPaint paint;

    void execute(SkCanvas* c, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        auto it = cache->nodes.find(handle);
        if (it == cache->nodes.end()) {
            ALOGE("Failed to find surface corresponding to handle=%s", to_string(handle).c_str());
            return;
        }
        OoprNode& node = it->second;
        if (!node.surface) {
            ALOGE("Node is missing surface, handle=%s", to_string(handle).c_str());
            return;
        }

        sk_sp<SkImage> snapshot = node.images[kOoprNodeImageIndex_Raw];
        if (!snapshot) {
            return;
        }

        SkPaint p = fromShmemPaint(paint, cache);
        if (!p.getImageFilter()) {
            ALOGE("Node is missing image filter, handle=%s", to_string(handle).c_str());
            return;
        }

        if (GrRecordingContext* context = node.surface->recordingContext(); context) {
            // Ganesh
            node.images[kOoprNodeImageIndex_Filter] =
                    SkImages::MakeWithFilter(context, snapshot, p.getImageFilter(), subset,
                                             clipBounds, &node.filterSubset, &node.filterOffset);
        }
#if defined(SK_GRAPHITE)
        else if (skgpu::graphite::Recorder* recorder = node.surface->recorder(); recorder) {
            // Graphite
            node.images[kOoprNodeImageIndex_Filter] =
                    SkImages::MakeWithFilter(recorder, snapshot, p.getImageFilter(), subset,
                                             clipBounds, &node.filterSubset, &node.filterOffset);
        }
#endif
        else {
            node.images[kOoprNodeImageIndex_Filter] =
                    SkImages::MakeWithFilter(snapshot, p.getImageFilter(), subset, clipBounds,
                                             &node.filterSubset, &node.filterOffset);
        }

        if (!node.images[kOoprNodeImageIndex_Filter]) {
            ALOGE("Failed to create filter image, handle=%s", to_string(handle).c_str());
            return;
        }
    }

    std::string toString() const {
        return std::string("SetNodeSurfaceFilterOp handle=") + to_string(handle);
    }
};
SetNodeSurfaceFilterOp* createSetNodeSurfaceFilterOp(RenderCommandBuffer& region,
                                                     OoprNodeHandle handle, const SkIRect& subset,
                                                     const SkIRect& clipBounds,
                                                     const SkPaint& paint,
                                                     OoprClientCache* clientCache) {
    SetNodeSurfaceFilterOp* op = region.alloc<SetNodeSurfaceFilterOp>();
    OP_REQUIRE(op);
    region.getWritePtr()->mLayerOps.pushBack(op);
    setOpType(op);
    op->handle = handle;
    op->subset = subset;
    op->clipBounds = clipBounds;
    OP_REQUIRE(toShmemPaint(region, paint, op->paint, clientCache));
    return op;
}

struct DestroyNodeOp : IPCRenderBufferOp {
    OoprNodeHandle handle;

    void execute(SkCanvas*, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        cache->nodes.erase(handle);
    }

    std::string toString() const {
        return std::string("DestroyNodeOp handle=") + to_string(handle);
    }
};

DestroyNodeOp* createDestroyNodeOp(RenderCommandBuffer& region, OoprNodeHandle handle) {
    DestroyNodeOp* op = region.alloc<DestroyNodeOp>();
    OP_REQUIRE(op);
    region.getWritePtr()->mCleanupOps.pushBack(op);
    setOpType(op);
    op->handle = handle;
    return op;
}

struct CreateBitmapOp : IPCRenderBufferOp {
    OoprBitmapHandle bitmap;

    void execute(SkCanvas*, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        cache->bitmaps[bitmap] = OoprBitmap();
    }

    std::string toString() const {
        return std::string("CreateBitmapOp bitmap=") + to_string(bitmap);
    }
};

CreateBitmapOp* createCreateBitmapOp(RenderCommandBuffer& region, OoprBitmapHandle bitmap) {
    CreateBitmapOp* op = region.alloc<CreateBitmapOp>();
    OP_REQUIRE(op);
    region.getWritePtr()->mUpdateOps.pushBack(op);
    setOpType(op);
    op->bitmap = bitmap;
    return op;
}

struct SetBitmapHeapBitmapOp : IPCRenderBufferOp {
    OoprBitmapHandle bitmap;
    int32_t width;
    int32_t height;
    int32_t colorType;
    int32_t alphaType;
    uint32_t rowBytes;
    RSpan<uint8_t> pixels;

    void execute(SkCanvas*, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        ATRACE_NAME("OOPR_execute_SetBitmapHeapBitmap");
        SkImageInfo info = SkImageInfo::Make((int)width, (int)height, (SkColorType)colorType,
                                             (SkAlphaType)alphaType);
        if (pixels.data == nullptr) {
            ALOGE("Failed to get pixel data for SetBitmapHeapBitmapOp");
            return;
        }
        SkBitmap skBitmap;
        if (!skBitmap.tryAllocPixels(info, rowBytes)) {
            ALOGE("Failed to allocate pixels for SetBitmapHeapBitmapOp");
            return;
        }
        memcpy(skBitmap.getPixels(), pixels.data.get(), pixels.size);
        skBitmap.setImmutable();

        OoprBitmap& serverBmp = cache->bitmaps[bitmap];
        serverBmp.heapBitmap = skBitmap;
        serverBmp.image = SkImages::PinnableRasterFromBitmap(skBitmap);
    }

    std::string toString() const {
        return std::string("SetBitmapHeapBitmapOp bitmap=") + to_string(bitmap);
    }
};

SetBitmapHeapBitmapOp* createSetBitmapHeapBitmapOp(RenderCommandBuffer& region,
                                                   OoprBitmapHandle bitmap,
                                                   const SkBitmap& skBitmap) {
    ATRACE_NAME("OOPR_createSetBitmapHeapBitmap");
    SetBitmapHeapBitmapOp* op = region.alloc<SetBitmapHeapBitmapOp>();
    OP_REQUIRE(op);
    region.getWritePtr()->mUpdateOps.pushBack(op);
    setOpType(op);
    op->bitmap = bitmap;
    op->width = skBitmap.width();
    op->height = skBitmap.height();
    op->colorType = (int32_t)skBitmap.colorType();
    op->alphaType = (int32_t)skBitmap.alphaType();
    op->rowBytes = skBitmap.rowBytes();
    size_t pixelSize = skBitmap.computeByteSize();
    OP_REQUIRE(SetRSpan(op->pixels, region, (const uint8_t*)skBitmap.getPixels(), pixelSize));
    return op;
}

struct SetBitmapGraphicBufferOp : IPCRenderBufferOp {
    OoprBitmapHandle bitmap;

    void execute(SkCanvas*, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        auto it = cache->mPendingBitmapBindings.find(bitmap);
        if (it != cache->mPendingBitmapBindings.end()) {
            OoprBitmap& serverBmp = cache->bitmaps[bitmap];
            serverBmp.graphicBuffer = it->second;
            cache->mPendingBitmapBindings.erase(it);
        } else {
            ALOGE("SetBitmapGraphicBufferOp::execute: handle %s not found in "
                  "mPendingBitmapBindings "
                  "(pending size=%zu)",
                  to_string(bitmap).c_str(), cache->mPendingBitmapBindings.size());
        }
    }

    std::string toString() const {
        return std::string("SetBitmapGraphicBufferOp bitmap=") + to_string(bitmap);
    }
};

SetBitmapGraphicBufferOp* createSetBitmapGraphicBufferOp(RenderCommandBuffer& region,
                                                         OoprBitmapHandle bitmap) {
    SetBitmapGraphicBufferOp* op = region.alloc<SetBitmapGraphicBufferOp>();
    OP_REQUIRE(op);
    region.getWritePtr()->mUpdateOps.pushBack(op);
    setOpType(op);
    op->bitmap = bitmap;
    return op;
}

struct DestroyBitmapOp : IPCRenderBufferOp {
    OoprBitmapHandle bitmap;

    void execute(SkCanvas*, const SkMatrix&, const SkRect&, OoprServerCache* cache) {
        cache->bitmaps.erase(bitmap);
    }

    std::string toString() const {
        return std::string("DestroyBitmapOp bitmap=") + to_string(bitmap);
    }
};

DestroyBitmapOp* createDestroyBitmapOp(RenderCommandBuffer& region, OoprBitmapHandle bitmap) {
    DestroyBitmapOp* op = region.alloc<DestroyBitmapOp>();
    OP_REQUIRE(op);
    region.getWritePtr()->mCleanupOps.pushBack(op);
    setOpType(op);
    op->bitmap = bitmap;
    return op;
}

bool isOpAffectedByClip(uint32_t type) {
    switch (type) {
        case kOoprOpType_DrawPaintOp:
        case kOoprOpType_DrawBehindOp:
        case kOoprOpType_DrawPathOp:
        case kOoprOpType_DrawRectOp:
        case kOoprOpType_DrawRegionOp:
        case kOoprOpType_DrawOvalOp:
        case kOoprOpType_DrawArcOp:
        case kOoprOpType_DrawRRectOp:
        case kOoprOpType_DrawAnnotationOp:
        case kOoprOpType_DrawDrawableOp:
        case kOoprOpType_DrawPictureOp:
        case kOoprOpType_DrawImageOp:
        case kOoprOpType_DrawImageRectOp:
        case kOoprOpType_DrawTextBlobOp:
        case kOoprOpType_DrawPatchOp:
        case kOoprOpType_DrawPointsOp:
        case kOoprOpType_DrawVerticesOp:
        case kOoprOpType_DrawAtlasOp:
        case kOoprOpType_DrawShadowRecOp:
        case kOoprOpType_DrawSkMeshOp:
            return true;
        default:
            return false;
    }
}

bool applyHolePunches(SkCanvas* canvas, const IPCRenderBufferOp* childOp,
                      const RList<OoprHolePunch>* punches, const SkMatrix& initialMatrix) {
    if (!canvas || !isOpAffectedByClip(childOp->type) || !punches || !punches->mTail) {
        return false;
    }

    bool saved = false;
    for (const OoprHolePunch* punch = punches->mTail; punch; punch = punch->prev) {
        if (childOp > punch->op.get()) {
            break;
        }

        if (!saved) {
            canvas->save();
            saved = true;
        }

        SkMatrix oldMatrix = canvas->getTotalMatrix();
        canvas->setMatrix(initialMatrix);

        if (punch->kind == kOoprHolePunchRRect) {
            canvas->clipRRect(punch->rrect, SkClipOp::kDifference, true);
        } else if (punch->kind == kOoprHolePunchPath) {
            const SkPath path =
                    SkPath::ReadFromMemory(punch->pathData.data.get(), punch->pathData.size)
                            .value_or(SkPath());
            canvas->clipPath(path, SkClipOp::kDifference, true);
        }
        canvas->setMatrix(oldMatrix);
    }

    return saved;
}

void renderOps(const RList<IPCRenderBufferOp>* opList, OoprServerCache* cache, SkCanvas* canvas,
               const SkMatrix& rootMatrix, const SkRect& rootClip,
               const RList<OoprHolePunch>* punches) {
    OoprNode* boundNode = nullptr;

    for (const IPCRenderBufferOp* childOp = opList->mHead; childOp; childOp = childOp->next) {
        // ATRACE_NAME(opTypeToString(childOp->type).c_str());

        if constexpr (DUMP_OPS) {
            ALOGI("Executing %s", opToString(childOp).c_str());
        }

        if (childOp->type == kOoprOpType_BeginRenderTargetOp) {
            if (boundNode) {
                ALOGE("Nesting BeginRenderTargetOp is not supported");
                return;
            }

            BeginRenderTargetOp* co = (BeginRenderTargetOp*)childOp;
            auto it = cache->nodes.find(co->handle);
            if (it == cache->nodes.end()) {
                ALOGE("BeginRenderTargetOp node is missing from cache!");
                return;
            }

            if (!it->second.surface) {
                ALOGE("Node surface is missing!");
                return;
            }

            boundNode = &it->second;

        } else if (childOp->type == kOoprOpType_EndRenderTargetOp) {
            if (!boundNode) {
                ALOGE("Encountered EndRenderTargetOp but no BeginRenderTargetOp was "
                      "submitted");
                return;
            }

            boundNode->images[kOoprNodeImageIndex_Raw] = boundNode->surface->makeTemporaryImage();
            boundNode = nullptr;
        } else {
            SkMatrix initialMatrix = rootMatrix;
            SkRect initialClip = rootClip;
            SkCanvas* boundCanvas = canvas;

            if (boundNode) {
                initialMatrix = SkMatrix::I();
                initialClip =
                        SkRect::MakeWH(boundNode->surface->width(), boundNode->surface->height());
                boundCanvas = boundNode->surface->getCanvas();
            }

            bool appliedHolePunch = applyHolePunches(boundCanvas, childOp, punches, initialMatrix);

            // Execute the op
            switch (childOp->type) {
#define X(ty)                                                                    \
    case kOoprOpType_##ty:                                                       \
        ((ty*)childOp)->execute(boundCanvas, initialMatrix, initialClip, cache); \
        break;
                OOPR_OP_TYPES
#undef X
                default: {
                    ALOGE("Unexpected op in RenderCommandBuffer %d", childOp->type);
                    break;
                }
            }

            if (appliedHolePunch) {
                boundCanvas->restore();
            }
        }
    }
}

static void drawDebugHolePunches(SkCanvas* canvas, const OoprFrame* frame,
                                 const SkMatrix& rootMatrix) {
    if (!canvas || !frame->mPunches.mHead) {
        return;
    }

    SkPaint magentaPaint;
    magentaPaint.setColor(SkColorSetARGB(255, 255, 0, 255));
    magentaPaint.setStyle(SkPaint::kFill_Style);

    for (const OoprHolePunch* punch = frame->mPunches.mHead; punch; punch = punch->next) {
        canvas->save();
        canvas->setMatrix(rootMatrix);
        if (punch->kind == kOoprHolePunchRRect) {
            canvas->clipRRect(punch->rrect, SkClipOp::kIntersect, true);
        } else if (punch->kind == kOoprHolePunchPath) {
            const SkPath path =
                    SkPath::ReadFromMemory(punch->pathData.data.get(), punch->pathData.size)
                            .value_or(SkPath());
            canvas->clipPath(path, SkClipOp::kIntersect, true);
        }
        canvas->drawPaint(magentaPaint);
        canvas->restore();
    }
}

bool renderCommandBufferToCanvas(OoprServerCache* cache, RenderCommandBufferConsumer* consumer,
                                 SkCanvas* canvas, uint64_t targetFrameId, OoprRenderFuncs funcs) {
    std::lock_guard<std::mutex> lock(cache->mLock);
    cache->funcs = funcs;

    IpcRenderRegion* ipcRegion = consumer->getRenderRegion();
    if (ipcRegion->mCmds.isEmpty()) {
        return false;
    }
    uint64_t currentFrameId = ipcRegion->mCmds.getLo() + 1;

    ATRACE_FORMAT("OOPR_renderCommandBufferToCanvas target=%" PRIu64 " actual=%" PRIu64,
                  targetFrameId, currentFrameId);

    if (targetFrameId != currentFrameId) {
        ALOGE("Expected frameId=%" PRIu64 ", actual frameId=%" PRIu64, targetFrameId,
              currentFrameId);
    }

    {
        ATRACE_FORMAT("OOPR_RenderCommandBufferFrame %" PRIu64, currentFrameId);
        if constexpr (DUMP_OPS) {
            ALOGI("Beginning Server Frame %" PRIu64 " ---------------------------------",
                  currentFrameId);
        }

        OoprFrame* frame = ipcRegion->mCmds.getReadPtr();

        SkMatrix rootMatrix = canvas->getTotalMatrix();
        SkRect rootClip = SkRect::Make(canvas->getDeviceClipBounds());

        if constexpr (DUMP_OPS) {
            ALOGI("UpdateOps:");
        }
        renderOps(&frame->mUpdateOps, cache, canvas, rootMatrix, rootClip, nullptr);
        frame->mUpdateOps.clear();

        if constexpr (DUMP_OPS) {
            ALOGI("LayerOps:");
        }
        renderOps(&frame->mLayerOps, cache, canvas, rootMatrix, rootClip, nullptr);
        frame->mLayerOps.clear();

        if constexpr (DUMP_OPS) {
            ALOGI("DrawingOps:");
        }
        renderOps(&frame->mDrawingOps, cache, canvas, rootMatrix, rootClip, &frame->mPunches);

        constexpr bool drawHolePunches = false;
        if constexpr (drawHolePunches) {
            drawDebugHolePunches(canvas, frame, rootMatrix);
        }

        if constexpr (DUMP_OPS) {
            ALOGI("Ending Server Frame %" PRIu64 " ---------------------------------",
                  currentFrameId);
        }
    }

    return true;
}

void drainRenderCommandBuffer(OoprServerCache* cache, RenderCommandBufferConsumer* consumer,
                              uint64_t targetFrameId, OoprRenderFuncs funcs) {
    std::lock_guard<std::mutex> lock(cache->mLock);
    cache->funcs = funcs;

    IpcRenderRegion* ipcRegion = consumer->getRenderRegion();

    ATRACE_FORMAT("OOPR_drainRenderCommandBuffer %" PRIu64, targetFrameId);

    SkMatrix rootMatrix = SkMatrix::I();
    SkRect rootClip = SkRect::MakeEmpty();

    while (!ipcRegion->mCmds.isEmpty()) {
        uint64_t currentFrameId = ipcRegion->mCmds.getLo() + 1;
        if (currentFrameId >= targetFrameId) {
            break;
        }
        ATRACE_FORMAT("OOPR_skipFrame %" PRIu64, currentFrameId);
        OoprFrame* frame = ipcRegion->mCmds.getReadPtr();

        renderOps(&frame->mUpdateOps, cache, nullptr, rootMatrix, rootClip, nullptr);
        renderOps(&frame->mLayerOps, cache, nullptr, rootMatrix, rootClip, nullptr);
        // We skip mDrawingOps because they have no side effect
        renderOps(&frame->mCleanupOps, cache, nullptr, rootMatrix, rootClip, nullptr);
        ipcRegion->mCmds.pop();
    }

    ATRACE_INT64("oopr_nodes", (int64_t)cache->nodes.size());
}

std::string shmemPaintToString(const ShmemPaint& paint) {
    return std::string("ShmemPaint(size=") + std::to_string(paint.data.size) + ")";
}

std::string opToString(const IPCRenderBufferOp* op) {
    switch (op->type) {
#define X(ty)              \
    case kOoprOpType_##ty: \
        return ((ty*)op)->toString();
        OOPR_OP_TYPES
#undef X
        default:
            return "Unknown OP";
    }
}

std::string opTypeToString(uint32_t type) {
    switch (type) {
#define X(ty)              \
    case kOoprOpType_##ty: \
        return #ty;
        OOPR_OP_TYPES
#undef X

        default:
            return "Unknown op type " + std::to_string(type);
    }
}

void dumpPaintToLog(const SkPaint& paint) {
    ALOGE("SkPaint Details:");
    ALOGE("  AntiAlias: %s", paint.isAntiAlias() ? "true" : "false");
    ALOGE("  Dither: %s", paint.isDither() ? "true" : "false");
    ALOGE("  Style: %u", (unsigned int)paint.getStyle());
    ALOGE("  Color: 0x%08X", paint.getColor());
    ALOGE("  Alpha: %f", paint.getAlphaf());
    ALOGE("  StrokeWidth: %f", paint.getStrokeWidth());
    ALOGE("  StrokeMiter: %f", paint.getStrokeMiter());
    ALOGE("  StrokeCap: %u", (unsigned int)paint.getStrokeCap());
    ALOGE("  StrokeJoin: %u", (unsigned int)paint.getStrokeJoin());

    if (auto shader = paint.refShader()) {
        ALOGE("  Shader: Present");
    } else {
        ALOGE("  Shader: None");
    }
    if (auto colorFilter = paint.refColorFilter()) {
        ALOGE("  ColorFilter: Present");

    } else {
        ALOGE("  ColorFilter: None");
    }

    if (auto blendMode = paint.asBlendMode()) {
        ALOGE("  BlendMode: %u", (unsigned int)blendMode.value());
    } else if (auto blender = paint.refBlender()) {
        ALOGE("  Blender: Present");
    } else {
        ALOGE("  BlendMode: None");
    }
    ALOGE("  Nothing to Draw: %s", paint.nothingToDraw() ? "true" : "false");
}

std::string skmatrixToString(const SkM44& matrix) {
    return std::to_string(matrix.rc(0, 0)) + std::string(" ") + std::to_string(matrix.rc(0, 1)) +
            std::string(" ") + std::to_string(matrix.rc(0, 2)) + std::string(" ") +
            std::to_string(matrix.rc(0, 3)) + std::string(" ") + std::to_string(matrix.rc(1, 0)) +
            std::string(" ") + std::to_string(matrix.rc(1, 1)) + std::string(" ") +
            std::to_string(matrix.rc(1, 2)) + std::string(" ") + std::to_string(matrix.rc(1, 3)) +
            std::string(" ") + std::to_string(matrix.rc(2, 0)) + std::string(" ") +
            std::to_string(matrix.rc(2, 1)) + std::string(" ") + std::to_string(matrix.rc(2, 2)) +
            std::string(" ") + std::to_string(matrix.rc(2, 3)) + std::string(" ") +
            std::to_string(matrix.rc(3, 0)) + std::string(" ") + std::to_string(matrix.rc(3, 1)) +
            std::string(" ") + std::to_string(matrix.rc(3, 2)) + std::string(" ") +
            std::to_string(matrix.rc(3, 3));
}

std::string rectToString(const SkRect& rect) {
    return std::to_string(rect.fLeft) + std::string(std::string(" ")) + std::to_string(rect.fTop) +
            std::string(std::string(" ")) + std::to_string(rect.fRight) +
            std::string(std::string(" ")) + std::to_string(rect.fBottom);
}

IPCRecordingCanvas::IPCRecordingCanvas(OoprClientCache& resourceCache)
      : INHERITED(512, 512), mResourceCache(resourceCache) {
    mRenderCommandBufferProducer = std::make_shared<RenderCommandBufferProducer>();
}

bool IPCRecordingCanvas::startRecording(int width, int height) {
    IPC_CANVAS_TRACE_CALL;

    mSaveOffsets.clear();
    mSaveOffsets.push_back(0);
    mClipStack.clear();

    if (DUMP_OPS) {
        ALOGI("Beginning Client Frame %" PRIu64 " ---------------------------------",
              mRenderCommandBufferProducer->getProducerFrameId() + 1);
    }

    assert(!mIsRecording);
    if (!mRenderCommandBufferProducer->startRecording(width, height)) return false;
    this->resetCanvas(width, height);
    mIsRecording = true;

    return true;
}

void IPCRecordingCanvas::endRecording() {
    IPC_CANVAS_TRACE_CALL;

    assert(mIsRecording);
    mRenderCommandBufferProducer->endRecording();
    mIsRecording = false;

    if (DUMP_OPS) {
        ALOGI("Ending Client Frame %" PRIu64 " ---------------------------------",
              mRenderCommandBufferProducer->getProducerFrameId());
    }
}

void IPCRecordingCanvas::onDrawDrawable(SkDrawable* drawable, const SkMatrix* matrix) {
    IPC_CANVAS_TRACE_CALL;
    if (matrix) {
        SkAutoCanvasRestore acr(this, true);
        this->concat(*matrix);
        drawable->draw(this, nullptr);
    } else {
        drawable->draw(this, nullptr);
    }
}

static std::optional<SkRRect> tryResolvePunchAsRRect(
        const std::vector<IPCRecordingCanvas::ClipElement>& clipStack, const SkRRect& initialRRect,
        const SkMatrix& localToDevice) {
    SkRRect resolvedRRect;
    if (!initialRRect.transform(localToDevice, &resolvedRRect)) {
        return std::nullopt;
    }

    for (const auto& element : clipStack) {
        if (element.op != SkClipOp::kIntersect) return std::nullopt;
        if (element.kind != IPCRecordingCanvas::ClipElement::kRRect) return std::nullopt;

        SkRRect deviceElement;
        if (!element.rrect.transform(element.matrix, &deviceElement)) {
            return std::nullopt;
        }

        if (deviceElement.contains(resolvedRRect.rect())) {
            // clip contains punch, no change
        } else if (resolvedRRect.contains(deviceElement.rect())) {
            // punch contains clip, reduce punch to clip
            resolvedRRect = deviceElement;
        } else {
            return std::nullopt;
        }
    }
    return resolvedRRect;
}

static SkPath resolvePunchAsPath(const std::vector<IPCRecordingCanvas::ClipElement>& clipStack,
                                 const SkRRect& initialRRect, const SkMatrix& localToDevice) {
    SkPath resolvedPath =
            SkPathBuilder().addRRect(initialRRect).detach().makeTransform(localToDevice);
    for (const auto& element : clipStack) {
        SkPath elementPath = (element.kind == IPCRecordingCanvas::ClipElement::kRRect)
                ? SkPathBuilder().addRRect(element.rrect).detach().makeTransform(element.matrix)
                : element.path.makeTransform(element.matrix);

        SkPathOp op;
        if (element.op == SkClipOp::kIntersect) {
            op = kIntersect_SkPathOp;
        } else if (element.op == SkClipOp::kDifference) {
            op = kDifference_SkPathOp;
        } else {
            continue;
        }

        if (auto res = Op(resolvedPath, elementPath, op)) {
            resolvedPath = *res;
        } else {
            ALOGE("Hole punch intersection failed");
        }
    }
    return resolvedPath;
}

bool IPCRecordingCanvas::tryRecordHolePunch(const SkRRect& rrect, const SkPaint& paint) {
    OoprFrame* frame = mRenderCommandBufferProducer->getRenderRegion()->mCmds.getWritePtr();
    if (frame->mRecordingList != &frame->mDrawingOps) {
        return false;
    }

    auto bm = paint.asBlendMode();
    if (!bm ||
        (*bm != SkBlendMode::kClear &&
         !(*bm == SkBlendMode::kDstOut && paint.getColor4f() == SkColors::kBlack))) {
        return false;
    }

    IPC_CANVAS_TRACE_CALL;
    assert(mIsRecording);

    OoprHolePunch* punch =
            mRenderCommandBufferProducer->getRenderRegion()->mCmds.alloc<OoprHolePunch>();
    if (!punch) {
        ALOGE("Failed to allocate hole punch");
        return true; // Return true because it WAS a hole punch, just failed to alloc
    }

    punch->op = frame->mRecordingList->mTail;
    punch->pathData.data = nullptr;
    punch->pathData.size = 0;

    if (std::optional<SkRRect> resolved =
                tryResolvePunchAsRRect(mClipStack, rrect, getLocalToDevice().asM33())) {
        punch->kind = kOoprHolePunchRRect;
        punch->rrect = *resolved;
    } else {
        // Restart with Path approach
        SkPath resolvedPath = resolvePunchAsPath(mClipStack, rrect, getLocalToDevice().asM33());
        punch->kind = kOoprHolePunchPath;
        sk_sp<SkData> data = resolvedPath.serialize();
        if (data &&
            !SetRSpan<uint8_t>(punch->pathData, getCmdBuffer(), (const uint8_t*)data->data(),
                               data->size())) {
            ALOGE("Failed to allocate path data for hole punch");
            return true;
        }
    }

    frame->mPunches.pushBack(punch);

    if constexpr (DUMP_OPS) {
        ALOGI("Recorded hole punch (resolved to %s)",
              punch->kind == kOoprHolePunchRRect ? "RRect" : "Path");
    }

    return true;
}

#define OOPR_CHECK_CALL(...)                                   \
    ({                                                         \
        IPC_CANVAS_TRACE_CALL;                                 \
        assert(mIsRecording);                                  \
        auto op_ = (__VA_ARGS__);                              \
        if (!op_) {                                            \
            ALOGE("%s : Failed create op", __func__);          \
        } else {                                               \
            if constexpr (DUMP_OPS) {                          \
                ALOGI("Recorded %s", opToString(op_).c_str()); \
            }                                                  \
        }                                                      \
    })

void IPCRecordingCanvas::willSave() {
    mSaveOffsets.push_back(mClipStack.size());

    OOPR_CHECK_CALL(createSaveOp(getCmdBuffer()));
}
SkCanvas::SaveLayerStrategy IPCRecordingCanvas::getSaveLayerStrategy(const SaveLayerRec& rec) {
    OOPR_CHECK_CALL(createSaveLayerOp(getCmdBuffer(), rec.fBounds, rec.fPaint, &mResourceCache));
    return SkCanvas::kNoLayer_SaveLayerStrategy;
}
void IPCRecordingCanvas::willRestore() {
    if (mSaveOffsets.size() > 1) {
        // Roll back the active clips to the state at the last save()
        mClipStack.resize(mSaveOffsets.back());
        mSaveOffsets.pop_back();
    }

    OOPR_CHECK_CALL(createRestoreOp(getCmdBuffer()));
}
bool IPCRecordingCanvas::onDoSaveBehind(const SkRect* subset) {
    OOPR_CHECK_CALL(createSaveBehindOp(getCmdBuffer(), subset ? *subset : SkRect::MakeEmpty()));
    return true;
}
void IPCRecordingCanvas::didConcat44(const SkM44& m) {
    OOPR_CHECK_CALL(createConcatOp(getCmdBuffer(), m));
}
void IPCRecordingCanvas::didSetM44(const SkM44& m) {
    OOPR_CHECK_CALL(createSetMatrixOp(getCmdBuffer(), m));
}
void IPCRecordingCanvas::didScale(SkScalar sx, SkScalar sy) {
    OOPR_CHECK_CALL(createScaleOp(getCmdBuffer(), sx, sy));
}
void IPCRecordingCanvas::didTranslate(SkScalar tx, SkScalar ty) {
    OOPR_CHECK_CALL(createTranslateOp(getCmdBuffer(), tx, ty));
}
void IPCRecordingCanvas::onClipRect(const SkRect& r, SkClipOp o, ClipEdgeStyle s) {
    mClipStack.push_back({
            .kind = ClipElement::kRRect,
            .rrect = SkRRect::MakeRect(r),
            .matrix = getLocalToDevice().asM33(),
            .op = o,
            .aa = s == kSoft_ClipEdgeStyle,
    });

    OOPR_CHECK_CALL(createClipRectOp(getCmdBuffer(), r, o, s == kSoft_ClipEdgeStyle));
}
void IPCRecordingCanvas::onClipRRect(const SkRRect& r, SkClipOp o, ClipEdgeStyle s) {
    mClipStack.push_back({
            .kind = ClipElement::kRRect,
            .rrect = r,
            .matrix = getLocalToDevice().asM33(),
            .op = o,
            .aa = s == kSoft_ClipEdgeStyle,
    });

    OOPR_CHECK_CALL(createClipRRectOp(getCmdBuffer(), r, o, s == kSoft_ClipEdgeStyle));
}
void IPCRecordingCanvas::onClipPath(const SkPath& p, SkClipOp o, ClipEdgeStyle s) {
    mClipStack.push_back({
            .kind = ClipElement::kPath,
            .path = p,
            .matrix = getLocalToDevice().asM33(),
            .op = o,
            .aa = s == kSoft_ClipEdgeStyle,
    });

    OOPR_CHECK_CALL(createClipPathOp(getCmdBuffer(), p, o, s == kSoft_ClipEdgeStyle));
}
void IPCRecordingCanvas::onClipShader(sk_sp<SkShader> shader, SkClipOp clipOp) {
    OOPR_CHECK_CALL(createClipShaderOp(getCmdBuffer(), shader, clipOp));
}
void IPCRecordingCanvas::onClipRegion(const SkRegion& r, SkClipOp o) {
    OOPR_CHECK_CALL(createClipRegionOp(getCmdBuffer(), r, o));
}
void IPCRecordingCanvas::onResetClip() {
    mClipStack.clear();
    OOPR_CHECK_CALL(createResetClipOp(getCmdBuffer()));
}
void IPCRecordingCanvas::onDrawPaint(const SkPaint& p) {
    OOPR_CHECK_CALL(createDrawPaintOp(getCmdBuffer(), p, &mResourceCache));
}
void IPCRecordingCanvas::onDrawBehind(const SkPaint& p) {
    OOPR_CHECK_CALL(createDrawBehindOp(getCmdBuffer(), p, &mResourceCache));
}
void IPCRecordingCanvas::onDrawPath(const SkPath& path, const SkPaint& paint) {
    OOPR_CHECK_CALL(createDrawPathOp(getCmdBuffer(), path, paint, &mResourceCache));
}
void IPCRecordingCanvas::onDrawRect(const SkRect& rect, const SkPaint& paint) {
    if (tryRecordHolePunch(SkRRect::MakeRect(rect), paint)) {
        return;
    }
    OOPR_CHECK_CALL(createDrawRectOp(getCmdBuffer(), rect, paint, &mResourceCache));
}
void IPCRecordingCanvas::onDrawRegion(const SkRegion& region, const SkPaint& paint) {
    OOPR_CHECK_CALL(createDrawRegionOp(getCmdBuffer(), region, paint, &mResourceCache));
}
void IPCRecordingCanvas::onDrawOval(const SkRect& oval, const SkPaint& paint) {
    OOPR_CHECK_CALL(createDrawOvalOp(getCmdBuffer(), oval, paint, &mResourceCache));
}
void IPCRecordingCanvas::onDrawArc(const SkRect& oval, SkScalar startAngle, SkScalar sweepAngle,
                                   bool useCenter, const SkPaint& paint) {
    OOPR_CHECK_CALL(createDrawArcOp(getCmdBuffer(), oval, startAngle, sweepAngle, useCenter, paint,
                                    &mResourceCache));
}
void IPCRecordingCanvas::onDrawRRect(const SkRRect& rect, const SkPaint& paint) {
    if (tryRecordHolePunch(rect, paint)) {
        return;
    }
    OOPR_CHECK_CALL(createDrawRRectOp(getCmdBuffer(), rect, paint, &mResourceCache));
}
void IPCRecordingCanvas::onDrawTextBlob(const SkTextBlob* blob, SkScalar x, SkScalar y,
                                        const SkPaint& paint) {
    OOPR_CHECK_CALL(createDrawTextBlobOp(getCmdBuffer(), blob, x, y, paint, &mResourceCache));
}
void IPCRecordingCanvas::onDrawImage2(const SkImage* image, SkScalar x, SkScalar y,
                                      const SkSamplingOptions& sampling, const SkPaint* paint) {
    OOPR_CHECK_CALL(
            createDrawImageOp(getCmdBuffer(), image, x, y, sampling, paint, &mResourceCache));
}
void IPCRecordingCanvas::onDrawImageRect2(const SkImage* image, const SkRect& src,
                                          const SkRect& dst, const SkSamplingOptions& sampling,
                                          const SkPaint* paint, SrcRectConstraint constraint) {
    OOPR_CHECK_CALL(createDrawImageRectOp(getCmdBuffer(), image, src, dst, sampling, paint,
                                          constraint, &mResourceCache));
}
void IPCRecordingCanvas::onDrawPatch(const SkPoint cubics[12], const SkColor colors[4],
                                     const SkPoint texCoords[4], SkBlendMode mode,
                                     const SkPaint& paint) {
    OOPR_CHECK_CALL(createDrawPatchOp(getCmdBuffer(), cubics, colors, texCoords, mode, paint,
                                      &mResourceCache));
}
void IPCRecordingCanvas::onDrawPoints(PointMode mode, size_t count, const SkPoint pts[],
                                      const SkPaint& paint) {
    OOPR_CHECK_CALL(createDrawPointsOp(getCmdBuffer(), mode, count, pts, paint, &mResourceCache));
}
void IPCRecordingCanvas::onDrawShadowRec(const SkPath& path, const SkDrawShadowRec& rec) {
    OOPR_CHECK_CALL(createDrawShadowRecOp(getCmdBuffer(), path, rec));
}
void IPCRecordingCanvas::beginRenderTarget(OoprNodeHandle handle) {
    // All commands inside a render target should be inside mLayerOps
    OoprFrame* frame = mRenderCommandBufferProducer->getRenderRegion()->mCmds.getWritePtr();
    frame->mRecordingList = &frame->mLayerOps;

    OOPR_CHECK_CALL(createBeginRenderTargetOp(getCmdBuffer(), handle));
}
void IPCRecordingCanvas::endRenderTarget() {
    OOPR_CHECK_CALL(createEndRenderTargetOp(getCmdBuffer()));

    // We are done with the render target, anything outside the render target should to to
    // DrawingOps
    OoprFrame* frame = mRenderCommandBufferProducer->getRenderRegion()->mCmds.getWritePtr();
    frame->mRecordingList = &frame->mDrawingOps;
}
void IPCRecordingCanvas::createNode(OoprNodeHandle handle) {
    OOPR_CHECK_CALL(createCreateNodeOp(getCmdBuffer(), handle));
}
void IPCRecordingCanvas::setNodeSurface(OoprNodeHandle handle, int32_t width, int32_t height) {
    OOPR_CHECK_CALL(createSetNodeSurfaceOp(getCmdBuffer(), handle, width, height));
}
void IPCRecordingCanvas::setNodeSurfaceFilter(OoprNodeHandle handle, const SkIRect& subset,
                                              const SkIRect& clipBounds, const SkPaint& paint) {
    OOPR_CHECK_CALL(createSetNodeSurfaceFilterOp(getCmdBuffer(), handle, subset, clipBounds, paint,
                                                 &mResourceCache));
}

void IPCRecordingCanvas::createBitmap(OoprBitmapHandle bitmap) {
    OOPR_CHECK_CALL(createCreateBitmapOp(getCmdBuffer(), bitmap));
}

void IPCRecordingCanvas::setBitmapHeapBitmap(OoprBitmapHandle bitmap, const SkBitmap& bitmapData) {
    OOPR_CHECK_CALL(createSetBitmapHeapBitmapOp(getCmdBuffer(), bitmap, bitmapData));
}

void IPCRecordingCanvas::setBitmapGraphicBuffer(OoprBitmapHandle bitmap) {
    OOPR_CHECK_CALL(createSetBitmapGraphicBufferOp(getCmdBuffer(), bitmap));
}

void IPCRecordingCanvas::destroyBitmap(OoprBitmapHandle bitmap) {
    OOPR_CHECK_CALL(createDestroyBitmapOp(getCmdBuffer(), bitmap));
}

void IPCRecordingCanvas::destroyNode(OoprNodeHandle handle) {
    OOPR_CHECK_CALL(createDestroyNodeOp(getCmdBuffer(), handle));
}
void IPCRecordingCanvas::onDrawVerticesObject(const SkVertices* vertices, SkBlendMode mode,
                                              const SkPaint& paint) {
    IPCRENDERBUFFER_UNIMPLEMENTED;
}
void IPCRecordingCanvas::onDrawMesh(const SkMesh&, sk_sp<SkBlender>, const SkPaint&) {
    IPCRENDERBUFFER_UNIMPLEMENTED;
}
void IPCRecordingCanvas::onDrawAtlas2(const SkImage*, const SkRSXform[], const SkRect[],
                                      const SkColor[], int, SkBlendMode, const SkSamplingOptions&,
                                      const SkRect*, const SkPaint*) {
    IPCRENDERBUFFER_UNIMPLEMENTED;
}
void IPCRecordingCanvas::onDrawDRRect(const SkRRect&, const SkRRect&, const SkPaint&) {
    IPCRENDERBUFFER_UNIMPLEMENTED;
}
void IPCRecordingCanvas::onDrawPicture(const SkPicture*, const SkMatrix*, const SkPaint*) {
    IPCRENDERBUFFER_UNIMPLEMENTED;
}
void IPCRecordingCanvas::onDrawAnnotation(const SkRect& rect, const char key[], SkData* value) {
    OOPR_CHECK_CALL(createDrawAnnotationOp(getCmdBuffer(), rect, key, value));
}
void IPCRecordingCanvas::onDrawImageLattice2(const SkImage*, const Lattice&, const SkRect&,
                                             SkFilterMode, const SkPaint*) {
    IPCRENDERBUFFER_UNIMPLEMENTED;
}
sk_sp<SkSurface> IPCRecordingCanvas::onNewSurface(const SkImageInfo&, const SkSurfaceProps&) {
    IPCRENDERBUFFER_UNIMPLEMENTED;
    return nullptr;
}

} // namespace android

#pragma clang diagnostic pop
