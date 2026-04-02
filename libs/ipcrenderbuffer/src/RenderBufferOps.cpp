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

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-parameter"

#define ATRACE_TAG ATRACE_TAG_GRAPHICS
#include <SkColorFilter.h>
#include <SkSurface.h>
#include <utils/Trace.h>

#include "SkFontScanner_FreeType.h"
#include "src/core/SkCanvasPriv.h"
#include "src/core/SkReadBuffer.h"
//#include "src/core/SkVerticesPriv.h"
#include "src/core/SkWriteBuffer.h"

#include <android/ipcrenderbuffer/RenderBufferOps.h>
#include <android/ipcrenderbuffer/RenderBufferDebugUtils.h>

#include <unordered_map>
#include <unordered_set>

constexpr bool DUMP_OPS = false;

namespace android {

void renderOpToCanvas(IPCServerResourceCache* cache, const IPCRenderBufferOp* op, SkCanvas* canvas,
                      const std::function<void(int)>& renderProxyCallback,
                      const SkMatrix& initialMatrix = SkMatrix::I(),
                      const SkRect& initialClip = SkRect::MakeEmpty()) {
    switch (op->type) {
        case TYPE_SAVE: {
            SaveOp* co = (SaveOp*)op;
            co->draw(canvas, SkMatrix::I(), cache);
            break;
        }
        case TYPE_RESTORE: {
            RestoreOp* co = (RestoreOp*)op;
            co->draw(canvas, SkMatrix::I(), cache);
            break;
        }
        case TYPE_SAVELAYER: {
            SaveLayerOp* co = (SaveLayerOp*)op;
            co->draw(canvas, SkMatrix::I(), cache);
            break;
        }
        case TYPE_SAVEBEHIND: {
            SaveBehindOp* co = (SaveBehindOp*)op;
            co->draw(canvas, SkMatrix::I(), cache);
            break;
        }
        case TYPE_CONCAT: {
            ConcatOp* co = (ConcatOp*)op;
            co->draw(canvas, SkMatrix::I(), cache);
            break;
        }
        case TYPE_SETMATRIX: {
            SetMatrixOp* co = (SetMatrixOp*)op;
            co->draw(canvas, initialMatrix, cache);
            break;
        }
        case TYPE_SCALE: {
            ScaleOp* co = (ScaleOp*)op;
            co->draw(canvas, SkMatrix::I(), cache);
            break;
        }
        case TYPE_TRANSLATE: {
            TranslateOp* co = (TranslateOp*)op;
            co->draw(canvas, SkMatrix::I(), cache);
            break;
        }
        case TYPE_CLIPPATH: {
            ClipPathOp* co = (ClipPathOp*)op;
            co->draw(canvas, SkMatrix::I(), cache);
            break;
        }
        case TYPE_CLIPRECT: {
            ClipRectOp* co = (ClipRectOp*)op;
            co->draw(canvas, SkMatrix::I(), cache);
            break;
        }
        case TYPE_CLIPRRECT: {
            ClipRRectOp* co = (ClipRRectOp*)op;
            co->draw(canvas, SkMatrix::I(), cache);
            break;
        }
        case TYPE_CLIPREGION: {
            ClipRegionOp* co = (ClipRegionOp*)op;
            co->draw(canvas, SkMatrix::I(), cache);
            break;
        }
        case TYPE_CLIPSHADER: {
            ClipShaderOp* co = (ClipShaderOp*)op;
            co->draw(canvas, SkMatrix::I(), cache);
            break;
        }
        case TYPE_RESETCLIP: {
            ResetClipOp* co = (ResetClipOp*)op;
            co->draw(canvas, initialMatrix, initialClip, cache);
            break;
        }
        case TYPE_DRAWPAINT: {
            DrawPaintOp* co = (DrawPaintOp*)op;
            co->draw(canvas, SkMatrix::I(), cache);
            break;
        }
        case TYPE_DRAWBEHIND: {
            DrawBehindOp* co = (DrawBehindOp*)op;
            co->draw(canvas, SkMatrix::I(), cache);
            break;
        }
        case TYPE_DRAWPATH: {
            DrawPathOp* co = (DrawPathOp*)op;
            co->draw(canvas, SkMatrix::I(), cache);
            break;
        }
        case TYPE_DRAWRECT: {
            DrawRectOp* co = (DrawRectOp*)op;
            co->draw(canvas, SkMatrix::I(), cache);
            break;
        }
        case TYPE_DRAWREGION: {
            DrawRegionOp* co = (DrawRegionOp*)op;
            co->draw(canvas, SkMatrix::I(), cache);
            break;
        }
        case TYPE_DRAWOVAL: {
            DrawOvalOp* co = (DrawOvalOp*)op;
            co->draw(canvas, SkMatrix::I(), cache);
            break;
        }
        case TYPE_DRAWARC: {
            DrawArcOp* co = (DrawArcOp*)op;
            co->draw(canvas, SkMatrix::I(), cache);
            break;
        }
        case TYPE_DRAWRRECT: {
            DrawRRectOp* co = (DrawRRectOp*)op;
            co->draw(canvas, SkMatrix::I(), cache);
            break;
        }
        case TYPE_DRAWANNOTATION: {
            DrawAnnotationOp* co = (DrawAnnotationOp*)op;
            co->draw(canvas, SkMatrix::I(), cache);
            break;
        }
        case TYPE_DRAWDRAWABLE: {
            DrawDrawableOp* co = (DrawDrawableOp*)op;
            co->draw(canvas, SkMatrix::I(), cache);
            break;
        }
        case TYPE_DRAWPICTURE: {
            DrawPictureOp* co = (DrawPictureOp*)op;
            co->draw(canvas, SkMatrix::I(), cache);
            break;
        }
        case TYPE_DRAWIMAGE: {
            if (!cache) {
                ALOGE("DrawImageOp failed due to unpopulated cache.");
                break;
            }
            DrawImageOp* co = (DrawImageOp*)op;
            co->draw(canvas, SkMatrix::I(), cache);
            break;
        }
        case TYPE_DRAWIMAGERECT: {
            if (!cache) {
                ALOGE("DrawImageRectOp failed due to unpopulated cache.");
                break;
            }
            DrawImageRectOp* co = (DrawImageRectOp*)op;
            co->draw(canvas, SkMatrix::I(), cache);
            break;
        }
        case TYPE_DRAWTEXTBLOB: {
            if (!cache) {
                ALOGE("DrawTextBlobOp failed due to unpopulated cache.");
                break;
            }
            DrawTextBlobOp* co = (DrawTextBlobOp*)op;
            co->draw(canvas, SkMatrix::I(), cache);
            break;
        }
        case TYPE_DRAWPATCH: {
            DrawPatchOp* co = (DrawPatchOp*)op;
            co->draw(canvas, SkMatrix::I(), cache);
            break;
        }
        case TYPE_DRAWPOINTS: {
            DrawPointsOp* co = (DrawPointsOp*)op;
            co->draw(canvas, SkMatrix::I(), cache);
            break;
        }
        case TYPE_DRAWVERTICES: {
            DrawVerticesOp* co = (DrawVerticesOp*)op;
            co->draw(canvas, SkMatrix::I(), cache);
            break;
        }
        case TYPE_DRAWSKMESH: {
            DrawSkMeshOp* co = (DrawSkMeshOp*)op;
            co->draw(canvas, SkMatrix::I(), cache);
            break;
        }
        case TYPE_DRAWATLAS: {
            DrawAtlasOp* co = (DrawAtlasOp*)op;
            co->draw(canvas, SkMatrix::I(), cache);
            break;
        }
        case TYPE_DRAWSHADOWREC: {
            DrawShadowRecOp* co = (DrawShadowRecOp*)op;
            co->draw(canvas, SkMatrix::I(), cache);
            break;
        }
        case TYPE_DRAWPROXYSURFACECONTROL: {
            DrawProxySurfaceControlOp* co = (DrawProxySurfaceControlOp*)op;
            // co->draw(canvas, SkMatrix::I(), cache);
            renderProxyCallback(co->proxyId);
            break;
        }
        case TYPE_BEGINRENDERTARGET:
        case TYPE_ENDRENDERTARGET: {
            // Handled by loop
            break;
        }
        case TYPE_UPLOADBITMAP: {
            UploadBitmap* co = (UploadBitmap*)op;
            if (cache) co->execute(*cache);
            break;
        }
        case TYPE_FREEBITMAP: {
            FreeBitmap* co = (FreeBitmap*)op;
            if (cache) co->execute(*cache);
            break;
        }
        case TYPE_UPLOADTYPEFACE: {
            UploadTypeface* co = (UploadTypeface*)op;
            if (cache) co->execute(*cache);
            break;
        }
        default: {
            ALOGE("Unexpected op in RenderCommandBuffer %d", op->type);
            break;
        }
    }
}

bool isDrawingOp(uint32_t type) {
    switch (type) {
        case TYPE_SAVE:
        case TYPE_RESTORE:
        case TYPE_SAVELAYER:
        case TYPE_SAVEBEHIND:
        case TYPE_CONCAT:
        case TYPE_SETMATRIX:
        case TYPE_SCALE:
        case TYPE_TRANSLATE:
        case TYPE_CLIPPATH:
        case TYPE_CLIPRECT:
        case TYPE_CLIPRRECT:
        case TYPE_CLIPREGION:
        case TYPE_CLIPSHADER:
        case TYPE_RESETCLIP:
        case TYPE_DRAWPROXYSURFACECONTROL: // Questionable
            return false;
        case TYPE_DRAWPAINT:
        case TYPE_DRAWBEHIND:
        case TYPE_DRAWPATH:
        case TYPE_DRAWRECT:
        case TYPE_DRAWREGION:
        case TYPE_DRAWOVAL:
        case TYPE_DRAWARC:
        case TYPE_DRAWRRECT:
        case TYPE_DRAWDRRECT:
        case TYPE_DRAWANNOTATION:
        case TYPE_DRAWDRAWABLE:
        case TYPE_DRAWPICTURE:
        case TYPE_DRAWIMAGE:
        case TYPE_DRAWIMAGERECT:
        case TYPE_DRAWIMAGELATTICE:
        case TYPE_DRAWTEXTBLOB:
        case TYPE_DRAWPATCH:
        case TYPE_DRAWPOINTS:
        case TYPE_DRAWVERTICES:
        case TYPE_DRAWATLAS:
        case TYPE_DRAWSHADOWREC:
        case TYPE_DRAWVECTORDRAWABLE:
        case TYPE_DRAWRIPPLEDRAWABLE:
        case TYPE_DRAWWEBVIEW:
        case TYPE_DRAWSKMESH:
        case TYPE_DRAWMESH:
            return true;
        default:
            return false;
    }
}

SkPaint fromShmemPaint(const ShmemPaint& paint, IPCServerResourceCache* serverCache) {
    if (!paint.data.data) {
        return SkPaint();
    }
    SkReadBuffer reader(paint.data.data.get(), paint.data.size);
    reader.setAllowSkSL(true);
    if (serverCache) {
        SkDeserialProcs procs;
        procs.fImageCtx = serverCache;
        procs.fImageProc = [](const void* data, size_t length, void* ctx) -> sk_sp<SkImage> {
            if (length != sizeof(uint64_t)) {
                return nullptr;
            }
            uint64_t id;
            memcpy(&id, data, sizeof(id));
            auto* cache = static_cast<IPCServerResourceCache*>(ctx);
            auto it = cache->bitmaps.find(id);
            if (it == cache->bitmaps.end()) {
                return nullptr;
            }
            if (it->second.surface) {
                return it->second.surface->makeImageSnapshot();
            }
            return it->second.image;
        };
        reader.setDeserialProcs(procs);
    }
    return SkPaintPriv::Unflatten(reader);
}

bool isClear(const IPCRenderBufferOp* op) {
    if (op->type != TYPE_DRAWPAINT) {
        return false;
    }
    DrawPaintOp *dop = (DrawPaintOp *)op;
    auto paint = fromShmemPaint(dop->paint, nullptr);
    auto color = paint.getColor4f();
    if (color.fR == 0.0f && color.fG == 0.0f && color.fB == 0.0f && color.fA == 0.0f) {
        return true;
    }
    return false;
}

void renderOps(const RList<IPCRenderBufferOp>* opList, IPCServerResourceCache* cache,
               SkCanvas* canvas, const std::function<void(int)>& renderProxyCallback,
               const SkMatrix& rootMatrix, const SkRect& rootClip) {
    bool foundFirstDrawingOp = false;
    sk_sp<SkSurface> boundSurface = nullptr;
    bool renderingOffscreenLayer = false;

    for (const IPCRenderBufferOp* childOp = opList->mHead; childOp; childOp = childOp->next) {
        // ATRACE_NAME(opTypeToString(childOp->type).c_str());

        if constexpr (DUMP_OPS) {
            ALOGE("Rendering op %s", opTypeToString(childOp->type).c_str());
            ALOGE("Details %s", opToString(childOp).c_str());
        }

        if (childOp->type == TYPE_BEGINRENDERTARGET) {
            if (boundSurface) {
                if constexpr (DUMP_OPS) {
                    ALOGE("Nesting BeginRenderTargetOp is not supported");
                }
                return;
            }
            renderingOffscreenLayer = true;

            if (cache) {
                BeginRenderTargetOp* co = (BeginRenderTargetOp*)childOp;
                auto it = cache->bitmaps.find(co->bufferId);
                if (it != cache->bitmaps.end()) {
                    boundSurface = it->second.surface;
                } else {
                    if constexpr (DUMP_OPS) {
                        ALOGE("Failed to acquire buffer surface for %" PRIu64, co->bufferId);
                    }
                    return;
                }
            } else {
                if constexpr (DUMP_OPS) {
                    ALOGE("IPC cache is null, BeginRenderTargetOp requires a non-null cache");
                }
                return;
            }

        } else if (childOp->type == TYPE_ENDRENDERTARGET) {
            renderingOffscreenLayer = false;
            if (!boundSurface) {
                if constexpr (DUMP_OPS) {
                    ALOGE("Encountered EndRenderTargetOp but no BeginRenderTargetOp was submitted");
                }
                return;
            }
            boundSurface = nullptr;
        } else {
            // TODO(b/485930305): Effectively every layer comes with a clear
            // at the beginning. We skip this as it's not useful (e.g. it will)
            // end up clearing whatever is underneath in the OOPR case. However
            // it would be better to just not omit it on the client side.
            if (!renderingOffscreenLayer && !foundFirstDrawingOp) {
                if (isDrawingOp(childOp->type)) {
                    foundFirstDrawingOp = true;
                }
                if (isClear(childOp)) {
                    continue;
                }
            }
            SkMatrix initialMatrix;
            SkRect initialClip;
            if (boundSurface) {
                initialMatrix = SkMatrix::I();
                initialClip = SkRect::MakeWH(boundSurface->width(), boundSurface->height());
            } else {
                initialMatrix = rootMatrix;
                initialClip = rootClip;
            }
            renderOpToCanvas(cache, childOp, boundSurface ? boundSurface->getCanvas() : canvas,
                             renderProxyCallback, initialMatrix, initialClip);
        }
    }

    if constexpr (DUMP_OPS) {
        ALOGE("Done rendering command frame");
    }
}

bool renderCommandBufferToCanvas(IPCServerResourceCache* cache,
                                 RenderCommandBufferConsumer* consumer, SkCanvas* canvas,
                                 const std::function<void(int)>& renderProxyCallback,
                                 uint64_t targetFrameId) {
    IpcRenderRegion* ipcRegion = consumer->getRenderRegion();

    std::string funcName =
            "renderCommandBufferToCanvas targetFrame " + std::to_string(targetFrameId);
    ATRACE_NAME(funcName.c_str());

    if constexpr (DUMP_OPS) {
        ALOGE("Beginning IPC rendering");
    }

    SkMatrix rootMatrix = canvas->getTotalMatrix();
    SkRect rootClip = SkRect::Make(canvas->getDeviceClipBounds());

    // Skip all maincmds frames except for the latest (up to targetFrameId)
    IPCRenderCommandFrame* frame = nullptr;
    while (auto* entry = ipcRegion->mCmds.peek()) {
        IPCRenderCommandFrame* cur = static_cast<IPCRenderCommandFrame*>(entry);
        if (cur->frameId > targetFrameId) {
            if constexpr (DUMP_OPS) {
                ALOGE("Stopping at future frame %" PRIu64 " (target: %" PRIu64 ")", cur->frameId,
                      targetFrameId);
            }
            // Stop, we hit a future frame
            break;
        } else if (cur->frameId < targetFrameId) {
            if constexpr (DUMP_OPS) {
                ALOGE("Skipping frame %" PRIu64 " (target: %" PRIu64 ")", cur->frameId,
                      targetFrameId);
            }
            // Skip this frame we know there will be another frame afterwards otherwise
            // the client would not send a greater target frame

            {
                std::string skipName = "SkipFrame " + std::to_string(cur->frameId);
                ATRACE_NAME(skipName.c_str());

                // Execute the pre and post draw ops since they may have side effects
                renderOps(&cur->mPreDrawOps, cache, canvas, renderProxyCallback, rootMatrix,
                          rootClip);
                renderOps(&cur->mPostDrawOps, cache, canvas, renderProxyCallback, rootMatrix,
                          rootClip);
            }

            ipcRegion->mCmds.pop();
            continue;
        } else {
            if constexpr (DUMP_OPS) {
                ALOGE("Found target frame %" PRIu64, cur->frameId);
            }
            ipcRegion->mConsumerFrameId = cur->frameId;
            // We found the target frame
            frame = cur;
            break;
        }
    }

    if (!frame) return false;

    {
        std::string frameName = "RenderCommandBufferFrame " + std::to_string(frame->frameId);
        ATRACE_NAME(frameName.c_str());

        renderOps(&frame->mPreDrawOps, cache, canvas, renderProxyCallback, rootMatrix, rootClip);
        frame->mPreDrawOps.clear();

        renderOps(&frame->mDrawingOps, cache, canvas, renderProxyCallback, rootMatrix, rootClip);

        renderOps(&frame->mPostDrawOps, cache, canvas, renderProxyCallback, rootMatrix, rootClip);
        frame->mPostDrawOps.clear();
    }

    if constexpr (DUMP_OPS) {
        ALOGE("Ending IPC rendering");
    }
    return true;
}

bool toShmemPaint(RenderCommandBuffer& region, const SkPaint& paint, ShmemPaint& outPaint,
                  IPCClientResourceCache* clientCache) {
    SkSerialProcs procs;
    procs.fImageCtx = clientCache;
    procs.fImageProc = [](SkImage* img, void* ctx) -> sk_sp<const SkData> {
        uint64_t bufferId = 0;
        if (ctx) {
            auto* cache = static_cast<IPCClientResourceCache*>(ctx);
            auto it = cache->bitmaps.find(img->uniqueID());
            if (it != cache->bitmaps.end()) {
                bufferId = it->second.remoteId;
            }
        }
        return SkData::MakeWithCopy(&bufferId, sizeof(bufferId));
    };
    SkBinaryWriteBuffer writer(procs);
    SkPaintPriv::Flatten(paint, writer);
    sk_sp<SkData> data = writer.snapshotAsData();

    if (!SetRSpan(outPaint.data, region, (const uint8_t*)nullptr, data->size())) {
        return false;
    }
    if (data->size() > 0) {
        memcpy(outPaint.data.data.get(), data->data(), data->size());
    }
    return true;
}

std::string shmemPaintToString(const ShmemPaint& paint) {
    return std::string("ShmemPaint(size=") + std::to_string(paint.data.size) + ")";
}

template <typename T>
T* allocOp(RenderCommandBuffer& region) {
    T* op = region.append<T>();
    if (op) {
        region.getCurrent<IPCRenderCommandFrame>()->mRecordingList->pushBack(op);
    }
    return op;
}

#define OP_REQUIRE(expr)                                                                      \
    ({                                                                                        \
        if (!(expr)) {                                                                        \
            ALOGE("%s:%s:%d: Expression was false: %s", __FILE__, __func__, __LINE__, #expr); \
            return nullptr;                                                                   \
        }                                                                                     \
    })

SaveOp* SaveOp::Create(RenderCommandBuffer& region) {
    SaveOp* op = allocOp<SaveOp>(region);
    OP_REQUIRE(op);
    op->type = kType;
    return op;
}

void SaveOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {
    c->save();
}

std::string SaveOp::toString() const {
    return std::string("SaveOp");
}

RestoreOp* RestoreOp::Create(RenderCommandBuffer& region) {
    RestoreOp* op = allocOp<RestoreOp>(region);
    OP_REQUIRE(op);
    op->type = kType;
    return op;
}

void RestoreOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {
    c->restore();
}

std::string RestoreOp::toString() const {
    return std::string("RestoreOp");
}

SaveLayerOp* SaveLayerOp::Create(RenderCommandBuffer& region, const SkRect* bounds,
                                 const SkPaint* paint, IPCClientResourceCache* clientCache) {
    SaveLayerOp* op = allocOp<SaveLayerOp>(region);
    OP_REQUIRE(op);
    op->type = kType;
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

void SaveLayerOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {
    const SkRect* boundsPtr = hasBounds ? &bounds : nullptr;
    SkPaint p;
    const SkPaint* paintPtr = hasPaint ? &(p = fromShmemPaint(paint, serverCache)) : nullptr;
    c->saveLayer(boundsPtr, paintPtr);
}

std::string SaveLayerOp::toString() const {
    return std::string("SaveLayerOp");
}

SaveBehindOp* SaveBehindOp::Create(RenderCommandBuffer& region, const SkRect& subset) {
    SaveBehindOp* op = allocOp<SaveBehindOp>(region);
    OP_REQUIRE(op);
    op->type = kType;
    if (subset.isEmpty()) {
        op->subset.setEmpty();
    } else {
        op->subset = subset;
    }
    return op;
}

void SaveBehindOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {
    SkAndroidFrameworkUtils::SaveBehind(c, subset.isEmpty() ? nullptr : &subset);
}

std::string SaveBehindOp::toString() const {
    return std::string("SaveBehindOp subset: ") + rectToString(subset);
}

ConcatOp* ConcatOp::Create(RenderCommandBuffer& region, const SkM44& matrix) {
    ConcatOp* op = allocOp<ConcatOp>(region);
    OP_REQUIRE(op);
    op->type = kType;
    op->matrix = matrix;
    return op;
}

void ConcatOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {
    c->concat(matrix);
}

std::string ConcatOp::toString() const {
    return std::string("ConcatOp matrix: ") + skmatrixToString(matrix);
}

SetMatrixOp* SetMatrixOp::Create(RenderCommandBuffer& region, const SkM44& matrix) {
    SetMatrixOp* op = allocOp<SetMatrixOp>(region);
    OP_REQUIRE(op);
    op->type = kType;
    op->matrix = matrix;
    return op;
}

void SetMatrixOp::draw(SkCanvas* c, const SkMatrix& original, IPCServerResourceCache* serverCache) {
    c->setMatrix(SkM44(original) * matrix);
}

std::string SetMatrixOp::toString() const {
    return std::string("SetMatrixOp matrix: ") + skmatrixToString(matrix);
}

ScaleOp* ScaleOp::Create(RenderCommandBuffer& region, SkScalar sx, SkScalar sy) {
    ScaleOp* op = allocOp<ScaleOp>(region);
    OP_REQUIRE(op);
    op->type = kType;
    op->sx = sx;
    op->sy = sy;
    return op;
}

void ScaleOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {
    c->scale(sx, sy);
}

std::string ScaleOp::toString() const {
    return std::string("ScaleOp sx: ") + std::to_string(sx) + std::string(" sy: ") +
            std::to_string(sy);
}

TranslateOp* TranslateOp::Create(RenderCommandBuffer& region, SkScalar dx, SkScalar dy) {
    TranslateOp* op = allocOp<TranslateOp>(region);
    OP_REQUIRE(op);
    op->type = kType;
    op->dx = dx;
    op->dy = dy;
    return op;
}

void TranslateOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {
    c->translate(dx, dy);
}

std::string TranslateOp::toString() const {
    return std::string("TranslateOp dx: ") + std::to_string(dx) + std::string(" dy: ") +
            std::to_string(dy);
}

ClipPathOp* ClipPathOp::Create(RenderCommandBuffer& region, const SkPath& path, SkClipOp op,
                               bool aa) {
    ClipPathOp* opData = allocOp<ClipPathOp>(region);
    OP_REQUIRE(opData);
    size_t pathSize = path.writeToMemory(nullptr);
    OP_REQUIRE(SetRSpan<uint8_t>(opData->pathData, region, nullptr, pathSize));
    path.writeToMemory(opData->pathData.data.get());
    opData->type = kType;
    opData->op = op;
    opData->aa = aa;
    return opData;
}

void ClipPathOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {
    const SkPath path =
        SkPath::ReadFromMemory(pathData.data.get(), pathData.size).value_or(SkPath());
    c->clipPath(path, op, aa);
}

std::string ClipPathOp::toString() const {
    return "ClipPathOp";
}

ClipRectOp* ClipRectOp::Create(RenderCommandBuffer& region, const SkRect& rect, SkClipOp op,
                               bool aa) {
    ClipRectOp* opData = allocOp<ClipRectOp>(region);
    OP_REQUIRE(opData);
    opData->type = kType;
    opData->rect = rect;
    opData->op = op;
    opData->aa = aa;
    return opData;
}

void ClipRectOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {
    c->clipRect(rect, op, aa);
}

std::string ClipRectOp::toString() const {
    return std::string("ClipRectOp: rect: ") + rectToString(rect) + std::string(" op: ") +
            std::to_string((int)op) + std::string(" aa: ") + std::to_string(aa);
}

ClipRRectOp* ClipRRectOp::Create(RenderCommandBuffer& region, const SkRRect& rrect, SkClipOp op,
                                 bool aa) {
    ClipRRectOp* opData = allocOp<ClipRRectOp>(region);
    OP_REQUIRE(opData);
    opData->type = kType;
    opData->rrect = rrect;
    opData->op = op;
    opData->aa = aa;
    return opData;
}

void ClipRRectOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {
    c->clipRRect(rrect, op, aa);
}

std::string ClipRRectOp::toString() const {
    std::string rectAsString = std::string(rrect.dumpToString(false).c_str());
    return std::string("ClipRRectOp: rrect: ") + rectAsString + std::string(" op: ") +
            std::to_string((int)op) + std::string(" aa: ") + std::to_string(aa);
}

ClipRegionOp* ClipRegionOp::Create(RenderCommandBuffer& region, const SkRegion& r, SkClipOp op) {
    IPCRENDERBUFFER_UNIMPLEMENTED;
    return nullptr;
}

void ClipRegionOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {
    SkRegion region;
    region.readFromMemory(regionData.data.get(), regionData.size);
    c->clipRegion(region, op);
}

std::string ClipRegionOp::toString() const {
    return "ClipRegionOp";
}

ClipShaderOp* ClipShaderOp::Create(RenderCommandBuffer& region, const sk_sp<SkShader>& /*shader*/,
                                   SkClipOp op) {
    IPCRENDERBUFFER_UNIMPLEMENTED;
    return nullptr;
}

void ClipShaderOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {
    IPCRENDERBUFFER_UNIMPLEMENTED;
}

std::string ClipShaderOp::toString() const {
    return "ClipShaderOp";
}

ResetClipOp* ResetClipOp::Create(RenderCommandBuffer& region) {
    ResetClipOp* op = allocOp<ResetClipOp>(region);
    OP_REQUIRE(op);
    op->type = kType;
    return op;
}

void ResetClipOp::draw(SkCanvas* c, const SkMatrix&, const SkRect& initialClip,
                       IPCServerResourceCache* serverCache) {
    SkAndroidFrameworkUtils::ResetClip(c);
    if (!initialClip.isEmpty()) {
        SkMatrix ctm = c->getTotalMatrix();
        c->setMatrix(SkMatrix::I());
        c->clipRect(initialClip, SkClipOp::kIntersect, false);
        c->setMatrix(ctm);
    }
}

std::string ResetClipOp::toString() const {
    return "ResetClipOp";
}

DrawPaintOp* DrawPaintOp::Create(RenderCommandBuffer& region, const SkPaint& p,
                                 IPCClientResourceCache* clientCache) {
    DrawPaintOp* op = allocOp<DrawPaintOp>(region);
    OP_REQUIRE(op);
    OP_REQUIRE(toShmemPaint(region, p, op->paint, clientCache));
    op->type = kType;
    return op;
}

void DrawPaintOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {
    c->drawPaint(fromShmemPaint(paint, serverCache));
}

std::string DrawPaintOp::toString() const {
    return "DrawPaintOp" + shmemPaintToString(paint);
}

DrawBehindOp* DrawBehindOp::Create(RenderCommandBuffer& region, const SkPaint& p,
                                   IPCClientResourceCache* clientCache) {
    DrawBehindOp* op = allocOp<DrawBehindOp>(region);
    OP_REQUIRE(op);
    OP_REQUIRE(toShmemPaint(region, p, op->paint, clientCache));
    op->type = kType;
    return op;
}

void DrawBehindOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {
    SkCanvasPriv::DrawBehind(c, fromShmemPaint(paint, serverCache));
}
std::string DrawBehindOp::toString() const {
    return "DrawBehindOp";
}

DrawPathOp* DrawPathOp::Create(RenderCommandBuffer& region, const SkPath& path, const SkPaint& p,
                               IPCClientResourceCache* clientCache) {
    DrawPathOp* op = allocOp<DrawPathOp>(region);
    OP_REQUIRE(op);
    size_t pathSize = path.writeToMemory(nullptr);
    OP_REQUIRE(SetRSpan<uint8_t>(op->pathData, region, nullptr, pathSize));
    path.writeToMemory(op->pathData.data.get());
    OP_REQUIRE(toShmemPaint(region, p, op->paint, clientCache));
    op->type = kType;
    return op;
}

void DrawPathOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {
    const SkPath path =
        SkPath::ReadFromMemory(pathData.data.get(), pathData.size).value_or(SkPath());
    c->drawPath(path, fromShmemPaint(paint, serverCache));
}
std::string DrawPathOp::toString() const {
    return "DrawPathOp";
}

DrawRectOp* DrawRectOp::Create(RenderCommandBuffer& region, const SkRect& r, const SkPaint& p,
                               IPCClientResourceCache* clientCache) {
    DrawRectOp* op = allocOp<DrawRectOp>(region);
    OP_REQUIRE(op);
    op->rect = r;
    OP_REQUIRE(toShmemPaint(region, p, op->paint, clientCache));
    op->type = kType;
    return op;
}

void DrawRectOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {
    c->drawRect(rect, fromShmemPaint(paint, serverCache));
}

std::string DrawRectOp::toString() const {
    return std::string("DrawRectOp rect(") + rectToString(rect) + ") " + std::string(" paint: ") +
            shmemPaintToString(paint);
}

DrawRegionOp* DrawRegionOp::Create(RenderCommandBuffer& region, const SkRegion& r, const SkPaint& p,
                                   IPCClientResourceCache* clientCache) {
    DrawRegionOp* op = allocOp<DrawRegionOp>(region);
    OP_REQUIRE(op);
    size_t regionSize = r.writeToMemory(nullptr);
    OP_REQUIRE(SetRSpan<uint8_t>(op->regionData, region, nullptr, regionSize));
    r.writeToMemory(op->regionData.data.get());
    OP_REQUIRE(toShmemPaint(region, p, op->paint, clientCache));
    op->type = kType;
    return op;
}

void DrawRegionOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {
    SkRegion region;
    region.readFromMemory(regionData.data.get(), regionData.size);
    c->drawRegion(region, fromShmemPaint(paint, serverCache));
}

std::string DrawRegionOp::toString() const {
    return "DrawRegionOp";
}

DrawOvalOp* DrawOvalOp::Create(RenderCommandBuffer& region, const SkRect& o, const SkPaint& p,
                               IPCClientResourceCache* clientCache) {
    DrawOvalOp* op = allocOp<DrawOvalOp>(region);
    OP_REQUIRE(op);
    op->oval = o;
    OP_REQUIRE(toShmemPaint(region, p, op->paint, clientCache));
    op->type = kType;
    return op;
}

void DrawOvalOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {
    c->drawOval(oval, fromShmemPaint(paint, serverCache));
}
std::string DrawOvalOp::toString() const {
    return std::string("DrawOvalOp") + rectToString(oval);
}

DrawArcOp* DrawArcOp::Create(RenderCommandBuffer& region, const SkRect& oval, SkScalar startAngle,
                             SkScalar sweepAngle, bool useCenter, const SkPaint& paint,
                             IPCClientResourceCache* clientCache) {
    DrawArcOp* op = allocOp<DrawArcOp>(region);
    OP_REQUIRE(op);
    op->type = kType;
    OP_REQUIRE(toShmemPaint(region, paint, op->paint, clientCache));
    op->oval = oval;
    op->startAngle = startAngle;
    op->sweepAngle = sweepAngle;
    op->useCenter = useCenter;
    return op;
}

void DrawArcOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {
    c->drawArc(oval, startAngle, sweepAngle, useCenter, fromShmemPaint(paint, serverCache));
}
std::string DrawArcOp::toString() const {
    return std::string("DrawArcOp") + rectToString(oval) + std::string(" startAngle: ") +
            std::to_string(startAngle) + std::string(" sweepAngle: ") + std::to_string(sweepAngle) +
            std::string(" useCenter: ") + std::to_string(useCenter);
}

DrawRRectOp* DrawRRectOp::Create(RenderCommandBuffer& region, const SkRRect& rr, const SkPaint& p,
                                 IPCClientResourceCache* clientCache) {
    DrawRRectOp* op = allocOp<DrawRRectOp>(region);
    OP_REQUIRE(op);
    OP_REQUIRE(toShmemPaint(region, p, op->paint, clientCache));
    op->rrect = rr;
    op->type = kType;
    return op;
}

void DrawRRectOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {
    c->drawRRect(rrect, fromShmemPaint(paint, serverCache));
}
std::string DrawRRectOp::toString() const {
    return std::string("DrawRRectOp") + std::string(rrect.dumpToString(false).c_str());
}

DrawAnnotationOp* DrawAnnotationOp::Create(RenderCommandBuffer& region, const SkRect& rect,
                                           const char* text, SkData* data) {
    DrawAnnotationOp* op = allocOp<DrawAnnotationOp>(region);
    OP_REQUIRE(op);
    IPCRENDERBUFFER_UNIMPLEMENTED;
    op->type = kType;
    return op;
}

void DrawAnnotationOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {
    IPCRENDERBUFFER_UNIMPLEMENTED;
}
std::string DrawAnnotationOp::toString() const {
    return "DrawAnnotationOp";
}

DrawDrawableOp* DrawDrawableOp::Create(RenderCommandBuffer& region, SkDrawable* drawable,
                                       const SkMatrix* matrix) {
    DrawDrawableOp* op = allocOp<DrawDrawableOp>(region);
    OP_REQUIRE(op);
    IPCRENDERBUFFER_UNIMPLEMENTED;
    op->type = kType;
    return op;
}

void DrawDrawableOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {
    IPCRENDERBUFFER_UNIMPLEMENTED;
}
std::string DrawDrawableOp::toString() const {
    return "DrawDrawableOp";
}

DrawPictureOp* DrawPictureOp::Create(RenderCommandBuffer& region, const SkPicture* picture,
                                     const SkMatrix* matrix, const SkPaint* paint) {
    DrawPictureOp* op = allocOp<DrawPictureOp>(region);
    OP_REQUIRE(op);
    IPCRENDERBUFFER_UNIMPLEMENTED;
    op->type = kType;
    return op;
}

void DrawPictureOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {
    IPCRENDERBUFFER_UNIMPLEMENTED;
}
std::string DrawPictureOp::toString() const {
    return "DrawPictureOp";
}

DrawImageOp* DrawImageOp::Create(RenderCommandBuffer& region, uint64_t bitmapId, SkScalar x,
                                 SkScalar y, const SkSamplingOptions& sampling,
                                 const SkPaint* paint, IPCClientResourceCache* clientCache) {
    // SkCanvas::drawImage uses ImageRectOp
    IPCRENDERBUFFER_UNIMPLEMENTED;
    return nullptr;
}

void DrawImageOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {
    // SkCanvas::drawImage uses ImageRectOp
    IPCRENDERBUFFER_UNIMPLEMENTED;
}
std::string DrawImageOp::toString() const {
    return "DrawImageOp";
}

DrawImageRectOp* DrawImageRectOp::Create(RenderCommandBuffer& region, uint64_t bitmapId,
                                         const SkRect& src, const SkRect& dst,
                                         const SkSamplingOptions& sampling, const SkPaint* paint,
                                         SkCanvas::SrcRectConstraint constraint) {
    DrawImageRectOp* op = allocOp<DrawImageRectOp>(region);
    OP_REQUIRE(op);
    op->type = kType;
    op->bitmapId = bitmapId;
    op->src = src;
    op->dst = dst;
    op->sampling = sampling;
    if (paint) {
        OP_REQUIRE(toShmemPaint(region, *paint, op->paint, nullptr)); // FIXME: no cache
        op->hasPaint = true;
    } else {
        op->hasPaint = false;
    }
    op->constraint = constraint;
    return op;
}

void DrawImageRectOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {
    auto it = serverCache->bitmaps.find(bitmapId);
    if (it == serverCache->bitmaps.end()) {
        // This currently only happens when a process shuts down.
        // There may be a frame remaining that references bitmaps which were destroyed.
        ALOGE("Bitmap not found in cache id=%" PRIu64, bitmapId);
        return;
    }
    SkPaint p;
    const SkPaint* paintPtr = hasPaint ? &(p = fromShmemPaint(paint, serverCache)) : nullptr;
    sk_sp<SkImage> imageToDraw =
            it->second.surface ? it->second.surface->makeImageSnapshot() : it->second.image;
    c->drawImageRect(imageToDraw, src, dst, sampling, paintPtr, constraint);
}
std::string DrawImageRectOp::toString() const {
    return "DrawImageRectOp";
}

struct SerializeTypefaceContext {
    RenderCommandBuffer& region;
    IPCClientResourceCache* cache;
};

SkSerialReturnType serializeTypeFace(SkTypeface* tf, void* ctx) {
    SerializeTypefaceContext* stc = reinterpret_cast<SerializeTypefaceContext*>(ctx);
    RenderCommandBuffer& region = stc->region;
    IPCClientResourceCache* cache = stc->cache;

    uint32_t id = tf->uniqueID();
    if (cache && cache->typefaces.count(id) == 0) {
        cache->typefaces.insert(id);
        auto data = tf->serialize(SkTypeface::SerializeBehavior::kDoIncludeData);
        if (data) {
            UploadTypeface::Create(region, id, data.get());
        }
    }

    return SkData::MakeWithCopy(&id, sizeof(id));
}

sk_sp<SkTypeface> deserializeTypeFace(SkStream& stream, void* ctx) {
    auto* cache = reinterpret_cast<IPCServerResourceCache*>(ctx);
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

DrawTextBlobOp* DrawTextBlobOp::Create(RenderCommandBuffer& region, const SkTextBlob* blob,
                                       SkScalar x_in, SkScalar y_in, const SkPaint& p,
                                       IPCClientResourceCache* cache) {
    SkSerialProcs procs;

    SerializeTypefaceContext ctx = {region, cache};
    procs.fTypefaceCtx = &ctx;
    procs.fTypefaceProc = serializeTypeFace;

    auto data = blob->serialize(procs);
    OP_REQUIRE(data);

    DrawTextBlobOp* op = allocOp<DrawTextBlobOp>(region);
    OP_REQUIRE(op);

    op->type = kType;
    OP_REQUIRE(toShmemPaint(region, p, op->paint, cache));
    op->x = x_in;
    op->y = y_in;

    OP_REQUIRE(SetRSpan<uint8_t>(op->blobData, region, (const uint8_t*)data->data(), data->size()));

    return op;
}

void DrawTextBlobOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {
    SkDeserialProcs procs;
    procs.fTypefaceCtx = serverCache;
    procs.fTypefaceStreamProc = deserializeTypeFace;
    sk_sp<SkTextBlob> blob = SkTextBlob::Deserialize(blobData.data.get(), blobData.size, procs);
    if (blob) {
        c->drawTextBlob(blob, x, y, fromShmemPaint(paint, serverCache));
    } else {
        ALOGE("Failed to deserialize text blob");
    }
}
std::string DrawTextBlobOp::toString() const {
    return "DrawTextBlobOp";
}

DrawPatchOp* DrawPatchOp::Create(RenderCommandBuffer& region, const SkPoint inPoints[12],
                                 const SkColor inColors[4], const SkPoint inTexCoords[4],
                                 SkBlendMode inMode, const SkPaint& inPaint,
                                 IPCClientResourceCache* clientCache) {
    DrawPatchOp* op = allocOp<DrawPatchOp>(region);
    OP_REQUIRE(op);
    op->type = kType;
    op->mode = inMode;
    OP_REQUIRE(toShmemPaint(region, inPaint, op->paint, clientCache));

    OP_REQUIRE(SetRSpan(op->points, region, inPoints, 12));
    OP_REQUIRE(SetRSpan(op->colors, region, inColors, 4));
    OP_REQUIRE(SetRSpan(op->texCoords, region, inTexCoords, 4));
    return op;
}

void DrawPatchOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {
    c->drawPatch(points.data.get(), colors.data.get(), texCoords.data.get(), mode,
                 fromShmemPaint(paint, serverCache));
}
std::string DrawPatchOp::toString() const {
    return "DrawPatchOp";
}

DrawPointsOp* DrawPointsOp::Create(RenderCommandBuffer& region, SkCanvas::PointMode mode,
                                   size_t count, const SkPoint* points, const SkPaint& paint,
                                   IPCClientResourceCache* clientCache) {
    DrawPointsOp* op = allocOp<DrawPointsOp>(region);
    OP_REQUIRE(op);
    op->type = kType;
    op->mode = mode;
    OP_REQUIRE(toShmemPaint(region, paint, op->paint, clientCache));
    OP_REQUIRE(SetRSpan(op->points, region, points, count));
    return op;
}

void DrawPointsOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {
    c->drawPoints(mode, {points.data.get(), points.size}, fromShmemPaint(paint, serverCache));
}
std::string DrawPointsOp::toString() const {
    return "DrawPointsOp";
}

DrawVerticesOp* DrawVerticesOp::Create(RenderCommandBuffer& region, const SkVertices* vertices,
                                       SkBlendMode mode, const SkPaint& paint,
                                       IPCClientResourceCache* clientCache) {
    IPCRENDERBUFFER_UNIMPLEMENTED;
    return nullptr;

    #if 0
    DrawVerticesOp* op = allocOp<DrawVerticesOp>(region);
    OP_REQUIRE(op);
    op->type = kType;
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

void DrawVerticesOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {
    IPCRENDERBUFFER_UNIMPLEMENTED;
    #if 0
    SkReadBuffer readBuffer(verticesData.data.get(), verticesData.size);
    sk_sp<SkVertices> vertices = SkVerticesPriv::Decode(readBuffer);
    if (vertices) {
        c->drawVertices(vertices, mode, fromShmemPaint(paint, serverCache));
    }
    #endif
}
std::string DrawVerticesOp::toString() const {
    return "DrawVerticesOp";
}

/*struct DrawMeshOp final : IPCRenderBufferOp {
  const auto kType = TYPE_DRAWMESH;
  DrawMeshOp(const Mesh& mesh, const SkPaint& paint) {
    ALOGE("Not implemented %s", __FUNCTION__);
  }
};*/

DrawSkMeshOp* DrawSkMeshOp::Create(RenderCommandBuffer& region, const SkMesh& mesh,
                                   sk_sp<SkBlender> blender, const SkPaint& paint,
                                   IPCClientResourceCache* clientCache) {
    DrawSkMeshOp* op = allocOp<DrawSkMeshOp>(region);
    OP_REQUIRE(op);
    op->type = kType;
    IPCRENDERBUFFER_UNIMPLEMENTED;
    return op;
}

void DrawSkMeshOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {
    IPCRENDERBUFFER_UNIMPLEMENTED;
}
std::string DrawSkMeshOp::toString() const {
    return "DrawSkMeshOp";
}

DrawAtlasOp* DrawAtlasOp::Create(RenderCommandBuffer& region, const SkImage* atlas,
                                 const SkRSXform* xform, const SkRect* tex, const SkColor* colors,
                                 int count, SkBlendMode mode, const SkSamplingOptions& sampling,
                                 const SkRect* cull, const SkPaint* paint) {
    DrawAtlasOp* op = allocOp<DrawAtlasOp>(region);
    OP_REQUIRE(op);
    IPCRENDERBUFFER_UNIMPLEMENTED;
    op->type = kType;
    return op;
}

void DrawAtlasOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {
    IPCRENDERBUFFER_UNIMPLEMENTED;
}
std::string DrawAtlasOp::toString() const {
    return "DrawAtlasOp";
}

DrawProxySurfaceControlOp* DrawProxySurfaceControlOp::Create(RenderCommandBuffer& region, int id) {
    DrawProxySurfaceControlOp* op = allocOp<DrawProxySurfaceControlOp>(region);
    OP_REQUIRE(op);
    op->type = kType;
    op->proxyId = id;
    return op;
}

void DrawProxySurfaceControlOp::draw(SkCanvas* c, const SkMatrix&,
                                     IPCServerResourceCache* serverCache) {
    LOG_ALWAYS_FATAL_IF("DrawProxySurfaceControlOp::draw unexpected");
}

std::string DrawProxySurfaceControlOp::toString() const {
    return "DrawProxySurfaceControlOp";
}

BeginRenderTargetOp* BeginRenderTargetOp::Create(RenderCommandBuffer& region, uint64_t bufferId) {
    BeginRenderTargetOp* op = allocOp<BeginRenderTargetOp>(region);
    OP_REQUIRE(op);
    op->type = kType;
    op->bufferId = bufferId;
    return op;
}

void BeginRenderTargetOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {}

std::string BeginRenderTargetOp::toString() const {
    return "BeginRenderTargetOp";
}

EndRenderTargetOp* EndRenderTargetOp::Create(RenderCommandBuffer& region) {
    EndRenderTargetOp* op = allocOp<EndRenderTargetOp>(region);
    OP_REQUIRE(op);
    op->type = kType;
    return op;
}

void EndRenderTargetOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {}

std::string EndRenderTargetOp::toString() const {
    return "EndRenderTargetOp";
}

UploadBitmap* UploadBitmap::Create(RenderCommandBuffer& region, uint64_t imageId,
                                   const SkBitmap& bitmap) {
    UploadBitmap* op = region.append<UploadBitmap>();
    OP_REQUIRE(op);
    IPCRenderCommandFrame* frame = region.getCurrent<IPCRenderCommandFrame>();

    region.getCurrent<IPCRenderCommandFrame>()->mPreDrawOps.pushFront(op);
    op->type = TYPE_UPLOADBITMAP;
    op->imageId = imageId;
    op->width = bitmap.width();
    op->height = bitmap.height();
    op->colorType = (int32_t)bitmap.colorType();
    op->alphaType = (int32_t)bitmap.alphaType();
    op->rowBytes = bitmap.rowBytes();

    size_t pixelSize = bitmap.computeByteSize();
    OP_REQUIRE(SetRSpan(op->pixels, region, (const uint8_t*)bitmap.getPixels(), pixelSize));

    return op;
}

void UploadBitmap::execute(IPCServerResourceCache& resourceCache) {
    SkImageInfo info =
            SkImageInfo::Make(width, height, (SkColorType)colorType, (SkAlphaType)alphaType);
    if (pixels.data.get()) {
        SkBitmap bitmap;
        if (bitmap.tryAllocPixels(info, rowBytes)) {
            memcpy(bitmap.getPixels(), pixels.data.get(), pixels.size);
            bitmap.setImmutable();
            sk_sp<SkImage> image = SkImages::RasterFromBitmap(bitmap);
            resourceCache.bitmaps[imageId] = {nullptr, image, nullptr};
        } else {
            ALOGE("Failed to allocate pixels for UploadBitmap");
        }
    }
}

std::string UploadBitmap::toString() const {
    return std::string("UploadBitmap id=") + std::to_string(imageId) + std::string(" w=") +
            std::to_string(width) + std::string(" h=") + std::to_string(height) +
            std::string(" ct=") + std::to_string(colorType) + std::string(" at=") +
            std::to_string(alphaType) + std::string(" rb=") + std::to_string(rowBytes) +
            std::string(" sz=") + std::to_string(pixels.size);
}

FreeBitmap* FreeBitmap::Create(RenderCommandBuffer& region, uint64_t imageId) {
    FreeBitmap* op = region.append<FreeBitmap>();
    OP_REQUIRE(op);
    region.getCurrent<IPCRenderCommandFrame>()->mPostDrawOps.pushBack(op);
    op->type = TYPE_FREEBITMAP;
    op->imageId = imageId;
    return op;
}

void FreeBitmap::execute(IPCServerResourceCache& resourceCache) {
    resourceCache.bitmaps.erase(imageId);
}

std::string FreeBitmap::toString() const {
    return std::string("FreeBitmap id=") + std::to_string(imageId);
}

UploadTypeface* UploadTypeface::Create(RenderCommandBuffer& region, uint32_t fontId,
                                       const SkData* data) {
    UploadTypeface* op = region.append<UploadTypeface>();
    OP_REQUIRE(op);
    region.getCurrent<IPCRenderCommandFrame>()->mPreDrawOps.pushFront(op);

    op->type = TYPE_UPLOADTYPEFACE;
    op->fontId = fontId;
    OP_REQUIRE(SetRSpan(op->data, region, (const uint8_t*)data->data(), data->size()));
    return op;
}

void UploadTypeface::execute(IPCServerResourceCache& resourceCache) {
    if (data.data.get() && data.size > 0) {
        SkMemoryStream stream(data.data.get(), data.size);
        sk_sp<SkTypeface> tf = SkTypeface::MakeDeserialize(&stream, nullptr);
        if (tf) {
            resourceCache.typefaces[fontId] = tf;
        } else {
            ALOGE("Failed to deserialize Typeface for font id %u", fontId);
        }
    }
}

std::string UploadTypeface::toString() const {
    return std::string("UploadTypeface id=") + std::to_string(fontId) + std::string(" size=") +
            std::to_string(data.size);
}

DrawShadowRecOp* DrawShadowRecOp::Create(RenderCommandBuffer& region, const SkPath& path,
                                         const SkDrawShadowRec& rec) {
    DrawShadowRecOp* op = allocOp<DrawShadowRecOp>(region);
    OP_REQUIRE(op);
    size_t pathSize = path.writeToMemory(nullptr);
    OP_REQUIRE(SetRSpan<uint8_t>(op->pathData, region, nullptr, pathSize));
    path.writeToMemory(op->pathData.data.get());
    op->rec = rec;
    op->type = kType;
    return op;
}

void DrawShadowRecOp::draw(SkCanvas* c, const SkMatrix&, IPCServerResourceCache* serverCache) {
    const SkPath path =
            SkPath::ReadFromMemory(pathData.data.get(), pathData.size).value_or(SkPath());
    c->private_draw_shadow_rec(path, rec);
}

std::string DrawShadowRecOp::toString() const {
    return "DrawShadowRecOp";
}

} // namespace android

#pragma clang diagnostic pop
