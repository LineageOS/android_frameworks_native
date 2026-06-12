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

#pragma once

#include <gui/OoprQueue.h>
#include <ui/GraphicBuffer.h>

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-parameter"
#include <SkAndroidFrameworkUtils.h>
#include <SkBitmap.h>
#include <SkCanvas.h>
#include <SkCanvasVirtualEnforcer.h>
#include <SkColor.h>
#include <SkColorSpace.h>
#include <SkData.h>
#include <SkDrawable.h>
#include <SkFontArguments.h>
#include <SkFontMgr.h>
#include <SkFontMgr_android.h>
#include <SkFontMgr_android_ndk.h>
#include <SkFontMgr_empty.h>
#include <SkImage.h>
#include <SkImageAndroid.h>
#include <SkM44.h>
#include <SkNoDrawCanvas.h>
#include <SkPaint.h>
#include <SkPath.h>
#include <SkPixmap.h>
#include <SkRRect.h>
#include <SkRect.h>
#include <SkRegion.h>
#include <SkRuntimeEffect.h>
#include <SkSerialProcs.h>
#include <SkStream.h>
#include <SkSurface.h>
#include <SkTextBlob.h>
#include <SkVertices.h>
#include "src/core/SkDrawShadowInfo.h"
#pragma clang diagnostic pop

#include <sys/stat.h>
#if __cplusplus >= 202302L && __has_include(<flat_map>) && __has_include(<flat_set>)
#include <flat_map>
#include <flat_set>
template <typename K, typename V>
using oopr_map = std::flat_map<K, V>;
template <typename T>
using oopr_set = std::flat_set<T>;
#else
#include <map>
#include <set>
template <typename K, typename V>
using oopr_map = std::map<K, V>;
template <typename T>
using oopr_set = std::set<T>;
#endif
#include <utils/Mutex.h>
#include <utils/ThreadDefs.h>
#include <functional>
#include <mutex>
#include <optional>

namespace android {

// clang-format off

#define OOPR_OP_TYPES\
    X(SaveOp)\
    X(RestoreOp)\
    X(SaveLayerOp)\
    X(SaveBehindOp)\
    X(ConcatOp)\
    X(SetMatrixOp)\
    X(ScaleOp)\
    X(TranslateOp)\
    X(ClipPathOp)\
    X(ClipRectOp)\
    X(ClipRRectOp)\
    X(ClipRegionOp)\
    X(ClipShaderOp)\
    X(ResetClipOp)\
    X(DrawPaintOp)\
    X(DrawBehindOp)\
    X(DrawPathOp)\
    X(DrawRectOp)\
    X(DrawRegionOp)\
    X(DrawOvalOp)\
    X(DrawArcOp)\
    X(DrawRRectOp)\
    X(DrawAnnotationOp)\
    X(DrawDrawableOp)\
    X(DrawPictureOp)\
    X(DrawImageOp)\
    X(DrawImageRectOp)\
    X(DrawTextBlobOp)\
    X(DrawPatchOp)\
    X(DrawPointsOp)\
    X(DrawVerticesOp)\
    X(DrawAtlasOp)\
    X(DrawShadowRecOp)\
    X(DrawSkMeshOp)\
    X(DrawProxySurfaceControlOp)\
    X(BeginRenderTargetOp)\
    X(EndRenderTargetOp)\
    X(UploadTypefaceOp)\
    X(CreateNodeOp)\
    X(SetNodeHeapBitmapOp)\
    X(SetNodeGraphicBufferOp)\
    X(SetNodeSurfaceOp)\
    X(SetNodeSurfaceFilterOp)\
    X(DestroyNodeOp)

enum OoprOpType {
#define X(ty) kOoprOpType_##ty,
    OOPR_OP_TYPES
#undef X
};

// clang-format on

enum OoprHolePunchKind : uint32_t {
    kOoprHolePunchRRect,
    kOoprHolePunchPath,
};

struct OoprHolePunch {
    RPointer<OoprHolePunch> next;
    RPointer<OoprHolePunch> prev;
    RPointer<IPCRenderBufferOp> op;
    OoprHolePunchKind kind;
    SkRRect rrect;
    RSpan<uint8_t> pathData;
};

enum OoprNodeKind : uint32_t {
    kOoprNodeKind_RenderNode,
    kOoprNodeKind_HwuiBitmap,
};

// This handle has the same value on the client and server
struct OoprNodeHandle {
    uint64_t id = 0;
    OoprNodeKind kind = kOoprNodeKind_HwuiBitmap;

    bool isValid() { return id != 0; }

    bool operator<(const OoprNodeHandle& other) const {
        if (id != other.id) return id < other.id;
        return kind < other.kind;
    }
    bool operator==(const OoprNodeHandle& other) const {
        return id == other.id && kind == other.kind;
    }
};

enum OoprNodeImageIndex : uint32_t {
    kOoprNodeImageIndex_Raw,
    kOoprNodeImageIndex_Filter,
    kOoprNodeImageIndex_Count
};

// This is used to bind an SkImage on the client
// to a particular node's image on the server
struct OoprNodeImage {
    OoprNodeHandle handle;
    OoprNodeImageIndex index;

    bool operator==(const OoprNodeImage& other) const {
        return handle == other.handle && index == other.index;
    }
};

// Client side representation of a GraphicBuffer
struct OoprTextureProxy {
    sp<GraphicBuffer> buffer;
    uint32_t refCount = 0;
    bool sent = false;
};

// Client side representation of an OoprNode
struct OoprNodeProxy {
    uint32_t boundImages[kOoprNodeImageIndex_Count] = {};

    // These 3 fields are mutually exclusive for a node
    SkBitmap mHeapBitmap;
    uint32_t mLastBitmapGenId = 0;
    sk_sp<SkSurface> mSurface;
    sp<GraphicBuffer> mBuffer;

    // Surface Filter
    SkIRect subset;
    SkIRect clipBounds;
    SkPaint paint;

    enum {
        eHeapBitmapDirty = 1 << 0,
        eSurfaceDirty = 1 << 1,
        eBufferDirty = 1 << 2,
        eSurfaceFilterDirty = 1 << 3,
        eShouldCreate = 1 << 4,
        eShouldErase = 1 << 5,
    };

    uint32_t flags;
};

class IPCRecordingCanvas;
struct OoprClientCache {
    void setNodeHeapBitmap(OoprNodeHandle handle, const SkBitmap& bitmap);
    void setNodeGraphicBuffer(OoprNodeHandle handle, const sp<GraphicBuffer>& buffer);
    sk_sp<SkSurface> setNodeSurface(OoprNodeHandle handle, int32_t width, int32_t height);
    void setNodeSurfaceFilter(OoprNodeHandle handle, const SkIRect& subset,
                              const SkIRect& clipBounds, const SkPaint& paint);
    void createNode(OoprNodeHandle handle);
    void destroyNode(OoprNodeHandle handle);
    void bindSkImage(sk_sp<SkImage> from, OoprNodeImage to);
    std::vector<sp<GraphicBuffer>> flushToCanvas(IPCRecordingCanvas* canvas);
    void eraseNodeMappings(const OoprNodeProxy& proxy) REQUIRES(mLock);

    void decRef(sp<GraphicBuffer> buffer);
    void incRef(sp<GraphicBuffer> buffer);
    bool markSent(uint64_t bufferId);

    // Maps SkImage::uniqueID() to OoprNodeImage
    std::mutex mLock;

    oopr_map<uint64_t, OoprTextureProxy> textures GUARDED_BY(mLock);
    oopr_map<uint32_t, OoprNodeImage> mappings GUARDED_BY(mLock);
    oopr_set<uint32_t> typefaces GUARDED_BY(mLock);
    oopr_map<OoprNodeHandle, OoprNodeProxy> nodes GUARDED_BY(mLock);
};

// Server side representation of a GraphicBuffer
struct OoprTexture {
    sp<GraphicBuffer> buffer;
    uint32_t refCount = 0;

    sk_sp<SkImage> image;
};

// Server side representation of an OOPR node.
struct OoprNode {
    uint64_t graphicBufferId = 0;
    sk_sp<SkImage> images[kOoprNodeImageIndex_Count];
    sk_sp<SkSurface> surface;

    // For filters
    SkIRect filterSubset = SkIRect::MakeEmpty();
    SkIPoint filterOffset = SkIPoint::Make(0, 0);
};

struct OoprRenderFuncs {
    std::function<sk_sp<SkSurface>(int32_t width, int32_t height)> createHardwareSurface =
            [](int32_t, int32_t) { return nullptr; };
    std::function<sk_sp<SkImage>(sp<GraphicBuffer>)> getOrCreateBackendTexture =
            [](sp<GraphicBuffer>) { return nullptr; };
    std::function<void(sp<GraphicBuffer>)> unmapExternalTexture = [](sp<GraphicBuffer>) {};
    std::function<void(int)> renderProxyCallback = [](int) {};
};

struct OoprServerCache {
    void decRefFromId(uint64_t bufferId);
    sk_sp<SkImage> incRefFromId(uint64_t bufferId);
    void registerBuffer(sp<GraphicBuffer> buf);

    oopr_map<uint64_t, OoprTexture> textures;

    oopr_map<OoprNodeHandle, OoprNode> nodes;
    oopr_map<uint32_t, sk_sp<SkTypeface>> typefaces;

    OoprRenderFuncs funcs;
};

void drainRenderCommandBuffer(OoprServerCache* cache, RenderCommandBufferConsumer* consumer,
                              uint64_t targetFrameId, OoprRenderFuncs funcs = {});

bool renderCommandBufferToCanvas(OoprServerCache* cache, RenderCommandBufferConsumer* consumer,
                                 SkCanvas* canvas, uint64_t targetFrameId, OoprRenderFuncs = {});

class IPCRecordingCanvas : public SkCanvasVirtualEnforcer<SkNoDrawCanvas> {
public:
    explicit IPCRecordingCanvas(OoprClientCache& resourceCache);

    bool startRecording(int width, int height);
    void endRecording();

    sk_sp<SkSurface> onNewSurface(const SkImageInfo&, const SkSurfaceProps&) override;
    void willSave() override;
    SaveLayerStrategy getSaveLayerStrategy(const SaveLayerRec&) override;
    void willRestore() override;
    bool onDoSaveBehind(const SkRect*) override;

    void didConcat44(const SkM44&) override;
    void didSetM44(const SkM44&) override;
    void didScale(SkScalar, SkScalar) override;
    void didTranslate(SkScalar, SkScalar) override;

    void onClipRect(const SkRect&, SkClipOp, ClipEdgeStyle) override;
    void onClipRRect(const SkRRect&, SkClipOp, ClipEdgeStyle) override;
    void onClipPath(const SkPath&, SkClipOp, ClipEdgeStyle) override;
    void onClipShader(sk_sp<SkShader>, SkClipOp) override;
    void onClipRegion(const SkRegion&, SkClipOp) override;
    void onResetClip() override;

    void onDrawPaint(const SkPaint&) override;
    void onDrawBehind(const SkPaint&) override;
    void onDrawPath(const SkPath&, const SkPaint&) override;
    void onDrawRect(const SkRect&, const SkPaint&) override;
    void onDrawRegion(const SkRegion&, const SkPaint&) override;
    void onDrawOval(const SkRect&, const SkPaint&) override;
    void onDrawArc(const SkRect&, SkScalar, SkScalar, bool, const SkPaint&) override;
    void onDrawRRect(const SkRRect&, const SkPaint&) override;
    void onDrawDRRect(const SkRRect&, const SkRRect&, const SkPaint&) override;

    void onDrawDrawable(SkDrawable*, const SkMatrix*) override;
    void onDrawPicture(const SkPicture*, const SkMatrix*, const SkPaint*) override;
    void onDrawAnnotation(const SkRect&, const char[], SkData*) override;

    void onDrawTextBlob(const SkTextBlob*, SkScalar, SkScalar, const SkPaint&) override;

    void onDrawImage2(const SkImage*, SkScalar, SkScalar, const SkSamplingOptions&,
                      const SkPaint*) override;
    void onDrawImageLattice2(const SkImage*, const Lattice&, const SkRect&, SkFilterMode,
                             const SkPaint*) override;
    void onDrawImageRect2(const SkImage*, const SkRect&, const SkRect&, const SkSamplingOptions&,
                          const SkPaint*, SrcRectConstraint) override;

    void onDrawPatch(const SkPoint[12], const SkColor[4], const SkPoint[4], SkBlendMode,
                     const SkPaint&) override;
    void onDrawPoints(PointMode, size_t count, const SkPoint pts[], const SkPaint&) override;
    void onDrawVerticesObject(const SkVertices*, SkBlendMode, const SkPaint&) override;
    void onDrawMesh(const SkMesh&, sk_sp<SkBlender>, const SkPaint&) override;
    void onDrawAtlas2(const SkImage*, const SkRSXform[], const SkRect[], const SkColor[], int,
                      SkBlendMode, const SkSamplingOptions&, const SkRect*,
                      const SkPaint*) override;
    void onDrawShadowRec(const SkPath&, const SkDrawShadowRec&) override;

    //    void onDrawProxySurfaceControl(int id) override;

    void beginRenderTarget(OoprNodeHandle handle);
    void endRenderTarget();

    void createNode(OoprNodeHandle handle);

    void setNodeSurfaceFilter(OoprNodeHandle handle, const SkIRect& subset,
                              const SkIRect& clipBounds, const SkPaint& paint);

    void setNodeHeapBitmap(OoprNodeHandle handle, const SkBitmap& bitmap);
    void setNodeGraphicBuffer(OoprNodeHandle handle, uint64_t graphicBufferId);
    void setNodeSurface(OoprNodeHandle handle, int32_t width, int32_t height);

    void destroyNode(OoprNodeHandle handle);

    std::shared_ptr<RenderCommandBufferProducer> getRenderCommandBufferProducer() {
        return mRenderCommandBufferProducer;
    }

    bool tryRecordHolePunch(const SkRRect& rrect, const SkPaint& paint);

    struct ClipElement {
        enum Kind { kRRect, kPath };
        Kind kind;
        SkRRect rrect;
        SkPath path;
        SkMatrix matrix;
        SkClipOp op;
        bool aa;
    };

private:
    RenderCommandBuffer& getCmdBuffer() {
        return mRenderCommandBufferProducer->getRenderRegion()->mCmds;
    }

    typedef SkCanvasVirtualEnforcer<SkNoDrawCanvas> INHERITED;

    std::vector<ClipElement> mClipStack;
    std::vector<size_t> mSaveOffsets;

    std::shared_ptr<RenderCommandBufferProducer> mRenderCommandBufferProducer;
    OoprClientCache& mResourceCache;
    bool mIsRecording = false;
};

} // namespace android
