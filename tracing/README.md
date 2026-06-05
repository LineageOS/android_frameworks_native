# frameworks/native tracing protos

Native-owned out-of-tree perfetto schemas: the TrackEvent extension and the winscope schemas
for SurfaceFlinger, input, and protolog (plus the shared leaves in `winscope/common/`).

The schemas are split across repositories because each schema resides in the repository that
owns its writing process (e.g. SurfaceFlinger and input schemas in frameworks/native;
WindowManager and ViewCapture schemas in frameworks/base). Common leaf schemas (such as
rect, corner_radii, and typedef) reside in frameworks/native because both repositories import
them.

See `frameworks/base/proto/tracing/README.md` for the full documentation: the wire contract,
which generated library to consume for each use case, the invariants, and how to add or
mirror a schema.
