---
name: tether-context-control
description: Spill, slice, pack, unpack, and inspect bounded workspace data through Tether.
---

Use `tether.spill` for large text outputs and return the bounded head/tail view with its stream ID.
Use `tether.slice` for targeted line ranges instead of reopening the full stream.
Use `tether.pack` for multi-file handoffs; prefer the persisted bundle ID over inline payloads.
Use inline payloads only for small bundles within the 64 KB compressed cap.
Use `tether.unpack` to restore persisted or inline bundles and verify restored paths.
Use `tether.vitals` before resource-heavy local operations.
