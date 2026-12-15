# stor TODO

## Build sparse-verification metadata

Implement the atom-tree builder described in
[sparse-verification.md](sparse-verification.md): generate and store the
per-file atom-CV metadata (1 MiB atoms proposed) needed for sparse
verification and challenge-response.

**Plan:** build and validate against a small sample of files first — not
the full catalog — to confirm the builder, storage format, and
challenge/verify routines actually work end to end before running it over
the whole stor volume (currently ~1952 GB / 304,969 files). Only once the
sample round-trips correctly (atom CVs computed, stored, and a tier-2
challenge/response verified against them) does it make sense to generate
this metadata for everything.

Open design items carried over from the discussion (see
sparse-verification.md for full context):
- Finalize the sidecar storage schema (sqlite table keyed by `b3sum`,
  alongside the existing `relpaths`/`verify.db` pattern).
- Atom size: 1 MiB is now the shared default with reciprocal-storage.md,
  recorded per blob in the sidecar. Measured on the p.local catalog
  (304,969 blobs, 1,952 GB): 77.5% of files but only 1.8% of bytes fit in
  one atom, and 1,534 files over 256 MiB hold 74.5% of the bytes. See
  reciprocal-storage.md.
- Hosted fragments (held for other nodes) need a separate store root, so
  `orphans.py` and `rsync_bkup.py` leave them alone; see the reconciliation
  table in reciprocal-storage.md.
- Decide the wire format for a tier-2 challenge/response, if/when this
  becomes part of node-to-node traffic rather than a local tool.
- Decide default challenge count `K` per blob for the statistical
  confidence argument.

## Reciprocal storage

Design sketch, open questions and build-out plan are in
[reciprocal-storage.md](reciprocal-storage.md). Its first slice (a local
challenge on one machine) is the same work as the sample-first plan above.
