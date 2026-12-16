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
[reciprocal-storage.md](reciprocal-storage.md). Its slice 0 (atom store, index, and a way to put files in and take them
out) builds on the verifier primitive from the stream above, but not on its
full-catalog sidecar run.

## Convert the archive to atoms

The reciprocal design stores files as extents in 1 MiB atoms, so the
archive can no longer be browsed through hard links. Needed:

- An extent and atom schema alongside `relpaths` in the catalog.
- A packer and converter: resumable, verifies every file against its
  catalog hash by reading it back, and never alters the old store.
- A CLI (`ls`, `find`, `stat`, `put`, `get`, `verify`, `export`) and then a
  read-only FUSE mount, sharing one index code path. See "Presenting the
  store" in reciprocal-storage.md.
- Decide how the full-catalog sidecar run and the conversion share one read
  of the 1.9 TB, so the archive is not read twice.
- Decided: atoms are always encrypted, one format everywhere, and every
  stored copy uses its own key, so replicas are fresh ciphertext. The key
  scheme (master secret plus a per-copy salt) is agreed; the cipher is still
  to settle. See reciprocal-storage.md.
- Replicating to another household device is a re-encrypt step run on the
  owner's machine, not an rsync of atoms.
