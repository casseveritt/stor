# stor: Content-Addressed File Store — Current State

*This document describes the intended design of `stor`'s content-addressed
file store (the `scripts/*.py` tooling), derived from reading the current
implementation. Unlike the exploratory design docs elsewhere, this one is
meant to be checked **against** the source — where the code's actual
behavior diverges from what's described as intended here, that's either a
bug to fix or this doc needs correcting. Both kinds of mismatch are called
out explicitly in [Known discrepancies](#known-discrepancies-vs-current-code)
rather than quietly written around.*

*Scope: this covers the store itself (`scripts/`), not the `contacc` social
app or its node/registry federation layer (`server/`, `client/`,
`registry/`, `provider/`, `node/`), which are a separate, if related,
system now documented in `doc/contacc/`.*

---

## Purpose

A `stor` store ("bkupdir") is a content-addressed blob store: every distinct
piece of content is stored exactly once, named by its BLAKE3 hash, with a
separate catalog mapping human-meaningful relative paths to those hashes.
Multiple paths (including paths from different imports, hosts, or points in
time) can reference the same content without duplicating storage.

## On-disk layout

```
<bkupdir>/
  db                    sqlite3 catalog (see schema below)
  files/<hh>/<hash>     content-addressed blobs, bucketed by first 2 hex
                        chars of their blake3 hash into 256 subdirectories
  unreferenced/<hh>/... blobs found in files/ with no catalog row
                        referencing them -- quarantined here, not deleted
  local/                host-local state (logs, staging) -- explicitly
                        excluded from cross-host rsync
```

A second, independent tree (referred to elsewhere as `lnbkup`) mirrors the
catalog's relative paths as a human-browsable directory, each entry
hardlinked to the corresponding blob in `files/`. This tree is not itself
part of the store's authoritative state — it's a derived, rebuildable view
(see `link2filestore.py` below) — and losing the hardlink in `files/`
without also removing the mirror's copy does not free the underlying disk
blocks, since both names reference the same inode.

## Catalog schema

```sql
create table relpaths (
  b3sum,
  relpath,
  size INTEGER DEFAULT -1,
  created DATETIME DEFAULT CURRENT_TIMESTAMP
)
```

- `b3sum`: the content's BLAKE3 hash, hex-encoded, lowercase, 64 characters.
  Also the blob's filename under `files/<b3sum[:2]>/<b3sum>`.
- `relpath`: the path this content was known by at import time, relative to
  some import root. One `b3sum` may have many `relpath` rows (dedup); one
  `relpath` is intended to map to exactly one `b3sum`, but **this is not
  enforced by the schema** (no unique index) — see discrepancies below.
- `size`: byte size of the content. `-1` is a sentinel meaning "not yet
  recorded" (see `popsize.py`).
- `created`: insertion timestamp, defaults to insert time.

## Hashing convention

Content is addressed by BLAKE3 (`b3sum` CLI tool, not a library binding).
The intended, safe way to invoke it (used by the current `import2filestore.py`)
is argument-list `subprocess.run(["b3sum", "--no-names", "--", path], ...)`
— no shell, so filenames with spaces/quotes/newlines pass through correctly
— followed by stripping a leading `\` (the marker `b3sum` prepends to the
hash when a filename needed escaping) and validating the result is exactly
64 hex characters before trusting it.

## The pipeline, script by script

**`import2filestore.py <bkupdir> <importdir> [relpathprefix]`** — ingests a
directory tree into the store. For every file under `importdir` not already
a known `relpath`: hashes it, and if that hash doesn't already exist under
`files/`, hardlinks it in (if the hash *does* already exist — content seen
before, possibly via a different relpath — storage is deduplicated for
free, only a new catalog row is added). Commits on completion or on
`KeyboardInterrupt`, so an interrupted import keeps whatever it already
processed rather than losing the whole run.

**`link2filestore.py <bkupdir> <linkdir>`** — builds (or extends) the
human-readable hardlinked mirror described above. For every catalog row,
hardlinks `files/<hash>` to `linkdir/<relpath>` if not already present,
tolerating a `files/` that's only a partial copy of the full store (reports
anything it can't link due to a missing blob, rather than failing).

**`checkb3.py <bkupdir>`** — a from-scratch recursive scan checking that
every file's name matches the BLAKE3 hash of its content. See discrepancies
— this one has real bugs and should not be trusted as-is.

**`histchain.py <bkupdir> <manifesthist>`** — tamper-evident history of
*which hashes exist in the store*, independent of whether any individual
file's content matches its own name. Maintains an append-only log of `+
<hash>` / `- <hash>` diff lines against the previous recorded state, plus
periodic `= <hash>` checkpoint lines, each being the BLAKE3 hash of the
full sorted file-list at that point — re-derivable and verifiable from the
diff log alone, so tampering with the checkpoint without correspondingly
faking the whole diff history is detectable. This catches silent
additions/removals from the store that per-file content hashing alone
wouldn't reveal (a file can be individually valid — name matches content —
while the store's membership has still silently changed).

**`orphans.py <bkupdir>`** — cross-checks the catalog against `files/` in
both directions: reports catalog rows whose blob is missing ("dangling
row"), and moves any blob under `files/` with no catalog row referencing it
into `unreferenced/` (quarantined, not deleted).

**`checksize.py <bkupdir>`** — for every distinct `(b3sum, size)` pair where
`size` has been recorded, confirms the blob's actual on-disk size matches;
flags any mismatch.

**`popsize.py <bkupdir>`** — backfills the `-1` sentinel: for any catalog
row still missing a recorded size, stats the blob and fills it in.

**`sizelist.py <bkupdir>`** — ad hoc, catalog-independent: walks a directory
tree, lists every file with its size, sorted, with a running total. Useful
for manual inspection, not store-aware.

**`addexts.py <bkupdir>`** — cosmetic convenience for browsing
`unreferenced/`: appends a detected file-type extension (via the `file`
command) to each quarantined blob's filename so its type is visible without
opening it.

**`fusestor.py <lnbkup> <mountpoint>`** — read-only FUSE mount of an
already-built human-readable tree (not store/hash-aware itself; it just
serves whatever directory it's pointed at). See discrepancies — built on an
old `fuse-py` binding, not a currently-maintained one.

**`rsync_bkup.py [--now] [<src> <destdir>]`** — periodic (randomly delayed
up to 30 minutes unless `--now`) rsync pull of an entire store (minus
`local/`) from a remote host to a local destination, logging each run's
command, timestamp, and output to `<destdir>/bkup/local/rsync.log`. Default
source/dest are hardcoded for this project's specific hosts; explicit
`<src> <destdir>` args override them for ad hoc use (in which case port/user
are expected to come from `~/.ssh/config` rather than being passed
explicitly).

## Known discrepancies vs. current code

These are gaps between what's described above as intended and what the
code actually does today — kept here rather than silently folded into the
description above, since the point of this doc is to be checkable against
the source.

- **`checkb3.py` is unsafe and slow, and should not be used as-is.** It
  defines `escape_bash_special_chars()` but never calls it, and the
  function itself is broken anyway — it uses `re.sub` without `import re`
  anywhere in the file, so calling it would raise `NameError`. Separately,
  it hashes each file via `os.popen(f'b3sum "{f[1]}"')` — a new subprocess
  per file (slow at scale) and shell-interpolated (breaks, or is unsafe,
  for filenames containing `"`, `` ` ``, `$`, or other shell-special
  characters, since there's no escaping actually applied). The safer
  pattern — argument-list `subprocess`, batched `b3sum` invocations, no
  shell — is what `import2filestore.py` already does and what any future
  verification tooling should follow.
- **`relpath` uniqueness is convention, not a schema constraint.**
  `import2filestore.py` guards against inserting a duplicate `relpath` by
  checking an in-memory dict built from existing rows, but nothing in the
  `relpaths` table itself prevents two rows sharing a `relpath` with
  different `b3sum`s (via a different code path, concurrent writers, or
  manual `INSERT`). If this invariant matters as much as the dedup logic
  assumes, it probably belongs as a real `UNIQUE` index.
- **`import2filestore.py` builds a `b3sum -> [relpath, ...]` map it never
  uses.** `relpath2b3sum` is actively used for duplicate-detection;
  `b3sum2relpath` is constructed alongside it but doesn't appear to affect
  any decision in the rest of the script — likely vestigial from an earlier
  version, worth either using or removing.
- **`fusestor.py` depends on the legacy `fuse-py` binding** (`import fuse`,
  API version pinned to `(0, 2)`, copyright-2006 boilerplate from the
  original fuse-py example), not a currently maintained FUSE binding
  (`fusepy`/`pyfuse3`/`python-fuse` successors). Likely to need porting if
  it's meant to keep working on current systems.

## Where this is going

The sparse-verification design in
[sparse-verification.md](sparse-verification.md) builds on top of this
model — it assumes the `files/<hash>` content-addressing and catalog
described here as given, and adds a way to verify or challenge for part of
a blob without re-hashing or transferring the whole thing. It doesn't
change anything described above; it's additive.

[reciprocal-storage.md](reciprocal-storage.md) goes further and would also
store fragments held for other nodes. Those must live in a separate store
root, since `orphans.py` would quarantine any blob with no catalog row and
`rsync_bkup.py` pulls a whole store; see its reconciliation table.
