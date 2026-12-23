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

**Sample validation: done (2026-12-15).** `scripts/blake3_tree.py` is a
from-spec pure-Python BLAKE3 (no library here exposes intermediate
chaining values), validated against the installed `blake3` library and
against real catalog files' own recorded hashes -- including the edge case
that actually had a bug (a chunk with more than one 64-byte block, where
the `ROOT` flag was wrongly applied to every block instead of only the
last). `scripts/sparse_verify.py` builds the sidecar (sqlite,
`atoms(b3sum, atom_index, atom_cv, n_chunks, is_root)`) and implements
challenge/verify. Tested end to end against real files from the Seagate
catalog, both the multi-atom and single-atom (the common, `is_root=True`)
case: random real challenges on intact files pass; on a corrupted *copy*
(the real backup data was never touched), the specific tampered chunk
fails verification while an untouched chunk elsewhere in the same file
still passes. Needs a venv (`python3 -m venv .venv && .venv/bin/pip
install blake3`) for the library used as the correctness oracle; the
sparse-verification code itself has no dependency beyond the standard
library.

**Not running this over the full catalog.** The point was to prove the
chunk/atom challenge-verify mechanism works, not to stand up a parallel
sidecar for the whole archive -- that's superseded by the atom conversion
below, which is where files actually become atoms. `blake3_tree.py` and
`sparse_verify.py` are meant to be cribbed from for that work's own
challenge/verify code, not run standalone at scale.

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
- Resolved: there is no standalone full-catalog sidecar run, so the archive
  is read once, by the conversion, which is where files become atoms.
- Decided: atoms are always encrypted, one format everywhere, and every
  stored copy uses its own key, so replicas are fresh ciphertext. The key
  scheme (master secret plus a per-copy salt) is agreed. The default cipher
  is AES-256-CTR, chosen per owner node and recorded per piece; encrypt only
  sealed atoms. Still to do: measure the options on a Pi 4 and the other real
  machines. See reciprocal-storage.md and index-format.md.
- Replicating to another household device is a re-encrypt step run on the
  owner's machine, not an rsync of atoms.
- Agree or revise the draft index format in [index-format.md](index-format.md)
  before writing the packer and converter against it.

## Work queued for the stor session

Scoped from the reciprocal-storage design, in the order I would take it.
Each is small and has a result that can be checked. Findings that change the
design should be written back into [index-format.md](index-format.md) and
[reciprocal-storage.md](reciprocal-storage.md). Nothing here touches the
existing store.

1. **Benchmark the ciphers -- done (2026-12-15).** Measured on owner-class
   machines only (storage-only hosts never hold keys, so skipped, per
   Cass): `p` (Pi 5, AES hardware), `r` (Pi 4, no AES hardware), `wtf`
   (x86_64 desktop, AES-NI). Result: AES-256-CTR wins on Pi 5 and the x86
   desktop, but ChaCha20 beats it 3.6x on the Pi 4, confirming the
   no-AES-hardware case the design already called out. Range-decrypt cost
   (one 1 KiB read) is negligible on every cipher/machine pair. Full
   numbers and the recommendation (Pi 4 owners should not use the default)
   are in reciprocal-storage.md's cipher section.
2. **Choose and measure an erasure code -- done (2026-12-15).**
   `scripts/erasure_code.py`, built on `zfec` (systematic Reed-Solomon over
   GF(256), the Tahoe-LAFS library) rather than a from-scratch
   implementation. Systematic property confirmed (first *k* outputs ==
   inputs). Reconstruction checked for 1-of-2, 1-of-3, 4-of-8 and 4-of-12
   from several different sets of *k* survivors each, including
   parity-only, all correct. 1 MiB atom encode/decode speed measured on
   `p`, `r` (Pi 4) and `wtf` (x86_64) -- even the slowest case comfortably
   exceeds the SD-card read speeds measured for challenges, so it is not
   the bottleneck anywhere. Numbers in reciprocal-storage.md's "Stripe"
   step.
3. **Challenges on ciphertext atoms -- done (2026-12-15).**
   `scripts/reciprocal_challenge.py`: the verifier holds only the root and
   size; the response carries the chunk and the path all the way to the
   root (reusing `blake3_tree.py`'s chunk/path code as-is, with
   `is_root=True` since a reciprocal atom is its own complete object); the
   host signs (root, chunk index, nonce, time) with Ed25519. Self-test
   covers the honest case plus tampered chunk, replay with a stale nonce,
   and a response signed by the wrong key -- all correctly rejected.
   Per-challenge host cost measured on real SD-card-rooted machines (`log`,
   `strk`, both boot from SD; `p`'s secondary SD card for comparison): ~70
   challenges/s even on the slowest storage tested
   (`scripts/challenge_cost_bench.py`; numbers in reciprocal-storage.md).
   Detection-probability figures (~300/29/5 for 1%/10%/50% loss) confirmed
   both by closed form and by Monte Carlo simulation
   (`scripts/challenge_detection_sim.py`). **1 MiB atoms hold up on real
   slow storage, not just in theory.**
4. **Compare atom store layouts (ready).** Measure file-per-atom
   (`files/<hh>/<hash>`) against fixed 1 GiB segment files with a SQLite
   root-to-slot map, as described under "Local atom storage" in
   [reciprocal-storage.md](reciprocal-storage.md). For about a million 1 MiB
   atoms (or the largest that fits), on an SD card, a hard disk and NVMe:
   random 1 MiB reads, sequential writes, listing every atom, `rsync` of a
   large batch, and rebuilding the map by scanning. Also check segment size
   (256 MiB against 1 GiB) and that a FAT32 volume works at 1 GiB segments.
   Report which wins where and whether the recommendation holds.
5. **A packer for a small sample -- first version done (2026-12-20).**
   `scripts/atomstore.py` (commands `import`, `ls`, `stat`, `get`, `verify`,
   `info`) packs files from a catalog prefix into 1 MiB atoms with k=1,
   n=1, one local piece each, derives each key as
   `blake3(secret + salt, derive_key_context)`, encrypts with AES-256-CTR
   (cipher id 1) only when an atom is sealed, and stores atoms in 1 GiB
   segment files with a local `atom_map`. Packing rule: files group by their
   lowest relpath, a file over 1 MiB starts on an atom boundary, a smaller
   file never spans atoms, and one file is stored once however many
   relpaths it has. Trial on `cindy/other stuff` from the p.local catalog
   (1,952 distinct files, 3.68 GB, 2,016 relpaths) into
   `/stor0/atoms-trial`: 3,962 atoms (4.15 GB, 13% padding), index 2.5 MB,
   every file read back through the atoms matched its catalog hash (0 bad,
   68 MB/s single-threaded). Packing variants on the same directory (all verified, 0 bad):
   default (large files and small files all kept off atom boundaries) 3,962
   atoms, 13.1% padding; `--straddle` (small files may span two atoms) 3,913
   atoms, 10.4%; `--tight` (large files may also start mid-atom) 3,506
   atoms, 0.02%, which is perfect packing. The padding was mostly the 791
   large files each starting on a boundary (about half an atom each), not the
   small files. Cost of tight packing: 329 of 1,161 small files (28%) span two
   atoms, so reading one takes two atom reads; large files no longer start on a
   boundary. Read-back speeds (68, 33, 30 MB/s) are not comparable, since the
   first ran with a warm page cache. Cold-cache random reads of 300
   small files (cache dropped per store, single reader, Seagate HDD):
   default 34 ms mean; tight 37.5 and 37.9 ms mean over two runs, where
   one-atom files took about 29 ms and two-atom files about 62 ms (28% of the
   files). So tight packing makes random small-file reads about 10% slower and
   uses 11.5% fewer atoms. Seeks dominate, so a second atom roughly doubles
   the time. This did not test reading neighbouring files in order, where
   tight packing should help. `--pack {tight,straddle,aligned}` now selects
   the rule, with tight the default. Start alignment: `--align` (default 4096) starts every file on a
   4 KiB boundary within its atom. On the same directory: 3,510 atoms
   against 3,506 unaligned, with 3.9 MB (0.1%) of alignment padding, and it
   read back with 0 bad. Cold random reads were no different (about 38 ms
   mean for both, within run-to-run noise), so on a hard disk it does not
   speed reads; it is there for page-aligned FUSE and `sendfile` reads and
   for tidy ranges. Whole-catalog cost, simulated from the p.local catalog's sizes
   (304,969 files, 1,952 GB, tight packing, files in relpath order): no
   alignment 1,861,582 atoms (the perfect figure); 16 B +0.000%; 512 B
   +0.004%; 1 KiB +0.008% (147 MB of padding); 4 KiB +0.037% (728 MB);
   64 KiB +0.69% (13.5 GB). So 4 KiB costs about a third of a thousandth of
   the space even with 91,676 files under 4 KiB, and alignment is not a
   space question below about 4 KiB.
   **Resume tested (2026-12-20)** on the same directory, with real SIGKILLs of the
   importer: one crash, and then two crashes in a row followed by a finishing
   run. Each resumed import skipped the files already committed and
   finished; all 1,952 files read back with 0 bad; the index stayed
   consistent (atom ids and slots contiguous, no duplicate roots, no extent
   pointing at a missing atom). A crash leaves orphan atoms: atoms
   committed whose file rows were still waiting on a later atom (one orphan
   after the single crash; five after a crash during a large file), plus
   the lost open atom, so the resumed stores had 3,511 and 3,516 atoms
   against 3,510 for an uninterrupted import. A cleaner has to reclaim
   them. The original text follows.
   **Original task:** Build
   the tables in [index-format.md](index-format.md), pack a sample directory
   of mixed sizes into 1 MiB atoms, write the extents, stripes and pieces,
   derive each key from a master secret and a random salt with BLAKE3's key
   derivation, and encrypt with cipher 1. Rules to enforce: encrypt only
   sealed atoms, never reuse a salt, and read every file back and compare
   with its catalog hash. Keep it resumable and keep the old store untouched.
   Report how well small files pack and how many atoms a directory spans
   when files are packed in directory order.
6. **CLI on the sample -- export and FUSE mount done (2026-12-20).**
   `atomstore.py export` materializes a relpath prefix into a directory,
   checks each file's hash, writes through a temporary name, hardlinks the
   extra relpaths of one file, skips files already present, and was checked
   independently with `b3sum` (527 files, 0 bad). `atomstore.py mount` is a
   read-only FUSE mount (`fusepy` on `libfuse2`, single-threaded, 16-atom
   cache, range reads that decrypt only the atoms touched): 2,016 paths
   hashed through the mount on p.local matched the catalog with 0 bad, at
   about 38 MB/s on the Seagate, and writes, creates and deletes are refused.
   Range reads were also tested against whole-file reads (1,560 random
   ranges, 0 bad). Limits: the mount is not multi-threaded, has no
   read-ahead beyond the atom cache, decrypts whole atoms, and `put` (adding a
   single file) is not written; the importer is the way in. The original
   text follows.
   **Original task:** `ls`, `find`, `stat`, `put`, `get`, `verify` and
   `export` over the packed sample, sharing one index code path. Then a
   read-only FUSE mount that reads a range by fetching one atom.
6b. **Striping on the sample -- {2,2} and {2,4} done (2026-12-20).**
   `atomstore.py stripe --k 2 --n 4 --parity-dir D --parity-site S`
   regrouped the trial store (3,510 atoms) into 1,755 `{2,2}` stripes
   (metadata only), then added 3,510 parity pieces, each encrypted under
   its own salt, at a second holder, in 184 s. `scrub` read every piece
   against its root and re-encoded every stripe: 7,020 pieces, 0 bad, 0
   parity mismatches. With the local segments moved away, all 1,952 files
   read back correctly from parity alone (3,659 reads rebuilt a stripe;
   29.7 MB/s against 51.8 MB/s healthy, one-core CPU decode), and with the
   parity holder away they read back correctly from the data pieces. On
   small stores I also checked a corrupted data piece (read rebuilt it,
   scrub reported it), raising {2,4} to {2,6} with a third holder, losing
   two of three holders, and migrating an index made before holders
   existed. Limits: the second holder is a directory on the same drive, so
   this tests the code, not the failure domains; placement is checked
   against the rule but nothing yet repairs a lost piece; and the leftover
   odd atom of a store becomes a `{1,3}` stripe. Not yet done: moving parity over a network, and stripes whose `k` and
   `n` differ across the catalog.
   **Repair (2026-12-20).** `atomstore.py repair` finds pieces that are
   missing or fail their root, rebuilds each from any `k` good pieces,
   encrypts it under a fresh salt, writes it to a new slot, syncs, and only
   then updates the `pieces` row; `--to HOLDER` re-homes the rebuilt pieces
   (placement rule enforced), `--dry-run` only counts. Old slots become
   stale `atom_map` rows for a cleaner to reclaim, and slots are allocated
   after the highest ever used so they are never reused. Real test on the
   trial store: local segments moved away (a simulated site loss), repair
   killed with SIGKILL after 40 s (576 of 3,510 pieces already rebuilt and
   committed), re-run found exactly the other 2,934 and rebuilt them in
   182 s; scrub 7,020 pieces, 0 bad; all 1,952 files read back from the
   rebuilt local pieces alone with the parity holder away. On small stores:
   corrupted pieces, a whole lost site, re-homing at a new holder,
   placement refusal, unrecoverable stripes reported (exit 1), and an
   import after a repair (no slot collisions). All failures so far are
   simulated: directories moved or deleted, bytes flipped, a killed
   process, and both holders on one drive. Real disks, a network and an
   uncooperative partner are untested.
6c. **Holder process, moves and challenges (2026-12-20, prototype).**
   `atomstore.py serve` is a holder as a separate process; `addholder`
   registers one (a directory or `proc:COMMAND`, key pinned on first use);
   `move`, `check` and `finish` copy pieces to it, count challenge passes and
   delete the source copy. See `holder-protocol.md`. Tested with the holder
   as a local subprocess: wrong-root and wrong-size puts refused, idempotent
   puts, delete releases the space (hole punching), a changed key refused, a
   missing holder command degrades to reads from the other pieces, bit rot
   detected by a challenge. Not yet run on another machine.
   **Fast challenges (2026-12-20).** The pure-Python proof code took about
   2.4 s per challenge, so `scripts/b3tree.c` now does the chunk chaining
   values, root, sibling path and verification in portable C (no
   dependencies; builds on x86, Pi and, in principle, ESP-IDF), bound by
   `b3native.py` with the Python code as a fallback. `test_b3tree.py` checks
   it against `blake3_tree.py` and the `blake3` library: 1,047 checks across
   sizes from 0 to 1 MiB, every sibling path identical, tampering rejected,
   on x86 and on aarch64. Hash plus chunk values plus proof for a 1 MiB atom
   takes 1.8 ms on x86 and 2.7 ms on the Pi, against 1,156 ms. Also
   batching: a holder put used to fsync and commit each atom, limiting
   copies to under 5 MB/s; senders now sync every 64 atoms (16 MB/s on the
   same disk), and a dropped connection with unsynced puts discards the
   batch (tested by killing the holder mid-batch).
   **For the stor session:** review `b3tree.c`, and decide the holder policy
   the prototype leaves open: it re-hashes the whole atom for every
   challenge (damage anywhere is seen, 2 to 3 ms), where `sparse-verification.md`
   proposes keeping the tree (about 32 KiB per atom) so a challenge reads
   only one chunk. A SIMD or Rust version (`bao`) can replace the C core
   later; the tree is defined by BLAKE3, and `test_b3tree.py` is the check.
6d. **Holder on another machine (2026-12-20).** A holder process on `log`
   (a Pi, aarch64, reached over ssh from a PC; data under `/stor0`, code and a
   venv in `~/stor-holder`), with a test store of 82 files (125 MB, 120 atoms,
   {2,4}). Link about 12 MB/s up and 7 MB/s down. Results:
   copying 100 pieces 10.9 MB/s; 100 challenges about 7 s (70 ms each, round
   trip and disk read included); a single flipped bit inside a stored piece
   failed its challenge, reset its pass count, was left waiting by `finish`,
   and `move --redo-failed` replaced it; the ssh connection killed mid-copy
   and the remote holder dying mid-batch both left nothing recorded in the
   owner's index, and a re-run completed; after `finish` moved all 160 test
   pieces to `log`, the source parity directory deleted and the local data
   site lost, all 82 files read back (2.7 MB/s, bounded by the link: each
   rebuilt stripe pulls two 1 MiB pieces); `repair` rebuilt the 80 lost
   local pieces from pieces at `log`; with `log`'s main holder unreachable,
   the files read from the other pieces at 11.8 MB/s. A mistake of mine worth
   keeping: I put all four pieces of 20 stripes on `log` under two holder
   labels, so when `log` was unreachable those stripes were correctly lost.
   The placement rule works on labels, so labels must name real failure
   domains. Not tested: anything over a real WAN or a flaky link, a partner
   that is offline for days, a hostile holder, and more than one owner.
6e. **Choosing the scheme per part of the archive (2026-12-20).**
   `stripe --prefix P` (repeatable) converts only the files under a path
   prefix: it finds their atoms, pairs consecutive selected atoms into
   `{k,k}` stripes (an odd one borrows an unselected neighbour, a free
   upgrade, or else stays a lone replicated atom), and adds parity only to
   the stripes the selection touches, never to other prefixes' stripes.
   Importing the classes you know about in separate runs keeps their atoms
   apart. `place --sites A,B,C,... [--prefix P]` spreads each stripe's
   pieces over the sites in rotation (stripe `i`, position `p` to site
   `(i + p) mod sites`), refuses a plan that puts more than `n - k` pieces
   of a stripe at one site, and copies the pieces that are not already
   there, to be challenged and finished like any move. `info` now reports
   stripes that break the placement rule. Tested: converting one prefix of
   a two-prefix store to {2,4} left the other untouched; raising it to
   {2,5} with a third site; spreading {2,5} over five holders. With that
   layout, all 10 ways of losing 2 sites and all 10 ways of losing 3 sites
   still read every file, and all 5 ways of losing 4 sites fail, as
   `n - k = 3` says. Directory holders now answer `check` with a full read
   against the root. Not built: keeping a local copy as an uncounted cache
   after `finish`, and changing `k` of an existing stripe.
   **Importer speed (2026-12-20).** The importer was slowed by one
   lookup per file against the source catalog, which has no indexes (424,551
   rows, 68 ms a scan); that would have added about 5.8 hours over the whole
   archive. It now reads the prefix's rows once. The same 839 MB import on
   the Pi 5 (p.local) went from 41 s to 16 s with the source in cache
   (52 MB/s); what is left is disk reads, BLAKE3 twice (the plaintext check
   and the ciphertext root), AES, and fsync, all native code, with Python
   itself under a second. Indexes the same atoms in the same order as before
   (checked on files with several relpaths).
6f. **Threaded importer (2026-12-20).** `import --threads N` (default 3; 0 is
   the old single-threaded path). A reader pool reads and hash-checks the next
   few small files while the packer works; big files are read ahead in a
   thread; sealing (encrypt, root hash, write) runs in a worker pool, and the
   main thread keeps the layout and all SQLite work in atom order, so a file
   is still recorded only after its last atom is, and a commit still waits
   for an fsync (every 128 atoms with threads). The layout is identical to
   the single-threaded one: same extents, relpaths, files, stripes and slots
   for 0, 1, 3 and 6 threads and for tight, straddle and aligned packing; bad
   and missing source files are counted as errors the same way. On the Pi 5
   (p.local), 839 MB with the source in cache: 11.6 s with 0 threads, 6.0 s
   with 3 (72 to 139 MB/s); 4 threads were slower (7.1 s) on 4 cores. With a
   cold cache every thread count gave about 20 MB/s on that subset, because
   of the disk. Crash tests with real SIGKILLs (22 s, then 14 s, then a
   finishing run): 325 files and 129 atoms committed, then 386 files and 516
   atoms, then the last 137 files; 523 files in 804 atoms against 802 clean,
   0 bad on verify, contiguous ids and slots, no duplicate roots, no extent
   pointing at a missing atom.
   **Finding: the Seagate on p.local runs at USB 2.0 speed.** Raw reads of
   the device and of the encrypted layer are 36.5 MB/s at the start, middle
   and end of the disk, and a cold sequential read of the 18.8 GB source file
   is also 36 MB/s. `lsusb -t` shows the disk at 480 Mbit/s behind a VIA Labs
   USB 2.0 hub on the Pi's USB 2.0 root hub, while the Pi 5's USB 3 root hubs
   (5000 Mbit/s) have nothing on them. At 36 MB/s, reading 1.95 TB for the
   conversion takes about 15 hours however fast the code is; on a USB 3 port
   the disk itself should manage several times that.
6g. **Encrypted index (2026-12-21).** New stores create `index.db` with SQLCipher
   (`sqlcipher3`; `--plain-index` opts out). The key is BLAKE3 `derive_key`
   of the master secret under its own context ("stor atomstore index key v1"),
   given as a raw 256-bit key, so the one secret opens both the index and the
   atoms. A file that does not start with the SQLite header is treated as
   encrypted, so old plain stores still open. Every command that touches the
   index takes `--secret` (needed only when the index is encrypted).
   `encrypt-index --out D --secret F` converts a plain index with
   `sqlcipher_export`, checks the schema and every table's row count, keeps
   the old file as `index.db.plain`, and refuses if a journal is present.
   Tested on x86 and built on p.local: new encrypted store (no file name
   appears in `strings`), wrong secret refused, no secret refused with a clear
   message, import, ls, info, stripe, scrub, addholder, move, check, finish
   and verify all work on it; conversion of a plain store passes the checks.
   Still plain: a holder's `holder.db` (roots and slots only, no names), and
   the index inside any copy made before conversion. The index still needs an
   off-site backup (encrypted snapshot stored on the holders); not built.
6h. **Full import, first run (2026-12-21).** (The store is named DRISS, Distributed Redundant
   Inexpensive Storage System; it was `atoms-full` while it was built.) Started 02:46 on p.local with 3
   threads, 1.95 TB catalog into `~/driss` (index on the NVMe, segments
   on `/stor0`). Rate 32 to 63 MB/s, limited by the one disk (31% iowait, CPU
   59% idle): about 40 MB/s on the small files at the start, 60 MB/s on the
   big ones. It died after 5 h 16 min at 1,018 GB with `sqlite3.OperationalError:
   unable to open database file`: `Segments` kept one descriptor open per 1 GiB
   segment, never closed, and ran into the 1,024 limit at segment 1,018, so
   SQLite could not open its journal. A 2 TB store has about 2,000 segments, so
   any run past 1 TB hit this. Fixed: only the 32 most recently used segments
   stay open, all access is under a lock, and a segment with unsynced writes
   is fsynced before it is closed. Tested over 463 segments (36 descriptors
   held), threaded writes, and layout identity with the single-threaded
   importer. The import was resumed from its last commit; the 1,018 GB already
   written was kept.
6i. **`info` counts orphans (2026-12-21).** For each directory holder, `info`
   compares the segment files with the index: slots referenced, orphans
   (unreferenced slots that still hold data, found with SEEK_DATA), how many
   of those lie past the last referenced slot (the next import reuses them),
   and empty slots (released by a delete or never written). Tested with
   synthetic orphans, a punched hole and a deleted row. While an import runs
   its uncommitted atoms count as orphans (up to about 130). `scrub` and
   `verify` do not look for orphans; the cleaner that removes them is not
   built.
6j. **Decisions on access (2026-12-21).** Only the node holds keys or plaintext;
   holders see ciphertext only. Sharing is done by the node, outside the
   storage system, so there are no per-consumer keys and no distributed
   download for third parties (key-homomorphic re-encryption was considered
   and dropped: too slow on 1 MiB atoms, and the recipient has the plaintext
   anyway). "The node" may be several trusted hosts: a node root key signs a
   certificate for each host's own key, holders verify the chain to the root,
   and a host can be revoked alone; the root key can stay offline. Open: how
   the master secret reaches those hosts. The prototype still relies on ssh
   alone to authenticate callers to a holder.
6k. **The full import actually finished, and has now been verified
   (2026-12-22).** `driss-convert.log` shows it completed at 12:20 on
   2026-12-21 -- 304,969 files, 1,862,629 atoms, 1,952,010,009,022 bytes,
   0 errors, every table's row count checked "ok", index encrypted -- but
   that completion was never written back here; 6h's text still read as if
   the resumed run were the last word. Found and closed two loose ends
   before trusting it:
   - The convenience copy of `atomstore.py` left in `~/driss` (frozen at
     the start of the run, 2026-12-21 02:46) predates SQLCipher support, so
     `verify` against it failed with "file is not a database" -- it was
     trying to open the now-encrypted index with plain `sqlite3`. The
     fix is to always run the current `scripts/atomstore.py` against a
     store, not whatever copy was staged alongside it at import time.
   - `sqlcipher3-binary` has no wheel for this Pi's aarch64 piwheels index;
     plain `sqlcipher3` (0.7.0) does and built fine.
   - Sample verify (2026-12-22): 3,000 random files, 27.7 GB, 0 bad,
     87.5 MB/s. Full verify (all 304,969 files, every byte of the 1.95 TB
     re-read through the atom store and checked against the old catalog's
     hash) finished the same day: 6h 46m, 80.2 MB/s, **0 bad**. The DRISS
     conversion is verified file by file, end to end.
   - Along the way, found that `verify` gave no feedback short of a bad
     result until the whole run finished (no periodic progress line, only
     a BAD/UNREADABLE print per actual fault and a final summary); fixed
     to print progress every 500 files with a running bad count. This run
     predates that fix, so it printed nothing until its final summary
     line, but faults would still have surfaced immediately: `BAD` and
     `UNREADABLE` print to stderr, which Python leaves unbuffered even
     under a redirected log, confirmed by a standalone test.
   Also renamed the on-disk layout per Cass: `segments/seg-NNNNN.dat` is now
   `seg/NNNNN`, the name a zero-padded 5-digit hex segment number with no
   prefix or suffix (`scripts/atomstore.py` updated throughout -- `Segments`,
   `open_db`, `drop_cache`, the parity-dir and holder-dir setup, and the
   orphan scan in `info`, which parsed the old filename and now matches
   `[0-9a-f]{5}` instead). Migrated the live DRISS store's 1,819 segment
   files and its `~/driss/seg` symlink to match; `info` and a handful of
   `verify` samples straight after confirmed nothing broke.
6l. **Backup overlays: design only (2026-12-22).** See `overlays.md`: backups
   are kept in their own ledgers over a base store that stays {1,1} and keeps
   changing. Not built. It needs a content hash per atom and atom numbers that
   are never reused, and a test of multi-extent files before any repacker.
6m. **First overlay, `home` (2026-12-22).** The holder now keeps deleted atoms
   for its own hold period (90 days), and `scripts/overlay.py` does a k = 1
   overlay. `home` puts 630,091 atoms (660.7 GB: everything but the large media
   folders, DVD rips, torrents and installers) on a holder on r.local
   (`~/driss-holder`, 700 GB quota), over ssh from p.local. A 3,000 atom trial
   ran at 46 MB/s; 100 files read back from the holder alone and 100 challenges
   passed; the base index was unchanged. The full deposit was started the same
   day (log `~/driss-home.log` on p.local, script `~/stor-tools/home-backup.sh`,
   which copies the encrypted index and ledger to the holder afterwards). Not
   done: restricting the node's ssh key on r.local to the holder program.
6n. **Offsite overlay, {2,4} (2026-12-22).** `offsite` puts one parity piece of
   every pair of atoms on log (Austin) and one on strk (Starkville), in
   `/stor0/driss-holder`: 931,139 pieces, 976 GB on each. p.local holds the
   data, so any one site can be lost; without p.local both are needed. A 500
   group trial rebuilt 100 files from log and strk alone, 0 bad. The full
   seeding started 22:08 at 18 MB/s per holder, about 15 hours (log
   `~/driss-offsite.log`, script `~/stor-tools/offsite-backup.sh`, which
   retries and then copies the encrypted index and ledger to both holders).
6o. **`home` overlay complete (2026-12-23 01:30).** r.local holds 627,655 pieces
   for 630,091 atoms (identical atoms are stored once). 1,000 sampled files
   (9.7 GB) rebuilt from r.local alone, 0 bad; 1,000 challenges passed. Not a
   full verify.
6p. **`offsite` overlay complete (2026-12-23 13:49).** Seeding ended with exit
   0 after 56,443 s (17.3 MB/s per holder), and the index and ledger snapshots
   were copied to log and strk. All 304,968 selected files can be rebuilt from
   log and strk alone; 1,000 sampled files (5.2 GB) were, 0 bad, at 3.7 MB/s.
   2,000 challenges passed. Not a full verify.
7. **Convert the archive -- done, see 6k.** One read of the 1.9 TB,
   resumable, with the old store kept until the new one has been verified
   file by file. The old store is being kept regardless of the verify
   result, for as long as the spare capacity allows.

Questions the work should answer for the design: whether 1 MiB is the right
atom size on the slowest nodes, whether the index stays near the estimated
size (several hundred MB), and whether anything in the draft format is
awkward to write against.
