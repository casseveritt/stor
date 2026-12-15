# Sparse Verification and Challenge-Response for Content-Addressed Blobs

*This document captures an exploratory design discussion about extending the
BLAKE3-based content addressing already used by `stor` (and by the `bkup`
backup tooling built on the same conventions) to support partial/sparse
verification of a blob and challenge-response proof that a remote peer
actually holds one, without transferring or re-hashing the whole blob each
time. It is non-normative design intent, not a protocol specification — a
record of the reasoning so an implementation effort can pick it up without
re-deriving it.*

---

## Motivation

Content in `stor` is addressed by its BLAKE3 hash (`b3sum`), stored at
`files/<hash[:2]>/<hash>`. Today, verifying a blob means re-hashing the whole
thing — fine for a one-off integrity sweep, expensive if you want to (a)
verify just part of a large blob, or (b) ask a remote peer to prove it still
holds a specific blob without pulling the whole thing over the network each
time. Both needs come up directly in the current cross-host backup work
(verifying replicas across strk/log/p/cami/the Seagate drive) and are
generally useful for any peer-to-peer content exchange in `stor`/`contacc`.

BLAKE3 is a Merkle tree internally (unlike BLAKE2/SHA, which are purely
sequential), which makes both goals reachable without inventing new crypto —
we just need to decide how much of that tree to keep around, and how to use
it.

## BLAKE3's native tree structure

- Input is split into fixed **1024-byte chunks** (the leaves).
- Each chunk is hashed independently (parallelizable, no dependency on
  neighboring chunks) into a 32-byte chaining value (CV), using a global
  chunk-counter (the chunk's byte-offset / 1024, i.e. its position in the
  *whole* input) for domain separation.
- Leaf CVs combine pairwise up a binary tree: `parent_CV =
  compress(left_CV || right_CV)`, using a different domain flag than
  chunk-mode so parent and leaf hashing can never collide.
- The tree shape is **deterministic**, not just "balanced": given `C` total
  chunks, the left child of any node is always the largest power-of-two
  count strictly less than the remaining count, and the right child takes
  the remainder. This is what makes the tree canonical — any two correct
  implementations (parallel or not) produce the exact same tree and the
  exact same root, which is the 32-byte hash already stored as the filename
  today.
- Consequence: a subtree is a **perfectly balanced** binary tree of uniform
  depth whenever its own chunk count is itself a power of two. Only the
  right-leaning spine, where the chunk count isn't a power of two, is
  "ragged" — and that raggedness is confined to at most `popcount(C) - 1`
  boundary regions, following `C`'s binary representation. If `C` is itself
  an exact power of two, there's no raggedness at all.
- Computing the CV of any aligned, contiguous span of chunks standalone
  (not as part of hashing the whole file) gives the *exact same value* as
  the corresponding node in the real full-depth tree, **provided the chunk
  counters used match the chunks' real global position** in the file. This
  is already how multi-threaded BLAKE3 implementations parallelize
  internally — nothing new is required mathematically.

## What to store: truncate at a fixed atom size, not the full tree

Storing the *entire* tree down to native 1024-byte leaves (the approach the
`bao` project takes, as an "outboard" encoding stored separately from the
content) costs roughly 1/16th of the file's size — about 122 GB if applied
uniformly across the current ~1952 GB catalog. That's too much to want to
keep around permanently.

Instead: pick an **atom size** of `1024 * 2^K` bytes and only store the tree
down to that level — i.e., store each atom's CV (a real node in the
canonical tree, not a new convention) and the tree of atom-CVs above it up
to the file's root, and nothing below. Framed as "depth from the root," this
is exact everywhere the tree is balanced (uniform atom size across almost
the whole file) and naturally ragged near the tail in exactly the way
described above — handled by simply not recursing past where the real tree
already bottoms out, not by any special-cased "remainder" logic.

**Concretely: `K = 10` gives a 1 MiB atom.** For the current catalog
(304,969 files, averaging ~6.4 MB) that means:

- Most files have only a handful of atoms; many sit entirely inside one.
- Across the whole catalog, total atoms ≈ `1952 GB / 1 MiB` ≈ 1.86M, and the
  stored tree (atom CVs plus everything above them, ~2× the atom count in
  32-byte nodes) comes to **roughly 119 MB total** — trivially cacheable in
  full, in RAM, on any of the hosts involved.

The atom size is a tunable knob: larger atoms mean less storage and a
coarser verification granularity; smaller atoms mean more storage and finer
granularity. 1 MiB is proposed as a starting point because the resulting
per-file (or whole-catalog) upper tree is small enough for a client to cache
*in full*, which simplifies the protocol below considerably — the verifier
never has to ask "what should this node be," only "prove you have this."

## Storage format (sketch)

A sidecar table alongside the existing `verify.db` pattern already in use
for the backup project, keyed by the blob's `b3sum`:

- One row per atom: `(b3sum, atom_index, atom_cv)`.
- The atom-to-root tree above atom level is small enough it doesn't need
  its own persisted rows — it can be rebuilt from the atom CV list on load,
  or persisted the same way if convenient.
- Built once per blob at ingest/verify time (same pass that already reads
  the whole blob to confirm its `b3sum`, so this adds no extra I/O over
  what verification already does — just extra bookkeeping of intermediate
  CVs instead of discarding them).

Exact schema and build-time integration are open — this is the shape, not
the final word.

## Challenge-response protocol

Three tiers, increasing in cost and strength:

1. **Cached root/atom comparison.** The verifier already has the full
   atom-CV tree for a blob it cares about. Comparing roots (or any atom CV)
   requires no network round trip beyond asking the peer to state what it
   computed — useful as a first, free check.

2. **On-demand sub-atom challenge (the main mechanism).** The verifier
   picks a random atom and a random native 1024-byte chunk *within* it, and
   asks the peer for: the raw bytes of that chunk, plus the sibling hashes
   along the path from that chunk up to the atom's CV (which the verifier
   already has cached and trusts). The peer must compute this path **fresh,
   on demand** from its actual stored bytes — it is not something that can
   be precomputed once and cached instead of the real data, because the
   verifier's choice of chunk is unpredictable in advance.
   - Cost: for a 1 MiB atom (1024 native chunks), the proof path is
     `log2(1024) = 10` sibling hashes (320 bytes) plus the 1024-byte chunk
     itself — about **1.3 KB per challenge**, roughly 1/800th the cost of
     transferring the whole atom.
   - Soundness: BLAKE3's second-preimage resistance means a peer that only
     retained the chunk's hash (not the real bytes) cannot fabricate a
     1024-byte block that hashes correctly — so a passing proof is real
     evidence the peer holds that specific slice of real data, not just a
     cached hash of it.
   - Statistical confidence: issuing `K` independent random (atom, chunk)
     challenges across a blob and having all of them pass drives the
     probability that any non-trivial fraction of the data has been lost
     or corrupted down quickly — the standard sampling argument behind
     Merkle-tree Proof-of-Retrievability / Proof-of-Data-Possession
     schemes. A few dozen challenges per blob is enough for strong
     confidence without ever moving more than a few KB total.

3. **Full atom (or full blob) transfer.** Reserved as a fallback for
   actually repairing/re-syncing a region that *failed* a tier-2 challenge,
   not for routine checking.

## Client-side cache of the upper tree

The intent behind tier 2 is that the verifier keeps the **upper subtree**
for each blob: every atom CV plus the tree above them up to the root. With
that cache, a challenge response only has to carry the chunk and the
sibling hashes *inside* its atom. The verifier checks the chunk up to the
atom CV (which it already holds), and the rest of the path from the atom
to the root is reconstructed locally from the cache. Nothing above the
atom is re-hashed, fetched or sent, and no blob data is re-read.

This is a purely local optimization, not part of the proof itself: the
cache is derived from the blob and can always be rechecked against the
root, so it is never authoritative and never needs to be trusted from
anywhere else.

## Untrusted peers: the network protocol variant

For node-to-node traffic with peers that may be adversarial (the
[reciprocal-storage design](reciprocal-storage.md) builds on this), the protocol is kept simpler
than the cached form above, so that the verifier needs nothing but the
root and the blob size:

- **The unit of challenge is the native 1024-byte BLAKE3 chunk**, not a
  larger block. This is fixed by BLAKE3, so it is not a parameter. A
  response is the chunk plus the sibling hashes **all the way to the
  root**: for a 64 MiB blob that is about 16 hashes (512 bytes) plus the
  1 KiB chunk, about 1.5 KB. This is the same shape as the slice encoding
  in the `bao` project, so an existing implementation can be used.
- **The cache moves to the server.** The storing peer keeps the upper
  tree (and as much of the lower tree as it likes) so it can build the
  path without re-hashing the whole blob. It still has to read the atom it
  is asked about to compute the hashes inside it. How much to store is its
  own choice and invisible on the wire, so the **atom size (1 MiB by
  default) is a property of the storing node's sidecar**, not a protocol
  parameter.
- **The verifier needs only the root and size.** Resending the top of the
  path costs about 200 bytes per response. In return a phone, a very small
  node, or a third-party witness can check a response, and a recorded
  response is self-contained evidence that anyone holding the root can
  verify. A verifier that does keep the cache above is free to use it and
  ignore the upper part of the path. The protocol does not need to know.
- **The response is signed** by the storing peer over the root, the chunk
  index, the requester's random nonce and the time, so a success can be
  shown to others and cannot be replayed.
- **Blobs held for different owners must be distinct objects.** Content
  addressing normally lets several hosts hold the same blob. For
  challenges against untrusted peers that lets a cheater fetch the chunk
  from another holder when asked. The reciprocal-storage design avoids
  this by encrypting every fragment separately with its own random key and
  naming it by the root of the ciphertext.

Detection per challenge depends only on the fraction of data lost, not on
the size of the unit challenged, so the small unit simply makes many
challenges cheap: about 300 of them, enough to catch a 1% loss with 95%
confidence, move roughly 450 KB in total.

## Threat model note

Tier 2's unpredictability matters most against an adversarial peer that
might want to claim possession of data it has actually discarded (classic
Proof-of-Retrievability setting). For the backup project's actual current
use — checking one's own replicas across trusted hosts for silent
corruption or incomplete transfers, not an adversarial storage provider —
there's no incentive for any host to "cheat," so even the simpler shortcut
of asking for an atom's two half-child hashes directly (without the
random-chunk unpredictability of tier 2) is a perfectly adequate,
cryptographically real integrity check in that benign setting. Tier 2 is
the generalization that also holds up against a genuinely adversarial peer,
which matters more for `contacc`/`stor` peer-to-peer content exchange
between nodes that don't fully trust each other.

## Open questions / next steps

- Finalize the sidecar storage schema and where it's built/maintained
  relative to `relpaths`/`verify.db`.
- Atom size: **1 MiB is the agreed default**, shared with
  [reciprocal-storage.md](reciprocal-storage.md). Record it per blob in the
  sidecar so it can change later. Still to vet against the real mix of
  small and large files; see "Vetting the 1 MiB atom" in that document. A
  blob of at most one atom needs no sidecar rows, since its hash is the
  root.
- Decide the wire format for a tier-2 challenge/response (fields, encoding)
  if/when this becomes part of node-to-node `stor` protocol traffic rather
  than a local tool. Direction proposed above: a range request for one
  1 KiB chunk, answered with a `bao`-style slice to the root and a
  signature over root, chunk index, nonce and time.
- Decide default challenge count `K` and whether it scales with blob size.
