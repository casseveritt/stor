# Reciprocal Storage: Design Sketch and Build-out Plan

*Status: draft design intent, not a protocol specification. Written
2026-12-12 to 2026-12-15 in design conversations, and moved into the repo
so it can grow alongside the code. It is self-contained: it does not
depend on the `contacc` project, and mentions it only as the origin of some
ideas. Items marked **(proposal)** have not
been confirmed. The challenge mechanism builds directly on
[sparse-verification.md](sparse-verification.md), which is developed as a
separate but dependent stream: what is built there is meant to be reused
here, not reimplemented.*

---

## Goals and the exchange

You pay for backup by storing data for others, on terms the two nodes
agree. You choose the redundancy of each file.

- **Anonymity is optional.** The protocol knows a node only by its public
  key. Run it over Tor or I2P to stay anonymous, or connect directly to
  people you know.
- **Nameless data.** Hosts see only hashes and ciphertext. A node that
  serves a hash can return any part of it. Whom it serves is its own
  choice.
- **Verifiable.** Anyone a node serves can check that it still holds what
  it claims.
- **Not covered yet.** How a client finds which node holds a hash (see
  [Open questions](#open-questions)).

Each stripe of *k* data atoms is stored as *n* atoms, any *k* of which
rebuild it. Your own storage usually holds the *k* data atoms, and partners
hold the other *n* − *k*. In return you host what your partners hold for
you, when a bond is equal: size × (*n* − *k*) / *k*. Plain copies are the
case *k* = 1.

| Your file | Scheme                         | Partners hold (you host) | Survives                                  |
|-----------|--------------------------------|--------------------------|-------------------------------------------|
| 10 GB     | 3 copies (1 local, 2 remote)   | 20 GB                    | your site, plus 1 partner                 |
| 100 GB    | 2 copies (1 local, 1 remote)   | 100 GB                   | your site                                 |
| 100 GB    | 4-of-8 (4 local, 4 remote)     | 100 GB                   | your site, or any 4 partners, but not both |

No site may hold more than *n* − *k* atoms of a stripe (see [Placement](#placement)).

### Why trade instead of buy

Disks are cheap, and most people could afford three or four times the
storage they need. What buying does not give you is fault tolerance: data
in more than one physical place, and the most important data in several.
Doing that by hand means arranging machines in other locations, keeping
them running and checking that they still hold your files. The system
exists to remove that work. The aim is real location diversity, not a high
copy count.

Cost matters too, in a particular way: you should not pay a monthly fee to
a storage provider whose prices and terms can change under you. Barter,
where you pay with space on your own hardware, is workable if the software
is built for it, and it leaves no one in a position to change the terms.

### Scope

This layer is only a mechanism for keeping data robust. It has nodes,
keys, bonds and fragments, and **no users, households or permissions**. A
household is just a set of nodes that one person configures alike.
Accounts, sharing and access rules belong in layers above, such as a
gateway for phones. Data is encrypted before it arrives, so who may read it
is decided by who holds the keys, not by anything a node enforces.

## How it grows

Most people can start without trading with anyone. Every step uses the
same bonds. Only the terms and the trust change. The priorities, in order,
are **robustness**, then **ease of access**, then **easy (and anonymous)
brokering of contracts**. The steps follow that order.

1. **Within a household.** One owner adds devices that simply offer
   storage to the owner's other devices, with nothing given back. This is
   the most liberal contract: there is no second party, so no negotiation
   and no reciprocity, and the reserved space is a local setting. It
   already beats most cloud storage, but a home is one location, so it
   protects against a failed disk or device, not a fire.
2. **Friends and family.** Homes in different places swap space, usually
   equal, under a two-party contract that both sides agree to. Trust is
   high and challenges can be occasional. This is where the robustness
   comes from, so it is built before anything that makes the system easier
   to use.
3. **A bridge for client devices.** Most data is made, and often read, on
   phones, so they need a way to save and browse content as if the system
   were a cloud service, for example a synced folder or automatic photo
   upload. The gateway encodes, encrypts and keeps the manifest, and the
   nodes behind it only store fragments and answer challenges. A phone is
   often offline and short of battery, so it probably hands its data to a
   node at home.
4. **Strangers.** For anyone with no one to swap with, and for brokering
   contracts anonymously. Swaps start small and grow with a node's record.

## Data model

Every stored fragment is unique ciphertext, named by the BLAKE3 root of
that ciphertext.

1. Split the file into *n* fragments with erasure coding (or make *n*
   copies).
2. Encrypt each fragment separately, with its own random key.
3. The fragment's name is its BLAKE3 root. Because BLAKE3 is a Merkle tree
   internally, any 1 KiB chunk of the fragment can later be proved against
   that root (see [Challenges](#challenges-and-witnesses)).
4. Record file name, scheme, roots, sizes and keys in a private manifest.

The order matters. If fragments could be derived from each other, one
operator holding several could keep only *k* and regenerate the rest when
challenged. Separate keys also stop a node from fetching another copy and
passing it off as its own.

A fragment is then an ordinary blob in `stor`'s existing layout
(`files/<hash[:2]>/<hash>`), so the store described in
[current-state.md](current-state.md) can hold fragments unchanged.

*(The proposal in [Atoms, stripes and the
index](#atoms-stripes-and-the-index) would replace the per-file fragment
size below with fixed 1 MiB atoms.)* Fragment size is set per file and
recorded in the manifest. A file larger
than *k* times that size is cut into segments, each coded into its own *n*
fragments. Small fragments repair and move more easily; large ones mean
fewer hashes to track.

Hosts see fragment sizes, so an unusual size can help identify which
fragments belong together. Software should default to one common size and
pad the last segment of a large file. Small files are a separate case (see
[Small files](#small-files-and-the-index-layer)).

## Atoms, stripes and the index

**Agreed in principle (2026-12-15); the details below are still open.** It
follows from the measurements and from the filesystem model above.

1. **Pack.** The owner's gateway packs file data into a stream of 1 MiB
   atoms. Large files span many atoms. Small files share atoms. It
   records the extents in the index.
2. **Stripe.** Every *k* atoms form a stripe, and erasure coding turns a
   stripe into *n* atoms. With *k* = 1 this is plain copies. Each of the
   *n* atoms goes to a different node.

   **Chosen and measured (2026-12-15): `zfec`**, the systematic
   Reed-Solomon-over-GF(256) library behind Tahoe-LAFS, rather than a
   from-scratch implementation -- it already is systematic (the first *k*
   encoded outputs are the *k* input atoms unchanged, confirmed by test)
   and is C-accelerated, so its speed is representative
   (`scripts/erasure_code.py`). Checked for 1-of-2, 1-of-3, 4-of-8 and
   4-of-12: reconstruction verified from several different sets of *k*
   survivors each, including parity-atoms-only (not just "the first *k*"),
   all correct. 1 MiB atom speed on three real machines:

   | Config | `p` (Pi 5) enc/dec | `r` (Pi 4) enc/dec | `wtf` (x86_64) enc/dec |
   |--------|-------------------:|--------------------:|------------------------:|
   | 1-of-2 | 1515 / 1370 MB/s | 524 / 680 MB/s | 1261 / 2007 MB/s |
   | 1-of-3 | 752 / 1802 MB/s | 219 / 645 MB/s | 651 / 1584 MB/s |
   | 4-of-8 | 449 / 404 MB/s | 167 / 188 MB/s | 467 / 565 MB/s |
   | 4-of-12 | 228 / 406 MB/s | 84 / 199 MB/s | 227 / 524 MB/s |

   Even the slowest case (Pi 4, 4-of-12 encode, 84 MB/s) is well above the
   ~12-70 MB/s SD-card read speeds measured for challenges, so erasure
   coding itself will not be the bottleneck on any machine tested.
3. **Encrypt.** **One format everywhere (agreed 2026-12-15): atoms are
   always encrypted, on the owner's own hosts as well as on partners'.**
   Every stored copy is encrypted under its own key, so no two stored atoms
   are ever the same bytes, even when they hold the same plaintext. A
   replica is a fresh ciphertext, never a copy of another. The ciphertext
   is exactly one atom, and its name is its BLAKE3 root.
4. **Index.** The index records, per stripe, the *n* roots, and where each
   file's extents lie in the data atoms. The index is packed and stored the
   same way, so it is backed up like everything else. The only thing the
   owner must keep is the root of the index and the secret that unlocks it.

What this changes compared with the earlier sketch:

- **Fragment size is no longer a per-file parameter.** Every stored object
  is one atom. The old per-file fragment size and segment cutting are
  replaced by the stripe.
- **The upper tree is the index.** There is no separate tree above the
  atoms to cache or fetch. The owner already holds each atom's root in the
  index, so verifying an atom needs only the in-atom proof.
- **Hosts may pack locally.** Because the wire addresses atoms by root, a
  host can keep millions of atoms in a few pack files and does not need one
  filesystem object per atom. That is a local choice.
- **Accounting is in atoms.** The space a bond reserves is a number of
  atoms, which is how a filesystem counts blocks.

**Keys (agreed in principle 2026-12-15).** Each stored copy gets a random 16-byte salt, kept in
the index. Its key is derived from the owner's master secret and that salt,
so the index holds a salt instead of a 32-byte key. Each key encrypts
exactly one atom, so a fixed nonce is safe. If the root of the ciphertext
is held in the index (which is itself encrypted), the root authenticates
the atom, so a plain stream cipher with no authentication tag can be used.
That keeps every stored object exactly 1 MiB, with no tag overhead. The
default is **AES-256-CTR**, which also allows seeking, so a read of part of
an atom can fetch just that range and its proof, verify it against the root
and decrypt only that range. The cipher is chosen **per owner node** and
recorded as a small cipher id on every piece, so owners with no AES hardware
may use another (ChaCha20 or BLAKE3 in keyed output mode are the candidates)
and the choice can change later without a flag day. The owner is the only
reader of its own atoms, so this has no effect on partners or on
interoperability between owners.

**Measured (2026-12-15), on real owner-class machines, not storage-only
hosts, which never need this.** Full 1 MiB atom encrypt, and a single 1 KiB
range decrypt at a random offset, each cipher's Python `cryptography` (AES,
ChaCha20) or `blake3` (keyed XOF) binding, no custom native code:

| Host | Class | AES-256-CTR | ChaCha20 | BLAKE3 keyed output |
|------|-------|------------:|---------:|---------------------:|
| `p` (Pi 5) | ARM, has AES extensions | 1780 MB/s | 955 MB/s | 160 MB/s |
| `r` (Pi 4) | ARM, no AES extensions | 97 MB/s | **346 MB/s** | 73 MB/s |
| `wtf` | x86_64 desktop, AES-NI | 3105 MB/s | 3034 MB/s | 286 MB/s |

This confirms the Pi 4 case the paragraph above anticipated: it has no AES
hardware, so ChaCha20 beats the AES-256-CTR default there by 3.6x. Pi 5 and
the x86 desktop both have AES hardware and favor the default. Range-decrypt
cost for one 1 KiB read was single-digit to low-tens of microseconds for
every cipher on every machine -- negligible next to any real network round
trip, so cipher choice does not affect the per-challenge cost at this atom
size. Concretely: **Pi 4 owners should not use the AES-256-CTR default.**
BLAKE3 keyed output was the slowest option on every machine through its
Python binding (73 to 286 MB/s), so it is not a recommended choice here, and
my earlier expectation that it would beat ChaCha20 did not hold.

**Seal before encrypting.** A key must never encrypt two different
plaintexts, or the keystream is exposed. If a partly filled atom were
encrypted with zero padding and completed later under the same salt, the
padding's ciphertext would be the raw keystream and would decrypt everything
written afterwards. So an atom is encrypted only once it is sealed (full or
final), and any later change, and every repair, takes a fresh salt.

**Recovery needs the cipher.** After a total loss, the new machine must
implement every cipher id present in the index. The default must therefore
always be supported, and the list of ids kept short. A
storage-only node never holds a key. Only a machine that reads or writes
file data needs the master secret.

### Placement

A **site** is a fixed physical location, and each holder is a device at one
site. The rule is that no site holds more than *n* − *k* atoms of a stripe,
so losing any one site leaves at least *k*. Your own storage is a site like
any other, and several devices in one house share one. The owner assigns
the labels, and the protocol never verifies them. **Mobile devices such as
phones and laptops are clients, not holders:** they may cache atoms they
have read, but a cache is not a piece of any stripe and does not count
toward placement. Data made on a mobile device is pushed to a fixed node.
See [index-format.md](index-format.md).

Open points: how large the index gets (305,000 files at roughly 44 bytes per
extent is only about 13 MB, and about 3.7 million atom roots at two-fold
redundancy is about 120 MB); how stripes and the cleaner interact with
bonds that end; and whether the chunk-level code from sparse-verification
transfers directly (it should, since a one-atom blob is the simplest case).

This also leaves `sparse-verification.md` intact for its own purpose. There
the atoms are regions of a plaintext file inside one BLAKE3 tree, which
serves checking one's own replicas. Reciprocal atoms are independent
ciphertext blobs, so their hashes are separate, but the chunk, path and
signature code is the same.

### Presenting the store: CLI and FUSE

Today a file in the store is a standalone object (`files/<hh>/<hash>`), so
the browsable tree is built from hard links and costs nothing to read.
Packed into atoms, a file is a list of extents, so something has to read
the index, fetch the atoms, decrypt and slice. Backup tools settled on the
same answer: a command line for writing and exporting, and a read-only
mount for browsing (`restic mount` and `borg mount` work this way).

- **CLI.** `ls` and `find` over the catalog, `stat`, `put` (add files and
  directories), `get` (one file, or a subtree, to a directory), `verify`
  (read back and check against the plaintext hash, which the catalog already
  holds) and `export` (materialize a subtree, replacing the hard-link
  mirror). Scriptable, and the first thing to build, since it exercises the
  index end to end.
- **FUSE, read-only.** Paths come from the catalog, and a read at an offset
  maps through the extents to the atoms. Atoms are 1 MiB, so one fetched
  atom is also a natural read-ahead and cache unit. Writes stay on the CLI,
  because atoms are immutable and content-addressed, which suits adding
  data and does not suit in-place edits. `fusestor.py` today serves a
  prebuilt directory through an unmaintained binding, so this is a new
  program, not a port.
- **Same index for both.** Both read the same catalog and extent tables, so
  the CLI's `get` and the mount's `read` share one code path.

### Converting the existing archive

The archive is 304,969 blobs, 1,952 GB. Conversion reads each file once,
packs it into atoms, writes the extents, and leaves the existing `relpaths`
catalog as it is. Notes:

- The plaintext hash stays the file's identity, so dedup carries over and
  the conversion checks itself: every converted file is read back and its
  hash compared with the catalog's.
- It must be resumable and must not delete or alter the old store until the
  new one has been verified.
- Packing order matters for browsing. Placing small files from the same
  directory together keeps a directory listing and a read of its files
  within few atoms.
- The conversion reads the whole archive, as the full-catalog sidecar run
  in the sparse-verification plan would. Do them in one pass, not two.
- While old unconverted copies exist on other hosts (`strk`, `log`, `p`,
  `cami`, the Seagate drive), the plaintext sidecar still serves checking
  them. After conversion, an atom is checked against its root in the index,
  so the per-file sidecar is not needed for the converted store.
- Atoms are always encrypted, so conversion encrypts each atom under a
  fresh key. Replicating to another household device means the owner's
  machine producing a **new ciphertext** for that copy, so plain `rsync`
  of atoms is not how copies are made. `rsync` still moves a given copy
  (for example to a replacement drive). This makes the first household
  replication a small program of its own, not a script, but it is the same
  step later used for hosting with partners.
- The owner pays the cipher cost once per copy: three copies of 1.9 TB is
  about 5.9 TB to encrypt. The conversion is limited by reading the disk,
  not by the cipher, on any modern machine.

### Local atom storage

How a node keeps atoms on disk is a local choice and never appears on the
wire, since atoms are addressed by root. The recommendation is a layout that
uses the fact that every atom is exactly 1 MiB:

- **Segment files of fixed size** (default 1 GiB, 1,024 slots), each slot
  holding one atom. An atom's position is its segment and `slot × 1 MiB`, so
  a read is one seek and one sequential 1 MiB read, with no directory lookup
  or per-file open.
- **A map from root to segment and slot,** kept in a small SQLite file. It is
  a cache, not something to protect: each atom is named by its own root, so
  a lost map is rebuilt by scanning the segments and hashing every slot.
  A segment may also begin with a table of its slot roots (about 32 KB), so
  the map can be rebuilt without hashing. Write order is data, flush, then
  the table entry.
- **No fragmentation.** A freed slot fits any atom, so deleting atoms (the
  cleaner, or the end of a bond) puts slots on a free list, and optional hole
  punching returns the space on filesystems that support it. An empty segment
  can be deleted outright.
- **Why segments and not one huge file.** FAT32, common on SD cards in small
  nodes, caps a file at 4 GiB. Segments can be copied or `rsync`ed one at a
  time, the store grows by adding one, and damage stays inside one segment.
- **A file per atom** (as `files/<hh>/<hash>` today) remains fine for small
  or simple stores. It becomes costly at millions of atoms: many files to
  create, list and sync.

Which layout is faster on real hardware is a task in [todo.md](todo.md).

## Contracts and accounting

A bond is a contract between two nodes: they agree to share backups or
they don't. Nodes are free to behave differently, so whom to bond with, on
what terms and whom to serve are each node's choice. The two sides need
not hold equal bytes, and one side may hold nothing. An equal swap is the
suggested default between strangers. No global ledger of who owes what is
needed.

A bond records:

- both public keys, and the space each side reserves for the other, which
  may differ or be zero; each side adds, replaces and deletes fragments
  within it without renegotiating;
- a term, the notice needed to end it, and how long data is kept after
  that, all set per bond with no protocol minimum;
- a grace period for being unreachable, for example 14 days.

If one side fails its challenges beyond the grace period, the other drops
its data and places the lost fragments elsewhere. How cautious to be is
each node's own choice.

The cost of this simplicity is matching: you need partners who want about
as much space as you do. A credit system would remove that need, but
someone or something then has to keep the books. Whether direct bonds are
enough is an [open question](#open-questions).

## Operations

Nodes exchange signed requests. The scheme below is restated in full so
this document stands alone. Where it was derived from the separate
`contacc` project, that is noted as its origin only.

| Operation       | Who may call it         | What it does                                                   |
|-----------------|-------------------------|----------------------------------------------------------------|
| Node info       | Anyone the node answers | Key, supported versions, address record                        |
| Invite          | Holder of the code      | A signed, expiring code passed on outside the protocol, like a share token |
| Propose, accept | The two nodes           | Creates a bond whose terms both sign                           |
| Change          | The two nodes           | New terms, signed by both                                      |
| End             | Either side             | Starts the notice period                                       |
| Store, delete   | Bond partner            | Adds or removes a fragment within the reserved space           |
| List            | Bond partner            | What the node holds for the caller                             |
| Fetch range     | Anyone the node serves  | A 1 KiB-aligned range with its proof and signature; also used as the challenge |
| Slot put        | The owner, via a bond   | Stores one small signed, encrypted item, only if its generation is higher than the one held |
| Slot get        | The owner, via a bond   | Returns the latest item held. Used to find the newest superblock after losing everything |
| Report          | Node's choice           | Publishes or returns witness reports                           |

**Authorization.** The caller signs the string
`method \n path \n timestamp \n SHA-256(body)` with its Ed25519 node key
and sends its public key, the timestamp and the signature as request
headers. The receiver rejects a timestamp more than five minutes from its
own clock. No accounts or passwords pass between nodes. This protocol also
signs the query, the recipient's key and a one-time number, so a request
cannot be replayed or sent on to another node. (Derived from contacc's
federated request signing.)

**Delivery.** A node keeps retrying a message a partner has not
acknowledged, and the receiver ignores a repeated message ID, so a retry
is harmless.

**Addresses.** A stored address changes only on a record signed by the
node it names, never on a request header. Letting a header update an
address would let anyone redirect traffic meant for another node.

**Identity.** A node is identified by its permanent public key, never by
an address or handle, which are mutable routing hints.

## Relationships

Who you swap with, and why you trust them, is outside the protocol. A swap
between strangers and one between relatives look the same on the wire.
Only local settings differ.

| Local setting | Anonymous stranger              | Friend or family      |
|---------------|---------------------------------|-----------------------|
| First swap    | Small, grows with their record  | Any size you agree on |
| Challenges    | Frequent                        | Occasional            |
| Grace period  | For example 14 days             | As long as you like   |
| Connection    | Tor or I2P                      | Tor, I2P or direct    |

The two can be mixed, with some fragments held by family and others by
strangers. Family in one house share the risk of fire or theft, so count
them as one location. A direct connection shows your partner your network
address. To stay anonymous elsewhere, use a separate node key for friends.

## Address resolution

Any node you can reach can be asked for another node's address, and no
server is authoritative. A node's name is its public key, and its address
is a record that only it can sign.

| Field               | Purpose                                                      |
|---------------------|--------------------------------------------------------------|
| Public key          | The node's permanent name (Ed25519)           |
| Addresses           | Where to reach it now: onion, I2P or direct                  |
| Sequence number     | A higher number replaces a lower one                         |
| Time issued and TTL | When to ask again (for example 4 hours)             |
| Signature           | Covers every field above                                     |

- **Asking.** A node returns the record it holds, or asks others, up to a
  hop limit. Answering is its own choice.
- **Checking.** The asker verifies the signature, checks that the record is
  for the key it asked about, rejects what it cannot verify and keeps the
  highest sequence number. A relay then cannot forge an address. It can
  withhold a newer one, so ask several.
- **Caching.** Look in your own cache first, then ask nodes you know. An
  expired record is still a useful hint.
- **Moving.** A node sends its new record to its partners, and again at
  startup.

A lookup can fail if nobody within reach has the record. It also tells the
nodes asked who you are looking for.

Here the node signs its own record, so no server has to be trusted. (In
contacc, where this scheme was derived, a central registry signs records
instead.) A delegation certificate would help recovery: a permanent
identity key kept offline signs an expiring certificate for the key the
running node uses, so a lost node key can be replaced without breaking
bonds. Per the [Scope](#scope) rule, it belongs to an optional layer above
this one, not to the storage protocol.

## Challenges and witnesses

A challenge is an ordinary request for a random 1 KiB chunk of a stored
fragment, so a node cannot tell it from a restore. The mechanism is the one
in [sparse-verification.md](sparse-verification.md), in its
[untrusted-peer variant](sparse-verification.md#untrusted-peers-the-network-protocol-variant):

- The response is the chunk plus the sibling hashes **all the way to the
  root**, so the challenger needs only the root and the size. For a 64 MiB
  fragment that is about 16 hashes plus the chunk, roughly 1.5 KB.
- The storing node signs the root, chunk index, the requester's random
  nonce and the time.
- The storing node keeps the upper tree (and as much of the lower tree as
  it likes) as an implementation optimization. The atom size is **1 MiB**,
  the same default as `sparse-verification.md`, kept per blob in its
  sidecar so it can change later. It does not appear on the wire.
- A verifier may keep its own cache of the upper tree and ignore the top of
  the path, but the protocol does not depend on it.

```mermaid
sequenceDiagram
    participant C as Challenger
    participant W as Witness (optional relay)
    participant H as Host
    C->>W: request chunk i of root R, nonce
    W->>H: request chunk i of root R, nonce
    H->>H: read atom, build path to root
    H-->>W: chunk, path to R, signature(R, i, nonce, time)
    W-->>C: same, plus the witness's signed report
    C->>C: verify path against R, check signature
```

Restores must look the same: single chunks, in random order, over varying
circuits.

Random sampling catches loss quickly. About 29 challenges give a 95%
chance of detecting a node that lost 10% of a fragment. Detecting a 1%
loss takes about 300, which at about 1.5 KB each is roughly 450 KB in
total.

**Checked (2026-12-15), closed-form and by Monte Carlo simulation** (2,000
atoms, 20,000 trials per case, `scripts/challenge_detection_sim.py`):
exactly these figures, both ways. 1% loss needs 299 challenges for 95%
detection (closed-form 0.950, simulated 0.949 over 20,000 trials); 10%
loss needs 29 (0.953 closed-form, 0.955 simulated); 50% loss needs only 5
("and fewer," as this section already said; 0.969 closed-form, 0.966
simulated).

**Per-challenge host cost, measured (2026-12-15) on real SD-card-rooted
machines** (`log` and `strk`, both booting from SD, plus `p`'s secondary
SD card for comparison against its NVMe): cold read (page cache dropped)
of a 1 MiB atom plus a native BLAKE3 hash of it, `scripts/challenge_cost_bench.py`.
All three SD cards landed within noise of each other: ~12 ms cold read +
~2.5 ms hash = ~14.3 ms, about 70 challenges/s. `p`'s NVMe was faster (~3 ms
read, ~5.5 ms total, ~183/s) but the SD-card number is the one that
matters here. At ~70 challenges/s even on the slowest storage tested,
answering the full 300-challenge detection case for a 1% loss takes about
4.3 seconds -- comfortably fast, so **1 MiB atoms are fine on real slow
storage, not just in theory.** (This used the native `blake3` library for
the hash; this repo's own `blake3_tree.py` is a correctness reference, far
slower than any real implementation, and not representative of production
cost -- see its own module docstring.)

There is no separate proxy role. Any node may relay challenges and publish
signed reports of what it saw, and a bond can require it. A bond can also
require serving strangers, so that outside witnesses can check the node.

- A success is backed by the node's signature. A colluding node and
  witness can still stage one.
- A failure is only a claim. It counts when several independent witnesses
  agree.

## Trust, recovery and repair

**Trust is local.** Each node weighs its own challenges most. It weighs a
witness by how well that witness's reports match its own experience. To
test witnesses, it can run test nodes that fail on purpose now and then. A
node's record counts bytes kept over time, not only uptime.

**Public reports leak information.** A report naming a root tells everyone
which node holds it. The starting proposal is to publish only node,
outcome, size range and date, and to show signed evidence on request.

**Recovery starts from one secret kept offline (proposal, leaning agreed
2026-12-15).** The secret never changes. From it come the master key for
atoms, the node's identity key, and the key that protects the slot. The part
that does change, the pointer to the newest superblock, is kept by partners
in a **slot** (see [Operations](#operations)), as a git branch head points at
the newest commit. The slot holds only a small encrypted, signed pointer:
the generation, and the root, salt and holder of the superblock atom. The
superblock itself is an ordinary atom (see
[index-format.md](index-format.md)), stored on partners like any other.

To recover: derive the keys from the secret and become the same node again;
ask any partner for its slot; check the signature; take the highest
generation from all that answer; fetch the superblock atom by its root;
decrypt it; and read the index. A few partners' public keys, written down
with the secret, let you resolve their addresses through any node you can
reach. A partner can withhold a slot or return an old one, but cannot forge
a newer one, which is why you ask several. How many older indexes and
superblocks to keep, and so how far back a stale answer can still restore, is
each node's own policy. The grace period must be long enough to get a
replacement machine running.

**Repair is not a protocol feature.** The storage layer has no repair
operation. A loss shows up as failed challenges, and a repair is an
ordinary store of a new atom, built by whoever holds the master secret from
*k* surviving atoms, encrypted under a fresh key. Everything about it is
policy in the layer above, and can change without touching the protocol:
when to repair (at once, or when a stripe falls to a threshold), in what
order (least redundancy first), at what rate, which node does it, and how
the owner is told. Reading *k* atoms to rebuild one is *k* times the traffic
of the loss, which argues for a small *k* by default. A third party cannot
rebuild an atom without the keys, and giving them the keys would let them
read the data, so repair stays with the nodes the owner has given the
secret to. The layer below only has to provide what it already does: cheap
parallel fetches, store and delete within reserved space, and challenges.

**Keys on disk.** Keys and the manifest on your own disk are protected by
a passphrase run through Argon2id to derive separate keys. The identity
key could also be escrowed, encrypted under a passphrase, with partners
(contacc escrows it with its registry), so recovery needs only the
passphrase and a partner's key. A partner could then try guessing
offline, so the passphrase must be a strong one.

## Changing assumptions

Every choice that might age is recorded with the thing it applies to, so
it can change without breaking what already exists. The values in this
sketch are defaults, not constants.

| Choice                   | Current default                  | Recorded in                |
|--------------------------|----------------------------------|----------------------------|
| Hash and tree            | BLAKE3                           | Fragment name              |
| Challenge unit           | 1 KiB BLAKE3 chunk (fixed by BLAKE3) | n/a                    |
| Atom size                | 1 MiB, shared with sparse-verification | Per-blob sidecar; not on the wire |
| Fragment size, *k*, *n*  | Set per file                     | Manifest                   |
| Encryption               | One key per stored copy, used once, derived from a master secret and a per-copy salt; cipher AES-256-CTR by default, chosen per owner node | Each piece, as a cipher id |
| Key and signature type   | Ed25519                          | Public key and each signature |
| Message format           | Version 1                        | Every message              |

- **Agreeing.** Two nodes state what they support when they bond, and use
  what both understand.
- **Extending.** Unknown optional fields are ignored.
  Signatures still cover them. An unknown required feature is refused.
- **Migrating.** Old data stays readable under its recorded choices. The
  owner moves it by re-encoding and uploading new fragments, as in a
  repair.

Everyone is expected to use the defaults, which change slowly. A change
goes in three steps: software first learns to read and serve the new
choice, later makes it the default, and drops the old one only once little
data still uses it.

**Encryption note.** The owner encrypts, so storing nodes do not pay the
cipher cost for the data itself. But the owner's machine and any gateway
do, once per copy. The default is AES-256-CTR, which is fast wherever there
is AES hardware. A Raspberry Pi 4 has none, so an owner on one may choose
ChaCha20 or BLAKE3 keyed output instead, as a per-node choice. Because each
key is used once and the root in the index authenticates the ciphertext, no
authentication tag is needed (see Keys under [Atoms, stripes and the
index](#atoms-stripes-and-the-index)). The speeds of the options still need
measuring on the real machines.

## Reconciling with the existing store and sparse verification

The existing store ([current-state.md](current-state.md)) and the
sparse-verification plan were written for a person's own, trusted hosts.
Reciprocal storage adds data held for other nodes and adversarial peers.
Where the two disagree, this is the resolution proposed here.

| Topic | Existing store or plan | Reciprocal design | Resolution |
|-------|------------------------|-------------------|------------|
| Atom size | 1 MiB proposed; per-blob or global left open | Was left as a purely local setting | **1 MiB everywhere for now**, recorded per blob in the sidecar so it can change. Not on the wire. Still to vet (below). |
| Blobs with no catalog row | `orphans.py` moves any blob in `files/` with no `relpaths` row into `unreferenced/` | Fragments held for partners have no owner relpath | Hosted fragments must not sit in the owner's `files/`. Keep them in a **separate store root of the same shape**, with one catalog row per fragment (for example relpath `<partner key>/<fragment root>`). Existing tools then work on it unchanged, and the row gives the per-partner List and reserved-space count. |
| Whole-store replication | `rsync_bkup.py` pulls an entire store (minus `local/`) | Hosted fragments belong to partners | The hosted store is a separate root, so the owner's rsync never touches it. Atoms are always encrypted per copy, so rsync moves a copy but does not make replicas. The bond protocol is for hosted fragments. |
| What a hash names | A blob is named by the BLAKE3 of its **plaintext** | A fragment is named by the root of its **ciphertext** | Same layout and same `b3sum` rule, so the store holds fragments unchanged. The two namespaces never mix: the catalog maps relpath to plaintext hash; the manifest maps a plaintext hash to its fragments' roots, sizes and keys. |
| Duplicate content | One blob per distinct content, shared by many relpaths | Each fragment has its own random key | Dedup stays in the owner's plaintext store. The manifest is keyed by plaintext hash, so one stored object is backed up once however many relpaths use it. There is no dedup across owners, by design. |
| Hashing tool | `b3sum` command line, which gives only the root | Needs chunk and subtree hashes | A BLAKE3 library with tree access is needed (the `bao` project, or the BLAKE3 library's low-level interface; to check which fits). The CLI stays fine for root-only checks. |
| Verifier cache | The verifier keeps the upper tree | The verifier needs only root and size; the server keeps the tree | Both work with the same response, which carries the path to the root. The cache is optional on the verifier side. |
| Threat model | Benign: checking one's own replicas | Adversarial peers | Same mechanism. The untrusted-peer variant adds signed responses and distinct blobs per owner. |
| Sidecar for small blobs | One row per atom | None needed for a blob of one atom | A blob of at most 1 MiB is a single atom whose hash is its root, so it needs no sidecar rows. |
| Padding to a common size | n/a | Pad the last segment | Replaced by packing files into shared atoms through an index (below). |

### Vetting the 1 MiB atom

What the atom size decides: how much a node reads and hashes to answer one
challenge, how many hashes the sidecar and cache hold, and how coarsely a
loss is located.

- **Large files and fragments.** Cost is small. A 64 MiB fragment is 64
  atoms, about 4 KB of tree. A 100 GB blob is about 100,000 atoms, a few MB
  of leaves and the same again above them. A challenge reads one atom, so
  300 challenges read about 300 MB from disk. That is fine on a Pi with a
  disk or SSD. It is heavy on an SD card or a microcontroller (about 0.1 to
  0.2 s of reading per challenge at 5 to 10 MB/s, plus hashing). Such a node
  can store lower levels of the tree, for example down to 64 KiB, so it
  re-hashes less. That is a local choice and does not change the wire.
- **Small files.** A blob of at most 1 MiB is a single atom. A challenge
  reads the whole blob, which is cheap, and no sidecar is needed. A 10 KB
  file has only 10 chunks, so a handful of challenges covers it entirely.
  The atom size is not the problem here. The per-object cost is: each
  fragment is its own blob, request, manifest record and filesystem block.
- **Measured.** The catalog on `p.local` (the `db` file, last modified
  2026-08-10) has 424,551 rows over 304,969 distinct blobs and 1,952 GB. All
  sizes are recorded.

  | Size | Files | Share of files | Bytes | Share of bytes |
  |------|------:|---------------:|------:|---------------:|
  | up to 4 KiB | 96,234 | 31.6% | 0.1 GB | 0.0% |
  | 4 to 64 KiB | 49,623 | 16.3% | 1.4 GB | 0.1% |
  | 64 KiB to 1 MiB | 90,356 | 29.6% | 33.9 GB | 1.7% |
  | 1 to 16 MiB | 64,152 | 21.0% | 239.9 GB | 12.3% |
  | 16 to 256 MiB | 3,070 | 1.0% | 222.8 GB | 11.4% |
  | over 256 MiB | 1,534 | 0.5% | 1,454.0 GB | 74.5% |

  The median file is 81 KB, the 90th percentile 3.1 MB, the 99th 43.6 MB,
  and the largest 18.8 GB. So 77.5% of files fit in one atom but hold only
  1.8% of the bytes (35 GB), while 1,534 files hold three quarters of them.
  Space and verification cost are therefore set by the large files, and the
  object count by the small ones.
- **What that says about a 1 MiB atom.** The sidecar for all files over one
  atom is 1.87 million atom hashes, about 60 MB, or about 120 MB with the
  tree above them. If every file started in its own atom and was padded to
  it, the atoms would total 2,203 GB, 12.9% more than the data, almost all
  of it waste in the 236,000 small files. Packed with no waste there would
  be 1.86 million atoms. Rounding to ordinary 4 KiB filesystem blocks costs
  0.04%. So 1 MiB atoms are fine for the large files, and padding small
  files to an atom is not acceptable, which is the argument for packing
  them (next section).

### Small files, and the index layer

The measurement above says that padding small files is wasteful and that
unpacked small files cost many objects. Filesystems solved this long ago:
fixed-size blocks underneath, and an index that says which byte ranges of
which blocks make up each file (extents, packed tails, inline data). Backup
tools such as restic, borg and Kopia, and git's packfiles, do the same
thing with packs and an index. So the proposal is the same shape.

- **Underneath, only atoms.** Storage, hosting, challenges and reciprocation
  see 1 MiB atoms and nothing else. A node does not know what files an atom
  holds.
- **Above, an index.** Files are *subregions* of atoms: for each file, a list
  of extents (atom, offset, length), plus its plaintext hash and
  attributes. A large file takes whole atoms in order. A small file is a
  subregion of one atom, shared with other small files. The index is itself
  stored as atoms, so the manifest is the index plus a pointer to its root.
- **Not required.** The index also allows the simple case: every file
  starts on an atom boundary and nothing is packed. Packing is an
  optimization an owner or gateway may turn on, not something the protocol
  or the store needs.

Consequences to settle (see [Atoms, stripes and
the index](#atoms-stripes-and-the-index)):

- Atoms are immutable and named by hash, so changing or deleting a file
  writes a new extent. Atoms that nothing references are reclaimed by a
  cleaner that rewrites half-empty atoms, as a log-structured filesystem
  does. Reclaiming means telling partners to delete, so it ties into the
  bond's reserved space.
- Sizes visible to hosts are uniform. Every atom is 1 MiB except possibly
  the last of a stripe, so the fingerprinting concern about unusual
  fragment sizes largely goes away.
- Challenges are simpler. An atom is a one-atom blob whose hash is its
  root, so a proof is at most 10 sibling hashes and needs no tree above it.

## Hardware and bandwidth

The target is nodes on 500+ Mbit/s fiber (about 62 MB/s), with many
transfers in parallel and no fixed timeouts or batch sizes that assume slow
links. Slower nodes are still allowed. Each states what it can sustain, and
partners decide whether to bond with it. Many slow nodes can together fill
a fast owner's link, since a restore reads *k* fragments in parallel.

| Node                                  | Realistic limits                                          |
|---------------------------------------|-----------------------------------------------------------|
| Pi 5 (SDR104 SD, or NVMe/USB 3 disk)  | Gigabit and 30 to 80 MB/s from SD; far more from NVMe     |
| Pi 4 (USB 3 SSD or disk)              | Gigabit; SD about 40 MB/s; no AES hardware                |
| ESP32-S3 (SD over 4-bit SDMMC)        | About 5 to 10 MB/s through the filesystem; 2.4 GHz Wi-Fi about 1 to 5 MB/s |
| ESP32 or P4 with Ethernet             | 100 Mbit, about 11 MB/s                                   |

These are rough, from memory, and should be measured. A storage-only node
(store fragments, answer challenges, enforce its own bonds) should be
buildable on a microcontroller. The owner's machine or a gateway does the
encoding, encryption and manifest.

## Threats

| Threat                                | Answer in this sketch            | What remains                       |
|---------------------------------------|----------------------------------|------------------------------------|
| Node discards data                    | Random chunk challenges          | Loss goes unseen until sampled     |
| Node fetches data only when asked     | Each fragment is unique          | None known                         |
| Node answers tests but not restores   | Challenges look like restores    | Traffic patterns may give them away |
| Cheater returns under a new name      | Each node limits swaps with new partners | Repeated small thefts      |
| Fake witnesses vouch for each other   | Trust is weighted locally        | New users have little to compare   |
| Strangers drain bandwidth             | Not solved                       | Rate limits or a bandwidth trade   |
| Claimed location is false             | Not solved                       | Location is a local judgment       |

## Open questions

Roughly in the order to take them. Repair is deliberately not on this
list: it is policy in the layer above the protocol (see [Trust, recovery
and repair](#trust-recovery-and-repair)).

- [ ] **Manifest and index:** a first draft is in
  [index-format.md](index-format.md). Still to agree, and above the
  protocol. Recovery of its superblock is separate. Also its versioning, and
  how often partners get a new copy.
- [ ] **Recovery:** the secret and the partner-held slot are proposed above.
  Still to settle: the slot's size limit and how many old versions a
  partner keeps, and whether to also allow a passphrase for a local copy of
  the secret.
- [ ] **Maintenance (policy above the protocol):** how often to challenge,
  when an atom counts as lost, when and how fast to repair, and how the
  owner is told.
- [ ] **Breaking a bond:** what counts as a breach, and what if a partner
  runs short of the reserved space?
- [ ] **Limits:** bandwidth, and what to serve to strangers.
- [ ] **Connectivity:** how two friends behind home routers reach each
  other.
- [ ] **Hash lookup:** can it be dropped, with the manifest recording who
  holds each fragment?
- [ ] **Accounting:** are direct bonds enough, or is a credit system
  needed?
- [ ] **Defaults:** fragment size, *n* and *k*, notice and grace periods.
- [ ] **Placement:** how fragments are spread across distinct locations,
  and how much more the important files weigh.
- [ ] **Implementation:** part of `stor`, or its own project? (A fragment
  is already a plain `stor` blob, which argues for building it in `stor`.
  It should not depend on contacc.)
- [ ] **Atom size:** 1 MiB is the shared default for now. Vet it against
  the real mix of small and large files (see
  [Vetting the 1 MiB atom](#vetting-the-1-mib-atom)).
- [ ] **Atom, stripe and index details:** the layering itself is agreed (see
  [Atoms, stripes and the index](#atoms-stripes-and-the-index)). Settle key
  handling, the cleaner and the index format.
- [ ] **Legal exposure:** what does a host risk by storing data it cannot
  read?

Still **proposals, not yet confirmed**: the challenge and witness design,
local trust, the list of operations, and the choice of cipher. (The key
scheme is agreed.)

## Build-out plan

The aim is to get enough of the lowest-level pieces working that a partial
system runs end to end, then build and deploy partial implementations early
and learn what only use shows. Nothing here is started; prototyping waits
until the lowest-level pieces are settled enough.

Each slice is a thin vertical cut, in the priority order above:

0. **Atom store and index, local.** The primitive (prove and verify one
   chunk against a root) comes from the sparse-verifier work in the `stor`
   stream, which also gives practical experience with the BLAKE3 library.
   On top of it: pack files into atoms, an index of extents, and a way to
   put files in and take them out (see [Presenting the
   store](#presenting-the-store-cli-and-fuse)). Then convert the existing
   archive. Hard links are no longer possible, because a file is no longer a
   standalone object.
1. **Local challenge, one machine.** Encrypt an atom, compute its root,
   serve a 1 KiB chunk with its proof and a signature, and verify it. Then
   delete part of the stored copy and measure how many challenges it takes
   to notice.
2. **Household.** Two nodes with one owner: store, list, fetch, challenge
   and repair, with no contract negotiation.
3. **Friends and family.** Add the two-party bond: propose, accept,
   reserved space, notice and grace periods, and address resolution.
4. **Client bridge.** A gateway for phones and laptops that encodes,
   encrypts and keeps the manifest.
5. **Strangers.** Anonymous brokering, witnesses and local trust.

Derived from contacc, by copying and attributing rather than depending on
it: request signing, signed address records, passphrase key storage with
Argon2id, share tokens and message delivery. Built on `stor`: the
content-addressed store and the sparse-verification metadata.

*Background: the new Freenet could carry discovery and signed reports, but
it does not provide anonymity itself
([comparison discussion](https://github.com/freenet/freenet-core/discussions/619)).*
