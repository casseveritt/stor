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

Each file is stored as *n* fragments, any *k* of which rebuild it. You
host size × *n* / *k* bytes in return when a bond is equal. Plain copies
are the case *k* = 1.

| Your file | Scheme   | You host | Guaranteed to survive |
|-----------|----------|----------|-----------------------|
| 10 GB     | 3 copies | 30 GB    | 2 lost fragments      |
| 100 GB    | 2 copies | 200 GB   | 1 lost fragment       |
| 100 GB    | 4-of-8   | 200 GB   | 4 lost fragments      |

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

Fragment size is set per file and recorded in the manifest. A file larger
than *k* times that size is cut into segments, each coded into its own *n*
fragments. Small fragments repair and move more easily; large ones mean
fewer hashes to track.

Hosts see fragment sizes, so an unusual size can help identify which
fragments belong together. Software should default to one common size and
pad the last segment.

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
  it likes) as an implementation optimization. Atom size is its own local
  setting and does not appear on the wire.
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

**Recovery starts from one secret kept offline (proposal).** It restores
the node's identity and unlocks the manifest, which is itself stored in the
system. The proposal is that each partner keeps a copy. A few partners'
keys, written down with the secret, let you resolve their addresses
through any node you can reach. The grace period must be long enough to get
a replacement machine running.

**Repair needs the owner.** After a loss, the owner rebuilds the fragment
from any *k* others and encrypts it with a new key. Redundancy stays
reduced until the owner comes online. Whether a trusted friend could
repair without reading the data is an [open question](#open-questions).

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
| Atom size                | Local choice of the storing node | Nowhere on the wire        |
| Fragment size, *k*, *n*  | Set per file                     | Manifest                   |
| Encryption               | AES-256-GCM **(proposal; see below)** | Manifest |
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
do, and a Raspberry Pi 4 has no AES hardware, so ChaCha20-Poly1305 may be
the better default. Undecided.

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

Roughly in the order to take them. Repair comes first because it shapes
the manifest and recovery.

- [ ] **Repair:** what happens to lost fragments while the owner is away?
  Could a trusted friend repair without being able to read the data?
- [ ] **Manifest:** its format, versioning, and how often partners get a
  new copy. (It needs only roots and sizes; the upper-tree cache is derived
  and need not be stored.)
- [ ] **Recovery:** a secret written down, or a passphrase with escrow held
  by partners?
- [ ] **Maintenance:** how often to challenge, when a fragment counts as
  lost, and how the owner is told.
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
- [ ] **Legal exposure:** what does a host risk by storing data it cannot
  read?

Still **proposals, not yet confirmed**: the challenge and witness design,
local trust, the list of operations, and the choice of cipher.

## Build-out plan

The aim is to get enough of the lowest-level pieces working that a partial
system runs end to end, then build and deploy partial implementations early
and learn what only use shows. Nothing here is started; prototyping waits
until the lowest-level pieces are settled enough.

Each slice is a thin vertical cut, in the priority order above:

1. **Local challenge, one machine.** Encrypt a fragment, compute its
   BLAKE3 root, serve a 1 KiB chunk with its proof to the root and a
   signature, and verify it. Then delete part of the stored copy and
   measure how many challenges it takes to notice. This is the same work as
   the sample-first plan in [todo.md](todo.md), so it is shared with the
   sparse-verification stream.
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
