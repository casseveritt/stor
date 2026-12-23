# Backup overlays

Status, 2026-12-22: agreed in outline. A first cut is in `scripts/overlay.py`:
any k, several holders per overlay, `init`, `sync`, `status`, `verify`
(rebuilds from holders only) and `challenge`. For k >= 2, groups are atoms
g*k to g*k+k-1 (a missing member counts as zeros) and each holder keeps one
parity position. It keeps the atom content hashes in the
ledger (so the base is unchanged), valid while the base atom's root is. Not
built: regrouping when a member of a group dies, scheduled syncs, restoring files
from the holder, and atom numbers that are never reused. Points marked **open**
have not been decided.

A node's base store holds every file as {k,n} = {1,1}: one copy, on the node.
Backups are *overlays* on that base. An overlay refers to base atoms and keeps
its own bookkeeping; adding, changing or dropping one does not rewrite the base
index. This replaces the prototype's approach, where `stripe` and `move` edit
the base index to record extra pieces.

## Three layers

- **Base** (the store's `index.db`): files, extents, atoms and the node's own
  copy. It changes: files are added, removed and modified, and atoms get
  repacked.
- **Policy** (one per overlay): what to protect (path prefixes in priority
  order), the code {k,n}, which holders, and a size limit.
- **Ledger** (one encrypted database per overlay): what is actually out there.
  For each piece: the content it covers, its position, the holder, the piece's
  root, and when it last passed or failed a challenge.

One `sync` command compares policy and base with the ledger and does what is
missing. It can be stopped and rerun.

## The rule that lets changes propagate

**A sealed atom's contents never change.** Every change to the base then comes
down to atoms appearing and atoms dying.

| Change in the base | What an overlay does |
|---|---|
| Files added | New atoms appear; `sync` copies them |
| Files deleted | Nothing until an atom has no live files |
| File modified | New contents go into new atoms; old ones may die |
| Repacking | New atoms are copied and confirmed before old ones are dropped |
| The node re-encrypts or repairs its own copy | Nothing; contents are the same |

`sync` compares the set of live atoms with each ledger. There is no change log
to lose or replay, and a missed run is caught by the next one.

## Identity and salts

The ledger keys on the **hash of the atom's plaintext**, not the atom number. A
number can come to mean something else (for instance after restoring an older
index).

A piece's salt is computed from the master secret, the holder's id and that
content hash, and the piece key is derived from the secret and the salt as
now. So each holder gets different ciphertext, and one key never encrypts two
different plaintexts. For a coded group the inputs are also k, the piece
position and the hashes of the member atoms. This changes the earlier rule of a
random salt per copy.

**What this does and does not rebuild.** A piece's root is the hash of its
ciphertext, so computing it needs the atom's contents. A lost ledger can be
rebuilt while the node still has its data (re-encrypt and ask each holder which
roots it has). After losing the node's disk it cannot be: **disaster recovery
needs the ledger**, so the ledger must be backed up with the base index.

## Coding and holders

- k = 1: every holder is another full copy. Add the holder to the policy and
  run `sync`.
- k >= 2: the ledger also records which atoms are grouped. A new holder takes
  the next piece position; existing pieces do not change (zfec parity at a
  fixed k does not depend on n, up to the n chosen for the encoder).
- The node is one site holding all the data pieces, so surviving its loss
  needs at least k pieces elsewhere. With k = 2 and one piece on each of three
  holders, the data survives losing the node and one of them, using 1.5 times
  the data remotely (two full copies would use 2 times).
- No site holds more than n - k pieces of a group.

A parity piece depends on every atom in its group. If a member dies, the node
keeps its bytes until a replacement group is written and confirmed, so whatever
discards dead atoms must consult the ledgers first. With k = 1 there is no such
tie.

## Removal

A dead atom stays on holders for a while before it is deleted, so an accidental
delete or ransomware on the node does not spread on the next `sync`.
The period is 90 days, with earlier deletion only on request (decided
2026-12-22). The holder enforces it (`holder-protocol.md`), so a node that has
been taken over cannot delete backups through the protocol.

## Repacking

Extents are (atom, offset, len), and a long extent runs on into the following
atom numbers, so a large file is one row. To move one end of a file, split the
extent: the head or tail can go to any offset in a new atom, and the interior
atoms are untouched, so overlays re-send nothing for them. A repacker must
split extents and never assume one per file. The reader handles several extents
per file, but that path has not run on real data (the importer writes one).

## Disaster recovery

Needed: the master secret, a snapshot of the base index and the ledgers. The
secret is never stored on a holder. The snapshot and ledgers are encrypted and
may be.

## Needed in the base before building

- A plaintext content hash per atom. The first `sync` can fill it in as it
  reads each atom.
- Atom numbers that are never reused (today the next one is the highest plus
  one, which reuses a number if the last atom is deleted).

## Open

- Sending changes to the base index snapshot without resending all of it (865 MB
  for the first full store).
- Where the policy and ledger files live, and their exact schema.
- How the master secret reaches other trusted hosts of the node.
- The first overlay is planned as k = 1 to one holder in the same house, with a
  size limit and a priority list. It is not set up.
