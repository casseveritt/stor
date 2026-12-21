# Index Format: Files, Atoms and Pieces (Draft)

*Status: draft, proposed 2026-12-15 and not yet agreed. This is the simple
first format for the layer **above** the storage protocol described in
[reciprocal-storage.md](reciprocal-storage.md). The protocol itself only
stores, fetches, challenges and deletes encrypted 1 MiB atoms. Nothing here
changes it, and the format can change without touching it. It is
self-contained and builds on the existing catalog in
[current-state.md](current-state.md).*

---

## What it is for

The index answers four questions:

1. Which bytes make up this file? (a path, then a list of extents)
2. Where is each atom stored, and under which key? (pieces)
3. Is each stored atom still good? (state and last check)
4. What must be found again after losing everything? (the superblock)

It is one SQLite database, an extension of the existing catalog. Tables are
added next to `relpaths`, which is unchanged.

## Terms

- **Atom.** 1 MiB of data, the unit of storage and hosting.
- **Logical atom.** A data atom numbered in one growing sequence, 0, 1, 2
  and so on. Files are laid out over logical atoms.
- **Stripe.** *k* consecutive logical atoms, coded into *n* stored atoms.
  A stripe records its first logical atom, so *k* and *n* may differ from
  stripe to stripe (chosen when the stripe is formed, so data wanting the
  same scheme is grouped together). Changing a scheme later means forming a
  new stripe over the same atoms. With *k* = 1 a stripe is a logical atom and its pieces are plain copies.
- **Piece.** One stored atom of a stripe: its position, ciphertext root, key
  salt, holder and site. Each piece is a distinct ciphertext under its own
  key. Only when *k* = 1 is a piece a copy of another.
- **Site.** A fixed physical location, labelled by the owner. Holders at the
  same site are assumed to be lost together.

The code is **systematic**: positions 0 to *k* − 1 of a stripe are the data
atoms themselves (encrypted), and positions *k* to *n* − 1 are the coded
atoms. A normal read needs only the data positions and never decodes.

## How the pieces fit

```
files (relpaths)          small files a, b, c       one large file d
                                 |                    |          |
                                 v                    v          v
logical atoms (1 MiB)         [atom 0]   [atom 1]                [atom 2]
                              '--- stripe 0: k=2, n=4 ---'   '- stripe 1: k=1, n=2 -'
                                 |  erasure code + encrypt        |
                                 v                                v
pieces (own key, own root)  data0  data1  par2  par3          data0  copy1
                            home   home   B     C             home   B
```

Files are packed into logical atoms. A stripe groups *k* atoms and codes
them into *n* pieces, each encrypted under its own key. The first *k*
pieces are the data itself, usually kept at your own site. The rest go to
partners at other sites, with no site holding more than *n* − *k* pieces of
a stripe. Partners see only pieces, never stripes or files. Different stripes
can use different *k* and *n*.

## Tables

```sql
create table meta (
  key   TEXT PRIMARY KEY,
  value
);
-- format_version, atom_size_log2 (20 = 1 MiB), created

create table relpaths (            -- unchanged from the existing catalog
  b3sum, relpath, created DATETIME DEFAULT CURRENT_TIMESTAMP,
  size INTEGER DEFAULT -1
);

create table files (
  b3sum  TEXT PRIMARY KEY,         -- plaintext BLAKE3, 64 hex chars, as in relpaths
  size   INTEGER NOT NULL
);
-- A row means "this content has been packed into atoms and has extents".
-- relpaths is the plaintext catalog; files is the packed subset, which lets
-- a resumable conversion tell what is done.

create table extents (
  b3sum  TEXT    NOT NULL,         -- which file (hex, as in relpaths)
  seq    INTEGER NOT NULL,         -- order within the file, from 0
  atom   INTEGER NOT NULL,         -- logical atom where this run starts
  offset INTEGER NOT NULL,         -- byte offset within that atom, 0 to 2^20 - 1
  len    INTEGER NOT NULL,         -- bytes; may run on into following atoms
  PRIMARY KEY (b3sum, seq)
);

create table stripes (
  stripe     INTEGER PRIMARY KEY,
  first_atom INTEGER NOT NULL UNIQUE,  -- first logical atom the stripe covers
  k          INTEGER NOT NULL,         -- may differ between stripes
  n          INTEGER NOT NULL
);

create table holders (             -- prototype: where each holder's pieces live
  id     TEXT PRIMARY KEY,
  path   TEXT NOT NULL,            -- a directory with segments/ ('' = the store directory itself), or proc:COMMAND
  site   TEXT NOT NULL,
  pubkey TEXT                      -- a process holder's key, pinned on first use
);

create table moves (               -- copies waiting to become a piece's home
  stripe INTEGER NOT NULL, pos INTEGER NOT NULL,
  dst TEXT NOT NULL,               -- the holder receiving the copy
  first_put INTEGER NOT NULL, passes INTEGER NOT NULL DEFAULT 0, fails INTEGER NOT NULL DEFAULT 0,
  last_pass INTEGER, last_fail INTEGER,
  PRIMARY KEY (stripe, pos)
);

create table atom_map (            -- local, rebuildable: where a stored piece lives at a holder
  holder TEXT NOT NULL,
  root   TEXT NOT NULL,
  seg    INTEGER NOT NULL,
  slot   INTEGER NOT NULL,
  PRIMARY KEY (holder, root)
);

create table pieces (
  stripe  INTEGER NOT NULL,
  pos     INTEGER NOT NULL,        -- 0 to n - 1; below k is a data atom
  root    TEXT    NOT NULL,        -- BLAKE3 root of the ciphertext, hex
  salt    BLOB    NOT NULL,        -- 16 bytes; key = KDF(master secret, salt)
  cipher  INTEGER NOT NULL DEFAULT 1,  -- 1 AES-256-CTR, 2 ChaCha20, 3 BLAKE3 keyed output
  holder  TEXT,                    -- a `holders.id`; in the prototype a store directory, later a partner's key
  site    TEXT,                    -- the holder's failure-domain label
  state   INTEGER NOT NULL,        -- 0 pending, 1 ok, 2 lost
  checked INTEGER,                 -- time of the last good challenge, or null
  PRIMARY KEY (stripe, pos)
);
```

An extent is a contiguous run of the logical byte stream, starting `offset`
bytes into logical atom `atom`. It may span any number of consecutive
logical atoms, so a large file written contiguously is a single row, and a
small file packed with others is one short row.

The sort order of `extents` and the order of packing are the packer's
business. The format does not constrain them.

## Reading a file

1. Look up `relpaths` for the path, then `files` for the size.
2. Read its `extents` in `seq` order.
3. For each extent, take the logical atoms it covers. Each is data position
   position `atom - first_atom` of the stripe with the greatest `first_atom` not
   above `atom` (`select ... from stripes where first_atom <= ? order by
   first_atom desc limit 1`). *k* may differ between stripes, so this is a
   lookup, not arithmetic.
4. Fetch that piece from its `holder`, check the ciphertext against `root`,
   derive the key from the master secret and `salt`, decrypt, and cut out
   the requested bytes.
5. If a data piece is lost or unreachable, fetch *k* other pieces of the
   stripe, decode, and continue.

A read at a byte offset in a file maps to one extent and one atom, which
suits a read-only mount: one fetched atom is also the read-ahead unit.

## Writing and changing

Atoms are immutable. Adding a file appends data to the logical stream,
opens new stripes when needed, and adds `files` and `extents` rows. Changing
or deleting a file removes or replaces its rows. Atoms nothing references
any more are reclaimed by a cleaner, which is a policy of the layer above,
not part of this format. The format records what is stored. It does not say
when to repair or reclaim.

A repair is a new `pieces` row (or an updated one) with a new `root`, `salt`
and `holder`, and the old row marked lost.

## Placement

The format records where each piece is and its site. The rule that uses it
is policy above the format, but it is simple enough to state here: **for
each site, the pieces of a stripe held there must not exceed *n* − *k***,
so losing any one site leaves at least *k* pieces. Your own storage is a
site like any other. Several devices in one house share one label.

Sites are fixed physical locations, and a holder is a device at one of
them. Mobile devices such as phones and laptops are clients, not holders.
They may cache atoms, but a cache is not a piece of any stripe and has no
row in `pieces`. The label is the owner's judgment, and the protocol never
verifies it.

## Encryption rules

- Every key encrypts one atom only. The key is derived from the master
  secret and the piece's random salt, and the nonce is fixed.
- **An atom is encrypted only once it is sealed**, meaning full or final.
  Any later change to its contents, and every repair, takes a fresh salt.
  Otherwise a partly filled atom whose padding was encrypted would expose
  the keystream and with it everything written afterwards.
- The cipher is recorded per piece (`cipher`), so owners can choose and
  migrate. A recovering machine must implement every id in the index. The
  default, 1 (AES-256-CTR), must always be supported.
- There is no authentication tag. Each atom's root in `pieces` authenticates
  it, and every read checks the ciphertext, or the requested range with its
  proof, against that root before decrypting.

## Versioning

`meta.format_version` starts at 1. A reader that does not know the version
refuses to open the database. New optional columns or tables may be added
within a version if readers can ignore them. Changing the meaning of an
existing column needs a new version.

## Backing up the index

The index is one SQLite file. It is stored like any other file: packed into
atoms, striped and encrypted, with its own rows. Those rows cannot live in
the file they describe, so they are kept in a separate record, the
**superblock**, as a filesystem keeps one:

| Field | Meaning |
|-------|---------|
| format version | of the superblock |
| generation | increases with each backed-up index |
| *k*, *n* | for the index file's stripes |
| pieces | for each stripe, each piece's position, root, salt and holder |
| index size | in bytes, so the end of the last atom is known |

The superblock is tens of KB for the current archive (the index is about 400
data atoms, so around 800 pieces at roughly 80 bytes each). It is stored as
an **ordinary atom** on each partner, so it is replicated, challenged and
counted in reserved space like any other. Each partner's copy is a distinct
ciphertext with its own salt.

What must be found again after a total loss is the newest superblock. That
is the job of the **slot** in the protocol (see
[reciprocal-storage.md](reciprocal-storage.md)): each partner holds one small
encrypted, signed item for the owner, containing the generation and the
root, salt and holder of that partner's copy of the newest superblock. The
slot is the mutable pointer, as a git branch head is. The superblock atoms
are the immutable objects it points to. How many old generations to keep, of
the slot at a partner and of the superblock and index atoms, is policy for
each node and not part of the format.

## Size

Rough figures for the current archive (304,969 files, 1,952 GB, about 1.86
million logical atoms):

- `extents`: most files are one contiguous run, so about 305,000 rows, on the
  order of 12 MB.
- `pieces`: about 3.7 million rows at two-fold redundancy, each roughly 100
  bytes (64-character hex root, 16-byte salt, holder, state, time), so on
  the order of 370 MB before database overhead.
- `files` and `relpaths`: as today, tens of MB.

Roughly 400 to 500 MB in all, which is small beside the data and loads into
memory on a Pi or a laptop. It will not fit on a microcontroller, which is
fine, since those are storage-only nodes and never hold the index.

## Left out for now

- Snapshot history and rollback.
- Signing the superblock, and anything else that needs recovery decided.
- Sharing an index between owners.
- Per-file attributes beyond what `relpaths` has (mode, owner, times).
- Compression, which would sit inside the packer, below this format.
- Any directory structure beyond `relpath` strings.

## Striping as built (2026-12-20)

`atomstore.py stripe` does striping in two stages. Regrouping turns runs of
`k` consecutive `{1,1}` stripes into one `{k,k}` stripe and only rewrites
`stripes` and `pieces` rows (the encrypted pieces do not move). Adding
parity reads each stripe's `k` data atoms, computes the parity pieces with
`zfec`, gives each its own salt and key, and stores them at a named holder
(a separate segment directory). Raising `n` later (say {2,4} to {2,6} with
a third holder) computes only the new positions, because `zfec` parity for
position `p` does not depend on `n`. A stripe whose atoms are fewer than `k`
at the end of the stream stays `{1,n}`, which is plain replication.
The placement rule is checked before anything changes: no holder's site
may hold more than `n - k` pieces of a stripe. Reads rebuild a missing or
bad piece from any `k` readable pieces of its stripe, and scrub checks every
piece against its root and every parity piece against a fresh encoding.
Opening an index made before this change adds the `holder` column to
`atom_map` and the implicit `local` holder.

## Open points

- Staging holders (built as a prototype, see `holder-protocol.md`). Pieces
  move to a remote holder as byte-for-byte copies; a `moves` table records
  the target holder, pass count and first and last pass times, and `finish`
  deletes the local copy only after a node-chosen number of passes over a
  minimum time. The remaining question is whether the pass policy needs to be
  recorded in the index or only held by the node.
- Whether `holder` should name the partner's public key, a local store, or
  both with a separate address cache.
- Whether `pieces` needs a `bond` reference for accounting, or whether the
  layer above derives that from `holder`.
- Whether extents should be keyed by logical byte offset instead of
  `(atom, offset)`. The two are equivalent. Byte offsets are simpler to
  compute, `(atom, offset)` simpler to read.
- How the cleaner picks atoms to rewrite, and what it does to the logical
  numbering.

## Review notes (2026-12-15), resolved 2026-12-20

- **Hash type.** The new tables use 64-character hex TEXT for `b3sum` and
  `root`, matching `relpaths` and every existing tool, so nothing needs
  converting. It costs some space (see [Size](#size)).
- **Reading by atom number.** Stripes record `first_atom`, and a reader
  finds a logical atom's stripe by range lookup, so *k* and *n* can differ
  per stripe.
- **`files` versus `relpaths`.** They are different: `files` is the set of
  contents already packed into atoms.
