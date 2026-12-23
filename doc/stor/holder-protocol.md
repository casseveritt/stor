# Holder protocol (prototype)

A holder stores atoms for an owner. It sees only ciphertext and a root, never a
key or a plaintext byte. This is the prototype implemented by `atomstore.py serve`
and the `RemoteHolder` client in the same file. It is meant to be replaced by a real
network transport later; the operations and rules should carry over.

## Transport

Frames over a byte stream: a 4-byte big-endian header length, a JSON header
(which carries the operation, its arguments and the payload length `n`), then
`n` payload bytes. A holder process reads frames on stdin and writes frames on
stdout. The owner starts it directly (`proc:python atomstore.py serve --dir D`)
or through ssh (`proc:ssh host python atomstore.py serve --dir D`). In the ssh
case ssh does the authenticating and encrypting, so the prototype adds neither.

## Operations

| op | arguments | payload | reply |
|---|---|---|---|
| hello | | | protocol version, the holder's public key |
| stat | | | atom count, bytes, free space |
| has | list of roots | | which are stored |
| put | root, durable (default true) | one atom (1 MiB) | ok. Refused unless the BLAKE3 root of the payload equals `root`. With `durable` it is fsynced and committed before the reply; without, it counts as stored only after the next `sync`. Idempotent. |
| sync | | | ok, once every put since the last sync is durable |
| get | root | | the atom |
| delete | root | | ok; the atom is only marked, and released after the holder's hold period |
| challenge | root, chunk index, nonce | | signed proof: the chunk plus the sibling path to the root |

A holder refuses a put whose bytes do not match their name, and a put that is
not exactly one atom. It keeps its own map from root to (segment, slot); the
owner's index does not mirror it.

## Delete and the hold period

A `delete` marks an atom. The holder goes on serving and proving it, and releases
its space once the hold period has passed (at startup and after a `sync`). A
`put` of a marked atom clears the mark. The period is `DIR/hold_days` at the
holder, 90 if the file is absent. No request or command-line option changes it,
so a node, or whoever has taken one over, cannot shorten it.

That holds only if the node cannot reach the holder's files some other way. Its
ssh key should be allowed to run the holder program and nothing else (a forced
command in `authorized_keys`, ideally under a separate account). The prototype
does not set this up.

## Trust

The owner pins the holder's public key the first time it connects and refuses
a different key afterwards. A challenge response carries the holder's signature
over (root, chunk index, nonce, time); the owner checks the signature, the
nonce, the clock skew and the proof against the root it already has.

## Durability and batching

A durable put costs an fsync and a database commit, about 160 ms on a USB hard
disk, which limited copying to under 5 MB/s. Senders that move many atoms
(`move`, `stripe`, `repair`) therefore send non-durable puts and call `sync`
every 64 atoms, and record the atoms in their own index only after `sync`
returns. If the connection drops while puts are unsynced, the sender's `sync`
fails even if it reconnects, because the new holder process knows nothing
about those puts, and the sender discards the batch. This copies at about 16
MB/s on the same disk.

## Moving pieces to a holder

1. `move` copies pieces from one holder to another byte for byte (same salt,
   same root, no re-encryption) and records each in `moves`. The source copy
   stays and still counts as the piece's home.
2. `check` challenges each copy, adding one to its pass count, or resetting it
   to zero on a failure.
3. `finish` repeats the challenge once, then makes the new holder the piece's
   home and deletes the source copy, only for copies with at least `--passes`
   passes and an age of at least `--days`. It refuses a move that would put
   more than `n - k` pieces of a stripe at one site. The index points at the
   new home before the old copy is deleted.

A copy that fails a challenge has its pass count reset to zero and is never
finished. `move --redo-failed` deletes such a copy at the holder, forgets the
move and copies the piece again.

How many passes over how long is the node's policy, not part of this protocol.

## Limits of the prototype

- No authentication beyond ssh; any process that can run the command can use
  the holder, including `delete`.
- One request at a time, one atom per request.
- A holder answers a challenge by re-hashing the whole atom with the C core in
  `b3tree.c` (about 2 to 3 ms per atom), falling back to the pure-Python
  reference, about 1.2 s, only when no C compiler is available. Re-hashing means
  an honest holder with damage anywhere in an atom fails every challenge on it,
  whereas a holder that keeps a precomputed tree would answer only for
  undamaged chunks. Measured on a Pi (p.local): 300 challenges on real pieces
  in 9.6 s with a cold disk and 2.6 s warm.
- Quotas and accounting are not implemented (the server has a crude
  `--quota-gb`).
