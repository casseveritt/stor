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
| put | root | one atom (1 MiB) | ok. Refused unless the BLAKE3 root of the payload equals `root`. Durable (fsynced) before the reply. Idempotent. |
| get | root | | the atom |
| delete | root | | ok; the slot's disk space is released |
| challenge | root, chunk index, nonce | | signed proof: the chunk plus the sibling path to the root |

A holder refuses a put whose bytes do not match their name, and a put that is
not exactly one atom. It keeps its own map from root to (segment, slot); the
owner's index does not mirror it.

## Trust

The owner pins the holder's public key the first time it connects and refuses
a different key afterwards. A challenge response carries the holder's signature
over (root, chunk index, nonce, time); the owner checks the signature, the
nonce, the clock skew and the proof against the root it already has.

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

How many passes over how long is the node's policy, not part of this protocol.

## Limits of the prototype

- No authentication beyond ssh; any process that can run the command can use
  the holder, including `delete`.
- One request at a time, one atom per request.
- A holder answers a challenge by re-hashing the atom with the pure-Python
  reference code, about 2.4 s per challenge on a PC. It also means an honest
  holder with damage anywhere in an atom fails every challenge on it, whereas a
  holder that keeps a precomputed tree would answer only for undamaged chunks.
- Quotas and accounting are not implemented (the server has a crude
  `--quota-gb`).
