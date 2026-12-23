#!/usr/bin/env python3
"""First importer and reader for the atom store described in
doc/stor/index-format.md and doc/stor/reciprocal-storage.md.

Scope of this first version (k = 1, n = 1): every stripe is one logical atom
with one local piece, no redundancy, no partners. Files from an existing stor
catalog are packed into 1 MiB atoms, each atom is encrypted under its own key
(master secret + random per-piece salt), and stored in 1 GiB segment files.
The old store is only read, never altered.

Layout of an atom store directory (--out):
    index.db            the index (index-format.md tables) plus atom_map
    seg/NNNNN            1024 slots of 1 MiB each, name is the zero-padded hex segment number
The master secret lives in a separate file (--secret), 32 random bytes in hex.
A throwaway secret is created on first use. Do not rely on it for real data
until recovery is built.

Commands:
    import   --catalog DB --files DIR --prefix P --out DIR --secret FILE [--plain-index]
    encrypt-index --out DIR --secret FILE   (convert a plain index.db to SQLCipher)
    ls       --out DIR [PREFIX]
    stat     --out DIR RELPATH
    get      --out DIR --secret FILE RELPATH DEST
    export   --out DIR --secret FILE [--prefix P] [--force] DEST
    mount    --out DIR --secret FILE MOUNTPOINT      (read-only FUSE, needs fusepy)
    verify   --out DIR --secret FILE [--sample N]
    stripe   --out DIR --secret FILE --k K --n N [--parity-dir D --parity-site S]
    serve    --dir DIR                                 (a holder process; speaks frames on stdin/stdout)
    addholder --out DIR --id ID [--site S] SPEC       (SPEC: a directory, or proc:COMMAND)
    place    --out DIR --sites H1,H2,... [--prefix P]   (spread each stripe's pieces over sites, in rotation)
    move     --out DIR --from H --to H2 [--limit N]    (copy pieces byte for byte; source stays)
    check    --out DIR [--sample N]                    (challenge the copies, count passes)
    finish   --out DIR --passes N --days D             (make the copy the home, delete the source)
    repair   --out DIR --secret FILE [--to HOLDER] [--dry-run]
    scrub    --out DIR --secret FILE [--sample N]
    info     --out DIR
"""
import argparse
import collections
import concurrent.futures
import json
import os
import queue
import re
import shlex
import struct
import subprocess
import sqlite3
try:
    import sqlcipher3 as sqlcipher  # optional: encrypted index
except ImportError:
    sqlcipher = None
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # reciprocal_challenge, blake3_tree

import blake3
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

ATOM = 1 << 20
SLOTS_PER_SEG = 1024
KEY_CONTEXT = "stor atom key 2026-12"
NONCE = bytes(16)
CIPHER_AES_CTR = 1
CIPHER_CHACHA20 = 2

SCHEMA = """
create table if not exists meta (key TEXT PRIMARY KEY, value);
create table if not exists relpaths (
  b3sum, relpath, created DATETIME DEFAULT CURRENT_TIMESTAMP,
  size INTEGER DEFAULT -1);
create table if not exists files (b3sum TEXT PRIMARY KEY, size INTEGER NOT NULL);
create table if not exists extents (
  b3sum TEXT NOT NULL, seq INTEGER NOT NULL, atom INTEGER NOT NULL,
  offset INTEGER NOT NULL, len INTEGER NOT NULL, PRIMARY KEY (b3sum, seq));
create table if not exists stripes (
  stripe INTEGER PRIMARY KEY, first_atom INTEGER NOT NULL UNIQUE,
  k INTEGER NOT NULL, n INTEGER NOT NULL);
create table if not exists pieces (
  stripe INTEGER NOT NULL, pos INTEGER NOT NULL, root TEXT NOT NULL,
  salt BLOB NOT NULL, cipher INTEGER NOT NULL DEFAULT 1, holder, site TEXT,
  state INTEGER NOT NULL, checked INTEGER, PRIMARY KEY (stripe, pos));
create table if not exists holders (
  id TEXT PRIMARY KEY, path TEXT NOT NULL, site TEXT NOT NULL, pubkey TEXT);
create table if not exists atom_map (
  holder TEXT NOT NULL, root TEXT NOT NULL, seg INTEGER NOT NULL, slot INTEGER NOT NULL,
  PRIMARY KEY (holder, root));
create table if not exists moves (
  stripe INTEGER NOT NULL, pos INTEGER NOT NULL, dst TEXT NOT NULL,
  first_put INTEGER NOT NULL, passes INTEGER NOT NULL DEFAULT 0, fails INTEGER NOT NULL DEFAULT 0,
  last_pass INTEGER, last_fail INTEGER, PRIMARY KEY (stripe, pos));
create index if not exists relpaths_b3 on relpaths(b3sum);
create index if not exists relpaths_rp on relpaths(relpath);
"""


def derive_key(secret, salt):
    return blake3.blake3(secret + salt, derive_key_context=KEY_CONTEXT).digest(32)


def crypt(cipher, key, data):
    if cipher == CIPHER_AES_CTR:
        c = Cipher(algorithms.AES(key), modes.CTR(NONCE))
    elif cipher == CIPHER_CHACHA20:
        c = Cipher(algorithms.ChaCha20(key, NONCE), mode=None)
    else:
        raise ValueError("unsupported cipher id %d" % cipher)
    e = c.encryptor()
    return e.update(data) + e.finalize()


def load_secret(path, create):
    if os.path.exists(path):
        return bytes.fromhex(open(path).read().strip())
    if not create:
        sys.exit("no secret file at %s" % path)
    s = os.urandom(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(s.hex() + "\n")
    print("created THROWAWAY secret at %s" % path, file=sys.stderr)
    return s


SQLITE_MAGIC = b"SQLite format 3\0"
INDEX_KEY_CONTEXT = "stor atomstore index key v1"


def index_key(secret):
    return blake3.blake3(secret, derive_key_context=INDEX_KEY_CONTEXT).digest(32)


def _keyed(path, secret):
    if sqlcipher is None:
        sys.exit("index.db is encrypted, which needs the sqlcipher3 module (pip install sqlcipher3-binary)")
    db = sqlcipher.connect(path)
    db.execute("pragma key = \"x'%s'\"" % index_key(secret).hex())
    try:
        db.execute("select count(*) from sqlite_master").fetchone()
    except sqlcipher.DatabaseError:
        sys.exit("cannot open %s: wrong secret, or not an index" % path)
    return db


def index_connect(out, secret=None, plain=False):
    """Open (or create) the store's index. A new index is encrypted with SQLCipher under a key
    derived from the master secret unless plain=True; an existing one is opened as it is (a file
    that does not start with the SQLite header is taken to be encrypted)."""
    path = os.path.join(out, "index.db")
    if os.path.exists(path) and os.path.getsize(path) > 0:
        with open(path, "rb") as f:
            encrypted = f.read(16) != SQLITE_MAGIC
    else:
        encrypted = not plain
    if not encrypted:
        return sqlite3.connect(path)
    if secret is None:
        sys.exit("the index is encrypted: pass --secret FILE")
    return _keyed(path, secret)


def opt_secret(a):
    """The master secret if the command was given one (commands that only touch the index
    need it only when the index is encrypted)."""
    f = getattr(a, "secret", None)
    return load_secret(f, False) if f else None


def migrate(db):
    """Bring an older index up to date: atom_map gains a holder column; the
    holders table has the implicit local holder (path '' means the store dir)."""
    cols = [r[1] for r in db.execute("pragma table_info(atom_map)")]
    if cols and "holder" not in cols:
        db.executescript("""
            create table atom_map_new (holder TEXT NOT NULL, root TEXT NOT NULL, seg INTEGER NOT NULL,
              slot INTEGER NOT NULL, PRIMARY KEY (holder, root));
            insert into atom_map_new select 'local', root, seg, slot from atom_map;
            drop table atom_map;
            alter table atom_map_new rename to atom_map;""")
    db.execute("create table if not exists holders (id TEXT PRIMARY KEY, path TEXT NOT NULL, site TEXT NOT NULL, pubkey TEXT)")
    if "pubkey" not in [r[1] for r in db.execute("pragma table_info(holders)")]:
        db.execute("alter table holders add column pubkey TEXT")
    db.execute("""create table if not exists moves (stripe INTEGER NOT NULL, pos INTEGER NOT NULL, dst TEXT NOT NULL,
        first_put INTEGER NOT NULL, passes INTEGER NOT NULL DEFAULT 0, fails INTEGER NOT NULL DEFAULT 0,
        last_pass INTEGER, last_fail INTEGER, PRIMARY KEY (stripe, pos))""")
    db.execute("insert or ignore into holders (id, path, site) values ('local', '', 'local')")
    db.commit()


def open_db(out, secret=None, plain=False):
    os.makedirs(os.path.join(out, "seg"), exist_ok=True)
    db = index_connect(out, secret, plain)
    cols = [r[1] for r in db.execute("pragma table_info(atom_map)")]
    if cols and "holder" not in cols:
        migrate(db)
    db.executescript(SCHEMA)
    migrate(db)
    db.execute("insert or ignore into meta values ('format_version', 1)")
    db.execute("insert or ignore into meta values ('atom_size_log2', 20)")
    db.commit()
    return db


def next_free_slot(db, holder):
    """First slot after the highest one ever allocated at this holder. Slots are never
    reused, so this stays right after repair leaves stale rows behind."""
    r = db.execute("select max(seg * ? + slot) from atom_map where holder=?", (SLOTS_PER_SEG, holder)).fetchone()[0]
    return 0 if r is None else r + 1


class Segments:
    """Slots of 1 MiB in 1 GiB segment files. Only the most recently used MAX_OPEN files are
    held open (a 2 TB store has 2,000 segments, more than the usual 1,024 descriptor limit); a
    segment with unsynced writes is fsynced before it is closed, so sync() still covers it."""

    MAX_OPEN = 32

    def __init__(self, out):
        self.dir = os.path.join(out, "seg")
        self.fds = collections.OrderedDict()  # seg -> fd, least recently used first
        self.dirty = set()
        self.lock = threading.Lock()

    def _fd(self, seg, create):  # call with the lock held
        fd = self.fds.get(seg)
        if fd is not None:
            self.fds.move_to_end(seg)
            return fd
        p = os.path.join(self.dir, "%05x" % seg)
        fd = os.open(p, os.O_RDWR | (os.O_CREAT if create else 0), 0o644)
        self.fds[seg] = fd
        while len(self.fds) > self.MAX_OPEN:
            old, ofd = self.fds.popitem(last=False)
            if old in self.dirty:
                os.fsync(ofd)
                self.dirty.discard(old)
            os.close(ofd)
        return fd

    def write(self, slot, data):
        seg, s = divmod(slot, SLOTS_PER_SEG)
        with self.lock:
            os.pwrite(self._fd(seg, True), data, s * ATOM)
            self.dirty.add(seg)

    def read(self, seg, s):
        with self.lock:
            data = os.pread(self._fd(seg, False), ATOM, s * ATOM)
        if len(data) != ATOM:
            raise IOError("short read at segment %d slot %d" % (seg, s))
        return data

    def punch(self, seg, s):
        with self.lock:
            punch_hole(self._fd(seg, False), s * ATOM, ATOM)
            self.dirty.add(seg)

    def sync(self):
        with self.lock:
            for seg in list(self.dirty):
                if seg in self.fds:
                    os.fsync(self.fds[seg])
                self.dirty.discard(seg)


class LocalHolder:
    """A holder that is a directory of segment files on this machine. Its map from root
    to (segment, slot) lives in the owner's index (atom_map)."""

    remote = False

    def __init__(self, db, hid, root_dir):
        self.db, self.hid, self.dir = db, hid, root_dir
        self.segs = Segments(root_dir)
        self.nxt = None

    def get(self, root):
        loc = self.db.execute("select seg, slot from atom_map where holder=? and root=?", (self.hid, root)).fetchone()
        if loc is None:
            raise IOError("not stored at %s" % self.hid)
        return self.segs.read(*loc)

    def put(self, root, data, durable=True):
        if self.nxt is None:
            os.makedirs(os.path.join(self.dir, "seg"), exist_ok=True)
            self.nxt = next_free_slot(self.db, self.hid)
        slot, self.nxt = self.nxt, self.nxt + 1
        self.segs.write(slot, data)
        self.db.execute("insert into atom_map values (?,?,?,?)", (self.hid, root, slot // SLOTS_PER_SEG, slot % SLOTS_PER_SEG))

    def delete(self, root):
        loc = self.db.execute("select seg, slot from atom_map where holder=? and root=?", (self.hid, root)).fetchone()
        self.db.execute("delete from atom_map where holder=? and root=?", (self.hid, root))
        if loc is not None:
            try:
                self.segs.punch(loc[0], loc[1])
            except OSError:
                pass

    def sync(self):
        self.segs.sync()

    def challenge(self, root, chunk=None):
        """A directory holder is read directly, so the 'challenge' is a full read checked against
        the root (there is no one to sign anything)."""
        try:
            ok = blake3.blake3(self.get(root)).hexdigest() == root
        except OSError as e:
            return False, str(e)
        return ok, "ok" if ok else "root mismatch"


def send_frame(w, header, payload=b""):
    h = json.dumps(dict(header, n=len(payload))).encode()
    w.write(struct.pack(">I", len(h)) + h + payload)
    w.flush()


def read_exact(r, n):
    first = r.read(n)
    if len(first) == n:
        return first  # the usual case for a whole atom: no second copy
    buf = bytearray(first)
    while len(buf) < n:
        b = r.read(n - len(buf))
        if not b:
            raise IOError("connection closed mid-frame")
        buf += b
    return bytes(buf)


def recv_frame(r):
    b = r.read(4)
    if not b:
        return None, None
    if len(b) < 4:
        b += read_exact(r, 4 - len(b))
    (hl,) = struct.unpack(">I", b)
    if hl > 1 << 20:
        raise IOError("frame header too large")
    hdr = json.loads(read_exact(r, hl))
    n = hdr.get("n", 0)
    if n > 2 * ATOM:
        raise IOError("frame payload too large")
    return hdr, read_exact(r, n)


PROTO = 1


class RemoteHolder:
    """A holder that is another process, reached over a pipe: a local subprocess, or ssh
    to another machine. The wire protocol is the same either way. Failures raise IOError
    so a down holder looks like a missing piece, and the stripe is read from the others."""

    remote = True
    WINDOW = 32  # puts in flight before waiting for a reply

    def __init__(self, db, hid, spec, pubkey):
        self.db, self.hid, self.spec, self.pubkey = db, hid, spec, pubkey
        self.p = None
        self.dead = None
        self.unsynced = False
        self.lost_batch = False
        self.outstanding = 0  # puts sent whose replies have not been read

    def connect(self):
        if self.dead:
            raise IOError(self.dead)
        if self.p and self.p.poll() is None:
            return
        if self.p is not None and self.unsynced:
            self.lost_batch = True  # the old process died holding puts nobody has synced
        try:
            self.p = subprocess.Popen(shlex.split(self.spec[len("proc:"):]), stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE, stderr=None)
            hdr, _ = self._call("hello")
        except (OSError, IOError, ValueError) as e:
            self.dead = "holder %s unreachable: %s" % (self.hid, e)
            raise IOError(self.dead)
        if hdr.get("proto") != PROTO:
            self.dead = "holder %s speaks protocol %s" % (self.hid, hdr.get("proto"))
            raise IOError(self.dead)
        if self.pubkey is None:
            self.pubkey = hdr["pubkey"]  # trust on first use, then pinned
            self.db.execute("update holders set pubkey=? where id=?", (self.pubkey, self.hid))
        elif self.pubkey != hdr["pubkey"]:
            self.dead = "holder %s presented a different key than the one pinned" % self.hid
            raise IOError(self.dead)
        self.info = hdr

    def _call(self, op, payload=b"", **kw):
        try:
            send_frame(self.p.stdin, dict(kw, op=op), payload)
            hdr, body = recv_frame(self.p.stdout)
        except (OSError, ValueError) as e:
            raise IOError("holder %s: %s" % (self.hid, e))
        if hdr is None:
            raise IOError("holder %s closed the connection" % self.hid)
        if not hdr.get("ok"):
            raise IOError("holder %s: %s" % (self.hid, hdr.get("err")))
        return hdr, body

    def put_nowait(self, root, data):
        """A non-durable put that does not wait for its reply, so several are on the wire at
        once. A refusal or a broken connection surfaces on a later call, at the latest in
        sync(), so as before nothing counts as stored until sync() returns."""
        self.connect()
        try:
            send_frame(self.p.stdin, dict(op="put", root=root, durable=False), data)
        except (OSError, ValueError) as e:
            self._abandon("holder %s: %s" % (self.hid, e))
        self.outstanding += 1
        self.unsynced = True
        while self.outstanding >= self.WINDOW:
            self._reap()

    def _reap(self):
        """Read the reply to the oldest put in flight."""
        try:
            hdr, _ = recv_frame(self.p.stdout)
        except (OSError, ValueError) as e:
            self._abandon("holder %s: %s" % (self.hid, e))
        if hdr is None:
            self._abandon("holder %s closed the connection" % self.hid)
        if not hdr.get("ok"):
            self._abandon("holder %s: %s" % (self.hid, hdr.get("err")))
        self.outstanding -= 1

    def _abandon(self, why):
        """A put in the pipeline failed: the batch is lost and replies no longer line up."""
        self.lost_batch = True
        self.dead = why
        raise IOError(why)

    def call(self, op, payload=b"", **kw):
        self.connect()
        while self.outstanding:
            self._reap()  # replies come in order, so the earlier ones first
        try:
            return self._call(op, payload, **kw)
        except IOError:
            if self.unsynced:
                self.lost_batch = True
            raise

    def get(self, root):
        return self.call("get", root=root)[1]

    def put(self, root, data, durable=True):
        """With durable=False the holder may keep the atom in memory and cache until sync():
        nothing sent since the last sync() counts as stored until sync() returns."""
        self.call("put", data, root=root, durable=durable)
        if not durable:
            self.unsynced = True

    def delete(self, root):
        self.call("delete", root=root)

    def has(self, roots):
        return self.call("has", roots=list(roots))[0]["have"]

    def stat(self):
        return self.call("stat")[0]

    def challenge(self, root, chunk=None):
        """Challenge the holder on one random 1 KiB chunk; returns (ok, reason). Needs only
        the root, which the owner already has."""
        import reciprocal_challenge as rc, blake3_tree as bt
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        if chunk is None:
            chunk = int.from_bytes(os.urandom(4), "big") % bt.ATOM_CHUNKS
        nonce = os.urandom(rc.NONCE_LEN)
        try:
            hdr, body = self.call("challenge", root=root, chunk=chunk, nonce=nonce.hex())
        except IOError as e:
            return False, str(e)
        resp = {"root": bytes.fromhex(hdr["root"]), "chunk_index": hdr["chunk"], "n_chunks": hdr["n_chunks"],
                "nonce": bytes.fromhex(hdr["nonce"]), "timestamp": hdr["timestamp"], "chunk_bytes": body,
                "siblings": [bytes.fromhex(x) for x in hdr["siblings"]], "signature": bytes.fromhex(hdr["signature"])}
        if hdr["chunk"] != chunk:
            return False, "answered a different chunk"
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(self.pubkey))
        return rc.verify_response(resp, bytes.fromhex(root), nonce, key)

    def sync(self):
        """Make every put since the last sync durable at the holder, or raise. If the connection
        dropped in between, the holder may have lost those puts, so this raises even though a
        fresh holder process would happily say yes."""
        if self.lost_batch:
            self.lost_batch = self.unsynced = False
            raise IOError("holder %s: connection lost with unsynced puts" % self.hid)
        if self.unsynced:
            self.call("sync")
            self.unsynced = False

    def close(self):
        if self.p and self.p.poll() is None:
            try:
                self.p.stdin.close()
                self.p.wait(timeout=5)
            except Exception:
                self.p.kill()


def read_checked(path, size, b3):
    """Read a file of at most one atom and check it against its size and BLAKE3 hash."""
    with open(path, "rb") as f:
        data = f.read()
    if len(data) != size:
        raise IOError("size mismatch for %s" % path)
    if blake3.blake3(data).hexdigest() != b3:
        raise IOError("hash mismatch for %s" % path)
    return data


def read_blocks(path, block=ATOM):
    with open(path, "rb") as f:
        while True:
            chunk = f.read(block)
            if not chunk:
                return
            yield chunk


class ReadAhead:
    """Reads a big file in 1 MiB blocks in a thread, a few blocks ahead of the consumer."""

    def __init__(self, path, depth=4):
        self.q = queue.Queue(depth)
        self.stop = False
        self.t = threading.Thread(target=self.run, args=(path,), daemon=True)
        self.t.start()

    def put(self, item):
        while not self.stop:
            try:
                self.q.put(item, timeout=0.2)
                return True
            except queue.Full:
                continue
        return False

    def run(self, path):
        try:
            for chunk in read_blocks(path):
                if not self.put(chunk):
                    return
            self.put(None)
        except BaseException as e:  # handed to the consumer
            self.put(e)

    def __iter__(self):
        return self

    def __next__(self):
        item = self.q.get()
        if item is None:
            raise StopIteration
        if isinstance(item, BaseException):
            raise item
        return item

    def close(self):
        self.stop = True
        self.t.join(timeout=5)


class Packer:
    """Streams file data into atoms. Large files start on an atom boundary.
    A file's rows are written to the index only once all its atoms are sealed."""

    def __init__(self, db, segs, secret, cipher, stats, straddle=False, tight=False, align=4096, threads=0):
        self.align = align
        self.threads = threads
        self.pool = concurrent.futures.ThreadPoolExecutor(threads) if threads else None
        self.inflight = collections.deque()  # (atom_id, slot, salt, future) in atom order
        self.max_inflight = max(2 * threads, 1)
        self.commit_every = 128 if threads else 64
        self.straddle = straddle
        self.tight = tight
        self.db, self.segs, self.secret, self.cipher, self.stats = db, segs, secret, cipher, stats
        r = db.execute("select max(first_atom + k) from stripes").fetchone()[0]
        self.next_atom = 0 if r is None else r
        self.next_slot = next_free_slot(db, "local")
        self.buf = bytearray()
        self.pending = []  # (last_atom, b3, size, extents, relpath_rows)
        self.since_commit = 0

    def _encrypt_write(self, data, salt, slot):
        """The independent part of sealing one atom, safe to run in a worker thread: encrypt under
        the atom's own key, name it by the root of its ciphertext, write it into its slot."""
        ct = crypt(self.cipher, derive_key(self.secret, salt), data)
        root = blake3.blake3(ct).hexdigest()
        self.segs.write(slot, ct)
        return root

    def _seal(self):
        atom_id = self.next_atom
        used = len(self.buf)
        self.stats["pad"] += ATOM - used
        data = bytes(self.buf) + bytes(ATOM - used)
        salt = os.urandom(16)
        slot = self.next_slot
        if self.pool:
            fut = self.pool.submit(self._encrypt_write, data, salt, slot)
        else:
            fut = concurrent.futures.Future()
            fut.set_result(self._encrypt_write(data, salt, slot))
        self.inflight.append((atom_id, slot, salt, fut))
        self.next_atom += 1
        self.next_slot += 1
        self.buf = bytearray()
        self.stats["atoms"] += 1
        self._drain(self.max_inflight)

    def _drain(self, limit):
        self._record(limit)
        if self.since_commit >= self.commit_every:
            self.commit()

    def _record(self, limit):
        """Record sealed atoms in the index, in atom order: those already done, and, while more
        than `limit` are in flight, wait for the oldest. A file's rows go in only after the last
        atom it touches is recorded."""
        while self.inflight and (len(self.inflight) > limit or self.inflight[0][3].done()):
            atom_id, slot, salt, fut = self.inflight.popleft()
            root = fut.result()
            self.db.execute("insert into atom_map values ('local',?,?,?)", (root, slot // SLOTS_PER_SEG, slot % SLOTS_PER_SEG))
            self.db.execute("insert into stripes values (?,?,1,1)", (atom_id, atom_id))
            self.db.execute("insert into pieces values (?,0,?,?,?,?,?,1,?)",
                            (atom_id, root, salt, self.cipher, "local", "local", int(time.time())))
            keep = []
            for p in self.pending:
                if p[0] <= atom_id:
                    self._insert_file(p)
                else:
                    keep.append(p)
            self.pending = keep
            self.since_commit += 1

    def _insert_file(self, p):
        _, b3, size, extents, rps = p
        self.db.execute("insert into files values (?,?)", (b3, size))
        self.db.executemany("insert into extents values (?,?,?,?,?)",
                            [(b3, i, a, o, l) for i, (a, o, l) in enumerate(extents)])
        self.db.executemany("insert into relpaths (b3sum, relpath, size) values (?,?,?)",
                            [(b3, rp, size) for rp in rps])
        self.stats["files"] += 1
        self.stats["bytes"] += size

    def commit(self):
        self._record(0)  # every atom submitted so far is written and recorded...
        self.segs.sync()  # ...and durable before the index says it exists
        self.db.commit()
        self.since_commit = 0

    def _align_start(self):
        pad = -len(self.buf) % self.align if self.buf else 0
        if not pad:
            return
        if len(self.buf) + pad >= ATOM:
            self._seal()
        else:
            self.buf += bytes(pad)
            self.stats["align_pad"] += pad

    def add_file(self, b3, size, path, relpaths, fut=None):
        """`fut`, if given, is a future for (data) of a file of at most one atom, already read and
        checked against its hash and size by a reader thread (it raises IOError if not)."""
        h = blake3.blake3()
        if size:
            self._align_start()
        if size <= ATOM:
            data = fut.result() if fut is not None else read_checked(path, size, b3)
            if self.straddle and size:
                atom, off = self.next_atom, len(self.buf)
                last = atom + (off + size - 1) // ATOM
                self.pending.append((last, b3, size, [(atom, off, size)], relpaths))
                view = memoryview(data)
                while len(view):
                    take = min(ATOM - len(self.buf), len(view))
                    self.buf += view[:take]
                    view = view[take:]
                    if len(self.buf) == ATOM:
                        self._seal()
                return
            if self.buf and len(self.buf) + size > ATOM:
                self._seal()
            atom, off = self.next_atom, len(self.buf)
            self.buf += data
            extents = [(atom, off, size)] if size else []
            if len(self.buf) == ATOM:
                self.pending.append((atom, b3, size, extents, relpaths))
                self._seal()
                return
            self.pending.append((atom, b3, size, extents, relpaths))
            return
        if self.buf and not self.tight:
            self._seal()
        start_atom, start_off = self.next_atom, len(self.buf)
        total = 0
        ra = ReadAhead(path) if self.threads else None
        try:
            for chunk in (ra if ra else read_blocks(path)):
                h.update(chunk)
                total += len(chunk)
                view = memoryview(chunk)
                while len(view):
                    take = min(ATOM - len(self.buf), len(view))
                    self.buf += view[:take]
                    view = view[take:]
                    if len(self.buf) == ATOM:
                        self._seal()
        finally:
            if ra:
                ra.close()
        if total != size or h.hexdigest() != b3:
            raise IOError("hash or size mismatch for %s (orphan atoms left)" % path)
        entry = (self.next_atom, b3, size, [(start_atom, start_off, size)], relpaths)
        if self.buf:
            self.pending.append(entry)  # tail shares the open atom
        else:
            # every atom of the file is already submitted; its rows go in when the last is recorded
            self.pending.append((self.next_atom - 1,) + entry[1:])
            self._drain(self.max_inflight)

    def finish(self):
        if self.buf:
            self._seal()
        self._record(0)
        for p in self.pending:
            self._insert_file(p)
        self.pending = []
        self.commit()
        if self.pool:
            self.pool.shutdown()


def cmd_import(a):
    secret = load_secret(a.secret, True)
    db = open_db(a.out, secret, a.plain_index)
    segs = Segments(a.out)
    src = sqlite3.connect("file:%s?mode=ro" % a.catalog, uri=True)
    prefix = a.prefix
    # One pass over the catalog: files in order of their first relpath, each with all its relpaths
    # under the prefix. (A lookup per file would scan the whole catalog every time: the source
    # catalog has no indexes, and that took 68 ms a file.)
    order, sizes, rps_by = [], {}, {}
    for b3, size, rel in src.execute(
            "select b3sum, size, relpath from relpaths where substr(relpath,1,?)=? order by relpath",
            (len(prefix), prefix)):
        if b3 not in rps_by:
            rps_by[b3] = []
            sizes[b3] = size
            order.append(b3)
        rps_by[b3].append(rel)
    rows = [(b3, sizes[b3], None) for b3 in order]
    done = {r[0] for r in db.execute("select b3sum from files")}
    stats = dict(atoms=0, files=0, bytes=0, pad=0, align_pad=0, skipped=0, errors=0)
    pk = Packer(db, segs, secret, a.cipher, stats, a.pack != "aligned", a.pack == "tight", a.align, threads=a.threads)
    todo = [r for r in rows if r[0] not in done]
    stats["skipped"] = len(rows) - len(todo)
    readers = concurrent.futures.ThreadPoolExecutor(max(1, a.threads)) if a.threads else None
    window = collections.deque()  # files being read ahead: (b3, size, path, future or None)
    window_bytes = 0
    nxt = 0
    t0 = time.time()
    for n in range(len(todo)):
        # keep a few small files read and checked ahead of the packer (about 8 MiB, at most 8 files)
        while readers and nxt < len(todo) and len(window) < 8 and window_bytes < 8 * ATOM:
            b3, size, _ = todo[nxt]
            path = os.path.join(a.files, b3[:2], b3)
            fut = readers.submit(read_checked, path, size, b3) if size <= ATOM else None
            window.append((b3, size, path, fut))
            window_bytes += size if fut else 0
            nxt += 1
        if readers:
            b3, size, path, fut = window.popleft()
            window_bytes -= size if fut else 0
        else:
            b3, size, _ = todo[n]
            path, fut = os.path.join(a.files, b3[:2], b3), None
        try:
            pk.add_file(b3, size, path, rps_by[b3], fut)
        except (IOError, OSError) as e:
            stats["errors"] += 1
            print("ERROR", e, file=sys.stderr)
        if n % 500 == 0:
            print("%d/%d files, %d atoms, %.0f s" % (n, len(todo), stats["atoms"], time.time() - t0), file=sys.stderr)
    if readers:
        readers.shutdown()
    pk.finish()
    dt = time.time() - t0
    atoms = stats["atoms"]
    print("imported %(files)d files, %(bytes)d bytes into %(atoms)d atoms; tail padding %(pad)d bytes, "
          "alignment padding %(align_pad)d bytes; skipped %(skipped)d; errors %(errors)d" % stats)
    if atoms:
        print("packing: %.1f%% of atom space is padding; %.1f s; %.1f MB/s" % (
            100.0 * (stats["pad"] + stats["align_pad"]) / (atoms * ATOM), dt, stats["bytes"] / 1e6 / max(dt, 1e-9)))


def stripe_for_atom(db, atom):
    r = db.execute("select stripe, first_atom, k, n from stripes where first_atom <= ? order by first_atom desc limit 1",
                   (atom,)).fetchone()
    if r is None or atom >= r[1] + r[2]:
        raise KeyError("no stripe for atom %d" % atom)
    return r


class Reader:
    def __init__(self, out, secret, db=None):
        self.out = out
        self.db = db or index_connect(out, secret)
        migrate(self.db)
        self.holders = {}
        self.secret = secret
        self.cache = {}
        self.cache_max = 16
        self.degraded = 0

    def holder_io(self, holder):
        if holder not in self.holders:
            r = self.db.execute("select path, pubkey from holders where id=?", (holder,)).fetchone()
            if r is None:
                raise IOError("unknown holder %r" % holder)
            if r[0].startswith("proc:"):
                self.holders[holder] = RemoteHolder(self.db, holder, r[0], r[1])
            else:
                self.holders[holder] = LocalHolder(self.db, holder, self.out if r[0] == "" else r[0])
        return self.holders[holder]

    def piece_plain(self, stripe, pos):
        """Plaintext of one stored piece, checked against its root. Raises IOError if it
        cannot be read or fails its root."""
        row = self.db.execute("select root, salt, cipher, holder from pieces where stripe=? and pos=?",
                              (stripe, pos)).fetchone()
        if row is None:
            raise IOError("no piece %d/%d" % (stripe, pos))
        root, salt, cipher, holder = row
        try:
            ct = self.holder_io(holder).get(root)
        except OSError as e:
            raise IOError("piece %d/%d unreadable at %s: %s" % (stripe, pos, holder, e))
        if blake3.blake3(ct).hexdigest() != root:
            raise IOError("piece %d/%d fails its root at %s" % (stripe, pos, holder))
        return crypt(cipher, derive_key(self.secret, salt), ct)

    def atom(self, atom):
        if atom in self.cache:
            pt = self.cache.pop(atom)
            self.cache[atom] = pt
            return pt
        stripe, first, k, n = stripe_for_atom(self.db, atom)
        pos = atom - first
        try:
            pt = self.piece_plain(stripe, pos)
            blocks = {atom: pt}
        except IOError as first_err:
            blocks = self.decode_stripe(stripe, first, k, n, first_err)
            pt = blocks[atom]
        for a, b in blocks.items():
            self.cache[a] = b
        while len(self.cache) > self.cache_max:
            self.cache.pop(next(iter(self.cache)))
        return pt

    def decode_stripe(self, stripe, first, k, n, why):
        """Rebuild the data atoms of a stripe from any k readable pieces."""
        import zfec
        have, idx = [], []
        for pos in range(n):
            if len(have) == k:
                break
            try:
                have.append(self.piece_plain(stripe, pos))
                idx.append(pos)
            except IOError:
                continue
        if len(have) < k:
            raise IOError("stripe %d lost: only %d of %d needed pieces readable (%s)" % (stripe, len(have), k, why))
        data = zfec.Decoder(k, n).decode(have, idx)
        self.degraded += 1
        return {first + i: bytes(data[i]) for i in range(k)}

    def read_range(self, b3, offset, size):
        """Bytes [offset, offset+size) of the file b3, without reading the rest."""
        out = []
        pos = 0  # file offset where the current extent starts
        for atom, off, ln in self.extents(b3):
            if offset < pos + ln and size > 0:
                rel = max(offset - pos, 0)
                take = min(ln - rel, size)
                a, o = atom + (off + rel) // ATOM, (off + rel) % ATOM
                while take > 0:
                    n = min(take, ATOM - o)
                    out.append(self.atom(a)[o:o + n])
                    take -= n
                    size -= n
                    offset += n
                    a += 1
                    o = 0
            pos += ln
            if size <= 0:
                break
        return b"".join(out)

    def extents(self, b3):
        if not hasattr(self, "_ext"):
            self._ext = {}
        if b3 not in self._ext:
            if len(self._ext) > 4096:
                self._ext.clear()
            self._ext[b3] = self.db.execute(
                "select atom, offset, len from extents where b3sum=? order by seq", (b3,)).fetchall()
        return self._ext[b3]

    def read_file(self, b3):
        h = blake3.blake3()
        for atom, off, ln in self.extents(b3):
            while ln > 0:
                data = self.atom(atom)
                take = min(ln, ATOM - off)
                piece = data[off:off + take]
                h.update(piece)
                yield piece
                ln -= take
                atom += 1
                off = 0
        self.last = h.hexdigest()


def lookup(db, relpath):
    r = db.execute("select b3sum, size from relpaths where relpath=?", (relpath,)).fetchone()
    if r is None:
        sys.exit("no such relpath: %s" % relpath)
    return r


def cmd_ls(a):
    db = index_connect(a.out, opt_secret(a))
    p = a.prefix or ""
    for rp, sz in db.execute("select relpath, size from relpaths where substr(relpath,1,?)=? order by relpath",
                             (len(p), p)):
        print("%12d  %s" % (sz, rp))


def cmd_stat(a):
    db = index_connect(a.out, opt_secret(a))
    b3, size = lookup(db, a.relpath)
    print("b3sum", b3, "size", size)
    for e in db.execute("select seq, atom, offset, len from extents where b3sum=? order by seq", (b3,)):
        print("extent seq=%d atom=%d offset=%d len=%d" % e)
    print("other relpaths:", [r[0] for r in db.execute("select relpath from relpaths where b3sum=?", (b3,))])


def cmd_get(a):
    rd = Reader(a.out, load_secret(a.secret, False))
    b3, size = lookup(rd.db, a.relpath)
    with open(a.dest, "wb") as f:
        for piece in rd.read_file(b3):
            f.write(piece)
    if rd.last != b3:
        sys.exit("HASH MISMATCH after reading %s" % a.relpath)
    print("ok", a.relpath, size)


def cmd_verify(a):
    rd = Reader(a.out, load_secret(a.secret, False))
    rows = rd.db.execute("select b3sum, size from files order by b3sum").fetchall()
    if a.sample:
        import random
        rows = random.sample(rows, min(a.sample, len(rows)))
    bad, t0, nb = 0, time.time(), 0
    for i, (b3, size) in enumerate(rows):
        n = 0
        try:
            for piece in rd.read_file(b3):
                n += len(piece)
            ok = rd.last == b3 and n == size
        except IOError as e:
            ok = False
            print("UNREADABLE", b3, e, file=sys.stderr, flush=True)
        nb += n
        if not ok:
            bad += 1
            print("BAD", b3, file=sys.stderr, flush=True)
        if (i + 1) % 500 == 0:
            dt = time.time() - t0
            print("%d/%d files, %d bytes, %.0f s (%.1f MB/s); bad so far: %d" % (
                i + 1, len(rows), nb, dt, nb / 1e6 / max(dt, 1e-9), bad), file=sys.stderr, flush=True)
    dt = time.time() - t0
    print("verified %d files (%d bytes) in %.1f s (%.1f MB/s); bad: %d; stripes rebuilt from parity: %d" % (
        len(rows), nb, dt, nb / 1e6 / max(dt, 1e-9), bad, rd.degraded), flush=True)
    sys.exit(1 if bad else 0)


def safe_rel(rel):
    parts = [p for p in rel.split("/") if p not in ("", ".")]
    if not parts or ".." in parts:
        raise ValueError("unsafe relpath %r" % rel)
    return os.path.join(*parts)


def cmd_export(a):
    """Materialize files under a relpath prefix into DEST, checking every file's hash.
    A file with several relpaths is written once and hardlinked for the others."""
    rd = Reader(a.out, load_secret(a.secret, False))
    prefix = a.prefix or ""
    rows = rd.db.execute(
        "select relpath, b3sum, size from relpaths where substr(relpath,1,?)=? order by b3sum, relpath",
        (len(prefix), prefix)).fetchall()
    n = nb = skipped = links = bad = 0
    first = {}
    t0 = time.time()
    for rel, b3, size in rows:
        dest = os.path.join(a.dest, safe_rel(rel))
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        if os.path.lexists(dest):
            if not a.force and os.path.getsize(dest) == size:
                skipped += 1
                first.setdefault(b3, dest)
                continue
            os.unlink(dest)
        if b3 in first:
            try:
                os.link(first[b3], dest)
                links += 1
                continue
            except OSError:
                pass
        tmp = dest + ".part"
        with open(tmp, "wb") as f:
            for piece in rd.read_file(b3):
                f.write(piece)
        if rd.last != b3:
            bad += 1
            os.unlink(tmp)
            print("HASH MISMATCH", rel, file=sys.stderr)
            continue
        os.rename(tmp, dest)
        first[b3] = dest
        n += 1
        nb += size
    dt = time.time() - t0
    print("exported %d files (%d bytes), %d hardlinks, %d skipped, %d bad, in %.1f s" % (n, nb, links, skipped, bad, dt))
    sys.exit(1 if bad else 0)


def cmd_mount(a):
    """Read-only FUSE mount of the stored files, by relpath. Needs fusepy."""
    import errno
    import stat as st
    try:
        from fuse import FUSE, FuseOSError, Operations
    except ImportError:
        sys.exit("needs fusepy: pip install fusepy (and libfuse2)")
    rd = Reader(a.out, load_secret(a.secret, False))
    mtime = int(os.path.getmtime(os.path.join(a.out, "index.db")))
    files, dirs = {}, {"": set()}
    for rel, b3, size in rd.db.execute("select relpath, b3sum, size from relpaths"):
        parts = [p for p in rel.split("/") if p]
        if not parts:
            continue
        path = "/".join(parts)
        files[path] = (b3, size)
        parent = ""
        for i, name in enumerate(parts):
            cur = "/".join(parts[:i + 1])
            dirs.setdefault(parent, set()).add(name)
            if i < len(parts) - 1:
                dirs.setdefault(cur, set())
            parent = cur

    class AtomFS(Operations):
        def _p(self, path):
            return path.strip("/")

        def getattr(self, path, fh=None):
            p = self._p(path)
            if p in dirs and p not in files:
                return dict(st_mode=st.S_IFDIR | 0o555, st_nlink=2 + len(dirs[p]), st_mtime=mtime, st_atime=mtime, st_ctime=mtime)
            if p in files:
                return dict(st_mode=st.S_IFREG | 0o444, st_nlink=1, st_size=files[p][1], st_mtime=mtime, st_atime=mtime, st_ctime=mtime)
            raise FuseOSError(errno.ENOENT)

        def readdir(self, path, fh):
            p = self._p(path)
            if p not in dirs:
                raise FuseOSError(errno.ENOENT)
            return [".", ".."] + sorted(dirs[p])

        def open(self, path, flags):
            if flags & (os.O_WRONLY | os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_TRUNC):
                raise FuseOSError(errno.EROFS)
            if self._p(path) not in files:
                raise FuseOSError(errno.ENOENT)
            return 0

        def read(self, path, size, offset, fh):
            b3, fsize = files[self._p(path)]
            if offset >= fsize:
                return b""
            try:
                return rd.read_range(b3, offset, min(size, fsize - offset))
            except (IOError, KeyError):
                raise FuseOSError(errno.EIO)

        def statfs(self, path):
            return dict(f_bsize=ATOM, f_frsize=ATOM, f_blocks=0, f_bfree=0, f_bavail=0, f_files=len(files))

    print("mounting %d files from %s at %s (read-only); unmount with fusermount -u" % (len(files), a.out, a.mountpoint))
    FUSE(AtomFS(), a.mountpoint, foreground=not a.background, ro=True, nothreads=True, fsname="atomstore")


def drop_cache(out):
    d = os.path.join(out, "seg")
    for name in os.listdir(d):
        fd = os.open(os.path.join(d, name), os.O_RDONLY)
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
        os.close(fd)


def cmd_bench(a):
    import random
    import statistics
    secret = load_secret(a.secret, False)
    rng = random.Random(a.seed)
    # pick the same files (by b3sum) for every store
    common = None
    for out in a.out:
        db = index_connect(out, secret)
        s = {r[0] for r in db.execute("select b3sum from files where size > 0 and size <= ?", (a.max_size,))}
        common = s if common is None else common & s
    picks = rng.sample(sorted(common), min(a.n, len(common)))
    for out in a.out:
        rd = Reader(out, secret)
        spans = {b: (lambda e: len({e[0] + (e[1] + e[2] - 1) // ATOM}) and (e[1] + e[2] - 1) // ATOM + 1)(
            rd.db.execute("select atom, offset, len from extents where b3sum=? order by seq", (b,)).fetchone())
            for b in picks}
        drop_cache(out)
        times = {1: [], 2: []}
        for b in picks:
            rd.cache = {}
            t = time.perf_counter()
            for _ in rd.read_file(b):
                pass
            times[spans[b]].append((time.perf_counter() - t) * 1000)
        print(out)
        for k in (1, 2):
            v = sorted(times[k])
            if v:
                print("  %d-atom files: n=%d  mean %.1f ms  median %.1f ms  p95 %.1f ms" % (
                    k, len(v), statistics.mean(v), v[len(v) // 2], v[int(len(v) * 0.95) - 1]))
        allv = [x for k in times for x in times[k]]
        print("  all: mean %.1f ms over %d files" % (statistics.mean(allv), len(allv)))


def site_counts(db, stripe):
    out = {}
    for (site,) in db.execute("select site from pieces where stripe=?", (stripe,)):
        out[site] = out.get(site, 0) + 1
    return out


def atoms_for_prefixes(db, prefixes):
    """Sorted logical atom ids that hold any byte of a file whose relpath starts with one of
    the prefixes."""
    atoms = set()
    for pre in prefixes:
        for atom, off, ln in db.execute(
                "select e.atom, e.offset, e.len from extents e join (select distinct b3sum from relpaths "
                "where substr(relpath, 1, ?) = ?) r on r.b3sum = e.b3sum", (len(pre), pre)):
            if ln > 0:
                atoms.update(range(atom + off // ATOM, atom + (off + ln - 1) // ATOM + 1))
    return sorted(atoms)


def _convert_run(db, run, k):
    """Replace k consecutive {1,1} stripes (atoms `run`) by one {k,k} stripe, reusing pieces."""
    old = []
    for atom in run:
        r = db.execute("select stripe from stripes where first_atom=? and k=1 and n=1", (atom,)).fetchone()
        old.append(r[0])
    pieces = [db.execute("select root, salt, cipher, holder, site, state, checked from pieces "
                         "where stripe=? and pos=0", (o,)).fetchone() for o in old]
    first = run[0]
    db.executemany("delete from pieces where stripe=?", [(o,) for o in old])
    db.executemany("delete from stripes where stripe=?", [(o,) for o in old])
    db.execute("insert into stripes values (?,?,?,?)", (first, first, k, k))
    for pos, pc in enumerate(pieces):
        db.execute("insert into pieces values (?,?,?,?,?,?,?,?,?)", (first, pos) + tuple(pc))


def regroup(db, k, atoms=None):
    """Turn runs of k consecutive {1,1} stripes into one {k,k} stripe, reusing the existing
    pieces. Metadata only: no data moves. With `atoms` (sorted atom ids), only those atoms
    are regrouped; a run that does not fill the last stripe borrows the next (or else the
    previous) unselected {1,1} atom, a free upgrade for it, and if there is none the atom
    stays alone. Returns (groups made, atoms left alone)."""
    single = {r[0] for r in db.execute("select first_atom from stripes where k=1 and n=1")}
    if atoms is None:
        want = sorted(single)
    else:
        want = [x for x in atoms if x in single]
    groups, alone, used, i = 0, [], set(), 0
    while i < len(want):
        j = i
        while j + 1 < len(want) and want[j + 1] == want[j] + 1:
            j += 1
        run = want[i:j + 1]
        i = j + 1
        n_full = len(run) // k
        for c in range(n_full):
            chunk = run[c * k:(c + 1) * k]
            _convert_run(db, chunk, k)
            used.update(chunk)
            groups += 1
        rest = run[n_full * k:]
        if rest:
            need = k - len(rest)
            fwd = [rest[-1] + d for d in range(1, need + 1)]
            back = [rest[0] - d for d in range(need, 0, -1)]
            if atoms is not None and all(a in single and a not in used for a in fwd):
                _convert_run(db, rest + fwd, k)
                used.update(rest + fwd)
                groups += 1
            elif atoms is not None and all(a in single and a not in used for a in back):
                _convert_run(db, back + rest, k)
                used.update(back + rest)
                groups += 1
            else:
                alone.extend(rest)
    db.commit()
    return groups, alone


def stripes_covering(db, atoms):
    """(stripe, first_atom, k, n) for every stripe that contains one of the sorted atoms."""
    out, ai = [], 0
    for stripe, first, k, n in db.execute("select stripe, first_atom, k, n from stripes order by first_atom"):
        while ai < len(atoms) and atoms[ai] < first:
            ai += 1
        if ai < len(atoms) and atoms[ai] < first + k:
            out.append((stripe, first, k, n))
    return out


def cmd_stripe(a):
    import zfec
    secret = load_secret(a.secret, False)
    db = open_db(a.out, secret)
    k, parity = a.k, a.n - a.k
    if parity < 0 or k < 1:
        sys.exit("need n >= k >= 1")
    if a.n > 255:
        sys.exit("n must be at most 255")
    if parity > 0 and (not a.parity_dir or not a.parity_site):
        sys.exit("--parity-dir and --parity-site are needed to add parity")
    # placement rule, checked before anything changes: the local site holds k pieces of a
    # {k,k} stripe, and the new site would hold up to parity of them; no site may hold more
    # than n - k.
    if parity > 0 and not a.allow_weak:
        worst = max(k if k > 1 else 1, parity)
        if worst > parity:
            sys.exit("placement: the local site would hold %d pieces of each stripe but only %d may be lost "
                     "(n - k = %d); use a larger n or --allow-weak" % (worst, parity, parity))
    # stage 1: regroup {1,1} stripes into {k,k}
    selected = None
    if a.prefix:
        selected = atoms_for_prefixes(db, a.prefix)
        if not selected:
            sys.exit("no files under those prefixes")
        print("selected %d atoms for %d prefix(es)" % (len(selected), len(a.prefix)))
    if k > 1:
        g, alone = regroup(db, k, selected)
        print("regrouped %d groups of %d atoms into {%d,%d} stripes (metadata only)%s" % (
            g, k, k, k, ", %d atoms left alone" % len(alone) if alone else ""))
    if parity == 0:
        return
    # register the parity holder
    pdir = a.parity_dir if a.parity_dir.startswith("proc:") else os.path.abspath(a.parity_dir)
    if not pdir.startswith("proc:"):
        os.makedirs(os.path.join(pdir, "seg"), exist_ok=True)
    r = db.execute("select path, site from holders where id=?", (a.parity_site,)).fetchone()
    if r and (r[0] != pdir or r[1] != a.parity_site):
        sys.exit("holder %s already registered at %s" % (a.parity_site, r[0]))
    db.execute("insert or ignore into holders (id, path, site) values (?,?,?)", (a.parity_site, pdir, a.parity_site))
    db.commit()
    # placement check: no site may hold more than n - k pieces of a stripe
    if selected is None:
        stripes = db.execute("select stripe, first_atom, k, n from stripes where n < k + ? order by first_atom",
                             (parity,)).fetchall()
    else:
        # only the stripes the selection touches, and only those of this k (or a lone atom, which
        # becomes a replicated {1,n} stripe); other stripes keep the scheme they have
        stripes = [r for r in stripes_covering(db, selected) if r[2] in (k, 1) and r[3] < r[2] + parity]
    for stripe, first, sk, sn in stripes[:1] + stripes[-1:]:
        counts = site_counts(db, stripe)
        counts[a.parity_site] = counts.get(a.parity_site, 0) + (sk + parity - sn)
        worst = max(counts.values())
        if worst > parity and not a.allow_weak:
            sys.exit("placement: a site would hold %d pieces of stripe %d but only %d may be lost "
                     "(n - k = %d); use a larger n, more parity sites, or --allow-weak" % (worst, stripe, parity, parity))
    rd = Reader(a.out, secret, db=db)
    pio = rd.holder_io(a.parity_site)
    made = done = 0
    t0 = time.time()
    for stripe, first, sk, sn in stripes:
        want = list(range(sn, sk + parity))
        data = [rd.atom(first + i) for i in range(sk)]
        blocks = zfec.Encoder(sk, sk + parity).encode(data, want)
        for pos, blk in zip(want, blocks):
            salt = os.urandom(16)
            ct = crypt(a.cipher, derive_key(secret, salt), bytes(blk))
            root = blake3.blake3(ct).hexdigest()
            pio.put(root, ct, durable=False)
            db.execute("insert into pieces values (?,?,?,?,?,?,?,1,?)",
                       (stripe, pos, root, salt, a.cipher, a.parity_site, a.parity_site, int(time.time())))
            made += 1
        db.execute("update stripes set n=? where stripe=?", (sk + parity, stripe))
        done += 1
        if done % 64 == 0:
            pio.sync()
            db.commit()
        if done % 500 == 0:
            print("%d/%d stripes, %d parity pieces, %.0f s" % (done, len(stripes), made, time.time() - t0), file=sys.stderr)
    pio.sync()
    db.commit()
    dt = time.time() - t0
    print("added %d parity pieces to %d stripes at holder %s in %.1f s" % (made, done, a.parity_site, dt))


def punch_hole(fd, off, length):
    """Give the space of one released slot back to the filesystem (Linux, ext4)."""
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        libc.fallocate.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_longlong, ctypes.c_longlong]
        return libc.fallocate(fd, 3, off, length) == 0  # FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE
    except Exception:
        return False


def frames_ahead(r, depth=32, workers=2):
    """Yield (header, payload, root) from a stream of request frames, reading ahead and hashing
    the atoms of puts in worker threads while the caller is busy writing. Order is preserved;
    root is None for anything but a put. A broken stream raises in the caller."""
    q = queue.Queue(depth)
    pool = concurrent.futures.ThreadPoolExecutor(workers)

    def read():
        try:
            while True:
                hdr, body = recv_frame(r)
                if hdr is None:
                    break
                root = pool.submit(lambda b: blake3.blake3(b).hexdigest(), body) if hdr.get("op") == "put" else None
                q.put((hdr, body, root))
            q.put(None)
        except BaseException as e:
            q.put(e)

    threading.Thread(target=read, daemon=True).start()
    while True:
        item = q.get()
        if item is None:
            return
        if isinstance(item, BaseException):
            raise item
        hdr, body, root = item
        yield hdr, body, root.result() if root else None


def cmd_serve(a):
    """A holder process: stores atoms by root and answers get, has, put, delete and
    challenge over stdin/stdout. Run it directly, or as `ssh host ... serve --dir D`;
    ssh then does the authenticating. It never sees a key or a plaintext byte.

    A delete only marks an atom. The holder keeps serving it and releases it after the hold
    period: DIR/hold_days, 90 if there is no such file. There is deliberately no command-line
    option or protocol request for this, so whoever asks for a delete cannot shorten it."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization as ser
    import reciprocal_challenge as rc, blake3_tree as bt
    import b3native
    native = b3native.available() and not a.no_native
    print("holder: %s proofs" % ("native C" if native else "pure-Python (slow)"), file=sys.stderr)
    d = os.path.abspath(a.dir)
    os.makedirs(os.path.join(d, "seg"), exist_ok=True)
    kp = os.path.join(d, "holder.key")
    if os.path.exists(kp):
        key = Ed25519PrivateKey.from_private_bytes(open(kp, "rb").read())
    else:
        key = Ed25519PrivateKey.generate()
        fd = os.open(kp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, key.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption()))
        os.close(fd)
    pub = key.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw).hex()
    db = sqlite3.connect(os.path.join(d, "holder.db"))
    db.execute("create table if not exists atom_map (root TEXT PRIMARY KEY, seg INTEGER NOT NULL, slot INTEGER NOT NULL)")
    if "deleted" not in [r[1] for r in db.execute("pragma table_info(atom_map)")]:
        db.execute("alter table atom_map add column deleted INTEGER")  # when a delete was asked for
    db.commit()
    hf = os.path.join(d, "hold_days")
    hold = float(open(hf).read()) if os.path.exists(hf) else 90.0
    segs = Segments(d)
    r = db.execute("select max(seg * ? + slot) from atom_map", (SLOTS_PER_SEG,)).fetchone()[0]
    nxt = 0 if r is None else r + 1
    rin = sys.stdin.buffer
    rout = os.fdopen(os.dup(1), "wb")
    os.dup2(2, 1)  # anything printed by mistake goes to stderr, never into the frames
    quota = a.quota_gb * 10**9 if a.quota_gb else None
    dirty = False
    puts = 0
    count = db.execute("select count(*) from atom_map").fetchone()[0]

    def purge():
        """Release atoms whose hold has run out."""
        nonlocal count
        gone = db.execute("select root, seg, slot from atom_map where deleted is not null and deleted <= ?",
                          (int(time.time() - hold * 86400),)).fetchall()
        for root, seg, slot in gone:
            db.execute("delete from atom_map where root=?", (root,))
        db.commit()
        for root, seg, slot in gone:
            segs.punch(seg, slot)
        count -= len(gone)

    purge()

    def loc_of(root):
        return db.execute("select seg, slot from atom_map where root=?", (root,)).fetchone()

    for hdr, body, body_root in frames_ahead(rin):
        op = hdr.get("op")
        try:
            out, payload = {"ok": True}, b""
            if op == "hello":
                out.update(proto=PROTO, pubkey=pub, native=native)
            elif op == "stat":
                held = db.execute("select count(*) from atom_map where deleted is not null").fetchone()[0]
                vs = os.statvfs(d)
                out.update(count=count, bytes=count * ATOM, free=vs.f_bavail * vs.f_frsize,
                           held=held, hold_days=hold)
            elif op == "has":
                out["have"] = [loc_of(x) is not None for x in hdr["roots"]]
            elif op == "put":
                root = hdr["root"]
                if len(body) != ATOM:
                    raise ValueError("an atom is exactly %d bytes" % ATOM)
                if body_root != root:
                    raise ValueError("root mismatch: refusing to store what does not match its name")
                if loc_of(root) is not None:  # already here; wanted again, so no longer to be released
                    db.execute("update atom_map set deleted=null where root=?", (root,))
                    if hdr.get("durable", True):
                        db.commit()
                    else:
                        dirty = True
                else:
                    if quota is not None and (count + 1) * ATOM > quota:
                        raise ValueError("quota reached")
                    segs.write(nxt, body)
                    db.execute("insert into atom_map (root, seg, slot) values (?,?,?)",
                               (root, nxt // SLOTS_PER_SEG, nxt % SLOTS_PER_SEG))
                    nxt += 1
                    count += 1
                    if hdr.get("durable", True):
                        segs.sync()  # durable before we say yes
                        db.commit()
                    else:
                        dirty = True  # held until the sender's sync
                    puts += 1
                    if a.die_after_puts and puts >= a.die_after_puts:
                        os._exit(1)  # testing: die with the batch unsynced and uncommitted
            elif op == "sync":
                segs.sync()
                db.commit()
                dirty = False
                purge()
            elif op == "get":
                loc = loc_of(hdr["root"])
                if loc is None:
                    raise KeyError("not stored")
                payload = segs.read(*loc)
            elif op == "delete":
                db.execute("update atom_map set deleted=? where root=? and deleted is null",
                           (int(time.time()), hdr["root"]))
                db.commit()
            elif op == "challenge":
                loc = loc_of(hdr["root"])
                if loc is None:
                    raise KeyError("not stored")
                data = segs.read(*loc)
                nonce = bytes.fromhex(hdr["nonce"])
                if native:
                    root, cvs, nch = b3native.hash_cvs(data)  # re-hashes the whole atom: damage anywhere is seen
                    if not 0 <= hdr["chunk"] < nch:
                        raise ValueError("no such chunk")
                    siblings = b3native.proof(cvs, nch, hdr["chunk"])
                    chunk_bytes = data[hdr["chunk"] * bt.CHUNK_LEN:(hdr["chunk"] + 1) * bt.CHUNK_LEN]
                else:
                    chunks = [data[i:i + bt.CHUNK_LEN] for i in range(0, len(data), bt.CHUNK_LEN)]
                    nch = len(chunks)
                    root = bt.subtree_cv(chunks, 0, is_root=True)
                    chunk_bytes, siblings = bt.chunk_proof(chunks, 0, hdr["chunk"])
                ts = int(time.time())
                sig = key.sign(rc._signed_message(root, hdr["chunk"], nonce, ts))
                out.update(root=root.hex(), chunk=hdr["chunk"], n_chunks=nch, nonce=hdr["nonce"], timestamp=ts,
                           siblings=[x.hex() for x in siblings], signature=sig.hex())
                payload = chunk_bytes
            else:
                raise ValueError("unknown op %r" % op)
        except Exception as e:
            out, payload = {"ok": False, "err": "%s: %s" % (type(e).__name__, e)}, b""
        send_frame(rout, out, payload)


def cmd_addholder(a):
    """Register a holder. SPEC is a directory, or `proc:COMMAND` for a holder process."""
    db = open_db(a.out, opt_secret(a))
    spec = a.spec if a.spec.startswith("proc:") else os.path.abspath(a.spec)
    r = db.execute("select path, site from holders where id=?", (a.id,)).fetchone()
    if r and r[0] != spec:
        sys.exit("holder %s is already registered at %s" % (a.id, r[0]))
    db.execute("insert or ignore into holders (id, path, site) values (?,?,?)", (a.id, spec, a.site or a.id))
    db.commit()
    rd = Reader(a.out, None, db=db)
    io = rd.holder_io(a.id)
    if io.remote:
        st = io.stat()
        db.commit()
        print("holder %s registered, key pinned %s..., holds %d atoms, %.1f GB free, %s proofs" % (
            a.id, io.pubkey[:16], st["count"], st["free"] / 1e9, "native" if io.info.get("native") else "pure-Python"))
        io.close()
    else:
        print("holder %s registered at %s" % (a.id, spec))


def flush_moves(db, dst):
    """The copies must be durable at the holder before the index says they exist."""
    try:
        dst.sync()
    except IOError as e:
        db.rollback()
        sys.exit("holder did not confirm the last batch (%s); nothing from it was recorded, run move again" % e)
    db.commit()


def cmd_move(a):
    """Copy pieces from one holder to another, byte for byte (same salt, same root), and
    record each in `moves`. The source copy stays. `check` then challenges the new copy,
    and `finish` deletes the source copy once it has passed enough times."""
    db = index_connect(a.out, opt_secret(a))
    rd = Reader(a.out, None, db=db)
    for h in (a.src, a.dst):
        if db.execute("select 1 from holders where id=?", (h,)).fetchone() is None:
            sys.exit("unknown holder %r (see addholder)" % h)
    src, dst = rd.holder_io(a.src), rd.holder_io(a.dst)
    if a.redo_failed:
        # copies that failed a challenge and have not passed since: drop the bad remote copy and
        # forget the move, so the piece is copied again below
        redo = db.execute("select m.stripe, m.pos, p.root from moves m join pieces p using (stripe, pos) "
                          "where m.dst=? and m.fails > 0 and m.passes = 0", (a.dst,)).fetchall()
        for stripe, pos, root in redo:
            try:
                dst.delete(root)
            except IOError as e:
                print("could not delete the bad copy of stripe %d pos %d: %s" % (stripe, pos, e), file=sys.stderr)
            db.execute("delete from moves where stripe=? and pos=?", (stripe, pos))
        db.commit()
        print("%d failed copies dropped for a fresh copy" % len(redo))
    rows = db.execute("select stripe, pos, root from pieces where holder=? and (stripe, pos) not in "
                      "(select stripe, pos from moves) order by stripe, pos", (a.src,)).fetchall()
    if a.limit:
        rows = rows[:a.limit]
    done = failed = nb = 0
    t0 = time.time()
    for stripe, pos, root in rows:
        try:
            ct = src.get(root)
            if blake3.blake3(ct).hexdigest() != root:
                raise IOError("source copy fails its root")
            dst.put(root, ct, durable=False)
        except IOError as e:
            failed += 1
            print("MOVE FAILED stripe %d pos %d: %s" % (stripe, pos, e), file=sys.stderr)
            continue
        db.execute("insert into moves (stripe, pos, dst, first_put) values (?,?,?,?)", (stripe, pos, a.dst, int(time.time())))
        done += 1
        nb += len(ct)
        if done % 64 == 0:
            flush_moves(db, dst)
    flush_moves(db, dst)
    dt = time.time() - t0
    print("copied %d pieces (%d bytes) from %s to %s, %d failed, %.1f s (%.1f MB/s)" % (
        done, nb, a.src, a.dst, failed, dt, nb / 1e6 / max(dt, 1e-9)))
    sys.exit(1 if failed else 0)


def cmd_place(a):
    """Spread the pieces of multi-piece stripes over the given holders, one position per site in
    rotation (stripe i, position p goes to site (i + p) mod number of sites), by copying each piece
    that is not already where the plan wants it. The copies wait in `moves` like any other, for
    `check` and `finish`. Refuses a plan that puts more than n - k pieces of a stripe at one site."""
    db = index_connect(a.out, opt_secret(a))
    rd = Reader(a.out, None, db=db)
    sites = a.sites.split(",")
    info = {}
    for h in sites:
        r = db.execute("select site from holders where id=?", (h,)).fetchone()
        if r is None:
            sys.exit("unknown holder %r (see addholder)" % h)
        info[h] = r[0]
    stripes = db.execute("select stripe, first_atom, k, n from stripes where n > k or k > 1 order by first_atom").fetchall()
    if a.prefix:
        want = {r[0] for r in stripes_covering(db, atoms_for_prefixes(db, a.prefix))}
        stripes = [r for r in stripes if r[0] in want]
    if not stripes:
        sys.exit("no stripes to place")
    plan, bad = [], 0
    for idx, (stripe, first, k, n) in enumerate(stripes):
        per_site = {}
        for pos in range(n):
            h = sites[(idx + pos) % len(sites)]
            per_site[info[h]] = per_site.get(info[h], 0) + 1
            plan.append((stripe, pos, h))
        if max(per_site.values()) > n - k and not a.allow_weak:
            bad += 1
    if bad:
        sys.exit("placement: %d of %d stripes would put more than n - k pieces at one site with %d sites; "
                 "use more sites or --allow-weak" % (bad, len(stripes), len(sites)))
    todo = []
    pending = {(r[0], r[1]) for r in db.execute("select stripe, pos from moves")}
    for stripe, pos, h in plan:
        root, holder = db.execute("select root, holder from pieces where stripe=? and pos=?", (stripe, pos)).fetchone()
        if holder != h and (stripe, pos) not in pending:
            todo.append((stripe, pos, root, holder, h))
    if a.limit:
        todo = todo[:a.limit]
    done = failed = nb = 0
    dirty = set()
    t0 = time.time()
    for stripe, pos, root, src, dst in todo:
        try:
            ct = rd.holder_io(src).get(root)
            if blake3.blake3(ct).hexdigest() != root:
                raise IOError("source copy fails its root")
            rd.holder_io(dst).put(root, ct, durable=False)
        except IOError as e:
            failed += 1
            print("PLACE FAILED stripe %d pos %d: %s" % (stripe, pos, e), file=sys.stderr)
            continue
        dirty.add(dst)
        db.execute("insert into moves (stripe, pos, dst, first_put) values (?,?,?,?)", (stripe, pos, dst, int(time.time())))
        done += 1
        nb += len(ct)
        if done % 64 == 0:
            for h in dirty:
                flush_moves(db, rd.holder_io(h))
            dirty.clear()
    for h in dirty:
        flush_moves(db, rd.holder_io(h))
    db.commit()
    print("%d stripes planned over %d sites: copied %d pieces (%d bytes), %d already in place, %d failed, %.1f s" % (
        len(stripes), len(sites), done, nb, len(plan) - len(todo) if not a.limit else 0, failed, time.time() - t0))
    sys.exit(1 if failed else 0)


def cmd_check(a):
    """Challenge every copy that is waiting in `moves`; count passes and failures. A failure
    resets the pass count to zero."""
    db = index_connect(a.out, opt_secret(a))
    rd = Reader(a.out, None, db=db)
    rows = db.execute("select m.stripe, m.pos, m.dst, p.root from moves m join pieces p using (stripe, pos) "
                      "order by m.stripe, m.pos").fetchall()
    if a.sample:
        import random
        rows = random.sample(rows, min(a.sample, len(rows)))
    ok = bad = 0
    t0 = time.time()
    for stripe, pos, dst, root in rows:
        good, why = rd.holder_io(dst).challenge(root)
        now = int(time.time())
        if good:
            ok += 1
            db.execute("update moves set passes=passes+1, last_pass=? where stripe=? and pos=?", (now, stripe, pos))
        else:
            bad += 1
            db.execute("update moves set passes=0, fails=fails+1, last_fail=? where stripe=? and pos=?", (now, stripe, pos))
            print("CHALLENGE FAILED stripe %d pos %d at %s: %s" % (stripe, pos, dst, why), file=sys.stderr)
        if (ok + bad) % 64 == 0:
            db.commit()
    db.commit()
    dist = db.execute("select passes, count(*) from moves group by passes order by passes").fetchall()
    print("challenged %d copies: %d passed, %d failed, %.1f s; pass counts now %s" % (len(rows), ok, bad, time.time() - t0, dist))
    sys.exit(1 if bad else 0)


def cmd_finish(a):
    """Make the new holder the piece's home and delete the source copy, for every move with
    at least --passes passes and an age of at least --days. Refuses a move that would break
    the placement rule."""
    db = index_connect(a.out, opt_secret(a))
    rd = Reader(a.out, None, db=db)
    cutoff = int(time.time() - a.days * 86400)
    rows = db.execute("select m.stripe, m.pos, m.dst, p.root, p.holder from moves m join pieces p using (stripe, pos) "
                      "where m.passes >= ? and m.first_put <= ? order by m.stripe, m.pos", (a.passes, cutoff)).fetchall()
    waiting = db.execute("select count(*) from moves").fetchone()[0] - len(rows)
    done = refused = 0
    for stripe, pos, dst, root, src in rows:
        site = db.execute("select site from holders where id=?", (dst,)).fetchone()[0]
        k, n = db.execute("select k, n from stripes where stripe=?", (stripe,)).fetchone()
        counts = {}
        for p2, st in db.execute("select pos, site from pieces where stripe=?", (stripe,)):
            counts[site if p2 == pos else st] = counts.get(site if p2 == pos else st, 0) + 1
        if max(counts.values()) > n - k and not a.allow_weak:
            refused += 1
            print("PLACEMENT refused for stripe %d pos %d: %s would hold %d pieces, only %d may be lost" % (
                stripe, pos, site, counts[site], n - k), file=sys.stderr)
            continue
        good, why = rd.holder_io(dst).challenge(root)  # one last look before the source goes
        if not good:
            refused += 1
            print("FINAL CHALLENGE FAILED stripe %d pos %d: %s" % (stripe, pos, why), file=sys.stderr)
            continue
        if a.dry_run:
            done += 1
            continue
        db.execute("update pieces set holder=?, site=?, checked=? where stripe=? and pos=?", (dst, site, int(time.time()), stripe, pos))
        db.execute("delete from moves where stripe=? and pos=?", (stripe, pos))
        db.commit()  # the index points at the new home before the old copy goes
        try:
            rd.holder_io(src).delete(root)
        except IOError as e:
            print("source delete failed (harmless, a cleaner can reclaim it): %s" % e, file=sys.stderr)
        db.commit()
        done += 1
    print("%s %d moves; %d refused, %d still waiting for more passes or age" % (
        "would finish" if a.dry_run else "finished", done, refused, waiting))
    sys.exit(1 if refused else 0)


def cmd_repair(a):
    """Find pieces that are missing or fail their root, rebuild each from any k good
    pieces of its stripe, and write it back under a fresh salt (and so a fresh key and
    root) into a new slot. The index row changes only after the new piece is synced."""
    import zfec
    secret = load_secret(a.secret, False)
    db = index_connect(a.out, opt_secret(a))
    rd = Reader(a.out, secret, db=db)
    target = None
    if a.to:
        r = db.execute("select path, site from holders where id=?", (a.to,)).fetchone()
        if r is None:
            sys.exit("unknown holder %r (add it with `stripe` first)" % a.to)
        target = (a.to, r[1])
    stripes = db.execute("select stripe, first_atom, k, n from stripes order by first_atom").fetchall()
    if a.sample:
        import random
        stripes = random.sample(stripes, min(a.sample, len(stripes)))
    touched = set()
    scanned = broken = fixed = lost = refused = 0
    t0 = time.time()
    for stripe, first, k, n in stripes:
        scanned += 1
        plain, bad = {}, []
        for pos in range(n):
            try:
                plain[pos] = rd.piece_plain(stripe, pos)
            except IOError:
                bad.append(pos)
        if not bad:
            continue
        broken += len(bad)
        if len(plain) < k:
            lost += 1
            print("LOST stripe %d: %d of %d needed pieces readable" % (stripe, len(plain), k), file=sys.stderr)
            continue
        if target:
            kept = [r[0] for pos in plain for r in [db.execute("select site from pieces where stripe=? and pos=?", (stripe, pos)).fetchone()]]
            counts = {}
            for site in kept + [target[1]] * len(bad):
                counts[site] = counts.get(site, 0) + 1
            if max(counts.values()) > n - k and not a.allow_weak:
                refused += len(bad)
                print("PLACEMENT refused for stripe %d: %s would hold %d pieces, only %d may be lost" % (
                    stripe, target[1], counts[target[1]], n - k), file=sys.stderr)
                continue
        if a.dry_run:
            continue
        if all(i in plain for i in range(k)):
            data = [plain[i] for i in range(k)]
        else:
            idx = sorted(plain)[:k]
            data = [bytes(b) for b in zfec.Decoder(k, n).decode([plain[i] for i in idx], idx)]
        parity_bad = [p for p in bad if p >= k]
        enc = dict(zip(parity_bad, zfec.Encoder(k, n).encode(data, parity_bad))) if parity_bad else {}
        for pos in bad:
            blk = bytes(data[pos]) if pos < k else bytes(enc[pos])
            old = db.execute("select cipher, holder, site from pieces where stripe=? and pos=?", (stripe, pos)).fetchone()
            cipher, holder, site = old
            if target:
                holder, site = target
            salt = os.urandom(16)
            ct = crypt(cipher, derive_key(secret, salt), blk)
            root = blake3.blake3(ct).hexdigest()
            try:
                rd.holder_io(holder).put(root, ct, durable=False)
            except IOError as e:
                refused += 1
                print("PUT FAILED stripe %d pos %d: %s" % (stripe, pos, e), file=sys.stderr)
                continue
            touched.add(holder)
            db.execute("update pieces set root=?, salt=?, cipher=?, holder=?, site=?, state=1, checked=? where stripe=? and pos=?",
                       (root, salt, cipher, holder, site, int(time.time()), stripe, pos))
            fixed += 1
        if fixed and fixed % 64 < len(bad):
            for h in touched:
                rd.holder_io(h).sync()
            db.commit()
    for h in touched:
        rd.holder_io(h).sync()
    db.commit()
    print("%s %d stripes: %d bad pieces found, %d rebuilt, %d stripes lost, %d refused by placement, %.1f s" % (
        "dry run over" if a.dry_run else "repaired", scanned, broken, fixed, lost, refused, time.time() - t0))
    sys.exit(1 if (lost or refused) else 0)


def cmd_scrub(a):
    """Check every stored piece against its root, and every parity piece against a fresh
    encoding of the stripe's data pieces."""
    import zfec
    rd = Reader(a.out, load_secret(a.secret, False))
    stripes = rd.db.execute("select stripe, first_atom, k, n from stripes order by first_atom").fetchall()
    if a.sample:
        import random
        stripes = random.sample(stripes, min(a.sample, len(stripes)))
    pieces = bad = parity_bad = lost_stripes = 0
    t0 = time.time()
    for stripe, first, k, n in stripes:
        plain, missing = {}, []
        for pos in range(n):
            try:
                plain[pos] = rd.piece_plain(stripe, pos)
                pieces += 1
            except IOError as e:
                bad += 1
                missing.append(pos)
                print("BAD piece", stripe, pos, e, file=sys.stderr)
        if len(plain) < k:
            lost_stripes += 1
            continue
        if n > k and all(i in plain for i in range(k)):
            enc = zfec.Encoder(k, n).encode([plain[i] for i in range(k)], [p for p in range(k, n) if p in plain])
            for p, e in zip([p for p in range(k, n) if p in plain], enc):
                if bytes(e) != plain[p]:
                    parity_bad += 1
                    print("PARITY MISMATCH", stripe, p, file=sys.stderr)
    print("scrubbed %d stripes, %d pieces readable, %d bad pieces, %d parity mismatches, %d stripes below k, %.1f s" % (
        len(stripes), pieces, bad, parity_bad, lost_stripes, time.time() - t0))
    sys.exit(1 if (bad or parity_bad or lost_stripes) else 0)


def cmd_encrypt_index(a):
    """Convert a plain index.db to an encrypted one in place. The plain file is kept as
    index.db.plain; delete it yourself once the new one has been checked."""
    secret = load_secret(a.secret, False)
    path = os.path.join(a.out, "index.db")
    with open(path, "rb") as f:
        if f.read(16) != SQLITE_MAGIC:
            sys.exit("index.db is not a plain SQLite file; nothing to do")
    for ext in ("-journal", "-wal"):
        if os.path.exists(path + ext):
            sys.exit("%s%s exists: an import or other command is using or has crashed on this index" % (path, ext))
    if sqlcipher is None:
        sys.exit("needs the sqlcipher3 module")
    tmp = path + ".enc"
    if os.path.exists(tmp):
        os.remove(tmp)
    db = sqlcipher.connect(path)
    db.execute("attach database ? as enc key \"x'%s'\"" % index_key(secret).hex(), (tmp,))
    db.execute("select sqlcipher_export('enc')")
    db.execute("detach database enc")
    db.close()
    old, new = sqlite3.connect(path), _keyed(tmp, secret)
    tables = [r[0] for r in old.execute("select name from sqlite_master where type='table'")]
    bad = 0
    for t in tables:
        x = old.execute('select count(*) from "%s"' % t).fetchone()[0]
        y = new.execute('select count(*) from "%s"' % t).fetchone()[0]
        print("%-12s %10d %s" % (t, x, "ok" if x == y else "MISMATCH %d" % y))
        bad += x != y
    if sorted(r for r in old.execute("select type,name,sql from sqlite_master")) != \
            sorted(r for r in new.execute("select type,name,sql from sqlite_master")):
        print("schema MISMATCH")
        bad += 1
    old.close(); new.close()
    if bad:
        os.remove(tmp)
        sys.exit("conversion failed the check; index.db unchanged")
    os.rename(path, path + ".plain")
    os.rename(tmp, path)
    print("index.db is now encrypted; the plain copy is index.db.plain (%d bytes)" % os.path.getsize(path + ".plain"))


def cmd_info(a):
    db = index_connect(a.out, opt_secret(a))
    q = lambda s: db.execute(s).fetchone()[0]
    print("files", q("select count(*) from files"), "relpaths", q("select count(*) from relpaths"),
          "data atoms", q("select coalesce(sum(k),0) from stripes"), "extents", q("select count(*) from extents"))
    print("data bytes", q("select coalesce(sum(size),0) from files"),
          "data atom bytes", q("select coalesce(sum(k),0) from stripes") * ATOM)
    print("stripes by scheme:", db.execute("select k, n, count(*) from stripes group by k, n order by k, n").fetchall())
    print("pieces by holder:", db.execute("select holder, site, count(*) from pieces group by holder, site").fetchall())
    print("stripes breaking the placement rule (a site holds more than n - k pieces):", db.execute(
        "select count(*) from (select stripe, site, count(*) c from pieces group by stripe, site) p "
        "join stripes s using (stripe) where s.n > s.k and p.c > s.n - s.k").fetchone()[0])
    print("index.db bytes", os.path.getsize(os.path.join(a.out, "index.db")))
    for hid, path in db.execute("select id, path from holders order by id").fetchall():
        if path.startswith("proc:"):
            continue
        r = slot_report(db, hid, a.out if path == "" else path)
        if r:
            print("holder %s slots: %d referenced; %d orphans holding data nothing refers to (%.1f MiB, %d of them "
                  "past the last referenced slot, which the next import reuses); %d unreferenced empty slots (released or never written)" % (
                      (hid,) + r))


def slot_report(db, hid, base):
    """Compare the slots a holder's segment files hold with the slots the index refers to.
    Returns (referenced, orphans, orphan MiB, orphans past the last referenced slot, empty slots) or None if there are no segment files.
    Orphans are unreferenced slots below the end of a segment file that still hold data; while an
    import is running, its uncommitted atoms show up here."""
    sdir = os.path.join(base, "seg")
    if not os.path.isdir(sdir):
        return None
    sizes = {}
    for f in os.listdir(sdir):
        if re.fullmatch(r"[0-9a-f]{5}", f):
            sizes[int(f, 16)] = os.path.getsize(os.path.join(sdir, f))
    if not sizes:
        return None
    end = max(seg * SLOTS_PER_SEG + (sz + ATOM - 1) // ATOM for seg, sz in sizes.items())
    refd = [r[0] for r in db.execute("select seg * ? + slot from atom_map where holder=? order by 1", (SLOTS_PER_SEG, hid))]
    last = refd[-1] if refd else -1
    orphans = tail = holes = 0
    fds = {}
    try:
        def gap_slots():
            prev = -1
            for r in refd + [end]:
                for slot in range(prev + 1, r):
                    yield slot
                prev = max(prev, r)
        for slot in gap_slots():
            seg, s = divmod(slot, SLOTS_PER_SEG)
            if seg not in sizes or s * ATOM >= sizes[seg]:
                holes += 1  # a segment file that is missing or shorter than the slot
                continue
            if seg not in fds:
                if len(fds) > 8:
                    for fd in fds.values():
                        os.close(fd)
                    fds.clear()
                fds[seg] = os.open(os.path.join(sdir, "%05x" % seg), os.O_RDONLY)
            try:
                off = os.lseek(fds[seg], s * ATOM, os.SEEK_DATA)
            except OSError:  # ENXIO: no data at or after this offset
                holes += 1
                continue
            if off < (s + 1) * ATOM:
                orphans += 1
                tail += slot > last
            else:
                holes += 1
    finally:
        for fd in fds.values():
            os.close(fd)
    return (len(refd), orphans, orphans * ATOM / 2**20, tail, holes)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True)
    p = sp.add_parser("import")
    p.add_argument("--catalog", required=True)
    p.add_argument("--files", required=True)
    p.add_argument("--prefix", default="")
    p.add_argument("--out", required=True)
    p.add_argument("--secret", required=True)
    p.add_argument("--cipher", type=int, default=CIPHER_AES_CTR)
    p.add_argument("--threads", type=int, default=3, help="worker threads for reading ahead and sealing; 0 runs everything in one thread")
    p.add_argument("--plain-index", action="store_true", help="create the index unencrypted (default: encrypted with SQLCipher)")
    p.add_argument("--align", type=int, default=4096,
                   help="start every file on a multiple of this many bytes within its atom (power of two, default 4096)")
    p.add_argument("--pack", choices=["tight", "straddle", "aligned"], default="tight",
                   help="tight (default): files may start and span anywhere, no padding; "
                        "straddle: only files of 1 MiB or less may span atoms; "
                        "aligned: no file spans an atom boundary it need not, large files start aligned")
    p.set_defaults(fn=cmd_import)
    p = sp.add_parser("ls"); p.add_argument("--out", required=True); p.add_argument("--secret"); p.add_argument("prefix", nargs="?")
    p.set_defaults(fn=cmd_ls)
    p = sp.add_parser("stat"); p.add_argument("--out", required=True); p.add_argument("--secret"); p.add_argument("relpath")
    p.set_defaults(fn=cmd_stat)
    p = sp.add_parser("get"); p.add_argument("--out", required=True); p.add_argument("--secret", required=True)
    p.add_argument("relpath"); p.add_argument("dest"); p.set_defaults(fn=cmd_get)
    p = sp.add_parser("verify"); p.add_argument("--out", required=True); p.add_argument("--secret", required=True)
    p.add_argument("--sample", type=int, default=0); p.set_defaults(fn=cmd_verify)
    p = sp.add_parser("export"); p.add_argument("--out", required=True); p.add_argument("--secret", required=True)
    p.add_argument("--prefix", default=""); p.add_argument("--force", action="store_true")
    p.add_argument("dest"); p.set_defaults(fn=cmd_export)
    p = sp.add_parser("mount"); p.add_argument("--out", required=True); p.add_argument("--secret", required=True)
    p.add_argument("--background", action="store_true"); p.add_argument("mountpoint"); p.set_defaults(fn=cmd_mount)
    p = sp.add_parser("stripe"); p.add_argument("--out", required=True); p.add_argument("--secret", required=True)
    p.add_argument("--k", type=int, required=True); p.add_argument("--n", type=int, required=True)
    p.add_argument("--parity-dir"); p.add_argument("--parity-site")
    p.add_argument("--prefix", action="append", help="only files whose relpath starts with this (repeatable)")
    p.add_argument("--cipher", type=int, default=CIPHER_AES_CTR)
    p.add_argument("--allow-weak", action="store_true", help="allow a site to hold more than n - k pieces of a stripe")
    p.set_defaults(fn=cmd_stripe)
    p = sp.add_parser("serve"); p.add_argument("--dir", required=True); p.add_argument("--quota-gb", type=float, default=0)
    p.add_argument("--no-native", action="store_true", help="use the pure-Python proof code (for testing)")
    p.add_argument("--die-after-puts", type=int, default=0, help="testing: exit abruptly after this many puts")
    p.set_defaults(fn=cmd_serve)
    p = sp.add_parser("addholder"); p.add_argument("--out", required=True); p.add_argument("--secret"); p.add_argument("--id", required=True)
    p.add_argument("--site"); p.add_argument("spec"); p.set_defaults(fn=cmd_addholder)
    p = sp.add_parser("move"); p.add_argument("--out", required=True); p.add_argument("--secret"); p.add_argument("--from", dest="src", required=True)
    p.add_argument("--to", dest="dst", required=True); p.add_argument("--limit", type=int, default=0)
    p.add_argument("--redo-failed", action="store_true"); p.set_defaults(fn=cmd_move)
    p = sp.add_parser("place"); p.add_argument("--out", required=True); p.add_argument("--secret"); p.add_argument("--sites", required=True, help="comma-separated holder ids")
    p.add_argument("--prefix", action="append"); p.add_argument("--limit", type=int, default=0)
    p.add_argument("--allow-weak", action="store_true"); p.set_defaults(fn=cmd_place)
    p = sp.add_parser("check"); p.add_argument("--out", required=True); p.add_argument("--secret"); p.add_argument("--sample", type=int, default=0)
    p.set_defaults(fn=cmd_check)
    p = sp.add_parser("finish"); p.add_argument("--out", required=True); p.add_argument("--secret")
    p.add_argument("--passes", type=int, required=True); p.add_argument("--days", type=float, required=True)
    p.add_argument("--dry-run", action="store_true"); p.add_argument("--allow-weak", action="store_true"); p.set_defaults(fn=cmd_finish)
    p = sp.add_parser("repair"); p.add_argument("--out", required=True); p.add_argument("--secret", required=True)
    p.add_argument("--to", help="re-home rebuilt pieces at this holder instead of their old one")
    p.add_argument("--dry-run", action="store_true"); p.add_argument("--sample", type=int, default=0)
    p.add_argument("--allow-weak", action="store_true"); p.set_defaults(fn=cmd_repair)
    p = sp.add_parser("scrub"); p.add_argument("--out", required=True); p.add_argument("--secret", required=True)
    p.add_argument("--sample", type=int, default=0); p.set_defaults(fn=cmd_scrub)
    p = sp.add_parser("bench"); p.add_argument("--out", required=True, nargs="+"); p.add_argument("--secret", required=True)
    p.add_argument("--n", type=int, default=300); p.add_argument("--seed", type=int, default=1)
    p.add_argument("--max-size", type=int, default=ATOM); p.set_defaults(fn=cmd_bench)
    p = sp.add_parser("encrypt-index"); p.add_argument("--out", required=True); p.add_argument("--secret", required=True)
    p.set_defaults(fn=cmd_encrypt_index)
    p = sp.add_parser("info"); p.add_argument("--out", required=True); p.add_argument("--secret"); p.set_defaults(fn=cmd_info)
    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
