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
    segments/seg-NNNNN.dat   1024 slots of 1 MiB each
The master secret lives in a separate file (--secret), 32 random bytes in hex.
A throwaway secret is created on first use. Do not rely on it for real data
until recovery is built.

Commands:
    import   --catalog DB --files DIR --prefix P --out DIR --secret FILE
    ls       --out DIR [PREFIX]
    stat     --out DIR RELPATH
    get      --out DIR --secret FILE RELPATH DEST
    verify   --out DIR --secret FILE [--sample N]
    info     --out DIR
"""
import argparse
import os
import sqlite3
import sys
import time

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
create table if not exists atom_map (
  root TEXT PRIMARY KEY, seg INTEGER NOT NULL, slot INTEGER NOT NULL);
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


def open_db(out):
    os.makedirs(os.path.join(out, "segments"), exist_ok=True)
    db = sqlite3.connect(os.path.join(out, "index.db"))
    db.executescript(SCHEMA)
    db.execute("insert or ignore into meta values ('format_version', 1)")
    db.execute("insert or ignore into meta values ('atom_size_log2', 20)")
    db.commit()
    return db


class Segments:
    def __init__(self, out):
        self.dir = os.path.join(out, "segments")
        self.fds = {}

    def fd(self, seg, create):
        if seg not in self.fds:
            p = os.path.join(self.dir, "seg-%05d.dat" % seg)
            flags = os.O_RDWR | (os.O_CREAT if create else 0)
            self.fds[seg] = os.open(p, flags, 0o644)
        return self.fds[seg]

    def write(self, slot, data):
        seg, s = divmod(slot, SLOTS_PER_SEG)
        os.pwrite(self.fd(seg, True), data, s * ATOM)

    def read(self, seg, s):
        data = os.pread(self.fd(seg, False), ATOM, s * ATOM)
        if len(data) != ATOM:
            raise IOError("short read at segment %d slot %d" % (seg, s))
        return data

    def sync(self):
        for fd in self.fds.values():
            os.fsync(fd)


class Packer:
    """Streams file data into atoms. Large files start on an atom boundary.
    A file's rows are written to the index only once all its atoms are sealed."""

    def __init__(self, db, segs, secret, cipher, stats, straddle=False, tight=False, align=4096):
        self.align = align
        self.straddle = straddle
        self.tight = tight
        self.db, self.segs, self.secret, self.cipher, self.stats = db, segs, secret, cipher, stats
        r = db.execute("select max(first_atom) from stripes").fetchone()[0]
        self.next_atom = 0 if r is None else r + 1
        self.next_slot = db.execute("select count(*) from atom_map").fetchone()[0]
        self.buf = bytearray()
        self.pending = []  # (last_atom, b3, size, extents, relpath_rows)
        self.since_commit = 0

    def _seal(self):
        atom_id = self.next_atom
        used = len(self.buf)
        self.stats["pad"] += ATOM - used
        data = bytes(self.buf) + bytes(ATOM - used)
        salt = os.urandom(16)
        ct = crypt(self.cipher, derive_key(self.secret, salt), data)
        root = blake3.blake3(ct).hexdigest()
        slot = self.next_slot
        self.segs.write(slot, ct)
        self.db.execute("insert into atom_map values (?,?,?)", (root, slot // SLOTS_PER_SEG, slot % SLOTS_PER_SEG))
        self.db.execute("insert into stripes values (?,?,1,1)", (atom_id, atom_id))
        self.db.execute("insert into pieces values (?,0,?,?,?,?,?,1,?)",
                        (atom_id, root, salt, self.cipher, "local", "local", int(time.time())))
        self.next_atom += 1
        self.next_slot += 1
        self.buf = bytearray()
        self.stats["atoms"] += 1
        keep = []
        for p in self.pending:
            if p[0] <= atom_id:
                self._insert_file(p)
            else:
                keep.append(p)
        self.pending = keep
        self.since_commit += 1
        if self.since_commit >= 64:
            self.commit()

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
        self.segs.sync()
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

    def add_file(self, b3, size, path, relpaths):
        h = blake3.blake3()
        if size:
            self._align_start()
        if size <= ATOM:
            with open(path, "rb") as f:
                data = f.read()
            if len(data) != size:
                raise IOError("size mismatch for %s" % path)
            h.update(data)
            if h.hexdigest() != b3:
                raise IOError("hash mismatch for %s" % path)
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
        with open(path, "rb") as f:
            while True:
                chunk = f.read(ATOM - len(self.buf))
                if not chunk:
                    break
                h.update(chunk)
                total += len(chunk)
                self.buf += chunk
                if len(self.buf) == ATOM:
                    self._seal()
        if total != size or h.hexdigest() != b3:
            raise IOError("hash or size mismatch for %s (orphan atoms left)" % path)
        entry = (self.next_atom, b3, size, [(start_atom, start_off, size)], relpaths)
        if self.buf:
            self.pending.append(entry)  # tail shares the open atom
        else:
            self._insert_file(entry)  # every atom of the file is already sealed

    def finish(self):
        if self.buf:
            self._seal()
        for p in self.pending:
            self._insert_file(p)
        self.pending = []
        self.commit()


def cmd_import(a):
    secret = load_secret(a.secret, True)
    db = open_db(a.out)
    segs = Segments(a.out)
    src = sqlite3.connect("file:%s?mode=ro" % a.catalog, uri=True)
    prefix = a.prefix
    rows = src.execute(
        "select b3sum, size, min(relpath) m from relpaths "
        "where substr(relpath,1,?)=? group by b3sum order by m", (len(prefix), prefix)).fetchall()
    done = {r[0] for r in db.execute("select b3sum from files")}
    stats = dict(atoms=0, files=0, bytes=0, pad=0, align_pad=0, skipped=0, errors=0)
    pk = Packer(db, segs, secret, a.cipher, stats, a.pack != "aligned", a.pack == "tight", a.align)
    t0 = time.time()
    for n, (b3, size, _) in enumerate(rows):
        if b3 in done:
            stats["skipped"] += 1
            continue
        rps = [r[0] for r in src.execute(
            "select relpath from relpaths where b3sum=? and substr(relpath,1,?)=? order by relpath",
            (b3, len(prefix), prefix))]
        path = os.path.join(a.files, b3[:2], b3)
        try:
            pk.add_file(b3, size, path, rps)
        except (IOError, OSError) as e:
            stats["errors"] += 1
            print("ERROR", e, file=sys.stderr)
        if n % 500 == 0:
            print("%d/%d files, %d atoms, %.0f s" % (n, len(rows), stats["atoms"], time.time() - t0), file=sys.stderr)
    pk.finish()
    dt = time.time() - t0
    atoms = stats["atoms"]
    print("imported %(files)d files, %(bytes)d bytes into %(atoms)d atoms; tail padding %(pad)d bytes, "
          "alignment padding %(align_pad)d bytes; skipped %(skipped)d; errors %(errors)d" % stats)
    if atoms:
        print("packing: %.1f%% of atom space is padding; %.1f s; %.1f MB/s" % (
            100.0 * (stats["pad"] + stats["align_pad"]) / (atoms * ATOM), dt, stats["bytes"] / 1e6 / max(dt, 1e-9)))


def piece_for_atom(db, atom):
    r = db.execute("select stripe, k, n from stripes where first_atom <= ? order by first_atom desc limit 1",
                   (atom,)).fetchone()
    if r is None:
        raise KeyError("no stripe for atom %d" % atom)
    stripe, k, n = r
    if k != 1 or n != 1:
        raise NotImplementedError("only k=1, n=1 stripes are readable so far")
    return db.execute("select root, salt, cipher from pieces where stripe=? and pos=0", (stripe,)).fetchone()


class Reader:
    def __init__(self, out, secret):
        self.db = sqlite3.connect(os.path.join(out, "index.db"))
        self.segs = Segments(out)
        self.secret = secret
        self.cache = (None, None)

    def atom(self, atom):
        if self.cache[0] == atom:
            return self.cache[1]
        root, salt, cipher = piece_for_atom(self.db, atom)
        seg, slot = self.db.execute("select seg, slot from atom_map where root=?", (root,)).fetchone()
        ct = self.segs.read(seg, slot)
        if blake3.blake3(ct).hexdigest() != root:
            raise IOError("atom %d fails its root" % atom)
        pt = crypt(cipher, derive_key(self.secret, salt), ct)
        self.cache = (atom, pt)
        return pt

    def read_file(self, b3):
        h = blake3.blake3()
        for atom, off, ln in self.db.execute(
                "select atom, offset, len from extents where b3sum=? order by seq", (b3,)):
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
    db = sqlite3.connect(os.path.join(a.out, "index.db"))
    p = a.prefix or ""
    for rp, sz in db.execute("select relpath, size from relpaths where substr(relpath,1,?)=? order by relpath",
                             (len(p), p)):
        print("%12d  %s" % (sz, rp))


def cmd_stat(a):
    db = sqlite3.connect(os.path.join(a.out, "index.db"))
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
    for b3, size in rows:
        n = 0
        for piece in rd.read_file(b3):
            n += len(piece)
        nb += n
        if rd.last != b3 or n != size:
            bad += 1
            print("BAD", b3, file=sys.stderr)
    dt = time.time() - t0
    print("verified %d files (%d bytes) in %.1f s (%.1f MB/s); bad: %d" % (len(rows), nb, dt, nb / 1e6 / max(dt, 1e-9), bad))
    sys.exit(1 if bad else 0)


def drop_cache(out):
    d = os.path.join(out, "segments")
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
        db = sqlite3.connect(os.path.join(out, "index.db"))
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
            rd.cache = (None, None)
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


def cmd_info(a):
    db = sqlite3.connect(os.path.join(a.out, "index.db"))
    q = lambda s: db.execute(s).fetchone()[0]
    print("files", q("select count(*) from files"), "relpaths", q("select count(*) from relpaths"),
          "atoms", q("select count(*) from stripes"), "extents", q("select count(*) from extents"))
    print("data bytes", q("select coalesce(sum(size),0) from files"),
          "atom bytes", q("select count(*) from stripes") * ATOM)
    print("index.db bytes", os.path.getsize(os.path.join(a.out, "index.db")))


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
    p.add_argument("--align", type=int, default=4096,
                   help="start every file on a multiple of this many bytes within its atom (power of two, default 4096)")
    p.add_argument("--pack", choices=["tight", "straddle", "aligned"], default="tight",
                   help="tight (default): files may start and span anywhere, no padding; "
                        "straddle: only files of 1 MiB or less may span atoms; "
                        "aligned: no file spans an atom boundary it need not, large files start aligned")
    p.set_defaults(fn=cmd_import)
    p = sp.add_parser("ls"); p.add_argument("--out", required=True); p.add_argument("prefix", nargs="?")
    p.set_defaults(fn=cmd_ls)
    p = sp.add_parser("stat"); p.add_argument("--out", required=True); p.add_argument("relpath")
    p.set_defaults(fn=cmd_stat)
    p = sp.add_parser("get"); p.add_argument("--out", required=True); p.add_argument("--secret", required=True)
    p.add_argument("relpath"); p.add_argument("dest"); p.set_defaults(fn=cmd_get)
    p = sp.add_parser("verify"); p.add_argument("--out", required=True); p.add_argument("--secret", required=True)
    p.add_argument("--sample", type=int, default=0); p.set_defaults(fn=cmd_verify)
    p = sp.add_parser("bench"); p.add_argument("--out", required=True, nargs="+"); p.add_argument("--secret", required=True)
    p.add_argument("--n", type=int, default=300); p.add_argument("--seed", type=int, default=1)
    p.add_argument("--max-size", type=int, default=ATOM); p.set_defaults(fn=cmd_bench)
    p = sp.add_parser("info"); p.add_argument("--out", required=True); p.set_defaults(fn=cmd_info)
    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
