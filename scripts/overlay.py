#!/usr/bin/env python3
"""Backup overlays over an atom store (doc/stor/overlays.md). First cut: k = 1, one holder.

An overlay lives in STORE/overlays/NAME/ as policy.json (what to protect, and where) and
ledger.db (what is actually there, encrypted like the index). The base index is only read.

    overlay.py init   NAME --out STORE --secret F --holder-id ID --holder SPEC
                      --include P [--include P ...] [--exclude P ...] [--limit-gb N]
    overlay.py sync   NAME --out STORE --secret F [--dry-run] [--max-atoms N]
    overlay.py status NAME --out STORE --secret F
    overlay.py verify NAME --out STORE --secret F [--sample N]     (reads only from the holder)
    overlay.py challenge NAME --out STORE --secret F [--sample N]

Prefixes are relpath prefixes; --include order is priority order. SPEC is `proc:COMMAND`.
"""
import argparse
import json
import os
import queue
import random
import sys
import threading
import time

import blake3

import atomstore as A

SALT_CONTEXT = "stor atomstore overlay salt v1"
BATCH = 256  # atoms per holder sync and ledger commit; each sync stalls the pipeline

SCHEMA = """
create table if not exists holders (id TEXT PRIMARY KEY, pubkey TEXT);
create table if not exists atoms (atom INTEGER PRIMARY KEY, base_root TEXT NOT NULL, hash BLOB NOT NULL);
create table if not exists pieces (hash BLOB NOT NULL, holder TEXT NOT NULL, root TEXT NOT NULL,
  salt BLOB NOT NULL, cipher INTEGER NOT NULL, put INTEGER NOT NULL, passes INTEGER NOT NULL DEFAULT 0,
  fails INTEGER NOT NULL DEFAULT 0, last_pass INTEGER, last_fail INTEGER, dropped INTEGER,
  PRIMARY KEY (hash, holder));
"""


def piece_salt(secret, holder, content):
    """Per holder and per content, so a key only ever encrypts one plaintext."""
    return blake3.blake3(secret + holder.encode() + b"\0" + content, derive_key_context=SALT_CONTEXT).digest(16)


class Overlay:
    def __init__(self, a):
        self.out = a.out
        self.secret = A.load_secret(a.secret, False)
        self.dir = os.path.join(a.out, "overlays", a.name)
        with open(os.path.join(self.dir, "policy.json")) as f:
            self.policy = json.load(f)
        if self.policy.get("k", 1) != 1:
            sys.exit("only k = 1 is built")
        self.hid = self.policy["holder_id"]
        self.ledger = A._keyed(os.path.join(self.dir, "ledger.db"), self.secret)
        self.ledger.executescript(SCHEMA)
        self.ledger.execute("insert or ignore into holders (id) values (?)", (self.hid,))
        self.ledger.commit()

    def holder(self):
        pub = self.ledger.execute("select pubkey from holders where id=?", (self.hid,)).fetchone()[0]
        h = A.RemoteHolder(self.ledger, self.hid, self.policy["holder"], pub)
        h.connect()
        return h

    def base(self):
        return A.index_connect(self.out, self.secret)

    def wanted(self, db):
        """Atoms the policy asks for, most important first; then cut to the size limit."""
        inc, exc = self.policy["include"], tuple(self.policy.get("exclude", []))
        prio = {}
        for b3, rp in db.execute("select b3sum, relpath from relpaths"):
            if exc and rp.startswith(exc):
                continue
            for i, pre in enumerate(inc):
                if rp.startswith(pre):
                    if i < prio.get(b3, len(inc)):
                        prio[b3] = i
                    break
        ranked = {}
        for b3, atom, off, ln in db.execute("select b3sum, atom, offset, len from extents"):
            p = prio.get(b3)
            if p is None or ln == 0:
                continue
            for x in range(atom + off // A.ATOM, atom + (off + ln - 1) // A.ATOM + 1):
                if p < ranked.get(x, len(inc)):
                    ranked[x] = p
        atoms = sorted(ranked, key=lambda x: (ranked[x], x))
        limit = self.policy.get("limit_gb")
        cut = 0
        if limit and len(atoms) * A.ATOM > limit * 10**9:
            keep = int(limit * 10**9) // A.ATOM
            cut, atoms = len(atoms) - keep, atoms[:keep]
        return atoms, cut, prio

    def base_roots(self, db):
        return dict(db.execute("select s.first_atom, p.root from stripes s join pieces p "
                               "on p.stripe = s.stripe and p.pos = 0 where s.k = 1"))


def cmd_init(a):
    d = os.path.join(a.out, "overlays", a.name)
    os.makedirs(d, mode=0o700, exist_ok=True)
    p = os.path.join(d, "policy.json")
    if os.path.exists(p):
        sys.exit("%s exists" % p)
    if not a.holder.startswith("proc:"):
        sys.exit("--holder must be proc:COMMAND")
    with open(p, "w") as f:
        json.dump(dict(k=1, holder_id=a.holder_id, holder=a.holder, include=a.include,
                       exclude=a.exclude, limit_gb=a.limit_gb), f, indent=1)
    print("wrote", p)


def cmd_sync(a):
    o = Overlay(a)
    db = o.base()
    t0 = time.time()
    atoms, cut, _ = o.wanted(db)
    roots = o.base_roots(db)
    if any(x not in roots for x in atoms):
        sys.exit("the base index has atoms that are not {1,1}; only that is handled")
    cache = dict((r[0], (r[1], r[2])) for r in o.ledger.execute("select atom, base_root, hash from atoms"))
    there = {r[0] for r in o.ledger.execute("select hash from pieces where holder=? and dropped is null", (o.hid,))}
    todo = [x for x in atoms if not (x in cache and cache[x][0] == roots[x] and cache[x][1] in there)]
    print("%d atoms wanted (%.1f GB)%s, %d to send (%.1f GB); planned in %.0f s" % (
        len(atoms), len(atoms) * A.ATOM / 1e9, ", %d over the size limit left out" % cut if cut else "",
        len(todo), len(todo) * A.ATOM / 1e9, time.time() - t0), flush=True)
    if a.dry_run:
        return
    partial = bool(a.max_atoms) and a.max_atoms < len(todo)
    if a.max_atoms:
        todo = todo[:a.max_atoms]
    h = o.holder()
    q = queue.Queue(16)

    def produce():
        """Read, decrypt, hash and re-encrypt ahead of the sender (its own index connection)."""
        try:
            rd = A.Reader(o.out, o.secret)
            have = set(there)
            for x in todo:
                pt = rd.atom(x)
                content = blake3.blake3(pt).digest()
                if content in have:
                    q.put((x, content, None))
                    continue
                have.add(content)
                salt = piece_salt(o.secret, o.hid, content)
                ct = A.crypt(A.CIPHER_AES_CTR, A.derive_key(o.secret, salt), pt)
                q.put((x, content, (blake3.blake3(ct).hexdigest(), salt, ct)))
            q.put(None)
        except BaseException as e:
            q.put(e)

    threading.Thread(target=produce, daemon=True).start()
    pend_atoms, pend_pieces, sent, done, t0 = [], [], 0, 0, time.time()

    def flush():
        h.sync()  # nothing is recorded until the holder says it is durable
        now = int(time.time())
        o.ledger.executemany("insert or replace into pieces (hash, holder, root, salt, cipher, put) "
                             "values (?,?,?,?,?,?)",
                             [(c, o.hid, r, s, A.CIPHER_AES_CTR, now) for c, r, s in pend_pieces])
        o.ledger.executemany("insert or replace into atoms values (?,?,?)", pend_atoms)
        o.ledger.commit()
        pend_atoms.clear()
        pend_pieces.clear()

    while True:
        item = q.get()
        if item is None:
            break
        if isinstance(item, BaseException):
            flush()
            raise item
        x, content, piece = item
        if piece:
            root, salt, ct = piece
            h.put_nowait(root, ct)
            pend_pieces.append((content, root, salt))
            sent += 1
        pend_atoms.append((x, roots[x], content))
        done += 1
        if len(pend_atoms) >= BATCH:
            flush()
        if done % 1000 == 0:
            dt = time.time() - t0
            print("%d/%d atoms, %d sent, %.0f s (%.1f MB/s)" % (
                done, len(todo), sent, dt, done * A.ATOM / 1e6 / dt), flush=True)
    flush()
    dt = time.time() - t0
    print("synced %d atoms (%d sent) in %.0f s (%.1f MB/s)" % (done, sent, dt, done * A.ATOM / 1e6 / max(dt, 1e-9)))
    if not partial and not a.max_atoms:
        drop_unwanted(o, h, atoms)
    h.close()


def drop_unwanted(o, h, atoms):
    """Ask the holder to delete pieces no wanted atom has. The holder keeps them for its hold
    period. Only safe after a complete pass, when every wanted atom's content is known."""
    cache = dict(o.ledger.execute("select atom, hash from atoms"))
    keep = {cache[x] for x in atoms}
    gone = [(c, r) for c, r in o.ledger.execute(
        "select hash, root from pieces where holder=? and dropped is null", (o.hid,)) if c not in keep]
    for content, root in gone:
        h.delete(root)
        o.ledger.execute("update pieces set dropped=? where hash=? and holder=?", (int(time.time()), content, o.hid))
    o.ledger.commit()
    if gone:
        print("asked the holder to delete %d pieces no longer wanted (it keeps them %s days)" % (
            len(gone), h.stat().get("hold_days")))


def cmd_status(a):
    o = Overlay(a)
    db = o.base()
    atoms, cut, _ = o.wanted(db)
    roots = o.base_roots(db)
    cache = dict((r[0], (r[1], r[2])) for r in o.ledger.execute("select atom, base_root, hash from atoms"))
    there = {r[0] for r in o.ledger.execute("select hash from pieces where holder=? and dropped is null", (o.hid,))}
    have = sum(1 for x in atoms if x in cache and cache[x][0] == roots.get(x) and cache[x][1] in there)
    print("wanted %d atoms (%.1f GB), %d over the limit; on holder %s: %d (%.1f GB); missing %d" % (
        len(atoms), len(atoms) * A.ATOM / 1e9, cut, o.hid, have, have * A.ATOM / 1e9, len(atoms) - have))
    print("challenges:", o.ledger.execute("select coalesce(sum(passes>0),0), coalesce(sum(fails>0),0), count(*) "
                                          "from pieces where dropped is null").fetchone(), "(passed, failed, pieces)")
    h = o.holder()
    s = h.stat()
    print("holder says: %d atoms, %d held for deletion (%s days), %.1f GB free" % (
        s["count"], s.get("held", 0), s.get("hold_days"), s["free"] / 1e9))
    h.close()


class HolderReader(A.Reader):
    """Reads atoms from the overlay's holder only, never from the store's own segments."""

    def __init__(self, o, h):
        super().__init__(o.out, o.secret)
        self.o, self.h = o, h

    def atom(self, atom):
        if atom in self.cache:
            return self.cache[atom]
        r = self.o.ledger.execute("select p.root, p.salt, p.cipher, p.hash from atoms a join pieces p "
                                  "on p.hash = a.hash and p.holder = ? where a.atom = ?", (self.o.hid, atom)).fetchone()
        if r is None:
            raise IOError("atom %d is not on the holder" % atom)
        root, salt, cipher, content = r
        ct = self.h.get(root)
        if blake3.blake3(ct).hexdigest() != root:
            raise IOError("atom %d fails its root at the holder" % atom)
        pt = A.crypt(cipher, A.derive_key(self.secret, salt), ct)
        if blake3.blake3(pt).digest() != content:
            raise IOError("atom %d decrypts to the wrong content" % atom)
        self.cache[atom] = pt
        while len(self.cache) > 16:
            self.cache.pop(next(iter(self.cache)))
        return pt


def cmd_verify(a):
    o = Overlay(a)
    db = o.base()
    _, _, prio = o.wanted(db)
    on = {r[0] for r in o.ledger.execute("select a.atom from atoms a join pieces p on p.hash = a.hash "
                                         "where p.holder=? and p.dropped is null", (o.hid,))}
    sizes = dict(db.execute("select b3sum, size from files"))
    exts = {}
    for b3, atom, off, ln in db.execute("select b3sum, atom, offset, len from extents order by b3sum, seq"):
        if b3 in prio:
            exts.setdefault(b3, []).append((atom, off, ln))
    files = [b3 for b3, e in exts.items()
             if all(x in on for atom, off, ln in e if ln for x in range(
                 atom + off // A.ATOM, atom + (off + ln - 1) // A.ATOM + 1))]
    print("%d of %d selected files are wholly on the holder" % (len(files), len(exts)), flush=True)
    if a.sample:
        files = random.sample(files, min(a.sample, len(files)))
    h = o.holder()
    rd = HolderReader(o, h)
    bad = nb = 0
    t0 = time.time()
    for i, b3 in enumerate(files):
        try:
            n = sum(len(piece) for piece in rd.read_file(b3))
            ok = rd.last == b3 and n == sizes[b3]
            nb += n
        except IOError as e:
            ok = False
            print("UNREADABLE", b3, e, file=sys.stderr, flush=True)
        if not ok:
            bad += 1
            print("BAD", b3, file=sys.stderr, flush=True)
        if (i + 1) % 500 == 0:
            print("%d/%d files, bad so far: %d" % (i + 1, len(files), bad), file=sys.stderr, flush=True)
    dt = time.time() - t0
    print("verified %d files (%d bytes) from holder %s in %.1f s (%.1f MB/s); bad: %d" % (
        len(files), nb, o.hid, dt, nb / 1e6 / max(dt, 1e-9), bad))
    h.close()
    sys.exit(1 if bad else 0)


def cmd_challenge(a):
    o = Overlay(a)
    rows = o.ledger.execute("select hash, root from pieces where holder=? and dropped is null", (o.hid,)).fetchall()
    if a.sample:
        rows = random.sample(rows, min(a.sample, len(rows)))
    h = o.holder()
    bad = 0
    for content, root in rows:
        ok, why = h.challenge(root)
        col = ("passes", "last_pass") if ok else ("fails", "last_fail")
        o.ledger.execute("update pieces set %s=%s+1, %s=? where hash=? and holder=?" % (col[0], col[0], col[1]),
                         (int(time.time()), content, o.hid))
        if not ok:
            bad += 1
            print("FAIL", root, why, file=sys.stderr, flush=True)
    o.ledger.commit()
    h.close()
    print("challenged %d pieces: %d failed" % (len(rows), bad))
    sys.exit(1 if bad else 0)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True)
    for name, fn in (("init", cmd_init), ("sync", cmd_sync), ("status", cmd_status),
                     ("verify", cmd_verify), ("challenge", cmd_challenge)):
        p = sp.add_parser(name)
        p.add_argument("name")
        p.add_argument("--out", required=True)
        p.add_argument("--secret", required=True)
        p.set_defaults(fn=fn)
        if name == "init":
            p.add_argument("--holder-id", required=True)
            p.add_argument("--holder", required=True)
            p.add_argument("--include", action="append", required=True)
            p.add_argument("--exclude", action="append", default=[])
            p.add_argument("--limit-gb", type=float)
        if name == "sync":
            p.add_argument("--dry-run", action="store_true")
            p.add_argument("--max-atoms", type=int, default=0)
        if name in ("verify", "challenge"):
            p.add_argument("--sample", type=int, default=0)
    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
