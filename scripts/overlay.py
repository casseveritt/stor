#!/usr/bin/env python3
"""Backup overlays over an atom store (doc/stor/overlays.md).

k = 1: each holder gets a full copy of every wanted atom. k >= 2: atoms are grouped by number
(atoms g*k .. g*k+k-1; a missing member counts as zeros), the store itself holds the k data
pieces, and each holder gets one parity piece of every group, at position k, k+1, ... in the
order the holders were given. Any k of the k + holders pieces rebuild the group.

An overlay lives in STORE/overlays/NAME/ as policy.json (what to protect, and where) and
ledger.db (what is actually there, encrypted like the index). The base index is only read.

    overlay.py init   NAME --out STORE --secret F --holder-id ID --holder SPEC [... more]
                      --include P [--include P ...] [--exclude P ...] [--limit-gb N] [--k K --n N]
    overlay.py sync   NAME --out STORE --secret F [--dry-run] [--max-groups N] [--only ID]
    overlay.py status NAME --out STORE --secret F
    overlay.py verify NAME --out STORE --secret F [--sample N]     (reads only from holders)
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


ZERO_HASH = blake3.blake3(bytes(A.ATOM)).digest()


def piece_salt(secret, holder, content, k=1, pos=0):
    """Per holder and per content, so a key only ever encrypts one plaintext."""
    coded = b"" if k == 1 else b"k%d p%d " % (k, pos)
    return blake3.blake3(secret + holder.encode() + b"\0" + coded + content,
                         derive_key_context=SALT_CONTEXT).digest(16)


def group_id(hashes):
    """What a piece covers: the atom's content hash, or for a group the hash of its members'."""
    return hashes[0] if len(hashes) == 1 else blake3.blake3(b"".join(hashes)).digest()


class Overlay:
    def __init__(self, a):
        self.out = a.out
        self.secret = A.load_secret(a.secret, False)
        self.dir = os.path.join(a.out, "overlays", a.name)
        with open(os.path.join(self.dir, "policy.json")) as f:
            self.policy = p = json.load(f)
        self.k = p.get("k", 1)
        hs = p.get("holders") or [dict(id=p["holder_id"], spec=p["holder"])]  # first-cut policies
        self.specs = {h["id"]: h["spec"] for h in hs}
        self.pos = {h["id"]: (self.k + i if self.k > 1 else 0) for i, h in enumerate(hs)}
        self.n = p.get("n") or self.k + len(hs)
        self.ledger = A._keyed(os.path.join(self.dir, "ledger.db"), self.secret)
        self.ledger.executescript(SCHEMA)
        for h in self.specs:
            self.ledger.execute("insert or ignore into holders (id) values (?)", (h,))
        self.ledger.commit()

    def holder(self, hid):
        pub = self.ledger.execute("select pubkey from holders where id=?", (hid,)).fetchone()[0]
        h = A.RemoteHolder(self.ledger, hid, self.specs[hid], pub)
        h.connect()
        self.ledger.commit()  # a newly pinned key
        return h

    def base(self):
        return A.index_connect(self.out, self.secret)

    def units(self, atoms, roots):
        """The wanted atoms as the pieces cover them: tuples of k atom numbers (None where the
        store has no such atom), most important first."""
        if self.k == 1:
            return [(x,) for x in atoms]
        out, seen = [], set()
        for x in atoms:
            g = x // self.k
            if g not in seen:
                seen.add(g)
                out.append(tuple(m if m in roots else None for m in range(g * self.k, (g + 1) * self.k)))
        return out

    def known(self):
        """atom -> (base root, content hash) as last seen, and holder -> ids of what it has."""
        cache = {r[0]: (r[1], r[2]) for r in self.ledger.execute("select atom, base_root, hash from atoms")}
        there = {h: set() for h in self.specs}
        for c, h in self.ledger.execute("select hash, holder from pieces where dropped is null"):
            there.setdefault(h, set()).add(c)
        return cache, there

    @staticmethod
    def cached_id(unit, roots, cache):
        hashes = []
        for x in unit:
            if x is None:
                hashes.append(ZERO_HASH)
            elif x in cache and cache[x][0] == roots[x]:
                hashes.append(cache[x][1])
            else:
                return None
        return group_id(hashes)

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
    if len(a.holder) != len(a.holder_id) or not all(h.startswith("proc:") for h in a.holder):
        sys.exit("give one --holder proc:COMMAND per --holder-id")
    n = a.n or a.k + len(a.holder)
    if a.k > 1 and a.k + len(a.holder) > n:
        sys.exit("more holders than parity positions")
    with open(p, "w") as f:
        json.dump(dict(k=a.k, n=n, holders=[dict(id=i, spec=s) for i, s in zip(a.holder_id, a.holder)],
                       include=a.include, exclude=a.exclude, limit_gb=a.limit_gb), f, indent=1)
    print("wrote", p)


def cmd_sync(a):
    o = Overlay(a)
    db = o.base()
    t0 = time.time()
    atoms, cut, _ = o.wanted(db)
    roots = o.base_roots(db)
    if any(x not in roots for x in atoms):
        sys.exit("the base index has atoms that are not {1,1}; only that is handled")
    units = o.units(atoms, roots)
    cache, there = o.known()
    hids = [h for h in o.specs if not a.only or h in a.only]
    if not hids:
        sys.exit("no such holder")
    todo, missing = [], dict.fromkeys(hids, 0)
    for u in units:
        cid = o.cached_id(u, roots, cache)
        need = [h for h in hids if cid is None or cid not in there[h]]
        if need:
            todo.append(u)
            for h in need:
                missing[h] += 1
    print("%d atoms wanted%s in %d pieces per holder (%.1f GB); to send: %s; planned in %.0f s" % (
        len(atoms), ", %d over the size limit left out" % cut if cut else "", len(units), len(units) * A.ATOM / 1e9,
        ", ".join("%s %d (%.1f GB)" % (h, m, m * A.ATOM / 1e9) for h, m in missing.items()), time.time() - t0),
        flush=True)
    if a.dry_run:
        return
    partial = bool(a.max_groups) or bool(a.only)
    if a.max_groups:
        todo = todo[:a.max_groups]
    holders = {h: o.holder(h) for h in hids}
    q = queue.Queue(16)

    def produce():
        """Read, decrypt, hash, code and encrypt ahead of the sender (its own index connection)."""
        try:
            rd = A.Reader(o.out, o.secret)
            if o.k > 1:
                import zfec
                enc = zfec.Encoder(o.k, o.n)
            have = {h: set(there[h]) for h in hids}
            for u in todo:
                blocks = [rd.atom(x) if x is not None else bytes(A.ATOM) for x in u]
                hashes = [blake3.blake3(b).digest() if x is not None else ZERO_HASH for x, b in zip(u, blocks)]
                cid = group_id(hashes)
                pieces = {}
                for h in hids:
                    if cid in have[h]:
                        continue
                    have[h].add(cid)
                    pos = o.pos[h]
                    pt = blocks[0] if o.k == 1 else bytes(enc.encode(blocks, [pos])[0])
                    salt = piece_salt(o.secret, h, cid, o.k, pos)
                    ct = A.crypt(A.CIPHER_AES_CTR, A.derive_key(o.secret, salt), pt)
                    pieces[h] = (blake3.blake3(ct).hexdigest(), salt, ct)
                q.put((u, hashes, cid, pieces))
            q.put(None)
        except BaseException as e:
            q.put(e)

    threading.Thread(target=produce, daemon=True).start()
    pend_atoms, pend_pieces, done, t0 = [], [], 0, time.time()
    sent = dict.fromkeys(hids, 0)

    def flush():
        for h in holders.values():
            h.sync()  # nothing is recorded until every holder says its pieces are durable
        now = int(time.time())
        o.ledger.executemany("insert or replace into pieces (hash, holder, root, salt, cipher, put) "
                             "values (?,?,?,?,?,?)",
                             [(c, h, r, s, A.CIPHER_AES_CTR, now) for c, h, r, s in pend_pieces])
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
        u, hashes, cid, pieces = item
        for h, (root, salt, ct) in pieces.items():
            holders[h].put_nowait(root, ct)
            pend_pieces.append((cid, h, root, salt))
            sent[h] += 1
        pend_atoms.extend((x, roots[x], c) for x, c in zip(u, hashes) if x is not None)
        done += 1
        if done % BATCH == 0:
            flush()
        if done % 1000 == 0:
            dt = time.time() - t0
            print("%d/%d groups, sent %s, %.0f s (%.1f MB/s per holder)" % (
                done, len(todo), " ".join("%s %d" % kv for kv in sent.items()), dt,
                max(sent.values()) * A.ATOM / 1e6 / dt), flush=True)
    flush()
    dt = time.time() - t0
    print("synced %d groups (sent %s) in %.0f s" % (done, " ".join("%s %d" % kv for kv in sent.items()), dt))
    if not partial:
        drop_unwanted(o, holders, units, roots)
    for h in holders.values():
        h.close()


def drop_unwanted(o, holders, units, roots):
    """Ask holders to delete pieces that cover nothing wanted. A holder keeps them for its hold
    period. Only safe after a complete pass, when every wanted atom's content is known."""
    cache, _ = o.known()
    keep = {o.cached_id(u, roots, cache) for u in units}
    for hid, h in holders.items():
        gone = [(c, r) for c, r in o.ledger.execute(
            "select hash, root from pieces where holder=? and dropped is null", (hid,)) if c not in keep]
        for content, root in gone:
            h.delete(root)
            o.ledger.execute("update pieces set dropped=? where hash=? and holder=?", (int(time.time()), content, hid))
        o.ledger.commit()
        if gone:
            print("asked %s to delete %d pieces no longer wanted (it keeps them %s days)" % (
                hid, len(gone), h.stat().get("hold_days")))


def cmd_status(a):
    o = Overlay(a)
    db = o.base()
    atoms, cut, _ = o.wanted(db)
    roots = o.base_roots(db)
    units = o.units(atoms, roots)
    cache, there = o.known()
    ids = [o.cached_id(u, roots, cache) for u in units]
    print("k=%d n=%d: wanted %d atoms, %d over the limit, %d pieces per holder (%.1f GB)" % (
        o.k, o.n, len(atoms), cut, len(units), len(units) * A.ATOM / 1e9))
    for hid in o.specs:
        have = sum(1 for c in ids if c is not None and c in there[hid])
        ch = o.ledger.execute("select coalesce(sum(passes>0),0), coalesce(sum(fails>0),0) from pieces "
                              "where holder=? and dropped is null", (hid,)).fetchone()
        print("holder %s (piece %d): has %d (%.1f GB), missing %d; challenged: %d passed, %d failed" % (
            hid, o.pos[hid], have, have * A.ATOM / 1e9, len(units) - have, ch[0], ch[1]))
        try:
            h = o.holder(hid)
            s = h.stat()
            print("  it says: %d atoms, %d held for deletion (%s days), %.1f GB free" % (
                s["count"], s.get("held", 0), s.get("hold_days"), s["free"] / 1e9))
            h.close()
        except IOError as e:
            print("  unreachable:", e)


class HolderReader(A.Reader):
    """Rebuilds atoms from the overlay's holders only, never from the store's own segments."""

    def __init__(self, o, holders):
        super().__init__(o.out, o.secret)
        self.o, self.hs = o, holders

    def piece(self, hid, cid):
        r = self.o.ledger.execute("select root, salt, cipher from pieces where hash=? and holder=? "
                                  "and dropped is null", (cid, hid)).fetchone()
        if r is None:
            raise IOError("no piece at %s" % hid)
        root, salt, cipher = r
        ct = self.hs[hid].get(root)
        if blake3.blake3(ct).hexdigest() != root:
            raise IOError("piece fails its root at %s" % hid)
        return A.crypt(cipher, A.derive_key(self.secret, salt), ct)

    def atom(self, atom):
        if atom in self.cache:
            return self.cache[atom]
        o, k = self.o, self.o.k
        members = [atom] if k == 1 else list(range(atom // k * k, atom // k * k + k))
        want = []
        for x in members:
            r = o.ledger.execute("select hash from atoms where atom=?", (x,)).fetchone()
            want.append(r[0] if r else ZERO_HASH)  # no row: not an atom of the store, coded as zeros
        cid = group_id(want)
        have, idx, why = [], [], "not enough holders"
        for hid in self.hs:
            if len(have) == k:
                break
            try:
                have.append(self.piece(hid, cid))
                idx.append(o.pos[hid])
            except IOError as e:
                why = str(e)
        if len(have) < k:
            raise IOError("atom %d: only %d of %d pieces readable (%s)" % (atom, len(have), k, why))
        if k == 1:
            blocks = have
        else:
            import zfec
            blocks = zfec.Decoder(k, o.n).decode(have, idx)
        for x, b, h in zip(members, blocks, want):
            if h != ZERO_HASH and blake3.blake3(b).digest() != h:
                raise IOError("atom %d decodes to the wrong content" % x)
            self.cache[x] = bytes(b)
        while len(self.cache) > 16:
            self.cache.pop(next(iter(self.cache)))
        return self.cache[atom]


def cmd_verify(a):
    o = Overlay(a)
    db = o.base()
    _, _, prio = o.wanted(db)
    roots = o.base_roots(db)
    cache, there = o.known()
    holders = {}
    for hid in o.specs:
        if a.without and hid in a.without:
            continue
        try:
            holders[hid] = o.holder(hid)
        except IOError as e:
            print(e, file=sys.stderr)
    ready = {}

    def covered(x):
        g = x // o.k
        if g not in ready:
            u = (x,) if o.k == 1 else tuple(m if m in roots else None for m in range(g * o.k, (g + 1) * o.k))
            cid = o.cached_id(u, roots, cache)
            ready[g] = cid is not None and sum(cid in there[h] for h in holders) >= o.k
        return ready[g]

    sizes = dict(db.execute("select b3sum, size from files"))
    exts = {}
    for b3, atom, off, ln in db.execute("select b3sum, atom, offset, len from extents order by b3sum, seq"):
        if b3 in prio:
            exts.setdefault(b3, []).append((atom, off, ln))
    files = [b3 for b3, e in exts.items()
             if all(covered(x) for atom, off, ln in e if ln for x in range(
                 atom + off // A.ATOM, atom + (off + ln - 1) // A.ATOM + 1))]
    print("%d of %d selected files can be rebuilt from %s alone" % (
        len(files), len(exts), " + ".join(holders) or "no holder"), flush=True)
    if a.sample:
        files = random.sample(files, min(a.sample, len(files)))
    rd = HolderReader(o, holders)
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
    print("verified %d files (%d bytes) from holders in %.1f s (%.1f MB/s); bad: %d" % (
        len(files), nb, dt, nb / 1e6 / max(dt, 1e-9), bad))
    for h in holders.values():
        h.close()
    sys.exit(1 if bad else 0)


def cmd_challenge(a):
    o = Overlay(a)
    total = bad = 0
    for hid in o.specs:
        rows = o.ledger.execute("select hash, root from pieces where holder=? and dropped is null", (hid,)).fetchall()
        if a.sample:
            rows = random.sample(rows, min(a.sample, len(rows)))
        if not rows:
            continue
        h = o.holder(hid)
        for content, root in rows:
            ok, why = h.challenge(root)
            col = ("passes", "last_pass") if ok else ("fails", "last_fail")
            o.ledger.execute("update pieces set %s=%s+1, %s=? where hash=? and holder=?" % (col[0], col[0], col[1]),
                             (int(time.time()), content, hid))
            total += 1
            if not ok:
                bad += 1
                print("FAIL", hid, root, why, file=sys.stderr, flush=True)
        o.ledger.commit()
        h.close()
    print("challenged %d pieces: %d failed" % (total, bad))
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
            p.add_argument("--holder-id", action="append", required=True)
            p.add_argument("--holder", action="append", required=True)
            p.add_argument("--k", type=int, default=1)
            p.add_argument("--n", type=int, default=0, help="most pieces a group may ever have (default: k + holders)")
            p.add_argument("--include", action="append", required=True)
            p.add_argument("--exclude", action="append", default=[])
            p.add_argument("--limit-gb", type=float)
        if name == "sync":
            p.add_argument("--dry-run", action="store_true")
            p.add_argument("--max-groups", "--max-atoms", dest="max_groups", type=int, default=0)
            p.add_argument("--only", action="append", help="sync only this holder")
        if name == "verify":
            p.add_argument("--without", action="append", help="pretend this holder is lost")
        if name in ("verify", "challenge"):
            p.add_argument("--sample", type=int, default=0)
    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
