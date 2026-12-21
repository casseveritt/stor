#!/usr/bin/env python3
"""Checks b3tree.c (through b3native.py) against the pure-Python reference
blake3_tree.py and the blake3 library: roots, every chunk chaining value, sibling
paths, and verification, including tampering. Run: python3 scripts/test_b3tree.py"""
import os
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import blake3_tree as bt
import b3native as nat

try:
    import blake3
except ImportError:
    blake3 = None

if not nat.available():
    sys.exit("no C compiler or the build failed: b3native is unavailable")

rng = random.Random(7)
fails = 0
checked = 0


def check(cond, what):
    global fails, checked
    checked += 1
    if not cond:
        fails += 1
        print("FAIL", what)


# 1. Sizes around every boundary, small enough for the slow reference to follow.
for ln in [0, 1, 2, 63, 64, 65, 127, 128, 1023, 1024, 1025, 2047, 2048, 2049, 3 * 1024, 5 * 1024 + 17,
           7 * 1024, 8 * 1024, 9 * 1024 + 1, 16 * 1024, 33 * 1024 + 999, 100 * 1024]:
    data = os.urandom(ln)
    root, cvs, n = nat.hash_cvs(data)
    check(root == bt.blake3_root(data), "root vs reference, len %d" % ln)
    if blake3:
        check(root == blake3.blake3(data).digest(), "root vs blake3 library, len %d" % ln)
    chunks = [data[i:i + 1024] for i in range(0, len(data), 1024)] or [b""]
    check(n == len(chunks), "chunk count, len %d" % ln)
    for i, c in enumerate(chunks):
        if cvs[32 * i:32 * i + 32] != bt.chunk_cv(c, i):
            check(False, "chunk cv %d, len %d" % (i, ln))
            break
    idxs = range(len(chunks)) if len(chunks) <= 40 else rng.sample(range(len(chunks)), 12)
    for idx in idxs:
        sibs = nat.proof(cvs, n, idx)
        cb, ref = bt.chunk_proof(chunks, 0, idx)
        check(sibs == ref, "proof path vs reference, len %d idx %d" % (ln, idx))
        check(nat.verify(chunks[idx], idx, n, sibs, root), "verify honest, len %d idx %d" % (ln, idx))
        check(bt.verify_chunk_proof(chunks[idx], idx, n, idx, sibs, root, is_root=True),
              "reference verifies C proof, len %d idx %d" % (ln, idx))
        if chunks[idx]:
            bad = bytes([chunks[idx][0] ^ 1]) + chunks[idx][1:]
            check(not nat.verify(bad, idx, n, sibs, root), "tampered chunk rejected, len %d idx %d" % (ln, idx))
        if sibs:
            bad_sibs = [bytes([sibs[0][0] ^ 1]) + sibs[0][1:]] + sibs[1:]
            check(not nat.verify(chunks[idx], idx, n, bad_sibs, root), "tampered sibling rejected, len %d idx %d" % (ln, idx))
            check(not nat.verify(chunks[idx], idx, n, sibs[:-1], root), "short path rejected, len %d idx %d" % (ln, idx))
        check(not nat.verify(chunks[idx], (idx + 1) % n if n > 1 else 1, n, sibs, root), "wrong index rejected, len %d idx %d" % (ln, idx))
        check(not nat.verify(chunks[idx], idx, n, sibs, bytes([root[0] ^ 1]) + root[1:]), "wrong root rejected, len %d idx %d" % (ln, idx))

# 2. Full 1 MiB atoms, the size that matters, against the library and a few reference proofs.
for _ in range(4):
    data = os.urandom(1 << 20)
    root, cvs, n = nat.hash_cvs(data)
    check(n == 1024, "1 MiB is 1024 chunks")
    if blake3:
        check(root == blake3.blake3(data).digest(), "1 MiB root vs blake3 library")
    chunks = [data[i:i + 1024] for i in range(0, len(data), 1024)]
    for idx in (0, 1, 511, 512, 1023, rng.randrange(1024)):
        sibs = nat.proof(cvs, n, idx)
        check(len(sibs) == 10, "1 MiB proof has 10 siblings")
        check(nat.verify(chunks[idx], idx, n, sibs, root), "1 MiB verify idx %d" % idx)
        check(bt.verify_chunk_proof(chunks[idx], idx, n, idx, sibs, root, is_root=True), "reference verifies 1 MiB proof idx %d" % idx)
data = os.urandom(1 << 20)
root, cvs, n = nat.hash_cvs(data)
chunks = [data[i:i + 1024] for i in range(0, len(data), 1024)]
_, ref = bt.chunk_proof(chunks, 0, 700)
check(nat.proof(cvs, n, 700) == ref, "1 MiB proof path identical to reference")
check(root == bt.blake3_root(data), "1 MiB root identical to reference")

# 3. Speed.
t = time.perf_counter()
for _ in range(100):
    root, cvs, n = nat.hash_cvs(data)
    sibs = nat.proof(cvs, n, 500)
dt = (time.perf_counter() - t) / 100 * 1000
print("native: hash 1 MiB + chunk CVs + proof: %.2f ms" % dt)
print("%d checks, %d failures" % (checked, fails))
sys.exit(1 if fails else 0)
