#!/usr/bin/env python3
"""Realistic per-challenge host cost estimate: read a 1 MiB atom fresh plus
hash it with the native blake3 library -- NOT this repo's pure-Python
blake3_tree.py, which is a correctness reference, far slower than any real
implementation would be and not representative of production cost. Reports
cold (page cache dropped) and warm read time, plus native hash time, on
whatever path is given."""
import os
import platform
import subprocess
import sys
import time

import blake3

path = sys.argv[1] if len(sys.argv) > 1 else "."
atom_path = os.path.join(path, "challenge_cost_bench_atom")
data = os.urandom(1024 * 1024)
with open(atom_path, "wb") as f:
    f.write(data)
    f.flush()
    os.fsync(f.fileno())

subprocess.run(["sudo", "-n", "sh", "-c", "sync; echo 3 > /proc/sys/vm/drop_caches"], check=False)

t0 = time.perf_counter()
with open(atom_path, "rb") as f:
    cold_data = f.read()
cold_read_ms = (time.perf_counter() - t0) * 1000

N = 20
t0 = time.perf_counter()
for _ in range(N):
    with open(atom_path, "rb") as f:
        f.read()
warm_read_ms = (time.perf_counter() - t0) * 1000 / N

t0 = time.perf_counter()
for _ in range(N):
    blake3.blake3(cold_data).digest()
hash_ms = (time.perf_counter() - t0) * 1000 / N

print(f"host: {platform.node():10} path: {path}")
print(f"  cold read (dropped cache): {cold_read_ms:7.1f} ms")
print(f"  warm read:                 {warm_read_ms:7.1f} ms")
print(f"  native blake3 hash:        {hash_ms:7.1f} ms")
print(f"  estimated cold challenge cost (read + hash): {cold_read_ms + hash_ms:7.1f} ms"
      f"  ({1000/(cold_read_ms + hash_ms):.1f} challenges/s)")

os.remove(atom_path)
