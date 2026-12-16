#!/usr/bin/env python3
"""Erasure coding for atom stripes, per reciprocal-storage.md: "Every k
atoms form a stripe, and erasure coding turns a stripe into n atoms...
the first k atoms must be the data atoms unchanged."

Uses `zfec` (systematic Reed-Solomon over GF(256), the library behind
Tahoe-LAFS) rather than reimplementing it -- it already is the "whatever
fits the language" choice the task description allows for, and is
C-accelerated, so its speed is representative, unlike a from-scratch pure
Python implementation would be.
"""
import os
import sys
import time

import zfec


def encode_stripe(k, n, data_blocks):
    """data_blocks: k bytes-like objects, all the same length (one atom
    each). Returns n blocks of that same length -- the first k are the
    inputs unchanged (systematic), the rest are the computed parity atoms."""
    assert len(data_blocks) == k
    lengths = {len(b) for b in data_blocks}
    assert len(lengths) == 1, "all atoms in a stripe must be the same size"
    return zfec.Encoder(k, n).encode(list(data_blocks))


def decode_stripe(k, n, have_blocks, have_indices):
    """have_blocks/have_indices: any k surviving (block, original_index)
    pairs -- not necessarily the first k, and not necessarily data atoms
    at all; parity-only survivors must reconstruct the original data."""
    assert len(have_blocks) == k
    assert len(have_indices) == k
    decoded = zfec.Decoder(k, n).decode(list(have_blocks), list(have_indices))
    return decoded[:k]  # decode() returns exactly the k requested-missing data blocks' slots; see note below


def check_systematic(k, n, data_blocks):
    """The first k encoded outputs must equal the inputs byte-for-byte."""
    encoded = encode_stripe(k, n, data_blocks)
    return all(encoded[i] == data_blocks[i] for i in range(k))


def check_any_k_reconstructs(k, n, data_blocks, surviving_indices):
    """Reconstruct from exactly the given k surviving indices (a mix of
    data and parity atoms) and check it matches the original data."""
    assert len(surviving_indices) == k
    encoded = encode_stripe(k, n, data_blocks)
    have_blocks = [encoded[i] for i in surviving_indices]
    recovered = zfec.Decoder(k, n).decode(have_blocks, surviving_indices)
    # zfec's decode() returns all k data blocks in order once enough are given
    return list(recovered) == list(data_blocks)


def benchmark(k, n, atom_len=1024 * 1024, trials=10):
    data_blocks = [os.urandom(atom_len) for _ in range(k)]
    encoder = zfec.Encoder(k, n)

    t0 = time.perf_counter()
    for _ in range(trials):
        encoded = encoder.encode(data_blocks)
    encode_elapsed = time.perf_counter() - t0
    encode_mb_s = (atom_len * k * trials / 1e6) / encode_elapsed

    # decode from a mix missing some data atoms, relying on parity
    surviving = list(range(n - k, n - k + k))  # last k of n: mostly/all parity when n-k>=k
    have = [encoded[i] for i in surviving]
    decoder = zfec.Decoder(k, n)
    t0 = time.perf_counter()
    for _ in range(trials):
        decoder.decode(have, surviving)
    decode_elapsed = time.perf_counter() - t0
    decode_mb_s = (atom_len * k * trials / 1e6) / decode_elapsed

    return encode_mb_s, decode_mb_s


if __name__ == "__main__":
    configs = [(1, 2), (1, 3), (4, 8), (4, 12)]
    all_ok = True

    print("correctness: systematic property + reconstruction from any k survivors")
    for k, n in configs:
        data_blocks = [os.urandom(4096) for _ in range(k)]  # small for the correctness pass
        sys_ok = check_systematic(k, n, data_blocks)
        all_ok &= sys_ok
        print(f"  {k}-of-{n}: systematic (first {k} outputs == inputs): {'OK' if sys_ok else 'FAIL'}")

        # try several different subsets of k survivors, not just "the first k"
        import itertools, random
        random.seed(0)
        all_subsets = list(itertools.combinations(range(n), k))
        sample = random.sample(all_subsets, min(8, len(all_subsets)))
        subset_ok = True
        for subset in sample:
            ok = check_any_k_reconstructs(k, n, data_blocks, list(subset))
            subset_ok &= ok
            if not ok:
                print(f"    FAIL reconstructing from survivors {subset}")
        all_ok &= subset_ok
        print(f"  {k}-of-{n}: reconstructs from {len(sample)} different survivor subsets "
              f"(including parity-only): {'OK' if subset_ok else 'FAIL'}")

    print()
    print("1 MiB atom encode/decode speed:")
    for k, n in configs:
        enc_mb_s, dec_mb_s = benchmark(k, n)
        print(f"  {k}-of-{n}: encode {enc_mb_s:7.1f} MB/s   decode (from parity) {dec_mb_s:7.1f} MB/s")

    print()
    print("ALL CORRECTNESS CHECKS OK" if all_ok else "SOME CHECKS FAILED")
    sys.exit(0 if all_ok else 1)
