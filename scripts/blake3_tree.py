"""Minimal pure-Python BLAKE3, exposing the internal Merkle tree.

The `blake3` PyPI package (and the `b3sum` CLI) only expose the final
digest -- no access to chunk/parent chaining values. Sparse verification
needs those intermediate values, so this reimplements BLAKE3 from its
public specification, with every chunk and parent node individually
reachable.

This is a correctness reference, not a production implementation: it was
validated against the installed `blake3` library and against real catalog
files' own already-known b3sum hashes (see doc/stor/todo.md for what was
checked), but it is pure Python and far slower than any real
implementation -- do not use it for performance measurements. The __main__
block below only re-checks the empty-input case as a quick smoke test;
the fuller validation was run interactively, not saved as a function here.
"""
import struct

CHUNK_LEN = 1024
BLOCK_LEN = 64
OUT_LEN = 32

IV = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)

CHUNK_START = 1 << 0
CHUNK_END = 1 << 1
PARENT = 1 << 2
ROOT = 1 << 3

MSG_PERMUTATION = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)

MASK32 = 0xFFFFFFFF


def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & MASK32


def _g(state, a, b, c, d, mx, my):
    state[a] = (state[a] + state[b] + mx) & MASK32
    state[d] = _rotr(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & MASK32
    state[b] = _rotr(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b] + my) & MASK32
    state[d] = _rotr(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & MASK32
    state[b] = _rotr(state[b] ^ state[c], 7)


def _compress(chaining_value, block_words, counter, block_len, flags):
    state = [
        chaining_value[0], chaining_value[1], chaining_value[2], chaining_value[3],
        chaining_value[4], chaining_value[5], chaining_value[6], chaining_value[7],
        IV[0], IV[1], IV[2], IV[3],
        counter & MASK32, (counter >> 32) & MASK32, block_len, flags,
    ]
    m = list(block_words)
    for round_i in range(7):
        _g(state, 0, 4, 8, 12, m[0], m[1])
        _g(state, 1, 5, 9, 13, m[2], m[3])
        _g(state, 2, 6, 10, 14, m[4], m[5])
        _g(state, 3, 7, 11, 15, m[6], m[7])
        _g(state, 0, 5, 10, 15, m[8], m[9])
        _g(state, 1, 6, 11, 12, m[10], m[11])
        _g(state, 2, 7, 8, 13, m[12], m[13])
        _g(state, 3, 4, 9, 14, m[14], m[15])
        if round_i < 6:
            m = [m[i] for i in MSG_PERMUTATION]
    for i in range(8):
        state[i] ^= state[i + 8]
    return state  # full 16 words; caller takes [0:8] as the new CV unless root/XOF


def _words_from_bytes(b):
    b = b + b"\0" * (BLOCK_LEN - len(b))
    return struct.unpack("<16I", b)


def chunk_cv(data, chunk_counter, flags=0):
    """Chaining value of one chunk (<=1024 bytes) at global index chunk_counter."""
    assert len(data) <= CHUNK_LEN
    cv = list(IV)
    blocks = [data[i:i + BLOCK_LEN] for i in range(0, len(data), BLOCK_LEN)] or [b""]
    for i, block in enumerate(blocks):
        block_flags = 0
        if i == 0:
            block_flags |= CHUNK_START
        if i == len(blocks) - 1:
            block_flags |= CHUNK_END | flags  # ROOT (etc.) only applies to the final block
        out = _compress(cv, _words_from_bytes(block), chunk_counter, len(block), block_flags)
        cv = out[:8]
    return struct.pack("<8I", *cv)


def parent_cv(left_cv, right_cv, flags=0):
    block_words = struct.unpack("<16I", left_cv + right_cv)
    out = _compress(IV, block_words, 0, BLOCK_LEN, flags | PARENT)
    return struct.pack("<8I", *out[:8])


def _left_subtree_len(n_chunks):
    """Largest power of two strictly less than n_chunks (BLAKE3's split rule)."""
    x = 1
    while x * 2 < n_chunks:
        x *= 2
    return x


def _split_path(n, target_idx):
    """Sequence of "is target in the left half" decisions, root-to-leaf,
    for a span of n chunks containing chunk index target_idx."""
    path = []
    while n > 1:
        left_n = _left_subtree_len(n)
        in_left = target_idx < left_n
        path.append(in_left)
        if in_left:
            n = left_n
        else:
            n -= left_n
            target_idx -= left_n
    return path


def chunk_proof(chunks, first_chunk_counter, target_idx):
    """Prove chunks[target_idx] is part of this span's subtree.

    Returns (chunk_bytes, sibling_cvs), siblings ordered from the target's
    own level up to (but not including) this span's own root -- what
    verify_chunk_proof needs to fold back up to the span's CV. Only valid
    for a non-root span (an atom that isn't also the file's only atom);
    scope is intentionally limited to that common case.
    """
    n = len(chunks)
    if n == 1:
        return chunks[0], []
    left_n = _left_subtree_len(n)
    if target_idx < left_n:
        chunk_bytes, siblings = chunk_proof(chunks[:left_n], first_chunk_counter, target_idx)
        sibling_cv = subtree_cv(chunks[left_n:], first_chunk_counter + left_n, is_root=False)
    else:
        chunk_bytes, siblings = chunk_proof(chunks[left_n:], first_chunk_counter + left_n, target_idx - left_n)
        sibling_cv = subtree_cv(chunks[:left_n], first_chunk_counter, is_root=False)
    return chunk_bytes, siblings + [sibling_cv]


def verify_chunk_proof(chunk_bytes, chunk_counter, n_in_subtree, target_idx, siblings, expected_cv, is_root=False):
    """Check a chunk_proof() result against an already-trusted CV for the
    span it claims to belong to (e.g. a sidecar-stored atom CV).

    is_root must be True when the span itself is the file's root (i.e. a
    single-atom file's one atom -- the common case, per the measured size
    distribution where most files fit in one atom), so the ROOT flag lands
    on the correct final compression, matching how that CV was built."""
    path = _split_path(n_in_subtree, target_idx)  # root-to-leaf order
    leaf_is_also_root = is_root and len(siblings) == 0
    cur = chunk_cv(chunk_bytes, chunk_counter, ROOT if leaf_is_also_root else 0)
    for i, sib in enumerate(siblings):
        target_in_left = path[-(i + 1)]  # siblings is leaf-to-root; path is root-to-leaf
        pair = (cur + sib) if target_in_left else (sib + cur)
        is_top = (i == len(siblings) - 1)
        flags = PARENT | (ROOT if (is_root and is_top) else 0)
        out = _compress(IV, struct.unpack("<16I", pair), 0, BLOCK_LEN, flags)
        cur = struct.pack("<8I", *out[:8])
    return cur == expected_cv


def subtree_cv(chunks, first_chunk_counter, is_root=False):
    """CV of a contiguous span of whole chunks, recursing BLAKE3's own split rule.

    `chunks` is a list of <=1024-byte chunk payloads; `first_chunk_counter` is
    the global chunk index of chunks[0]. Matches the real tree's node exactly,
    provided this span is actually chunk-aligned within the real file.
    """
    n = len(chunks)
    if n == 1:
        flags = ROOT if is_root else 0
        return chunk_cv(chunks[0], first_chunk_counter, flags)
    left_n = _left_subtree_len(n)
    left = subtree_cv(chunks[:left_n], first_chunk_counter, is_root=False)
    right = subtree_cv(chunks[left_n:], first_chunk_counter + left_n, is_root=False)
    block_words = struct.unpack("<16I", left + right)
    flags = PARENT | (ROOT if is_root else 0)
    out = _compress(IV, block_words, 0, BLOCK_LEN, flags)
    return struct.pack("<8I", *out[:8])


def blake3_root(data):
    """Full BLAKE3 root hash of `data`, for validation against real b3sum output."""
    if len(data) == 0:
        return chunk_cv(b"", 0, ROOT)
    chunks = [data[i:i + CHUNK_LEN] for i in range(0, len(data), CHUNK_LEN)]
    return subtree_cv(chunks, 0, is_root=True)


def combine_cvs(cvs, is_root=True):
    """Combine a list of already-computed CVs (e.g. atom CVs) up to one root,
    using BLAKE3's own split rule at this coarser granularity. A single CV
    (one-atom file) is returned as-is: it already *is* the root."""
    if len(cvs) == 1:
        return cvs[0]
    ln = _left_subtree_len(len(cvs))
    l = combine_cvs(cvs[:ln], is_root=False)
    r = combine_cvs(cvs[ln:], is_root=False)
    block_words = struct.unpack("<16I", l + r)
    flags = PARENT | (ROOT if is_root else 0)
    out = _compress(IV, block_words, 0, BLOCK_LEN, flags)
    return struct.pack("<8I", *out[:8])


ATOM_CHUNKS = 1024  # 1024 native 1024-byte chunks per atom = 1 MiB atoms
ATOM_LEN = ATOM_CHUNKS * CHUNK_LEN


def atom_cv(atom_data, atom_index, is_root=False):
    """CV of one atom (<=1 MiB). A full 1 MiB atom is always a clean,
    uniform-depth-10 subtree -- no raggedness, since 1024 is itself a power
    of two. A shorter final atom still works via the same subtree_cv
    recursion, it just isn't uniform-depth internally."""
    chunks = [atom_data[i:i + CHUNK_LEN] for i in range(0, len(atom_data), CHUNK_LEN)] or [b""]
    first_chunk_counter = atom_index * ATOM_CHUNKS
    return subtree_cv(chunks, first_chunk_counter, is_root=is_root)


def file_atom_cvs(data):
    """List of atom CVs for a whole file (1 MiB atoms). combine_cvs() of the
    result must equal blake3_root(data) -- that equivalence is the
    correctness property the sidecar storage depends on."""
    if len(data) == 0:
        return [atom_cv(b"", 0, is_root=True)]
    atoms = [data[i:i + ATOM_LEN] for i in range(0, len(data), ATOM_LEN)]
    n = len(atoms)
    return [atom_cv(a, i, is_root=(n == 1)) for i, a in enumerate(atoms)]


if __name__ == "__main__":
    import sys

    # Sanity check against the official empty-input BLAKE3 test vector.
    empty_hash = blake3_root(b"").hex()
    expected_empty = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"[:64]
    assert empty_hash == expected_empty, f"empty hash mismatch: {empty_hash} != {expected_empty}"
    print("empty-input self-check OK")

    if len(sys.argv) > 1:
        for path in sys.argv[1:]:
            with open(path, "rb") as f:
                data = f.read()
            print(blake3_root(data).hex(), path)
