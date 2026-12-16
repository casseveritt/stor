#!/usr/bin/env python3
"""Challenge-response for reciprocal-storage atoms, per reciprocal-storage.md
"Challenges and witnesses": the verifier holds only the atom's root and
size; the response carries the challenged chunk plus the sibling path all
the way to the root (no cached upper tree assumed), signed by the host over
(root, chunk index, nonce, time).

A reciprocal atom is a single, independent ciphertext blob -- there is no
file-level tree above it the way there is for sparse-verification.md's own
plaintext atoms, so building a proof here always uses is_root=True. The
chunk/path code is reused as-is from blake3_tree.py, per the design note
that this is meant to transfer directly.
"""
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
import blake3_tree as bt

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

NONCE_LEN = 16


def _signed_message(root, chunk_index, nonce, timestamp):
    return root + struct.pack(">I", chunk_index) + nonce + struct.pack(">Q", timestamp)


def host_respond(atom_path, chunk_index, nonce, signing_key, timestamp=None):
    """The storing host's side: read the one atom fresh, build the proof,
    and sign it. Returns a dict that's the whole wire response."""
    if timestamp is None:
        timestamp = int(time.time())
    with open(atom_path, "rb") as f:
        atom_data = f.read()
    chunks = [atom_data[i:i + bt.CHUNK_LEN] for i in range(0, len(atom_data), bt.CHUNK_LEN)] or [b""]
    n_chunks = len(chunks)
    root = bt.subtree_cv(chunks, 0, is_root=True)
    chunk_bytes, siblings = bt.chunk_proof(chunks, 0, chunk_index)
    signature = signing_key.sign(_signed_message(root, chunk_index, nonce, timestamp))
    return {
        "root": root,
        "chunk_index": chunk_index,
        "n_chunks": n_chunks,
        "nonce": nonce,
        "timestamp": timestamp,
        "chunk_bytes": chunk_bytes,
        "siblings": siblings,
        "signature": signature,
    }


def verify_response(response, expected_root, expected_nonce, verify_key, max_clock_skew=300):
    """The challenger's side: needs only expected_root (already trusted,
    e.g. from the owner's own index) and the nonce it sent. Never reads the
    atom itself."""
    if response["root"] != expected_root:
        return False, "root mismatch"
    if response["nonce"] != expected_nonce:
        return False, "nonce mismatch (possible replay)"
    if abs(response["timestamp"] - int(time.time())) > max_clock_skew:
        return False, "timestamp outside allowed skew"

    message = _signed_message(response["root"], response["chunk_index"], response["nonce"], response["timestamp"])
    try:
        verify_key.verify(response["signature"], message)
    except InvalidSignature:
        return False, "bad signature"

    ok = bt.verify_chunk_proof(
        response["chunk_bytes"],
        response["chunk_index"],
        response["n_chunks"],
        response["chunk_index"],
        response["siblings"],
        expected_root,
        is_root=True,
    )
    if not ok:
        return False, "chunk proof failed"
    return True, "ok"


if __name__ == "__main__":
    # Self-test: round-trip a challenge, then show tampering and replay are
    # both caught.
    import random

    signing_key = Ed25519PrivateKey.generate()
    verify_key = signing_key.public_key()

    atom_path = "/tmp/reciprocal_challenge_selftest_atom"
    with open(atom_path, "wb") as f:
        f.write(os.urandom(bt.ATOM_LEN))  # a "ciphertext" atom; contents are opaque here

    with open(atom_path, "rb") as f:
        data = f.read()
    expected_root = bt.blake3_root(data)

    random.seed(0)
    chunk_index = random.randrange(bt.ATOM_CHUNKS)
    nonce = os.urandom(NONCE_LEN)
    response = host_respond(atom_path, chunk_index, nonce, signing_key)
    ok, reason = verify_response(response, expected_root, nonce, verify_key)
    print(f"{'OK  ' if ok else 'FAIL'} honest challenge/response: {reason}")

    # tampered chunk bytes
    bad = dict(response)
    bad["chunk_bytes"] = bytes([response["chunk_bytes"][0] ^ 0xFF]) + response["chunk_bytes"][1:]
    ok, reason = verify_response(bad, expected_root, nonce, verify_key)
    print(f"{'OK  ' if not ok else 'FAIL'} tampered chunk rejected: {reason}")

    # replayed response against a fresh nonce the verifier actually sent
    fresh_nonce = os.urandom(NONCE_LEN)
    ok, reason = verify_response(response, expected_root, fresh_nonce, verify_key)
    print(f"{'OK  ' if not ok else 'FAIL'} replay with stale nonce rejected: {reason}")

    # wrong signer
    other_key = Ed25519PrivateKey.generate()
    response2 = host_respond(atom_path, chunk_index, nonce, other_key)
    ok, reason = verify_response(response2, expected_root, nonce, verify_key)
    print(f"{'OK  ' if not ok else 'FAIL'} response signed by the wrong key rejected: {reason}")

    os.remove(atom_path)
