#!/usr/bin/env python3
"""Sparse verification prototype: build per-atom BLAKE3 metadata for a blob
and challenge/verify individual chunks against it, per
doc/stor/sparse-verification.md. 1 MiB atoms.

This is the sample-first validation step from doc/stor/todo.md, not yet
wired up to run over the whole catalog.
"""
import os
import sqlite3
import sys

sys.path.insert(0, os.path.dirname(__file__))
import blake3_tree as bt

SCHEMA = """
create table if not exists atoms (
  b3sum TEXT,
  atom_index INTEGER,
  atom_cv BLOB,
  n_chunks INTEGER,
  is_root INTEGER,
  primary key (b3sum, atom_index)
)
"""


def build_sidecar(db_path, file_path, b3sum):
    """Read file_path once, compute its atom CVs, and store them keyed by
    b3sum. Returns the number of atoms stored (1 for a single-atom blob,
    where the atom CV equals the file's own root hash)."""
    with open(file_path, "rb") as f:
        data = f.read()
    atoms = bt.file_atom_cvs(data)
    is_root = len(atoms) == 1
    con = sqlite3.connect(db_path)
    con.execute(SCHEMA)
    con.executemany(
        "insert or replace into atoms(b3sum, atom_index, atom_cv, n_chunks, is_root) values (?,?,?,?,?)",
        [
            (b3sum, i, cv, _n_chunks_in_atom(data, i, len(atoms)), is_root)
            for i, cv in enumerate(atoms)
        ],
    )
    con.commit()
    return len(atoms)


def _n_chunks_in_atom(data, atom_index, n_atoms):
    atom_bytes = len(data[atom_index * bt.ATOM_LEN:(atom_index + 1) * bt.ATOM_LEN])
    return max(1, -(-atom_bytes // bt.CHUNK_LEN))  # ceil div, min 1 for empty-file edge case


def challenge(file_path, atom_index, local_chunk_index):
    """The 'prover' side: read just the one atom, prove one chunk within it."""
    with open(file_path, "rb") as f:
        f.seek(atom_index * bt.ATOM_LEN)
        atom_data = f.read(bt.ATOM_LEN)
    chunks = [atom_data[i:i + bt.CHUNK_LEN] for i in range(0, len(atom_data), bt.CHUNK_LEN)]
    first_chunk_counter = atom_index * bt.ATOM_CHUNKS
    chunk_bytes, siblings = bt.chunk_proof(chunks, first_chunk_counter, local_chunk_index)
    return chunk_bytes, siblings, len(chunks)


def verify(db_path, b3sum, atom_index, local_chunk_index, chunk_bytes, siblings, n_chunks):
    """The 'verifier' side: check a challenge response against the
    already-stored, trusted atom CV. Never reads the blob itself."""
    con = sqlite3.connect(db_path)
    row = con.execute(
        "select atom_cv, is_root from atoms where b3sum = ? and atom_index = ?", (b3sum, atom_index)
    ).fetchone()
    if row is None:
        raise KeyError(f"no sidecar row for {b3sum} atom {atom_index}")
    expected_cv, is_root = row
    chunk_counter = atom_index * bt.ATOM_CHUNKS + local_chunk_index
    return bt.verify_chunk_proof(
        chunk_bytes, chunk_counter, n_chunks, local_chunk_index, siblings, expected_cv, is_root=bool(is_root)
    )
