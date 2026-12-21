"""ctypes binding for b3tree.c: fast BLAKE3 chunk chaining values, sibling paths and
proof verification. Builds libb3tree.so next to the source (or under the temp
directory if that is read-only) the first time it is needed, if a C compiler is there.
`available()` is False when it can't be built; callers then use blake3_tree.py, which
gives the same answers, only slowly."""
import ctypes
import os
import subprocess
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "b3tree.c")
_lib = None
_tried = False


def _bind(so):
    L = ctypes.CDLL(so)
    L.b3t_nchunks.restype = ctypes.c_size_t
    L.b3t_nchunks.argtypes = [ctypes.c_size_t]
    L.b3t_hash.restype = ctypes.c_int
    L.b3t_hash.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p]
    L.b3t_proof.restype = ctypes.c_size_t
    L.b3t_proof.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_size_t, ctypes.c_void_p]
    L.b3t_verify.restype = ctypes.c_int
    L.b3t_verify.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_size_t, ctypes.c_size_t,
                             ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]
    return L


def lib():
    global _lib, _tried
    if _tried:
        return _lib
    _tried = True
    for d in (HERE, os.path.join(tempfile.gettempdir(), "stor-native-%d" % os.getuid())):
        so = os.path.join(d, "libb3tree.so")
        try:
            if not os.path.exists(so) or os.path.getmtime(so) < os.path.getmtime(SRC):
                os.makedirs(d, exist_ok=True)
                tmp = so + ".%d.tmp" % os.getpid()
                subprocess.run(["cc", "-O3", "-shared", "-fPIC", "-o", tmp, SRC], check=True, capture_output=True)
                os.replace(tmp, so)
            _lib = _bind(so)
            return _lib
        except Exception:
            continue
    return None


def available():
    return lib() is not None


def hash_cvs(data):
    """(root, chunk_cvs, n_chunks) for `data`; chunk_cvs is 32 bytes per chunk."""
    L = lib()
    n = L.b3t_nchunks(len(data))
    cvs = ctypes.create_string_buffer(32 * n)
    root = ctypes.create_string_buffer(32)
    if L.b3t_hash(data, len(data), cvs, root) != 0:
        raise MemoryError("b3t_hash")
    return root.raw, cvs.raw, n


def proof(cvs, n, idx):
    """Sibling chaining values for chunk idx, deepest first (blake3_tree.chunk_proof order)."""
    out = ctypes.create_string_buffer(32 * 64)
    k = lib().b3t_proof(cvs, n, idx, out)
    return [out.raw[32 * i:32 * i + 32] for i in range(k)]


def verify(chunk, idx, n, siblings, root):
    return bool(lib().b3t_verify(chunk, len(chunk), idx, n, b"".join(siblings), len(siblings), root))
