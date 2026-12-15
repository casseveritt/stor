"""A contact's stored address only changes on an origin that contact signed."""
import base64
import hashlib
import json
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from tests.conftest import TEST_PASSPHRASE, _make_store

PATH = "/notifications/mention"
HOME = "https://alice.example"
MOVED = "https://alice-new.example"
EVIL = "https://evil.example"


def _node(tmp_path):
    from fastapi.testclient import TestClient
    from server.main import create_app

    app = create_app(_make_store(tmp_path) / "node_config.json", TEST_PASSPHRASE)
    alice = Ed25519PrivateKey.generate()
    app.state.db.execute(
        "INSERT INTO users (server_url, public_key, node_id, relationship) VALUES (?, ?, ?, 'contact')",
        (HOME, _pub(alice), "alice-node"),
    )
    app.state.db.commit()
    return TestClient(app), app.state.db, alice


def _pub(key):
    return base64.b64encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()


def _sign(key, message):
    return base64.b64encode(key.sign(message.encode())).decode()


def _post(client, key, origin, *, signed=True, origin_signature=None):
    body = json.dumps({"post_id": "p1", "author_node_id": "alice-node"}).encode()
    ts = str(int(time.time()))
    canonical = f"POST\n{PATH}\n{ts}\n{hashlib.sha256(body).hexdigest()}"
    headers = {
        "Content-Type": "application/json",
        "X-Public-Key": _pub(key),
        "X-Timestamp": ts,
        "X-Signature": _sign(key, canonical) if signed else "bm90IGEgc2lnbmF0dXJl",
        "X-Origin-Server": origin,
    }
    if origin_signature:
        headers["X-Origin-Signature"] = origin_signature(ts)
    return client.post(PATH, content=body, headers=headers)


def _address(db):
    return db.execute("SELECT server_url FROM users WHERE node_id = 'alice-node'").fetchone()[0]


def test_bad_signature_does_not_move_contact(tmp_path):
    client, db, alice = _node(tmp_path)
    assert _post(client, alice, EVIL, signed=False).status_code == 401
    assert _address(db) == HOME


def test_unsigned_origin_does_not_move_contact(tmp_path):
    """A valid request can be replayed with a different origin header."""
    client, db, alice = _node(tmp_path)
    assert _post(client, alice, EVIL).status_code == 204
    assert _address(db) == HOME


def test_origin_signature_for_another_address_is_ignored(tmp_path):
    client, db, alice = _node(tmp_path)
    sig = lambda ts: _sign(alice, f"contacc:origin:alice-node:{ts}:{MOVED}")
    assert _post(client, alice, EVIL, origin_signature=sig).status_code == 204
    assert _address(db) == HOME


def test_signed_origin_moves_contact(tmp_path):
    client, db, alice = _node(tmp_path)
    sig = lambda ts: _sign(alice, f"contacc:origin:alice-node:{ts}:{MOVED}")
    assert _post(client, alice, MOVED, origin_signature=sig).status_code == 204
    assert _address(db) == MOVED
