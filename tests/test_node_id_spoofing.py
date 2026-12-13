"""A caller only gets a node_id that the registry ties to the caller's key."""
import base64
import hashlib
import json
import time

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from server.dm import make_thread_id
from tests.conftest import TEST_PASSPHRASE, _make_store

REGISTRY = "https://registry.example"
FRIEND_URL = "https://friend.example"
EVIL_URL = "https://evil.example"
NEW_URL = "https://newcomer.example"


def _pub(key):
    return base64.b64encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()


class Net:
    """Stands in for the registry and every remote node's /node."""

    def __init__(self, monkeypatch):
        self.nodes, self.registry = {}, {}

        async def get(client, url, **kwargs):
            url = str(url)
            if url.startswith(REGISTRY + "/nodes/"):
                nid = url.rsplit("/", 1)[1]
                if nid in self.registry:
                    return httpx.Response(200, json={"node_id": nid, "server_url": self.registry[nid]})
            elif url.endswith("/node") and url[:-5] in self.nodes:
                return httpx.Response(200, json=self.nodes[url[:-5]])
            return httpx.Response(404)

        monkeypatch.setattr(httpx.AsyncClient, "get", get)

    def serve(self, url, key, node_id):
        self.nodes[url] = {"public_key": _pub(key), "node_id": node_id}


@pytest.fixture
def node(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from server.main import create_app

    store = _make_store(tmp_path)
    cfg = json.loads((store / "node_config.json").read_text())
    cfg["registry_url"] = REGISTRY
    (store / "node_config.json").write_text(json.dumps(cfg))
    app = create_app(store / "node_config.json", TEST_PASSPHRASE)
    net = Net(monkeypatch)

    friend = Ed25519PrivateKey.generate()
    net.registry["friend-node"] = FRIEND_URL
    net.serve(FRIEND_URL, friend, "friend-node")

    db = app.state.db
    db.execute("INSERT INTO assets (id, content_hash, media_type, size, created_at) "
               "VALUES ('a1', 'h', 'image/png', 1, 1)")
    db.execute("INSERT INTO acl (asset_id, node_id) VALUES ('a1', 'friend-node')")
    db.commit()
    return TestClient(app), db, net, friend


def _request(client, key, method, path, origin, payload=None):
    body = json.dumps(payload).encode() if payload is not None else b""
    ts = str(int(time.time()))
    canonical = f"{method}\n{path}\n{ts}\n{hashlib.sha256(body).hexdigest()}"
    return client.request(method, path, content=body, headers={
        "Content-Type": "application/json",
        "X-Public-Key": _pub(key),
        "X-Timestamp": ts,
        "X-Signature": base64.b64encode(key.sign(canonical.encode())).decode(),
        "X-Origin-Server": origin,
    })


def _asset(client, key, origin):
    return _request(client, key, "GET", "/assets/a1/meta", origin)


def _dm(client, key, origin, sender, thread_id, msg_id="m1"):
    return _request(client, key, "POST", "/dm/receive", origin, {
        "id": msg_id, "thread_id": thread_id, "sender_node_id": sender, "sender_url": origin,
        "sender_dh_pub": base64.b64encode(b"\x09" * 32).decode(), "body_enc": "AAAA", "created_at": 1,
    })


def test_unregistered_key_cannot_read_a_friends_asset(node):
    client, db, net, _ = node
    attacker = Ed25519PrivateKey.generate()
    net.serve(EVIL_URL, attacker, "friend-node")
    assert _asset(client, attacker, EVIL_URL).status_code in (401, 403, 404)
    assert db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0


def test_registered_node_cannot_claim_another_id(node):
    client, _, net, _ = node
    attacker = Ed25519PrivateKey.generate()
    net.registry["evil-node"] = EVIL_URL
    net.serve(EVIL_URL, attacker, "friend-node")
    assert _asset(client, attacker, EVIL_URL).status_code in (401, 403, 404)


def test_registered_friend_is_still_recognised(node):
    client, db, _, friend = node
    assert _asset(client, friend, FRIEND_URL).status_code == 200
    assert db.execute("SELECT server_url FROM users WHERE node_id = 'friend-node'").fetchone()[0] == FRIEND_URL


def test_node_id_stored_for_a_stranger_before_the_fix_is_dropped(node):
    client, db, net, _ = node
    attacker = Ed25519PrivateKey.generate()
    net.serve(EVIL_URL, attacker, "friend-node")
    db.execute("INSERT INTO users (server_url, public_key, relationship) VALUES (?, ?, 'external')",
               (EVIL_URL, _pub(attacker)))
    db.commit()
    assert _asset(client, attacker, EVIL_URL).status_code in (401, 403, 404)


def test_reaction_is_not_attributed_to_a_claimed_id(node):
    client, db, net, _ = node
    attacker = Ed25519PrivateKey.generate()
    net.serve(EVIL_URL, attacker, "friend-node")
    db.execute("INSERT INTO posts (id, body, created_at, visibility) VALUES ('p1', 'x', 1, 'public')")
    db.commit()
    _request(client, attacker, "POST", "/posts/p1/react", EVIL_URL, {"emoji": "+"})
    assert not db.execute("SELECT 1 FROM reactions WHERE reactor_identity = 'friend-node'").fetchone()


def test_dm_sender_must_be_the_signer(node):
    client, db, net, _ = node
    other = Ed25519PrivateKey.generate()
    net.registry["other-node"] = NEW_URL
    net.serve(NEW_URL, other, "other-node")
    r = _dm(client, other, NEW_URL, "friend-node", "t1")
    assert r.status_code == 403, r.text
    assert db.execute("SELECT COUNT(*) FROM dm_messages").fetchone()[0] == 0


def test_dm_cannot_take_over_another_thread(node):
    client, db, net, friend = node
    me = client.app.state.node_id or "me"
    thread = make_thread_id("friend-node", me)
    assert _dm(client, friend, FRIEND_URL, "friend-node", thread).status_code == 204

    other = Ed25519PrivateKey.generate()
    net.registry["other-node"] = NEW_URL
    net.serve(NEW_URL, other, "other-node")
    assert _dm(client, other, NEW_URL, "other-node", thread, "m2").status_code == 403
    row = db.execute("SELECT peer_node_id, peer_url FROM dm_threads WHERE thread_id = ?", (thread,)).fetchone()
    assert tuple(row) == ("friend-node", FRIEND_URL)
