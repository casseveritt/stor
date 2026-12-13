"""Node records served by peers are only as good as what the registry signed."""
import asyncio
import base64
import time
from types import SimpleNamespace

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from client.registry import RegistryLookup

REGISTRY = "https://registry.example"
PEER = "https://peer.example"


class World:
    """A registry and one contact whose /registry-cache we control."""

    def __init__(self, monkeypatch):
        self.key = Ed25519PrivateKey.generate()
        self.registry, self.peer = {}, {}
        self.meta_up = True

        async def get(client, url, **kwargs):
            url = str(url)
            if url == REGISTRY + "/meta" and self.meta_up:
                pub = self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
                return httpx.Response(200, json={"public_key": base64.b64encode(pub).decode()})
            for prefix, table in ((REGISTRY + "/nodes/", self.registry), (PEER + "/registry-cache/", self.peer)):
                if url.startswith(prefix) and url[len(prefix):] in table:
                    return httpx.Response(200, json=table[url[len(prefix):]])
            return httpx.Response(404)

        monkeypatch.setattr(httpx.AsyncClient, "get", get)

    def record(self, node_id, server_url, *, signed=True):
        rec = {"node_id": node_id, "server_url": server_url, "handle": "h", "display_name": None,
               "web_url": None, "queried_at": int(time.time())}
        if signed:
            msg = f"contacc:node-record:{rec['queried_at']}:{node_id}:{server_url}:h:"
            rec["registry_signature"] = base64.b64encode(self.key.sign(msg.encode())).decode()
        return rec

    def lookup(self, saved_key=None):
        self.saved = [saved_key]
        lookup = RegistryLookup()
        lookup.init(get_registry_url=lambda: REGISTRY,
                    get_contacts=lambda: [SimpleNamespace(url=PEER)],
                    get_db=lambda: None,
                    load_key=lambda: self.saved[-1], save_key=self.saved.append)
        return lambda node_id: asyncio.run(lookup.lookup(node_id))


@pytest.fixture
def world(monkeypatch):
    return World(monkeypatch)


def test_peer_cannot_substitute_another_nodes_record(world):
    world.peer["alice"] = world.record("mallory", "https://mallory.example")
    world.registry["alice"] = world.record("alice", "https://alice.example")
    assert world.lookup()("alice")["server_url"] == "https://alice.example"


def test_unsigned_record_is_rejected_while_the_key_is_unknown(world):
    world.meta_up = False
    world.peer["alice"] = world.record("alice", "https://evil.example", signed=False)
    with pytest.raises(KeyError):
        world.lookup()("alice")


def test_unsigned_fields_from_a_peer_are_dropped(world):
    world.peer["alice"] = {**world.record("alice", "https://alice.example"),
                           "web_url": "https://evil.example", "public_key": "x"}
    record = world.lookup()("alice")
    assert record["server_url"] == "https://alice.example"
    assert "web_url" not in record and "public_key" not in record


def test_registry_may_answer_an_old_id_with_the_current_record(world):
    world.registry["old-owner-id"] = world.record("alice", "https://alice.example")
    assert world.lookup()("old-owner-id")["node_id"] == "alice"


def test_saved_key_keeps_peers_usable_when_meta_is_unreachable(world):
    world.peer["alice"] = world.record("alice", "https://alice.example")
    first = world.lookup()
    first("alice")
    key = world.saved[-1]
    assert key
    world.meta_up = False
    assert world.lookup(saved_key=key)("alice")["server_url"] == "https://alice.example"
