"""Which node_id belongs to a key we have never seen before.

A node's own /node reply is only a claim: anyone can serve any node_id. The
registry assigns node IDs and only the matching node key can change a node's
address, so a claim holds when the address the registry lists for that node_id
serves the caller's key.
"""
import re

import httpx

from .config import NodeConfig

_NODE_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")


async def _get_json(url: str) -> dict | None:
    try:
        async with httpx.AsyncClient() as hc:
            r = await hc.get(url, timeout=5.0)
        data = r.json() if r.is_success else None
    except Exception:
        return None
    return data if isinstance(data, dict) else None


async def node_info(server_url: str, public_key: str) -> dict | None:
    """The /node reply at server_url, if that node holds public_key."""
    data = await _get_json(server_url.rstrip("/") + "/node")
    if not data or (data.get("public_key") or "").rstrip("=") != public_key.rstrip("="):
        return None
    return data


async def registered_node(app, origin: str, public_key: str) -> tuple[str, str, dict] | None:
    """(node_id, registry-listed URL, /node reply) for the caller, or None if unproven.

    origin is only used to learn which node_id the caller claims.
    """
    try:
        config = NodeConfig.load(app.state.config_path)
    except Exception:
        return None
    registry_url = (config.registry_url or config.identity_proxy_url or "").rstrip("/")
    if not (registry_url and origin):
        return None
    claim = await node_info(origin, public_key)
    node_id = str((claim or {}).get("node_id") or "")
    if not _NODE_ID_RE.fullmatch(node_id):
        return None
    record = await _get_json(f"{registry_url}/nodes/{node_id}")
    if not record or record.get("node_id") != node_id or not record.get("server_url"):
        return None
    url = record["server_url"].rstrip("/")
    home = await node_info(url, public_key)
    if not home or home.get("node_id") != node_id:
        return None
    return node_id, url, home
