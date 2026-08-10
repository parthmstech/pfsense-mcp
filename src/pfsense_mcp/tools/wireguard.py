"""WireGuard tools: tunnels and peers via system/config read-modify-write.

The v1 REST API has no WireGuard endpoints, so every tool reads the full
config from ``GET /system/config/``, mutates the WireGuard section, and
writes it back with ``PUT /system/config/``.

Config location: pfSense 2.7's official WireGuard package stores its
configuration under ``installedpackages.wireguard``, with list elements
keyed ``item`` (``tunnels.item`` / ``peers.item``). ``item`` is a core
pfSense list tag (``xmlparse.inc`` ``listtags()``), so the lists serialize
as valid repeated ``<item>`` XML elements.

The old 2.5-era top-level ``wireguard.peers.peer`` schema is NOT used: 2.7
does not read it, and core pfSense cannot serialize it — ``peer`` is not a
registered list tag, so a non-empty peer list would be emitted as an
invalid ``<peer><0>`` element. pfSense's ``save_config()`` then fails XML
validation, auto-restores the previous config, and (with the v1.9.0 API
package) can leave a stale ``/tmp/.api.write_config.lock`` that silently
drops every subsequent config write. These tools read and write the 2.7
schema only, and drop a legacy top-level ``wireguard`` section when they
write.
"""

from __future__ import annotations

import base64
import os
from typing import Any

from mcp.server import MCPServer

from ..safety import ToolContext, mutating


def _generate_keypair() -> tuple[str, str]:
    """Generate a WireGuard keypair (private, public) as base64 strings.

    Uses the ``cryptography`` package (Curve25519/X25519). If it is not
    installed, raises a clear error — callers must pass privatekey and
    publickey explicitly instead.
    """
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    except ImportError:
        raise ValueError(
            "cryptography is not installed, so WireGuard keys cannot be "
            "generated. Install cryptography or pass privatekey and "
            "publickey explicitly."
        )
    private_bytes = os.urandom(32)
    private_key = X25519PrivateKey.from_private_bytes(private_bytes)
    public_bytes = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return (
        base64.b64encode(private_bytes).decode(),
        base64.b64encode(public_bytes).decode(),
    )


def _public_from_private(private_b64: str) -> str:
    """Derive the WireGuard public key (base64) from a private key."""
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    except ImportError:
        raise ValueError(
            "cryptography is required to derive a public key from a "
            "private key"
        )
    try:
        private_bytes = base64.b64decode(private_b64)
    except Exception:
        raise ValueError("privatekey must be base64-encoded")
    if len(private_bytes) != 32:
        raise ValueError(
            "privatekey must be 32 raw bytes (44 base64 characters)"
        )
    private_key = X25519PrivateKey.from_private_bytes(private_bytes)
    public_bytes = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return base64.b64encode(public_bytes).decode()


def _without_secrets(item: dict) -> dict:
    """Return a copy of a tunnel/peer with secret key material removed.

    Private and preshared keys stay on the router; echoing them into MCP
    tool responses would put them in the conversation transcript.
    """
    out = dict(item)
    out.pop("privatekey", None)
    out.pop("presharedkey", None)
    return out


def _get_config(ctx: ToolContext) -> dict:
    """Fetch the full pfSense config object."""
    data = ctx.client.get("/system/config/")
    if not isinstance(data, dict):
        raise ValueError(
            "Unexpected response from /system/config/ (expected a config object)"
        )
    return data


def _ensure_wireguard(data: dict) -> None:
    """Create the installedpackages/wireguard/tunnels|peers/item structure.

    pfSense serializes empty XML elements as ``""`` strings (e.g.
    ``"item": ""``, ``"wireguard": ""``) — normalize those to the
    dict/list shapes the tools expect. Also drops a legacy top-level
    ``wireguard`` section (2.5-era schema) on the first write.
    """
    pkgs = data.setdefault("installedpackages", {})
    if not isinstance(pkgs, dict):
        pkgs = data["installedpackages"] = {}
    wg = pkgs.setdefault("wireguard", {})
    if not isinstance(wg, dict):
        wg = pkgs["wireguard"] = {}
    for section in ("tunnels", "peers"):
        container = wg.setdefault(section, {})
        if not isinstance(container, dict):
            container = wg[section] = {}
        if not isinstance(container.setdefault("item", []), list):
            container["item"] = []
    data.pop("wireguard", None)  # legacy 2.5-era location, unused by 2.7


def _dict_at(data: dict, *path: str) -> dict:
    """Walk a dict chain, returning {} on any missing/non-dict value."""
    node: Any = data
    for key in path:
        if not isinstance(node, dict):
            return {}
        node = node.get(key)
    return node if isinstance(node, dict) else {}


def _tunnels(data: dict) -> list:
    """Read the tunnel list, tolerating pfSense's '' empty-element values."""
    value = _dict_at(data, "installedpackages", "wireguard", "tunnels").get("item") or []
    return value if isinstance(value, list) else []


def _peers(data: dict) -> list:
    """Read the peer list, tolerating pfSense's '' empty-element values."""
    value = _dict_at(data, "installedpackages", "wireguard", "peers").get("item") or []
    return value if isinstance(value, list) else []


# Tool-facing field name -> config key (pfSense 2.7 WireGuard package schema)
_TUNNEL_FIELDS = {"port": "listenport"}
_PEER_FIELDS = {"tunnel": "tun", "keepalive": "persistentkeepalive"}


def _map_fields(fields: dict[str, Any], mapping: dict[str, str]) -> dict[str, Any]:
    """Translate tool-facing field names to config keys."""
    return {mapping.get(k, k): v for k, v in (fields or {}).items()}


def _split_endpoint(endpoint: str) -> tuple[str, str]:
    """Split a 'host:port' endpoint into (host, port).

    pfSense 2.7 stores the endpoint host and UDP port as separate fields;
    an empty endpoint means a dynamic peer. IPv6 literals are returned
    unsplit (no port).
    """
    if endpoint and endpoint.count(":") == 1:
        host, port = endpoint.rsplit(":", 1)
        if port.isdigit():
            return host, port
    return endpoint, ""


def _allowedips_to_rows(allowedips: str) -> list[dict]:
    """Convert a CIDR list ('10.0.0.2/32, 10.0.1.0/24') to the package's
    allowedips.row structure ([{'address': ..., 'mask': ...}])."""
    rows = []
    for cidr in (allowedips or "").split(","):
        cidr = cidr.strip()
        if not cidr:
            continue
        if "/" in cidr:
            address, mask = cidr.rsplit("/", 1)
            rows.append({"address": address.strip(), "mask": mask.strip()})
        else:
            # Unmasked addresses default to a host route: /32 for IPv4,
            # /128 for IPv6.
            default_mask = "128" if ":" in cidr else "32"
            rows.append({"address": cidr, "mask": default_mask})
    return rows


def _rows_to_allowedips(peer: dict) -> str:
    """Flatten a stored allowedips.row back to a CIDR string for display."""
    allowedips = peer.get("allowedips")
    if not isinstance(allowedips, dict):
        return ""
    rows = allowedips.get("row") or []
    if not isinstance(rows, list):
        return ""
    return ", ".join(
        f"{r.get('address')}/{r.get('mask')}" for r in rows if r.get("address")
    )


def _with_flattened_allowedips(peer: dict) -> dict:
    """Return a peer dict with allowedips flattened to a CIDR string."""
    return {**peer, "allowedips": _rows_to_allowedips(peer)}


def register(mcp: MCPServer, ctx: ToolContext) -> None:
    @mcp.tool()
    def list_wireguard_tunnels() -> list:
        """List all WireGuard tunnels (private keys redacted)."""
        return [_without_secrets(t) for t in _tunnels(_get_config(ctx))]

    @mcp.tool()
    def get_wireguard_tunnel(name: str) -> dict:
        """Get a single WireGuard tunnel by name (private key redacted)."""
        for tunnel in _tunnels(_get_config(ctx)):
            if tunnel.get("name") == name:
                return _without_secrets(tunnel)
        raise ValueError(f"WireGuard tunnel '{name}' not found")

    @mcp.tool()
    @mutating(ctx, "create_wireguard_tunnel")
    def create_wireguard_tunnel(
        name: str,
        addresses: str,
        port: str = "51820",
        privatekey: str | None = None,
        publickey: str | None = None,
        mtu: str = "",
        descr: str = "",
        enabled: bool = True,
    ) -> dict:
        """Create a WireGuard tunnel.

        Args:
            name: Tunnel name (e.g. 'wg0').
            addresses: CIDR address(es) assigned to the tunnel (e.g. '10.0.0.1/24').
            port: Listening UDP port (default 51820; stored as 'listenport').
            privatekey: Base64 private key; generated if omitted. If only
                the private key is given, the public key is derived from it.
            publickey: Base64 public key; generated if omitted. If both
                keys are given they must match.
            mtu: Optional MTU override.
            descr: Optional description.
            enabled: Whether the tunnel is enabled (default True).

        Returns the created tunnel. The private key is included in the
        response only when the server generated it (you need it to
        configure peers); when you supplied the keys it is redacted.
        """
        generated = privatekey is None and publickey is None
        if generated:
            privatekey, publickey = _generate_keypair()
        elif privatekey is None:
            raise ValueError(
                "publickey cannot be given without privatekey — derive it "
                "with 'wg pubkey' (or omit both to generate a pair)"
            )
        elif publickey is None:
            publickey = _public_from_private(privatekey)
        elif _public_from_private(privatekey) != publickey:
            raise ValueError("privatekey and publickey do not match")
        tunnel: dict = {
            "name": name,
            "descr": descr,
            "listenport": port,
            "addresses": addresses,
            "mtu": mtu,
            "privatekey": privatekey,
            "publickey": publickey,
            "enabled": "yes" if enabled else "no",
        }

        def mutate(data: dict) -> None:
            _ensure_wireguard(data)
            tunnels = data["installedpackages"]["wireguard"]["tunnels"]["item"]
            for existing in tunnels:
                if existing.get("name") == name:
                    raise ValueError(f"WireGuard tunnel '{name}' already exists")
            tunnels.append(tunnel)

        ctx.safety.rmw_config(
            ctx.client,
            mutate,
            verify=lambda data: any(t.get("name") == name for t in _tunnels(data)),
        )
        return tunnel if generated else _without_secrets(tunnel)

    @mcp.tool()
    @mutating(ctx, "update_wireguard_tunnel")
    def update_wireguard_tunnel(name: str, fields: dict[str, Any] | None = None) -> dict:
        """Update an existing WireGuard tunnel. Only provided fields are changed.

        Args:
            name: Tunnel name.
            fields: Tunnel fields to update (addresses, port, mtu,
                privatekey, publickey, descr, enabled, ...). 'port' is
                stored as 'listenport'; 'enabled' accepts a bool or
                'yes'/'no'.
        """
        updates = _map_fields(fields or {}, _TUNNEL_FIELDS)
        if "enabled" in updates:
            enabled = updates["enabled"]
            updates["enabled"] = "yes" if enabled in (True, "yes", "true") else "no"

        def mutate(data: dict) -> None:
            _ensure_wireguard(data)
            for tunnel in _tunnels(data):
                if tunnel.get("name") == name:
                    tunnel.update(updates)
                    return
            raise ValueError(f"WireGuard tunnel '{name}' not found")

        def verify(data: dict) -> bool:
            # Verify the specific updated values landed, not just that the
            # tunnel still exists — a silently dropped config write (stale
            # /tmp/.api.write_config.lock) would otherwise pass.
            for tunnel in _tunnels(data):
                if tunnel.get("name") == name:
                    return all(tunnel.get(k) == v for k, v in updates.items())
            return False

        ctx.safety.rmw_config(ctx.client, mutate, verify=verify)
        return _without_secrets({"name": name, **updates})

    @mcp.tool()
    @mutating(ctx, "delete_wireguard_tunnel")
    def delete_wireguard_tunnel(name: str, confirm: bool = False) -> dict:
        """Delete a WireGuard tunnel and its peers. Requires confirm=True."""
        ctx.safety.require_confirm(confirm, f"delete WireGuard tunnel {name}")
        backup = ctx.safety.backup_config(ctx.client)
        removed = {"peers": 0}

        def mutate(data: dict) -> None:
            _ensure_wireguard(data)
            tunnels = _tunnels(data)
            remaining = [t for t in tunnels if t.get("name") != name]
            if len(remaining) == len(tunnels):
                raise ValueError(f"WireGuard tunnel '{name}' not found")
            data["installedpackages"]["wireguard"]["tunnels"]["item"] = remaining
            peers = _peers(data)
            removed["peers"] = sum(1 for p in peers if p.get("tun") == name)
            data["installedpackages"]["wireguard"]["peers"]["item"] = [
                p for p in peers if p.get("tun") != name
            ]

        ctx.safety.rmw_config(
            ctx.client,
            mutate,
            verify=lambda data: all(
                t.get("name") != name for t in _tunnels(data)
            ),
        )
        
        # Return a small summary, not the full config (which contains every
        # secret on the router).
        return {"deleted": name, "peers_removed": removed["peers"]}

    @mcp.tool()
    def list_wireguard_peers() -> list:
        """List all WireGuard peers (allowedips flattened; preshared keys redacted)."""
        return [
            _without_secrets(_with_flattened_allowedips(p))
            for p in _peers(_get_config(ctx))
        ]

    @mcp.tool()
    def get_wireguard_peer(publickey: str) -> dict:
        """Get a single WireGuard peer by public key (allowedips flattened,
        preshared key redacted)."""
        for peer in _peers(_get_config(ctx)):
            if peer.get("publickey") == publickey:
                return _without_secrets(_with_flattened_allowedips(peer))
        raise ValueError(f"WireGuard peer with public key '{publickey}' not found")

    @mcp.tool()
    @mutating(ctx, "create_wireguard_peer")
    def create_wireguard_peer(
        tunnel: str,
        publickey: str,
        allowedips: str,
        endpoint: str = "",
        port: str = "",
        presharedkey: str = "",
        keepalive: str = "",
        descr: str = "",
        enabled: bool = True,
    ) -> dict:
        """Create a WireGuard peer.

        Args:
            tunnel: Name of the tunnel the peer connects to (e.g. 'wg0').
            publickey: Base64 public key of the peer.
            allowedips: Comma-separated CIDR list the peer may use
                (e.g. '10.0.0.2/32, 10.0.1.0/24').
            endpoint: Optional endpoint host, or 'host:port'
                (e.g. '203.0.113.5:51820'); pfSense stores host and port
                separately. Empty means a dynamic endpoint.
            port: Optional endpoint UDP port (only used when endpoint has
                no port embedded).
            presharedkey: Optional base64 preshared key.
            keepalive: Optional persistent keepalive interval in seconds
                (stored as 'persistentkeepalive').
            descr: Human-readable description.
            enabled: Whether the peer is enabled (default True).
        """
        endpoint_host, endpoint_port = _split_endpoint(endpoint)
        endpoint_port = endpoint_port or port
        peer: dict = {
            "tun": tunnel,
            "publickey": publickey,
            "allowedips": {"row": _allowedips_to_rows(allowedips)},
            "endpoint": endpoint_host,
            "port": endpoint_port,
            "presharedkey": presharedkey,
            "persistentkeepalive": keepalive,
            "descr": descr,
            "enabled": "yes" if enabled else "no",
        }

        def mutate(data: dict) -> None:
            _ensure_wireguard(data)
            peers = data["installedpackages"]["wireguard"]["peers"]["item"]
            for existing in peers:
                if existing.get("publickey") == publickey:
                    raise ValueError(
                        f"WireGuard peer with public key '{publickey}' already exists"
                    )
            peers.append(peer)

        ctx.safety.rmw_config(
            ctx.client,
            mutate,
            verify=lambda data: any(
                p.get("publickey") == publickey for p in _peers(data)
            ),
        )
        return _without_secrets(_with_flattened_allowedips(peer))

    @mcp.tool()
    @mutating(ctx, "update_wireguard_peer")
    def update_wireguard_peer(publickey: str, fields: dict[str, Any] | None = None) -> dict:
        """Update an existing WireGuard peer. Only provided fields are changed.

        Args:
            publickey: Public key of the peer to update.
            fields: Peer fields to update (tunnel, allowedips, endpoint,
                port, presharedkey, keepalive, descr, enabled, ...).
                'tunnel' is stored as 'tun', 'keepalive' as
                'persistentkeepalive'; 'allowedips' accepts a CIDR string
                or raw allowedips.row rows.
        """
        updates = _map_fields(fields or {}, _PEER_FIELDS)
        if isinstance(updates.get("allowedips"), str):
            updates["allowedips"] = {
                "row": _allowedips_to_rows(updates["allowedips"])
            }
        if "endpoint" in updates:
            host, ep_port = _split_endpoint(str(updates["endpoint"]))
            updates["endpoint"] = host
            if ep_port and "port" not in updates:
                updates["port"] = ep_port
        if "enabled" in updates:
            enabled = updates["enabled"]
            updates["enabled"] = "yes" if enabled in (True, "yes", "true") else "no"

        def mutate(data: dict) -> None:
            _ensure_wireguard(data)
            for peer in _peers(data):
                if peer.get("publickey") == publickey:
                    peer.update(updates)
                    return
            raise ValueError(
                f"WireGuard peer with public key '{publickey}' not found"
            )

        def verify(data: dict) -> bool:
            # Verify the specific updated values landed (see
            # update_wireguard_tunnel for why existence is not enough).
            for peer in _peers(data):
                if peer.get("publickey") == publickey:
                    return all(peer.get(k) == v for k, v in updates.items())
            return False

        ctx.safety.rmw_config(ctx.client, mutate, verify=verify)
        return _without_secrets({"publickey": publickey, **updates})

    @mcp.tool()
    @mutating(ctx, "delete_wireguard_peer")
    def delete_wireguard_peer(publickey: str, confirm: bool = False) -> dict:
        """Delete a WireGuard peer. Requires confirm=True."""
        ctx.safety.require_confirm(confirm, f"delete WireGuard peer {publickey}")
        backup = ctx.safety.backup_config(ctx.client)

        def mutate(data: dict) -> None:
            _ensure_wireguard(data)
            peers = _peers(data)
            remaining = [p for p in peers if p.get("publickey") != publickey]
            if len(remaining) == len(peers):
                raise ValueError(
                    f"WireGuard peer with public key '{publickey}' not found"
                )
            data["installedpackages"]["wireguard"]["peers"]["item"] = remaining

        ctx.safety.rmw_config(
            ctx.client,
            mutate,
            verify=lambda data: all(
                p.get("publickey") != publickey for p in _peers(data)
            ),
        )
        
        # Return a small summary, not the full config (which contains every
        # secret on the router).
        return {"deleted": publickey}
