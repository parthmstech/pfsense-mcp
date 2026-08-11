"""WireGuard tools: tunnels and peers via the native v2 REST API endpoints.

The v2 REST API (pfSense-pkg-RESTAPI 2.10) has native WireGuard endpoints
(``/vpn/wireguard/tunnel(s)``, ``/peer(s)``, ``/settings``, ``/apply``), so
these tools no longer read-modify-write the full config. Mutations send
``apply: true`` so changes take effect immediately.

v2 notes:
- Tunnel names are auto-assigned by pfSense (``tun_wg0``, ``tun_wg1``, ...)
  and cannot be set or changed — the ``name`` argument to
  ``create_wireguard_tunnel`` is accepted for API compatibility but ignored;
  the created tunnel's real name comes back in the response.
- ``allowedips`` is an array of CIDR strings (v1 stored a nested row
  structure); the tools accept the same comma-separated string as v1 and
  split it.
- A tunnel that still has peers cannot be deleted (foreign-key check), so
  ``delete_wireguard_tunnel`` removes the tunnel's peers first.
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


def _split_cidrs(cidrs: str) -> list[str]:
    """Split a comma-separated CIDR string into a plain list of CIDR strings."""
    return [c.strip() for c in (cidrs or "").split(",") if c.strip()]


def _address_rows(cidrs: str) -> list[dict[str, Any]]:
    """Convert '10.0.0.1/24,fd00::1/64' into v2 WireGuard address objects.

    v2 expects ``[{"address": "10.0.0.1", "mask": 24}, ...]`` — a bare
    string list fails validation with FIELD_INVALID_TYPE.
    """
    rows: list[dict[str, Any]] = []
    for cidr in _split_cidrs(cidrs):
        if "/" in cidr:
            addr, mask = cidr.rsplit("/", 1)
            rows.append({"address": addr, "mask": int(mask)})
        else:
            rows.append({"address": cidr, "mask": 32})
    return rows


def _split_endpoint(endpoint: str) -> tuple[str, str]:
    """Split a 'host:port' endpoint into (host, port).

    An empty endpoint means a dynamic peer. IPv6 literals are returned
    unsplit (no port).
    """
    if endpoint and endpoint.count(":") == 1:
        host, port = endpoint.rsplit(":", 1)
        if port.isdigit():
            return host, port
    return endpoint, ""


def _as_int(value: Any) -> int | None:
    """Convert an empty/None value to None, otherwise int()."""
    if value in (None, ""):
        return None
    return int(value)


def _as_bool(value: Any) -> bool:
    """Normalize a bool or 'yes'/'no'/'true'/'false' string to a bool."""
    if isinstance(value, bool):
        return value
    return str(value).lower() in ("yes", "true", "1", "on")


def _tunnels(ctx: ToolContext) -> list:
    """Fetch all WireGuard tunnels (v2 list endpoint, no limit)."""
    return ctx.client.get_all("/vpn/wireguard/tunnels")


def _peers(ctx: ToolContext) -> list:
    """Fetch all WireGuard peers (v2 list endpoint, no limit)."""
    return ctx.client.get_all("/vpn/wireguard/peers")


def register(mcp: MCPServer, ctx: ToolContext) -> None:
    @mcp.tool()
    def list_wireguard_tunnels() -> list:
        """List all WireGuard tunnels (private keys redacted)."""
        return [_without_secrets(t) for t in _tunnels(ctx)]

    @mcp.tool()
    def get_wireguard_tunnel(name: str) -> dict:
        """Get a single WireGuard tunnel by name (private key redacted)."""
        for tunnel in _tunnels(ctx):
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
            name: Tunnel name (e.g. 'wg0'). pfSense auto-assigns the
                interface name (tun_wg0, tun_wg1, ...) and ignores this
                value — the real name is returned in the response.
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
            "addresses": _address_rows(addresses),
            "listenport": str(port),
            "mtu": _as_int(mtu),
            "privatekey": privatekey,
            "publickey": publickey,
            "descr": descr or name,
            "enabled": enabled,
            # Apply immediately so the tunnel is usable right away.
            "apply": True,
        }
        created = ctx.client.post("/vpn/wireguard/tunnel", json=tunnel)
        return created if generated else _without_secrets(created)

    @mcp.tool()
    @mutating(ctx, "update_wireguard_tunnel")
    def update_wireguard_tunnel(name: str, fields: dict[str, Any] | None = None) -> dict:
        """Update an existing WireGuard tunnel. Only provided fields are changed.

        Args:
            name: Tunnel name.
            fields: Tunnel fields to update (addresses, port, mtu,
                privatekey, publickey, descr, enabled, ...). 'port' is
                stored as 'listenport'; 'enabled' accepts a bool or
                'yes'/'no'; 'mtu' accepts an int or numeric string;
                'addresses' accepts a comma-separated CIDR string.
        """
        updates = dict(fields or {})
        if "port" in updates:
            updates["listenport"] = updates.pop("port")
        if "enabled" in updates:
            updates["enabled"] = _as_bool(updates["enabled"])
        if "mtu" in updates:
            updates["mtu"] = _as_int(updates["mtu"])
        if "addresses" in updates and isinstance(updates["addresses"], str):
            updates["addresses"] = _address_rows(updates["addresses"])
        if "listenport" in updates:
            updates["listenport"] = str(updates["listenport"])
        # v2 targets tunnels by numeric config id; accept either the id or
        # the pfSense-assigned name (tun_wgN) by resolving name → id.
        tid: Any = name
        if not str(name).isdigit():
            for t in _tunnels(ctx):
                if t.get("name") == name:
                    tid = t.get("id", name)
                    break
        updates["id"] = tid
        updates["apply"] = True
        updated = ctx.client.patch("/vpn/wireguard/tunnel", json=updates)
        return _without_secrets(updated)

    @mcp.tool()
    @mutating(ctx, "delete_wireguard_tunnel")
    def delete_wireguard_tunnel(name: str, confirm: bool = False) -> dict:
        """Delete a WireGuard tunnel and its peers. Requires confirm=True."""
        ctx.safety.require_confirm(confirm, f"delete WireGuard tunnel {name}")
        backup = ctx.safety.backup_config(ctx.client)
        # v2 blocks deleting a tunnel that still has peers (foreign-key
        # check), so remove the tunnel's peers first.
        # Resolve name (tun_wgN) → numeric config id for the DELETE body.
        tid: Any = name
        tname = name
        for t in _tunnels(ctx):
            if t.get("name") == name or str(t.get("id")) == str(name):
                tid = t.get("id", name)
                tname = t.get("name", name)
                break
        removed = {"peers": 0}
        for peer in _peers(ctx):
            if peer.get("tun") == tname:
                # Peers are targeted by their numeric id (preferred) or
                # public key when no id is present.
                pid = peer.get("id", peer.get("publickey"))
                ctx.client.delete("/vpn/wireguard/peer", params={"id": pid})
                removed["peers"] += 1
        ctx.client.delete("/vpn/wireguard/tunnel", params={"id": tid})
        # Return a small summary, not the full config (which contains every
        # secret on the router).
        return {"deleted": tname, "peers_removed": removed["peers"]}

    @mcp.tool()
    def list_wireguard_peers() -> list:
        """List all WireGuard peers (preshared keys redacted)."""
        return [_without_secrets(p) for p in _peers(ctx)]

    @mcp.tool()
    def get_wireguard_peer(publickey: str) -> dict:
        """Get a single WireGuard peer by public key (preshared key redacted)."""
        for peer in _peers(ctx):
            if peer.get("publickey") == publickey:
                return _without_secrets(peer)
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
            "allowedips": _address_rows(allowedips),
            "endpoint": endpoint_host or None,
            "port": endpoint_port or None,
            "presharedkey": presharedkey or None,
            "persistentkeepalive": _as_int(keepalive),
            "descr": descr,
            "enabled": enabled,
            # Apply immediately so the peer is usable right away.
            "apply": True,
        }
        created = ctx.client.post("/vpn/wireguard/peer", json=peer)
        return _without_secrets(created)

    @mcp.tool()
    @mutating(ctx, "update_wireguard_peer")
    def update_wireguard_peer(publickey: str, fields: dict[str, Any] | None = None) -> dict:
        """Update an existing WireGuard peer. Only provided fields are changed.

        Args:
            publickey: Public key of the peer to update.
            fields: Peer fields to update (tunnel, allowedips, endpoint,
                port, presharedkey, keepalive, descr, enabled, ...).
                'tunnel' is stored as 'tun', 'keepalive' as
                'persistentkeepalive'; 'allowedips' accepts a CIDR string;
                'endpoint' accepts 'host:port' (empty clears it, making the
                peer dynamic).
        """
        updates = dict(fields or {})
        if "tunnel" in updates:
            updates["tun"] = updates.pop("tunnel")
        if "keepalive" in updates:
            updates["persistentkeepalive"] = _as_int(updates.pop("keepalive"))
        if "allowedips" in updates and isinstance(updates["allowedips"], str):
            updates["allowedips"] = _address_rows(updates["allowedips"])
        if "endpoint" in updates:
            host, ep_port = _split_endpoint(str(updates["endpoint"]))
            updates["endpoint"] = host or None
            if ep_port and "port" not in updates:
                updates["port"] = ep_port
        if "port" in updates:
            updates["port"] = updates["port"] or None
        if "presharedkey" in updates:
            updates["presharedkey"] = updates["presharedkey"] or None
        if "enabled" in updates:
            updates["enabled"] = _as_bool(updates["enabled"])
        updates["id"] = publickey
        updates["apply"] = True
        updated = ctx.client.patch("/vpn/wireguard/peer", json=updates)
        return _without_secrets(updated)

    @mcp.tool()
    @mutating(ctx, "delete_wireguard_peer")
    def delete_wireguard_peer(publickey: str, confirm: bool = False) -> dict:
        """Delete a WireGuard peer. Requires confirm=True."""
        ctx.safety.require_confirm(confirm, f"delete WireGuard peer {publickey}")
        backup = ctx.safety.backup_config(ctx.client)
        # Prefer the numeric config id when we can resolve the public key;
        # fall back to the public key string for older package versions.
        pid: Any = publickey
        for peer in _peers(ctx):
            if peer.get("publickey") == publickey:
                pid = peer.get("id", publickey)
                break
        ctx.client.delete("/vpn/wireguard/peer", params={"id": pid})
        # Return a small summary, not the full config (which contains every
        # secret on the router).
        return {"deleted": publickey}
