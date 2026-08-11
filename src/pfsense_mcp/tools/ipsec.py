"""IPsec tools: phase 1/2 tunnels, encryption entries, apply, status."""

from __future__ import annotations

from typing import Any

from mcp.server import MCPServer

from ..safety import ToolContext, mutating




def register(mcp: MCPServer, ctx: ToolContext) -> None:
    @mcp.tool()
    def list_ipsec_phase1() -> list:
        """List all IPsec phase 1 (IKE) entries."""
        return ctx.client.get_all("/vpn/ipsec/phase1s")

    @mcp.tool()
    @mutating(ctx, "create_ipsec_phase1")
    def create_ipsec_phase1(
        iketype: str,
        interface: str,
        remote_gateway: str,
        authentication_method: str,
        fields: dict[str, Any] | None = None,
    ) -> dict:
        """Create an IPsec phase 1 (IKE) entry.

        Args:
            iketype: IKE version: 'ikev1', 'ikev2' or 'auto'.
            interface: Interface the tunnel runs on (e.g. 'wan').
            remote_gateway: IP address or hostname of the remote gateway.
            authentication_method: 'pre_shared_key' or 'cert'.
            fields: Additional contract fields. The v1 contract also
                requires protocol, myid_type, peerid_type and encryption
                (list of encryption objects) — pass them here, along with
                myid_data, peerid_data, pre-shared-key, certref, caref,
                mode, lifetime, rekey_time, reauth_time, rand_time, descr,
                disabled, apply, ...
        """
        body = {
            "iketype": iketype,
            "interface": interface,
            "remote_gateway": remote_gateway,
            "authentication_method": authentication_method,
            **(fields or {}),
        }
        return ctx.client.post("/vpn/ipsec/phase1", json=body)

    @mcp.tool()
    @mutating(ctx, "update_ipsec_phase1")
    def update_ipsec_phase1(phase1_id: int, fields: dict[str, Any] | None = None) -> dict:
        """Update an IPsec phase 1 entry. Only provided fields change.

        Args:
            phase1_id: IKE ID of the phase 1 entry to update.
            fields: Fields to change (see create_ipsec_phase1).

        v1 targets the entry via an ``ikeid`` field in the request body.
        """
        return ctx.client.patch("/vpn/ipsec/phase1", json={"id": phase1_id, **(fields or {})})

    @mcp.tool()
    @mutating(ctx, "delete_ipsec_phase1")
    def delete_ipsec_phase1(phase1_id: int, confirm: bool = False) -> dict:
        """Delete an IPsec phase 1 entry. Requires confirm=True.

        Args:
            phase1_id: IKE ID of the phase 1 entry to delete.
            confirm: Must be True to proceed.

        v1 targets the entry via an ``ikeid`` query parameter.
        """
        ctx.safety.require_confirm(confirm, f"delete IPsec phase 1 entry {phase1_id}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/vpn/ipsec/phase1", params={"id": phase1_id})
        
        return result

    @mcp.tool()
    @mutating(ctx, "add_ipsec_phase1_encryption")
    def add_ipsec_phase1_encryption(
        phase1_id: int,
        encryption_algorithm: Any,
        hash_algorithm: str,
        dhgroup: int,
        fields: dict[str, Any] | None = None,
    ) -> dict:
        """Add an encryption entry to an IPsec phase 1 entry.

        Args:
            phase1_id: IKE ID of the parent phase 1 entry.
            encryption_algorithm: Encryption algorithm. The v1 contract
                types this as an object (e.g. {"name": "aes256", "keylen":
                256}); a plain string is also accepted.
            hash_algorithm: 'sha1', 'sha256', 'sha384', 'sha512' or
                'aesxcbc'.
            dhgroup: Diffie-Hellman group (1, 2, 5, 14-32).
            fields: Additional contract fields, e.g. prf_algorithm.

        v1 targets the parent entry via an ``ikeid`` field in the body.
        """
        if isinstance(encryption_algorithm, dict):
            enc_name = encryption_algorithm.get(
                "encryption_algorithm_name", encryption_algorithm.get("name")
            )
            enc_keylen = encryption_algorithm.get(
                "encryption_algorithm_keylen", encryption_algorithm.get("keylen")
            )
        else:
            enc_name = encryption_algorithm
            enc_keylen = None
        body = {
            "parent_id": phase1_id,
            "encryption_algorithm_name": enc_name,
            "encryption_algorithm_keylen": enc_keylen,
            "hash_algorithm": hash_algorithm,
            "dhgroup": dhgroup,
            **(fields or {}),
        }
        return ctx.client.post("/vpn/ipsec/phase1/encryption", json=body)

    @mcp.tool()
    def list_ipsec_phase2() -> list:
        """List all IPsec phase 2 (child SA) entries."""
        return ctx.client.get_all("/vpn/ipsec/phase2s")

    @mcp.tool()
    @mutating(ctx, "create_ipsec_phase2")
    def create_ipsec_phase2(ikeid: int, mode: str, fields: dict[str, Any] | None = None) -> dict:
        """Create an IPsec phase 2 (child SA) entry.

        Args:
            ikeid: IKE ID of the parent phase 1 entry.
            mode: 'tunnel', 'tunnel6', 'vti' or 'transport'.
            fields: Additional contract fields. The v1 contract also
                requires iketype, protocol, hash-algorithm-option and
                pfsgroup — pass them here, along with localid, remoteid,
                natlocalid (objects; v1 has no flat local_subnet fields),
                encryption-algorithm-option, lifetime, rekey_time,
                rand_time, keepalive, pinghost, descr, disabled, apply, ...
        """
        body = {"ikeid": ikeid, "mode": mode, **(fields or {})}
        return ctx.client.post("/vpn/ipsec/phase2", json=body)

    @mcp.tool()
    @mutating(ctx, "update_ipsec_phase2")
    def update_ipsec_phase2(phase2_id: str, fields: dict[str, Any] | None = None) -> dict:
        """Update an IPsec phase 2 entry. Only provided fields change.

        Args:
            phase2_id: Unique ID (uniqid) of the phase 2 entry to update.
            fields: Fields to change (see create_ipsec_phase2).

        v1 targets the entry via a ``uniqid`` field in the request body.
        """
        return ctx.client.patch("/vpn/ipsec/phase2", json={"id": phase2_id, **(fields or {})})

    @mcp.tool()
    @mutating(ctx, "delete_ipsec_phase2")
    def delete_ipsec_phase2(phase2_id: str, confirm: bool = False) -> dict:
        """Delete an IPsec phase 2 entry. Requires confirm=True.

        Args:
            phase2_id: Unique ID (uniqid) of the phase 2 entry to delete.
            confirm: Must be True to proceed.

        v1 targets the entry via a ``uniqid`` query parameter.
        """
        ctx.safety.require_confirm(confirm, f"delete IPsec phase 2 entry {phase2_id}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/vpn/ipsec/phase2", params={"id": phase2_id})
        
        return result

    @mcp.tool()
    @mutating(ctx, "apply_ipsec_changes")
    def apply_ipsec_changes() -> dict:
        """Apply pending IPsec configuration changes to the running daemon."""
        return ctx.client.post("/vpn/ipsec/apply")

    @mcp.tool()
    def get_ipsec_status() -> dict:
        """Get the current IPsec status (active tunnels, SAs)."""
        return ctx.client.get("/status/ipsec/sas")
