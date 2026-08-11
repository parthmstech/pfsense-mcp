"""Alias tools: list, get, create, update, delete."""

from __future__ import annotations

from mcp.server import MCPServer

from ..safety import ToolContext, mutating


def register(mcp: MCPServer, ctx: ToolContext) -> None:
    @mcp.tool()
    def list_aliases() -> list:
        """List all firewall aliases (host, network, port)."""
        return ctx.client.get_all("/firewall/aliases")

    @mcp.tool()
    def get_alias(alias_id: str) -> dict:
        """Get a single alias by name or ID.

        v2 targets the alias via the ``id`` query parameter — an
        alias's id is its name.
        """
        return ctx.client.get("/firewall/alias", params={"id": alias_id})

    @mcp.tool()
    @mutating(ctx, "create_alias")
    def create_alias(
        name: str,
        address: str,
        type: str = "host",
        description: str | None = None,
    ) -> dict:
        """Create a firewall alias.

        Args:
            name: Alias name (uppercase letters, digits, underscore).
            type: host, network, or port.
            address: Comma-separated addresses/ports (e.g. '192.168.1.10,192.168.1.11').
            description: Human-readable description.
        """
        payload: dict = {
            "name": name,
            "type": type,
            "address": [a.strip() for a in address.split(",") if a.strip()],
        }
        if description:
            payload["descr"] = description
        return ctx.client.post("/firewall/alias", json=payload)

    @mcp.tool()
    @mutating(ctx, "update_alias")
    def update_alias(
        alias_id: str,
        address: str | None = None,
        description: str | None = None,
    ) -> dict:
        """Update an existing alias. Only provided fields are changed.

        Args:
            alias_id: Alias name or ID.
            address: New comma-separated addresses/ports.
            description: New description.

        v2 targets the item via an ``id`` field in the request body.
        """
        payload: dict = {"id": alias_id}
        if address is not None:
            payload["address"] = [a.strip() for a in address.split(",") if a.strip()]
        if description is not None:
            payload["descr"] = description
        return ctx.client.patch("/firewall/alias", json=payload)

    @mcp.tool()
    @mutating(ctx, "delete_alias")
    def delete_alias(alias_id: str, confirm: bool = False) -> dict:
        """Delete an alias. Requires confirm=True.

        v2 targets the item via an ``id`` query parameter.
        """
        ctx.safety.require_confirm(confirm, f"delete alias {alias_id}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/firewall/alias", params={"id": alias_id})

        return result

    @mcp.tool()
    def get_alias_advanced() -> dict:
        """Get the advanced alias settings."""
        return ctx.client.get("/firewall/advanced_settings")

    @mcp.tool()
    @mutating(ctx, "update_alias_advanced")
    def update_alias_advanced(
        aliasesresolveinterval: int | None = None,
        checkaliasesurlcert: bool | None = None,
    ) -> dict:
        """Update the advanced alias settings. Only provided fields change.

        Args:
            aliasesresolveinterval: Interval (seconds) at which hostnames
                in aliases are updated.
            checkaliasesurlcert: Verify certificates when updating aliases
                via URL.
        """
        payload: dict = {}
        if aliasesresolveinterval is not None:
            payload["aliasesresolveinterval"] = aliasesresolveinterval
        if checkaliasesurlcert is not None:
            payload["checkaliasesurlcert"] = checkaliasesurlcert
        return ctx.client.patch("/firewall/advanced_settings", json=payload)

    @mcp.tool()
    @mutating(ctx, "add_alias_entry")
    def add_alias_entry(alias: str, address: str, detail: str | None = None) -> dict:
        """Add address entries to an existing alias.

        Args:
            alias: Name of the alias to add entries to (the API's ``id``
                field — an alias's id is its name).
            address: Comma-separated addresses/ports to add.
            detail: Comma-separated descriptions, parallel to address.

        v2 has no alias-entry sub-endpoint — the alias is fetched, its
        ``address`` list extended, and the full object PATCHed back.
        """
        current = ctx.client.get("/firewall/alias", params={"id": alias})
        new_addresses = [a.strip() for a in address.split(",") if a.strip()]
        new_details = [d.strip() for d in detail.split(",") if d.strip()] if detail else []
        addresses = list(current.get("address") or [])
        details = list(current.get("detail") or [])
        addresses.extend(new_addresses)
        if new_details:
            details.extend(new_details)
        payload: dict = {"id": alias, "address": addresses}
        if details:
            payload["detail"] = details
        return ctx.client.patch("/firewall/alias", json=payload)

    @mcp.tool()
    @mutating(ctx, "delete_alias_entry")
    def delete_alias_entry(alias: str, address: str, confirm: bool = False) -> dict:
        """Remove an address entry from an alias. Requires confirm=True.

        Args:
            alias: Name of the alias to remove the entry from (the API's
                ``id`` field — an alias's id is its name).
            address: Address value to remove from the alias.

        v2 has no alias-entry sub-endpoint — the alias is fetched, the
        matching entry removed from its ``address`` list, and the full
        object PATCHed back.
        """
        ctx.safety.require_confirm(confirm, f"delete alias entry {address} from {alias}")
        backup = ctx.safety.backup_config(ctx.client)
        current = ctx.client.get("/firewall/alias", params={"id": alias})
        addresses = list(current.get("address") or [])
        details = list(current.get("detail") or [])
        if address not in addresses:
            raise ValueError(f"Alias entry '{address}' not found in alias '{alias}'")
        idx = addresses.index(address)
        addresses.pop(idx)
        if idx < len(details):
            details.pop(idx)
        payload: dict = {"id": alias, "address": addresses}
        if details:
            payload["detail"] = details
        result = ctx.client.patch("/firewall/alias", json=payload)

        return result
