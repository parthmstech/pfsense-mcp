"""Alias tools: list, get, create, update, delete."""

from __future__ import annotations

from mcp.server import MCPServer

from ..safety import ToolContext, mutating


def register(mcp: MCPServer, ctx: ToolContext) -> None:
    @mcp.tool()
    def list_aliases() -> list:
        """List all firewall aliases (host, network, port, URL tables)."""
        return ctx.client.get_all("/firewall/alias")

    @mcp.tool()
    def get_alias(alias_id: str) -> dict:
        """Get a single alias by name or ID.

        v1 has no path-based lookup — GET filters the collection by the
        ``name`` field (``?name=``).
        """
        results = ctx.client.get("/firewall/alias/", params={"name": alias_id})
        if not results:
            raise ValueError(f"Alias '{alias_id}' not found")
        return results[0]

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
            type: host, network, port, or url.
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

        v1 targets the item via an ``id`` field in the request body (query
        params are ignored when the body is JSON).
        """
        payload: dict = {"id": alias_id}
        if address is not None:
            payload["address"] = [a.strip() for a in address.split(",") if a.strip()]
        if description is not None:
            payload["descr"] = description
        return ctx.client.put("/firewall/alias/", json=payload)

    @mcp.tool()
    @mutating(ctx, "delete_alias")
    def delete_alias(alias_id: str, confirm: bool = False) -> dict:
        """Delete an alias. Requires confirm=True.

        v1 targets the item via an ``id`` query parameter.
        """
        ctx.safety.require_confirm(confirm, f"delete alias {alias_id}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/firewall/alias/", params={"id": alias_id})
        
        return result

    @mcp.tool()
    def get_alias_advanced() -> dict:
        """Get the advanced alias settings."""
        return ctx.client.get("/firewall/alias/advanced/")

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
        return ctx.client.put("/firewall/alias/advanced/", json=payload)

    @mcp.tool()
    @mutating(ctx, "add_alias_entry")
    def add_alias_entry(alias: str, address: str, detail: str | None = None) -> dict:
        """Add address entries to an existing alias.

        Args:
            alias: Name of the alias to add entries to (the API's ``name``
                field).
            address: Comma-separated addresses/ports to add.
            detail: Comma-separated descriptions, parallel to address.
        """
        payload: dict = {
            "name": alias,
            "address": [a.strip() for a in address.split(",") if a.strip()],
        }
        if detail:
            payload["detail"] = [d.strip() for d in detail.split(",") if d.strip()]
        return ctx.client.post("/firewall/alias/entry/", json=payload)

    @mcp.tool()
    @mutating(ctx, "delete_alias_entry")
    def delete_alias_entry(alias: str, address: str, confirm: bool = False) -> dict:
        """Remove an address entry from an alias. Requires confirm=True.

        Args:
            alias: Name of the alias to remove the entry from (the API's
                ``name`` query parameter).
            address: Address value to remove from the alias.

        v1 targets the entry via ``name`` and ``address`` query parameters.
        """
        ctx.safety.require_confirm(confirm, f"delete alias entry {address} from {alias}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete(
            "/firewall/alias/entry/", params={"name": alias, "address": address}
        )
        
        return result
