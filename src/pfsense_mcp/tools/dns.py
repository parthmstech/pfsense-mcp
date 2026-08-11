"""DNS tools: system DNS settings, resolver, forwarder, and host overrides."""

from __future__ import annotations

from typing import Any

from mcp.server import MCPServer

from ..safety import ToolContext, mutating


def register(mcp: MCPServer, ctx: ToolContext) -> None:
    @mcp.tool()
    def get_dns_settings() -> dict:
        """Get the system DNS server settings (upstream DNS servers, domain)."""
        return ctx.client.get("/system/dns")

    @mcp.tool()
    def get_dns_resolver() -> dict:
        """Get the DNS Resolver (Unbound) configuration."""
        return ctx.client.get("/services/dns_resolver/settings")

    @mcp.tool()
    @mutating(ctx, "update_dns_settings")
    def update_dns_settings(
        servers: list[str],
        domain: str | None = None,
        search: list[str] | None = None,
    ) -> dict:
        """Update the system DNS server settings.

        Args:
            servers: DNS servers to assign the system (replaces existing
                values). Sent as ``dnsserver``.
            domain: Optional domain name. Not part of the v2 SystemDNS
                schema; accepted for signature compatibility but not sent.
            search: Optional search domains. Not part of the v2 SystemDNS
                schema; accepted for signature compatibility but not sent.
        """
        payload: dict = {"dnsserver": servers}
        return ctx.client.patch("/system/dns", json=payload)

    @mcp.tool()
    @mutating(ctx, "update_dns_resolver")
    def update_dns_resolver(fields: dict[str, Any] | None = None) -> dict:
        """Update DNS Resolver (Unbound) settings.

        Args:
            fields: Unbound settings to change. Known fields: enable
                (bool), dnssec (bool), description (str), apply (bool).
                Other Unbound settings (e.g. port, forwarding, regdhcp,
                regdhcpstatic, outgoing, custom_options) pass through to
                the API.
        """
        return ctx.client.patch("/services/dns_resolver/settings", json=fields or {})

    @mcp.tool()
    @mutating(ctx, "apply_dns_resolver")
    def apply_dns_resolver() -> dict:
        """Apply pending DNS Resolver (Unbound) configuration changes."""
        return ctx.client.post("/services/dns_resolver/apply")

    @mcp.tool()
    @mutating(ctx, "apply_dns_forwarder")
    def apply_dns_forwarder() -> dict:
        """Apply pending DNS Forwarder (dnsmasq) configuration changes."""
        return ctx.client.post("/services/dns_forwarder/apply")

    # -- dnsmasq host overrides --------------------------------------------

    @mcp.tool()
    def list_dnsmasq_host_overrides() -> list:
        """List DNS Forwarder (dnsmasq) host overrides."""
        return ctx.client.get_all("/services/dns_forwarder/host_overrides")

    @mcp.tool()
    @mutating(ctx, "create_dnsmasq_host_override")
    def create_dnsmasq_host_override(
        host: str, ip: str, domain: str, fields: dict[str, Any] | None = None
    ) -> dict:
        """Create a DNS Forwarder (dnsmasq) host override.

        Args:
            host: Hostname portion of the override (e.g. 'www').
            ip: IPv4 or IPv6 address the host resolves to.
            domain: Domain portion of the override (e.g. 'example.com').
                Required by the API.
            fields: Additional fields: descr (str), aliases (array),
                apply (bool).
        """
        payload: dict = {"host": host, "ip": ip, "domain": domain}
        payload.update(fields or {})
        return ctx.client.post("/services/dns_forwarder/host_override", json=payload)

    @mcp.tool()
    @mutating(ctx, "update_dnsmasq_host_override")
    def update_dnsmasq_host_override(
        override_id: int, fields: dict[str, Any] | None = None
    ) -> dict:
        """Update a DNS Forwarder (dnsmasq) host override.

        Args:
            override_id: ID of the host override to update (from
                list_dnsmasq_host_overrides).
            fields: Fields to change (host, domain, ip, descr, aliases,
                apply).

        v2 targets the override via ``id`` in the JSON body.
        """
        payload: dict = {"id": override_id}
        payload.update(fields or {})
        return ctx.client.patch("/services/dns_forwarder/host_override", json=payload)

    @mcp.tool()
    @mutating(ctx, "delete_dnsmasq_host_override")
    def delete_dnsmasq_host_override(override_id: int, confirm: bool = False) -> dict:
        """Delete a DNS Forwarder (dnsmasq) host override. Requires confirm=True.

        Args:
            override_id: ID of the host override to delete.
            confirm: Must be True to proceed.

        v2 targets the override via the ``id`` query param.
        """
        ctx.safety.require_confirm(confirm, f"delete dnsmasq host override {override_id}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete(
            "/services/dns_forwarder/host_override", params={"id": override_id}
        )

        return result

    @mcp.tool()
    @mutating(ctx, "add_dnsmasq_host_override_alias")
    def add_dnsmasq_host_override_alias(
        override_id: int, host: str, domain: str | None = None
    ) -> dict:
        """Add an alias to a DNS Forwarder (dnsmasq) host override.

        Args:
            override_id: ID of the host override to add the alias to.
            host: Hostname of the alias.
            domain: Domain of the alias. The API requires this field; pass
                an empty string for a bare hostname.
        """
        payload: dict = {"parent_id": override_id, "host": host}
        if domain is not None:
            payload["domain"] = domain
        return ctx.client.post(
            "/services/dns_forwarder/host_override/alias", json=payload
        )

    # -- unbound host overrides --------------------------------------------

    @mcp.tool()
    def list_unbound_host_overrides() -> list:
        """List DNS Resolver (Unbound) host overrides."""
        return ctx.client.get_all("/services/dns_resolver/host_overrides")

    @mcp.tool()
    @mutating(ctx, "create_unbound_host_override")
    def create_unbound_host_override(
        host: str, ip: str, domain: str, fields: dict[str, Any] | None = None
    ) -> dict:
        """Create a DNS Resolver (Unbound) host override.

        Args:
            host: Hostname portion of the override (e.g. 'www').
            ip: IPv4 or IPv6 address the host resolves to. May be a string
                or a list of addresses.
            domain: Domain portion of the override (e.g. 'example.com').
                Required by the API.
            fields: Additional fields: descr (str), aliases (array),
                apply (bool).
        """
        ip_list = ip if isinstance(ip, list) else [ip]
        payload: dict = {"host": host, "ip": ip_list, "domain": domain}
        payload.update(fields or {})
        return ctx.client.post("/services/dns_resolver/host_override", json=payload)

    @mcp.tool()
    @mutating(ctx, "update_unbound_host_override")
    def update_unbound_host_override(
        override_id: int, fields: dict[str, Any] | None = None
    ) -> dict:
        """Update a DNS Resolver (Unbound) host override.

        Args:
            override_id: ID of the host override to update (from
                list_unbound_host_overrides).
            fields: Fields to change (host, domain, ip, descr, aliases,
                apply).

        v2 targets the override via ``id`` in the JSON body.
        """
        payload: dict = {"id": override_id}
        payload.update(fields or {})
        return ctx.client.patch("/services/dns_resolver/host_override", json=payload)

    @mcp.tool()
    @mutating(ctx, "delete_unbound_host_override")
    def delete_unbound_host_override(override_id: int, confirm: bool = False) -> dict:
        """Delete a DNS Resolver (Unbound) host override. Requires confirm=True.

        Args:
            override_id: ID of the host override to delete.
            confirm: Must be True to proceed.

        v2 targets the override via the ``id`` query param.
        """
        ctx.safety.require_confirm(confirm, f"delete unbound host override {override_id}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete(
            "/services/dns_resolver/host_override", params={"id": override_id}
        )

        return result

    @mcp.tool()
    @mutating(ctx, "add_unbound_host_override_alias")
    def add_unbound_host_override_alias(
        override_id: int, host: str, domain: str | None = None
    ) -> dict:
        """Add an alias to a DNS Resolver (Unbound) host override.

        Args:
            override_id: ID of the host override to add the alias to.
            host: Hostname of the alias.
            domain: Domain of the alias. The API requires this field; pass
                an empty string for a bare hostname.
        """
        payload: dict = {"parent_id": override_id, "host": host}
        if domain is not None:
            payload["domain"] = domain
        return ctx.client.post(
            "/services/dns_resolver/host_override/alias", json=payload
        )

    @mcp.tool()
    @mutating(ctx, "flush_unbound_host_overrides")
    def flush_unbound_host_overrides(confirm: bool = False) -> dict:
        """Remove all DNS Resolver (Unbound) host overrides. Requires confirm=True.

        Args:
            confirm: Must be True to proceed.

        v2 deletes the whole collection via DELETE on the plural endpoint.
        """
        ctx.safety.require_confirm(confirm, "flush all unbound host overrides")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/services/dns_resolver/host_overrides")

        return result

    # -- unbound access lists ----------------------------------------------

    @mcp.tool()
    def list_unbound_access_lists() -> list:
        """List DNS Resolver (Unbound) access lists."""
        return ctx.client.get_all("/services/dns_resolver/access_lists")

    @mcp.tool()
    @mutating(ctx, "create_unbound_access_list")
    def create_unbound_access_list(
        name: str,
        aclaction: str,
        row: list,
        fields: dict[str, Any] | None = None,
    ) -> dict:
        """Create a DNS Resolver (Unbound) access list.

        Args:
            name: Name for the access list. Sent as ``name``.
            aclaction: allow, deny, refuse, 'allow snoop', 'deny nonlocal',
                or 'refuse nonlocal'. Required by the API. Sent as
                ``action``.
            row: Array of network objects the list matches (required by
                the API), e.g. [{"network": "192.168.1.0/24",
                "mask": 24, "description": "LAN"}]. Sent as ``networks``;
                the v1 ``acl_network`` key is remapped to ``network``.
            fields: Additional fields: description (str), apply (bool).
        """
        networks = []
        for item in row:
            entry = dict(item)
            if "acl_network" in entry:
                entry["network"] = entry.pop("acl_network")
            networks.append(entry)
        payload: dict = {"name": name, "action": aclaction, "networks": networks}
        payload.update(fields or {})
        return ctx.client.post("/services/dns_resolver/access_list", json=payload)

    @mcp.tool()
    @mutating(ctx, "update_unbound_access_list")
    def update_unbound_access_list(
        list_id: int, fields: dict[str, Any] | None = None
    ) -> dict:
        """Update a DNS Resolver (Unbound) access list.

        Args:
            list_id: ID of the access list to update (from
                list_unbound_access_lists).
            fields: Fields to change (name, action, networks,
                description, apply). The v1 keys aclname, aclaction and
                row are remapped to name, action and networks.

        v2 targets the list via ``id`` in the JSON body.
        """
        payload: dict = {"id": list_id}
        for key, value in (fields or {}).items():
            if key == "aclname":
                payload["name"] = value
            elif key == "aclaction":
                payload["action"] = value
            elif key == "row":
                payload["networks"] = value
            else:
                payload[key] = value
        return ctx.client.patch("/services/dns_resolver/access_list", json=payload)

    @mcp.tool()
    @mutating(ctx, "delete_unbound_access_list")
    def delete_unbound_access_list(list_id: int, confirm: bool = False) -> dict:
        """Delete a DNS Resolver (Unbound) access list. Requires confirm=True.

        Args:
            list_id: ID of the access list to delete.
            confirm: Must be True to proceed.

        v2 targets the list via the ``id`` query param.
        """
        ctx.safety.require_confirm(confirm, f"delete unbound access list {list_id}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete(
            "/services/dns_resolver/access_list", params={"id": list_id}
        )

        return result

    @mcp.tool()
    @mutating(ctx, "add_unbound_access_list_row")
    def add_unbound_access_list_row(
        list_id: int, row: str, mask: int, fields: dict[str, Any] | None = None
    ) -> dict:
        """Add a network row to a DNS Resolver (Unbound) access list.

        Args:
            list_id: ID of the access list to add the row to.
            row: Network address to match. Sent as ``network``.
            mask: Network mask (0-32 for IPv4, 0-128 for IPv6). Required
                by the API.
            fields: Additional fields: description (str), apply (bool).
        """
        payload: dict = {"parent_id": list_id, "network": row, "mask": mask}
        payload.update(fields or {})
        return ctx.client.post(
            "/services/dns_resolver/access_list/network", json=payload
        )

    @mcp.tool()
    @mutating(ctx, "delete_unbound_access_list_row")
    def delete_unbound_access_list_row(
        list_id: int, row_id: int, confirm: bool = False
    ) -> dict:
        """Delete a row from a DNS Resolver (Unbound) access list. Requires confirm=True.

        Args:
            list_id: ID of the access list the row belongs to.
            row_id: ID of the row within the access list (from
                list_unbound_access_lists).
            confirm: Must be True to proceed.

        v2 targets the row via the ``parent_id`` and ``id`` query params.
        """
        ctx.safety.require_confirm(
            confirm, f"delete row {row_id} from unbound access list {list_id}"
        )
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete(
            "/services/dns_resolver/access_list/network",
            params={"parent_id": list_id, "id": row_id},
        )

        return result
