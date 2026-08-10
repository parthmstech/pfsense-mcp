"""Routing tools: gateways, gateway status, routes, static routes, apply."""

from __future__ import annotations

from typing import Any

from mcp.server import MCPServer

from ..safety import ToolContext, mutating




def register(mcp: MCPServer, ctx: ToolContext) -> None:
    @mcp.tool()
    def list_gateways() -> list:
        """List all configured gateways."""
        return ctx.client.get_all("/routing/gateway/")

    @mcp.tool()
    def get_gateway_status() -> list:
        """Get the current status of all gateways (up/down, latency, loss)."""
        return ctx.client.get_all("/status/gateway/")

    @mcp.tool()
    def list_routes() -> list:
        """List the configured static routes (not the live routing table)."""
        return ctx.client.get_all("/routing/static_route/")

    @mcp.tool()
    @mutating(ctx, "create_gateway")
    def create_gateway(name: str, interface: str, gateway: str, fields: dict[str, Any] | None = None) -> dict:
        """Create a gateway.

        Args:
            name: Descriptive name for the gateway (alphanumeric, unique).
            interface: Interface the gateway applies to (pfSense ID or
                descriptive name).
            gateway: Gateway IP address (IPv4, or IPv6 when
                ipprotocol='inet6').
            fields: Additional gateway fields from the v1 contract
                (ipprotocol, descr, monitor, weight, disabled,
                monitor_disable, ...).

        The default gateway is set separately via set_default_gateway.
        """
        payload: dict = {
            "name": name,
            "interface": interface,
            "gateway": gateway,
            "ipprotocol": "inet",
            **(fields or {}),
        }
        return ctx.client.post("/routing/gateway", json=payload)

    @mcp.tool()
    @mutating(ctx, "update_gateway")
    def update_gateway(gateway_id: str, fields: dict[str, Any] | None = None) -> dict:
        """Update an existing gateway. Only provided fields are changed.

        Args:
            gateway_id: Gateway ID or name to update.
            fields: Gateway fields to change (interface, gateway, ipprotocol,
                descr, monitor, weight, ...).

        v1 targets the gateway via an ``id`` field in the request body.
        """
        payload: dict = {"id": gateway_id, **(fields or {})}
        return ctx.client.put("/routing/gateway/", json=payload)

    @mcp.tool()
    @mutating(ctx, "delete_gateway")
    def delete_gateway(gateway_id: str, confirm: bool = False) -> dict:
        """Delete a gateway. Requires confirm=True.

        Args:
            gateway_id: Gateway ID or name to delete.

        v1 targets the gateway via an ``id`` query parameter.
        """
        ctx.safety.require_confirm(confirm, f"delete gateway {gateway_id}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/routing/gateway/", params={"id": gateway_id})
        
        return result

    @mcp.tool()
    @mutating(ctx, "set_default_gateway")
    def set_default_gateway(gateway: str) -> dict:
        """Set the IPv4 default gateway.

        Args:
            gateway: Name of an existing IPv4 gateway, or 'automatic'.

        The v1 API stores the default gateway in the ``defaultgw4`` field of
        ``/routing/gateway/default/`` (there is no bare ``gateway`` field);
        ``defaultgw6`` on the same endpoint sets the IPv6 default.
        """
        return ctx.client.put("/routing/gateway/default/", json={"defaultgw4": gateway})

    @mcp.tool()
    def get_gateway_detail(gateway: str) -> dict:
        """Get detailed configuration for a single gateway.

        Args:
            gateway: Gateway name (e.g. 'WANGW').

        v1 filters the gateway detail collection via a ``gateway`` query
        parameter.
        """
        return ctx.client.get("/routing/gateway/detail/", params={"gateway": gateway})

    # -- static routes ------------------------------------------------------

    @mcp.tool()
    @mutating(ctx, "create_static_route")
    def create_static_route(network: str, gateway: str, fields: dict[str, Any] | None = None) -> dict:
        """Create a static route.

        Args:
            network: IPv4/IPv6 CIDR or network alias the route applies to.
            gateway: Name of the gateway traffic matching this route will use.
            fields: Additional route fields (descr, disabled).
        """
        payload: dict = {"network": network, "gateway": gateway, **(fields or {})}
        return ctx.client.post("/routing/static_route", json=payload)

    @mcp.tool()
    @mutating(ctx, "update_static_route")
    def update_static_route(route_id: str, fields: dict[str, Any] | None = None) -> dict:
        """Update an existing static route. Only provided fields are changed.

        Args:
            route_id: Config index (from list_routes) of the route to update.
            fields: Route fields to change (network, gateway, descr,
                disabled).

        v1 targets the route via an ``id`` field in the request body.
        """
        payload: dict = {"id": route_id, **(fields or {})}
        return ctx.client.put("/routing/static_route/", json=payload)

    @mcp.tool()
    @mutating(ctx, "delete_static_route")
    def delete_static_route(route_id: str, confirm: bool = False) -> dict:
        """Delete a static route. Requires confirm=True.

        Args:
            route_id: Config index (from list_routes) of the route to delete.

        v1 targets the route via an ``id`` query parameter.
        """
        ctx.safety.require_confirm(confirm, f"delete static route {route_id}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/routing/static_route/", params={"id": route_id})
        
        return result

    @mcp.tool()
    @mutating(ctx, "apply_routing_changes")
    def apply_routing_changes() -> dict:
        """Apply pending routing changes to the running config."""
        return ctx.client.post("/routing/apply")
