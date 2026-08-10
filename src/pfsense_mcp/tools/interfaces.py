"""Interface tools: list, get, statistics, status, create, update, delete, apply.

Also covers the interface sub-objects of the v1 API: VLANs, bridges, and
interface groups.
"""

from __future__ import annotations

from typing import Any

from mcp.server import MCPServer

from ..safety import ToolContext, mutating




def register(mcp: MCPServer, ctx: ToolContext) -> None:
    @mcp.tool()
    def list_interfaces() -> list:
        """List all pfSense interfaces with their configuration."""
        data = ctx.client.get("/interface/")
        return [{"name": name, **info} for name, info in data.items()]

    @mcp.tool()
    def get_interface(interface: str) -> dict:
        """Get configuration for a single interface (e.g. 'wan', 'lan', 'opt1')."""
        data = ctx.client.get("/interface/")
        if interface not in data:
            raise ValueError(
                f"Interface '{interface}' not found. Known interfaces: "
                f"{', '.join(data.keys())}"
            )
        return data[interface]

    @mcp.tool()
    def get_interface_statistics(interface: str) -> dict:
        """Get traffic statistics for an interface (bytes in/out, packets, errors)."""
        data = ctx.client.get("/status/interface/")
        if interface not in data:
            raise ValueError(
                f"Interface '{interface}' not found. Known interfaces: "
                f"{', '.join(data.keys())}"
            )
        return data[interface]

    @mcp.tool()
    def get_interface_status(interface: str) -> dict:
        """Get the current operational status of an interface (up/down, IP, MAC)."""
        data = ctx.client.get("/status/interface/")
        if interface not in data:
            raise ValueError(
                f"Interface '{interface}' not found. Known interfaces: "
                f"{', '.join(data.keys())}"
            )
        return data[interface]

    @mcp.tool()
    def list_available_interfaces() -> list:
        """List all physical interfaces available for assignment."""
        return ctx.client.get_all("/interface/available/")

    @mcp.tool()
    @mutating(ctx, "create_interface")
    def create_interface(if_name: str, fields: dict[str, Any] | None = None) -> dict:
        """Create a new interface on an unused physical NIC.

        Args:
            if_name: Real interface ID to configure (e.g. 'igb1', 'em0').
            fields: Additional interface fields from the v1 contract
                (enable, type, ipaddr, subnet, gateway, descr, mtu,
                spoofmac, blockpriv, ...).
        """
        payload: dict = {"if": if_name, **(fields or {})}
        # The v1 API requires a descriptive name on creation.
        payload.setdefault("descr", if_name)
        return ctx.client.post("/interface", json=payload)

    @mcp.tool()
    @mutating(ctx, "update_interface")
    def update_interface(if_name: str, fields: dict[str, Any] | None = None) -> dict:
        """Update an existing interface. Only provided fields are changed.

        Args:
            if_name: Interface ID to update (pfSense ID, descriptive name,
                or physical ID).
            fields: Interface fields to change (enable, type, ipaddr,
                subnet, gateway, descr, ...).

        v1 targets the interface via an ``id`` field in the request body
        (query params are ignored when the body is JSON).
        """
        payload: dict = {"id": if_name, **(fields or {})}
        return ctx.client.put("/interface/", json=payload)

    @mcp.tool()
    @mutating(ctx, "delete_interface")
    def delete_interface(if_name: str, confirm: bool = False) -> dict:
        """Delete an interface assignment. Requires confirm=True.

        Args:
            if_name: Interface ID to delete (pfSense ID, descriptive name,
                or physical ID).

        v1 targets the interface via an ``if`` query parameter — DELETE
        /interface/ has no ``id`` param.
        """
        ctx.safety.require_confirm(confirm, f"delete interface {if_name}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/interface/", params={"if": if_name})
        
        return result

    @mcp.tool()
    @mutating(ctx, "apply_interface_changes")
    def apply_interface_changes() -> dict:
        """Apply pending interface changes to the running config."""
        return ctx.client.post("/interface/apply")

    # -- VLANs ------------------------------------------------------------

    @mcp.tool()
    def list_vlans() -> list:
        """List all configured VLANs."""
        return ctx.client.get_all("/interface/vlan/")

    @mcp.tool()
    @mutating(ctx, "create_vlan")
    def create_vlan(if_name: str, tag: int, fields: dict[str, Any] | None = None) -> dict:
        """Create a VLAN on a parent interface.

        Args:
            if_name: Parent interface to add the VLAN to (e.g. 'igb0').
            tag: 802.1Q VLAN tag (1-4094).
            fields: Additional VLAN fields (pcp, descr).
        """
        payload: dict = {"if": if_name, "tag": tag, **(fields or {})}
        return ctx.client.post("/interface/vlan", json=payload)

    @mcp.tool()
    @mutating(ctx, "update_vlan")
    def update_vlan(vlan_id: str, fields: dict[str, Any] | None = None) -> dict:
        """Update an existing VLAN. Only provided fields are changed.

        Args:
            vlan_id: VLAN config index (from list_vlans) to update.
            fields: VLAN fields to change (if, tag, pcp, descr).

        v1 targets the VLAN via an ``id`` field in the request body.
        """
        payload: dict = {"id": vlan_id, **(fields or {})}
        return ctx.client.put("/interface/vlan/", json=payload)

    @mcp.tool()
    @mutating(ctx, "delete_vlan")
    def delete_vlan(vlan_id: str, confirm: bool = False) -> dict:
        """Delete a VLAN. Requires confirm=True.

        Args:
            vlan_id: VLAN config index (from list_vlans) to delete.

        v1 targets the VLAN via an ``id`` query parameter.
        """
        ctx.safety.require_confirm(confirm, f"delete vlan {vlan_id}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/interface/vlan/", params={"id": vlan_id})
        
        return result

    # -- bridges ----------------------------------------------------------

    @mcp.tool()
    def list_bridges() -> list:
        """List all configured interface bridges."""
        return ctx.client.get_all("/interface/bridge/")

    @mcp.tool()
    @mutating(ctx, "create_bridge")
    def create_bridge(if_name: str, members: list[str], fields: dict[str, Any] | None = None) -> dict:
        """Create an interface bridge.

        Args:
            if_name: Descriptive name for the new bridge. The v1 API
                auto-assigns the bridge interface ID (bridge0, bridge1,
                ...), so this is stored as the bridge description.
            members: Interface members to bridge (physical IDs, pfSense
                IDs, or descriptive names).
            fields: Additional bridge fields (descr).
        """
        payload: dict = {"members": members, **(fields or {})}
        payload.setdefault("descr", if_name)
        return ctx.client.post("/interface/bridge", json=payload)

    @mcp.tool()
    @mutating(ctx, "update_bridge")
    def update_bridge(bridge_id: str, fields: dict[str, Any] | None = None) -> dict:
        """Update an existing interface bridge. Only provided fields are changed.

        Args:
            bridge_id: Bridge ID to update (bridgeif value, e.g. 'bridge0').
            fields: Bridge fields to change (members, descr).

        v1 targets the bridge via an ``id`` field in the request body.
        """
        payload: dict = {"id": bridge_id, **(fields or {})}
        return ctx.client.put("/interface/bridge/", json=payload)

    @mcp.tool()
    @mutating(ctx, "delete_bridge")
    def delete_bridge(bridge_id: str, confirm: bool = False) -> dict:
        """Delete an interface bridge. Requires confirm=True.

        Args:
            bridge_id: Bridge ID to delete (bridgeif value, e.g. 'bridge0').
                Bridges cannot be deleted while in use.

        v1 targets the bridge via an ``id`` query parameter.
        """
        ctx.safety.require_confirm(confirm, f"delete bridge {bridge_id}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/interface/bridge/", params={"id": bridge_id})
        
        return result

    # -- interface groups --------------------------------------------------

    @mcp.tool()
    def list_interface_groups() -> list:
        """List all configured interface groups."""
        return ctx.client.get_all("/interface/group/")

    @mcp.tool()
    @mutating(ctx, "create_interface_group")
    def create_interface_group(name: str, members: list[str], fields: dict[str, Any] | None = None) -> dict:
        """Create an interface group.

        Args:
            name: Name of the new interface group (e.g. 'LAN_NET').
            members: Interface members to add to the group (physical IDs,
                pfSense IDs, or descriptive names).
            fields: Additional group fields (descr).
        """
        payload: dict = {"ifname": name, "members": members, **(fields or {})}
        return ctx.client.post("/interface/group", json=payload)

    @mcp.tool()
    @mutating(ctx, "update_interface_group")
    def update_interface_group(group_id: str, fields: dict[str, Any] | None = None) -> dict:
        """Update an existing interface group. Only provided fields are changed.

        Args:
            group_id: Group ID (name) of the interface group to update.
            fields: Group fields to change (members, descr).

        v1 targets the group via an ``id`` field in the request body.
        """
        payload: dict = {"id": group_id, **(fields or {})}
        return ctx.client.put("/interface/group/", json=payload)

    @mcp.tool()
    @mutating(ctx, "delete_interface_group")
    def delete_interface_group(group_id: str, confirm: bool = False) -> dict:
        """Delete an interface group. Requires confirm=True.

        Args:
            group_id: Group ID (name) of the group to delete.

        v1 targets the group via an ``id`` query parameter.
        """
        ctx.safety.require_confirm(confirm, f"delete interface group {group_id}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/interface/group/", params={"id": group_id})
        
        return result
