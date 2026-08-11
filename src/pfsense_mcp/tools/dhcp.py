"""DHCP tools: leases, static reservations, and server settings."""

from __future__ import annotations

from typing import Any

from mcp.server import MCPServer

from ..safety import ToolContext, mutating


def register(mcp: MCPServer, ctx: ToolContext) -> None:
    def _dhcpd_service_id() -> int:
        """Find the numeric id of the dhcpd service in /status/services."""
        for entry in ctx.client.get_all("/status/services"):
            if entry.get("name") == "dhcpd":
                return entry["id"]
        raise ValueError(
            "DHCP server service 'dhcpd' not found in /status/services"
        )

    @mcp.tool()
    def list_dhcp_leases() -> list:
        """List all current DHCP leases."""
        return ctx.client.get_all("/status/dhcp_server/leases")

    @mcp.tool()
    def list_dhcp_reservations(interface: str = "lan") -> list:
        """List DHCP static reservations (MAC-to-IP mappings) on an interface.

        Args:
            interface: Interface to list reservations for (lan/optN).
                v2 returns mappings for all interfaces; the parameter is
                accepted for signature compatibility.
        """
        return ctx.client.get_all("/services/dhcp_server/static_mappings")

    @mcp.tool()
    @mutating(ctx, "create_dhcp_reservation")
    def create_dhcp_reservation(
        interface: str,
        mac: str,
        ip_address: str,
        hostname: str | None = None,
        description: str | None = None,
    ) -> dict:
        """Create a DHCP static reservation.

        Args:
            interface: Interface the reservation applies to (lan/optN).
                Sent as ``parent_id``.
            mac: Client MAC address (e.g. 'aa:bb:cc:dd:ee:ff').
            ip_address: IP to reserve for this MAC.
            hostname: Optional hostname for the client.
            description: Human-readable description.
        """
        payload: dict = {
            "parent_id": interface,
            "mac": mac,
            "ipaddr": ip_address,
        }
        if hostname:
            payload["hostname"] = hostname
        if description:
            payload["descr"] = description
        return ctx.client.post("/services/dhcp_server/static_mapping", json=payload)

    @mcp.tool()
    @mutating(ctx, "delete_dhcp_reservation")
    def delete_dhcp_reservation(
        reservation_id: str, interface: str = "lan", confirm: bool = False
    ) -> dict:
        """Delete a DHCP static reservation. Requires confirm=True.

        Args:
            reservation_id: The reservation's id (from list_dhcp_reservations).
            interface: Interface the reservation is on (lan/optN).
                v1 requires this parameter.

        v2 targets the reservation via the ``parent_id`` and ``id`` query
        params.
        """
        ctx.safety.require_confirm(confirm, f"delete DHCP reservation {reservation_id}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete(
            "/services/dhcp_server/static_mapping",
            params={"parent_id": interface, "id": reservation_id},
        )

        return result

    # -- server settings ---------------------------------------------------

    @mcp.tool()
    def get_dhcpd_settings(interface: str = "lan") -> dict:
        """Get the DHCP Server (dhcpd) configuration for an interface.

        Args:
            interface: Interface to read settings for (lan/optN).

        v2 targets the interface via the ``id`` query param.
        """
        return ctx.client.get("/services/dhcp_server", params={"id": interface})

    @mcp.tool()
    @mutating(ctx, "update_dhcpd_settings")
    def update_dhcpd_settings(
        interface: str = "lan", fields: dict[str, Any] | None = None
    ) -> dict:
        """Update the DHCP Server (dhcpd) configuration for an interface.

        Args:
            interface: Interface the settings apply to (lan/optN).
                Sent as ``id``.
            fields: Settings to change. Known fields: enable (bool),
                range_from (str), range_to (str), gateway (str),
                dnsserver (array), domain (str), domainsearchlist (array),
                defaultleasetime (int), maxleasetime (int), denyunknown
                (bool), mac_allow (array), mac_deny (array), ignorebootp
                (bool), staticarp (bool), numberoptions (object).
        """
        payload: dict = {"id": interface}
        payload.update(fields or {})
        return ctx.client.patch("/services/dhcp_server", json=payload)

    @mcp.tool()
    @mutating(ctx, "add_dhcpd_option")
    def add_dhcpd_option(
        interface: str, option: int, value: Any, type: str = "text"
    ) -> dict:
        """Set a custom DHCP option on an interface.

        Args:
            interface: Interface to set the option on (lan/optN).
                Sent as ``parent_id``.
            option: DHCP option number (1-254). Sent as ``number``.
            value: Option value (type depends on ``type``).
            type: Option type: text, string, boolean, unsigned/signed
                integer 8/16/32, or ip-address. Defaults to 'text'.
        """
        return ctx.client.post(
            "/services/dhcp_server/custom_option",
            json={
                "parent_id": interface,
                "number": option,
                "type": type,
                "value": value,
            },
        )

    @mcp.tool()
    @mutating(ctx, "start_dhcpd")
    def start_dhcpd(interface: str = "lan") -> dict:
        """Start the DHCP Server (dhcpd) service on an interface.

        Args:
            interface: Interface to start DHCP on (lan/optN). v2 acts on
                the dhcpd service as a whole; the parameter is accepted
                for signature compatibility.
        """
        return ctx.client.post(
            "/status/service",
            json={"id": _dhcpd_service_id(), "action": "start"},
        )

    @mcp.tool()
    @mutating(ctx, "stop_dhcpd")
    def stop_dhcpd(interface: str = "lan", confirm: bool = False) -> dict:
        """Stop the DHCP Server (dhcpd) service on an interface. Requires confirm=True.

        Args:
            interface: Interface to stop DHCP on (lan/optN). v2 acts on
                the dhcpd service as a whole; the parameter is accepted
                for signature compatibility.
            confirm: Must be True to proceed.
        """
        ctx.safety.require_confirm(confirm, f"stop dhcpd on {interface}")
        return ctx.client.post(
            "/status/service",
            json={"id": _dhcpd_service_id(), "action": "stop"},
        )

    @mcp.tool()
    @mutating(ctx, "restart_dhcpd")
    def restart_dhcpd(interface: str = "lan", confirm: bool = False) -> dict:
        """Restart the DHCP Server (dhcpd) service on an interface. Requires confirm=True.

        Args:
            interface: Interface to restart DHCP on (lan/optN). v2 acts on
                the dhcpd service as a whole; the parameter is accepted
                for signature compatibility.
            confirm: Must be True to proceed.
        """
        ctx.safety.require_confirm(confirm, f"restart dhcpd on {interface}")
        return ctx.client.post(
            "/status/service",
            json={"id": _dhcpd_service_id(), "action": "restart"},
        )
