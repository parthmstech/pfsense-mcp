"""NTP tools: ntpd settings and time servers."""

from __future__ import annotations

from typing import Any

from mcp.server import MCPServer

from ..safety import ToolContext, mutating


def register(mcp: MCPServer, ctx: ToolContext) -> None:
    def _ntpd_service_id() -> int:
        """Resolve the numeric service id of the ntpd service."""
        for entry in ctx.client.get_all("/status/services"):
            if entry.get("name") == "ntpd":
                return entry["id"]
        raise ValueError("NTP service 'ntpd' not found in /status/services")

    @mcp.tool()
    def get_ntp_settings() -> dict:
        """Get the NTP (ntpd) service configuration."""
        return ctx.client.get("/services/ntp/settings")

    @mcp.tool()
    @mutating(ctx, "update_ntp_settings")
    def update_ntp_settings(fields: dict[str, Any] | None = None) -> dict:
        """Update the NTP (ntpd) service configuration.

        Args:
            fields: NTP settings to change. Known fields: enable (bool),
                interface (array of interfaces NTP listens on), orphan
                (int, 1-15), time_servers (array of time server objects),
                logpeer/logsys/clockstats/peerstats/loopstats (bool),
                statsgraph (bool), leapsec (str).
        """
        return ctx.client.patch("/services/ntp/settings", json=fields or {})

    @mcp.tool()
    def list_time_servers() -> list:
        """List the NTP time servers."""
        return ctx.client.get_all("/services/ntp/time_servers")

    @mcp.tool()
    @mutating(ctx, "add_time_server")
    def add_time_server(server: str, fields: dict[str, Any] | None = None) -> dict:
        """Add an NTP time server.

        Args:
            server: IP or hostname of the time server. Sent as
                ``timeserver`` — the v1 key.
            fields: Additional fields: prefer (bool), ispool (bool),
                noselect (bool).
        """
        payload: dict = {"timeserver": server}
        payload.update(fields or {})
        return ctx.client.post("/services/ntp/time_server", json=payload)

    @mcp.tool()
    @mutating(ctx, "delete_time_server")
    def delete_time_server(server: str, confirm: bool = False) -> dict:
        """Delete an NTP time server. Requires confirm=True.

        Args:
            server: IP or hostname of the time server to delete.
            confirm: Must be True to proceed.

        v1 targets the server via the ``timeserver`` query param. If the
        last time server is deleted, pfSense restores pool.ntp.org.
        """
        ctx.safety.require_confirm(confirm, f"delete NTP time server {server}")
        backup = ctx.safety.backup_config(ctx.client)
        for entry in ctx.client.get_all("/services/ntp/time_servers"):
            if entry.get("timeserver") == server:
                return ctx.client.delete(
                    "/services/ntp/time_server", params={"id": entry["id"]}
                )
        raise ValueError(f"NTP time server '{server}' not found")

    @mcp.tool()
    @mutating(ctx, "start_ntpd")
    def start_ntpd() -> dict:
        """Start the NTP (ntpd) service."""
        return ctx.client.post("/status/service", json={"id": _ntpd_service_id(), "action": "start"})

    @mcp.tool()
    @mutating(ctx, "stop_ntpd")
    def stop_ntpd(confirm: bool = False) -> dict:
        """Stop the NTP (ntpd) service. Requires confirm=True."""
        ctx.safety.require_confirm(confirm, "stop ntpd")
        return ctx.client.post("/status/service", json={"id": _ntpd_service_id(), "action": "stop"})

    @mcp.tool()
    @mutating(ctx, "restart_ntpd")
    def restart_ntpd(confirm: bool = False) -> dict:
        """Restart the NTP (ntpd) service. Requires confirm=True."""
        ctx.safety.require_confirm(confirm, "restart ntpd")
        return ctx.client.post("/status/service", json={"id": _ntpd_service_id(), "action": "restart"})
