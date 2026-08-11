"""Status tools: CARP, config history, logs, log settings."""

from __future__ import annotations

from typing import Any

from mcp.server import MCPServer

from ..safety import ToolContext, mutating




def register(mcp: MCPServer, ctx: ToolContext) -> None:
    @mcp.tool()
    def get_carp_status() -> dict:
        """Get the current CARP status."""
        return ctx.client.get("/status/carp")

    @mcp.tool()
    @mutating(ctx, "update_carp_status")
    def update_carp_status(fields: dict[str, Any] | None = None) -> dict:
        """Update CARP status.

        Args:
            fields: Contract fields, e.g. enable (bool) and
                maintenance_mode (bool).
        """
        # The v2 PATCH contract requires both ``enable`` and
        # ``maintenance_mode``, so merge the provided fields over the
        # current status.
        payload = fields or {}
        current = ctx.client.get("/status/carp")
        return ctx.client.patch("/status/carp", json={**current, **payload})

    @mcp.tool()
    def get_config_history() -> list:
        """Get the configuration history log."""
        return ctx.client.get_all("/diagnostics/config_history/revisions")

    @mcp.tool()
    def get_dhcp_log() -> list:
        """Get the DHCP log."""
        return ctx.client.get_all("/status/logs/dhcp")

    @mcp.tool()
    def get_firewall_log() -> list:
        """Get the firewall log."""
        return ctx.client.get_all("/status/logs/firewall")

    @mcp.tool()
    def get_system_log() -> list:
        """Get the system log."""
        return ctx.client.get_all("/status/logs/system")

    @mcp.tool()
    @mutating(ctx, "update_log_settings")
    def update_log_settings(fields: dict[str, Any] | None = None) -> dict:
        """Update log settings.

        Args:
            fields: Contract fields, e.g. reverseorder (bool), nentries
                (int), logfilesize (int), rotatecount (int),
                logcompressiontype ('bzip2', 'gzip', 'xz', 'zstd' or 'none'),
                rawfilter (bool), disablelocallogging (bool),
                logconfigchanges (bool), filterdescriptions (0-2),
                enableremotelogging (bool), remoteserver, sourceip, ...
        """
        return ctx.client.patch("/status/logs/settings", json=fields or {})
