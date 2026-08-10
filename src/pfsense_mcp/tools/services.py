"""Service tools: list services, status, restart, start/stop, watchdog, sshd, ddns, syslogd, dpinger."""

from __future__ import annotations

from typing import Any

from mcp.server import MCPServer

from ..safety import ToolContext, mutating




def register(mcp: MCPServer, ctx: ToolContext) -> None:
    @mcp.tool()
    def list_services() -> list:
        """List all pfSense services and their status."""
        return ctx.client.get_all("/services/")

    @mcp.tool()
    def get_service_status(service: str) -> dict:
        """Get the status of a single service (e.g. 'dhcpd', 'unbound', 'sshd')."""
        for entry in ctx.client.get_all("/services/"):
            if entry.get("name") == service:
                return entry
        names = ", ".join(e.get("name", "?") for e in ctx.client.get_all("/services/"))
        raise ValueError(f"Service '{service}' not found. Known services: {names}")

    @mcp.tool()
    @mutating(ctx, "restart_service")
    def restart_service(service: str, confirm: bool = False) -> dict:
        """Restart a pfSense service. Requires confirm=True.

        Args:
            service: Service name (e.g. 'dhcpd', 'unbound', 'sshd').
            confirm: Must be True to proceed.
        """
        ctx.safety.require_confirm(confirm, f"restart service {service}")
        return ctx.client.post("/services/restart/", json={"service": service})

    @mcp.tool()
    @mutating(ctx, "start_service")
    def start_service(service: str | None = None, confirm: bool = False) -> dict:
        """Start pfSense services.

        Args:
            service: Name of a single service to start (e.g. 'dhcpd',
                'unbound'). If omitted, all services are started.
            confirm: Must be True when ``service`` is omitted (the
                all-services case is disruptive).

        Note: the v1 API ignores the ``service`` field and always starts
        ALL services — pass it only for clarity.
        """
        if not service:
            ctx.safety.require_confirm(confirm, "start ALL services")
        body = {"service": service} if service else {}
        return ctx.client.post("/services/start/", json=body)

    @mcp.tool()
    @mutating(ctx, "stop_service")
    def stop_service(service: str | None = None, confirm: bool = False) -> dict:
        """Stop pfSense services. Requires confirm=True.

        Args:
            service: Name of a single service to stop (e.g. 'dhcpd',
                'unbound'). If omitted, all services are stopped.
            confirm: Must be True to proceed.

        Note: the v1 API ignores the ``service`` field and always stops
        ALL services — pass it only for clarity.
        """
        ctx.safety.require_confirm(confirm, f"stop service {service or 'ALL services'}")
        body = {"service": service} if service else {}
        return ctx.client.post("/services/stop/", json=body)

    @mcp.tool()
    def get_service_watchdog() -> dict:
        """Get the Service Watchdog configuration."""
        return ctx.client.get("/services/service_watchdog/")

    @mcp.tool()
    @mutating(ctx, "update_service_watchdog")
    def update_service_watchdog(fields: dict[str, Any] | None = None) -> dict:
        """Update the Service Watchdog configuration.

        Args:
            fields: Contract fields. v1 exposes a single field,
                ``services`` — an array of objects naming the services
                Service Watchdog will monitor and restart on crash.
        """
        return ctx.client.put("/services/service_watchdog/", json=fields or {})

    @mcp.tool()
    def get_sshd_settings() -> dict:
        """Get the Secure Shell (sshd) configuration."""
        return ctx.client.get("/services/sshd/")

    @mcp.tool()
    @mutating(ctx, "update_sshd_settings")
    def update_sshd_settings(fields: dict[str, Any] | None = None) -> dict:
        """Update the Secure Shell (sshd) configuration.

        Args:
            fields: Contract fields, e.g. enable (bool), port (int),
                sshdagentforwarding (bool), sshdkeyonly ('disabled',
                'enabled' or 'both').
        """
        return ctx.client.put("/services/sshd/", json=fields or {})

    @mcp.tool()
    def get_ddns_settings() -> dict:
        """Get the dynamic DNS (DDNS) configuration."""
        return ctx.client.get("/services/ddns/")

    @mcp.tool()
    @mutating(ctx, "restart_syslogd")
    def restart_syslogd(confirm: bool = False) -> dict:
        """Restart the System Logger (syslogd) service. Requires confirm=True."""
        ctx.safety.require_confirm(confirm, "restart syslogd")
        return ctx.client.post("/services/syslogd/restart/")

    @mcp.tool()
    @mutating(ctx, "start_syslogd")
    def start_syslogd() -> dict:
        """Start the System Logger (syslogd) service."""
        return ctx.client.post("/services/syslogd/start/")

    @mcp.tool()
    @mutating(ctx, "stop_syslogd")
    def stop_syslogd(confirm: bool = False) -> dict:
        """Stop the System Logger (syslogd) service. Requires confirm=True."""
        ctx.safety.require_confirm(confirm, "stop syslogd")
        return ctx.client.post("/services/syslogd/stop/")

    @mcp.tool()
    @mutating(ctx, "restart_dpinger")
    def restart_dpinger(confirm: bool = False) -> dict:
        """Restart the Gateway Monitoring (dpinger) service. Requires confirm=True."""
        ctx.safety.require_confirm(confirm, "restart dpinger")
        return ctx.client.post("/services/dpinger/restart/")

    @mcp.tool()
    @mutating(ctx, "start_dpinger")
    def start_dpinger() -> dict:
        """Start the Gateway Monitoring (dpinger) service."""
        return ctx.client.post("/services/dpinger/start/")

    @mcp.tool()
    @mutating(ctx, "stop_dpinger")
    def stop_dpinger(confirm: bool = False) -> dict:
        """Stop the Gateway Monitoring (dpinger) service. Requires confirm=True."""
        ctx.safety.require_confirm(confirm, "stop dpinger")
        return ctx.client.post("/services/dpinger/stop/")
