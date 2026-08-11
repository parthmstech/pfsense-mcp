"""Service tools: list services, status, restart, start/stop, watchdog, sshd, syslogd, dpinger."""

from __future__ import annotations

from typing import Any

from mcp.server import MCPServer

from ..safety import ToolContext, mutating


def _service_id(ctx: ToolContext, name: str) -> int:
    """Look up a service's numeric id by name.

    v2 targets services by numeric id (``POST /status/service`` with
    ``{"id": <id>, "action": ...}``), so callers resolve the name first.
    """
    for entry in ctx.client.get_all("/status/services"):
        if entry.get("name") == name:
            return entry["id"]
    raise ValueError(f"Service '{name}' not found")


def _service_action(ctx: ToolContext, name: str, action: str) -> dict:
    """Perform start/stop/restart on a single service by name."""
    return ctx.client.post(
        "/status/service",
        json={"id": _service_id(ctx, name), "action": action, "name": name},
    )


def register(mcp: MCPServer, ctx: ToolContext) -> None:
    @mcp.tool()
    def list_services() -> list:
        """List all pfSense services and their status."""
        return ctx.client.get_all("/status/services")

    @mcp.tool()
    def get_service_status(service: str) -> dict:
        """Get the status of a single service (e.g. 'dhcpd', 'unbound', 'sshd')."""
        for entry in ctx.client.get_all("/status/services"):
            if entry.get("name") == service:
                return entry
        names = ", ".join(e.get("name", "?") for e in ctx.client.get_all("/status/services"))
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
        return _service_action(ctx, service, "restart")

    @mcp.tool()
    @mutating(ctx, "start_service")
    def start_service(service: str | None = None, confirm: bool = False) -> dict:
        """Start a pfSense service.

        Args:
            service: Name of the service to start (e.g. 'dhcpd',
                'unbound'). Required — the v2 API acts on one service at a
                time and has no "start all" operation.
            confirm: Must be True to proceed.
        """
        if not service:
            raise ValueError(
                "start_service requires a service name — the v2 API has no "
                "'start all services' operation"
            )
        ctx.safety.require_confirm(confirm, f"start service {service}")
        return _service_action(ctx, service, "start")

    @mcp.tool()
    @mutating(ctx, "stop_service")
    def stop_service(service: str | None = None, confirm: bool = False) -> dict:
        """Stop a pfSense service. Requires confirm=True.

        Args:
            service: Name of the service to stop (e.g. 'dhcpd',
                'unbound'). Required — the v2 API acts on one service at a
                time and has no "stop all" operation.
            confirm: Must be True to proceed.
        """
        if not service:
            raise ValueError(
                "stop_service requires a service name — the v2 API has no "
                "'stop all services' operation"
            )
        ctx.safety.require_confirm(confirm, f"stop service {service}")
        return _service_action(ctx, service, "stop")

    @mcp.tool()
    def get_service_watchdog() -> dict:
        """Get the Service Watchdog configuration."""
        return ctx.client.get("/services/service_watchdog")

    @mcp.tool()
    @mutating(ctx, "update_service_watchdog")
    def update_service_watchdog(fields: dict[str, Any] | None = None) -> dict:
        """Update the Service Watchdog configuration.

        Args:
            fields: Contract fields. v1 exposes a single field,
                ``services`` — an array of objects naming the services
                Service Watchdog will monitor and restart on crash.
        """
        return ctx.client.patch("/services/service_watchdog", json=fields or {})

    @mcp.tool()
    def get_sshd_settings() -> dict:
        """Get the Secure Shell (sshd) configuration."""
        return ctx.client.get("/services/ssh")

    @mcp.tool()
    @mutating(ctx, "update_sshd_settings")
    def update_sshd_settings(fields: dict[str, Any] | None = None) -> dict:
        """Update the Secure Shell (sshd) configuration.

        Args:
            fields: Contract fields, e.g. enable (bool), port (int),
                sshdagentforwarding (bool), sshdkeyonly ('disabled',
                'enabled' or 'both').
        """
        return ctx.client.patch("/services/ssh", json=fields or {})

    @mcp.tool()
    @mutating(ctx, "restart_syslogd")
    def restart_syslogd(confirm: bool = False) -> dict:
        """Restart the System Logger (syslogd) service. Requires confirm=True."""
        ctx.safety.require_confirm(confirm, "restart syslogd")
        return _service_action(ctx, "syslogd", "restart")

    @mcp.tool()
    @mutating(ctx, "start_syslogd")
    def start_syslogd() -> dict:
        """Start the System Logger (syslogd) service."""
        return _service_action(ctx, "syslogd", "start")

    @mcp.tool()
    @mutating(ctx, "stop_syslogd")
    def stop_syslogd(confirm: bool = False) -> dict:
        """Stop the System Logger (syslogd) service. Requires confirm=True."""
        ctx.safety.require_confirm(confirm, "stop syslogd")
        return _service_action(ctx, "syslogd", "stop")

    @mcp.tool()
    @mutating(ctx, "restart_dpinger")
    def restart_dpinger(confirm: bool = False) -> dict:
        """Restart the Gateway Monitoring (dpinger) service. Requires confirm=True."""
        ctx.safety.require_confirm(confirm, "restart dpinger")
        return _service_action(ctx, "dpinger", "restart")

    @mcp.tool()
    @mutating(ctx, "start_dpinger")
    def start_dpinger() -> dict:
        """Start the Gateway Monitoring (dpinger) service."""
        return _service_action(ctx, "dpinger", "start")

    @mcp.tool()
    @mutating(ctx, "stop_dpinger")
    def stop_dpinger(confirm: bool = False) -> dict:
        """Stop the Gateway Monitoring (dpinger) service. Requires confirm=True."""
        ctx.safety.require_confirm(confirm, "stop dpinger")
        return _service_action(ctx, "dpinger", "stop")
