"""System tools: info, version, uptime, hostname, reboot, DNS, tunables,
packages, ARP, tables, API settings, notifications, console, halt."""

from __future__ import annotations

from typing import Any

from mcp.server import MCPServer

from ..safety import ToolContext, mutating


def register(mcp: MCPServer, ctx: ToolContext) -> None:
    @mcp.tool()
    def get_system_info() -> dict:
        """Get detailed pfSense system information (platform, hardware, uptime, load)."""
        return ctx.client.get("/status/system/")

    @mcp.tool()
    def get_system_version() -> dict:
        """Get the pfSense version and product information."""
        return ctx.client.get("/system/version/")

    @mcp.tool()
    def get_system_uptime() -> dict:
        """Get pfSense system uptime."""
        data = ctx.client.get("/status/system/")
        return {"uptime": data.get("uptime")}

    @mcp.tool()
    def get_system_hostname() -> dict:
        """Get the pfSense hostname."""
        return ctx.client.get("/system/hostname/")

    @mcp.tool()
    @mutating(ctx, "reboot_system")
    def reboot_system(confirm: bool = False) -> dict:
        """Reboot the pfSense router. Requires confirm=True."""
        ctx.safety.require_confirm(confirm, "reboot pfSense")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.post("/system/reboot/")
        
        return result

    # -- hostname ----------------------------------------------------------

    @mcp.tool()
    @mutating(ctx, "update_system_hostname")
    def update_system_hostname(hostname: str) -> dict:
        """Update the pfSense hostname.

        Args:
            hostname: New hostname portion (e.g. 'fw').
        """
        return ctx.client.put("/system/hostname/", json={"hostname": hostname})

    # -- DNS ---------------------------------------------------------------

    @mcp.tool()
    @mutating(ctx, "update_system_dns")
    def update_system_dns(
        servers: list[str],
        domain: str | None = None,
        search: list[str] | None = None,
    ) -> dict:
        """Update the system DNS server settings.

        Args:
            servers: DNS server IPs to assign (overwrites existing values).
            domain: Local domain. Passed through for compatibility, but the
                v1 contract for PUT /system/dns/ only defines ``dnsserver``
                (plus ``dnsallowoverride``/``dnslocalhost``), so the API
                ignores this field.
            search: Search domains. Passed through for compatibility; ignored
                by the v1 API for the same reason as ``domain``.
        """
        payload: dict = {"dnsserver": servers}
        if domain is not None:
            payload["domain"] = domain
        if search is not None:
            payload["search"] = search
        return ctx.client.put("/system/dns/", json=payload)

    @mcp.tool()
    @mutating(ctx, "add_dns_server")
    def add_dns_server(server: str) -> dict:
        """Add a DNS server to the system DNS settings.

        Args:
            server: DNS server IP to add.
        """
        return ctx.client.post("/system/dns/server/", json={"dnsserver": [server]})

    @mcp.tool()
    @mutating(ctx, "delete_dns_server")
    def delete_dns_server(server: str, confirm: bool = False) -> dict:
        """Remove a DNS server from the system DNS settings. Requires confirm=True.

        Args:
            server: DNS server IP to remove.
            confirm: Must be True to proceed.
        """
        ctx.safety.require_confirm(confirm, f"remove DNS server {server}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/system/dns/server/", params={"dnsserver": server})
        
        return result

    # -- tunables ----------------------------------------------------------

    @mcp.tool()
    def list_tunables() -> list:
        """List all system tunables (sysctl overrides)."""
        return ctx.client.get_all("/system/tunable/")

    @mcp.tool()
    @mutating(ctx, "create_tunable")
    def create_tunable(name: str, value: str, description: str | None = None) -> dict:
        """Create a system tunable (sysctl override).

        Args:
            name: Tunable name (e.g. 'net.inet.ip.forwarding').
            value: Value to assign.
            description: Human-readable description.
        """
        payload: dict = {"tunable": name, "value": value}
        if description is not None:
            payload["descr"] = description
        return ctx.client.post("/system/tunable/", json=payload)

    @mcp.tool()
    @mutating(ctx, "update_tunable")
    def update_tunable(tunable_id: str, value: str, description: str | None = None) -> dict:
        """Update an existing system tunable.

        Args:
            tunable_id: Name of the existing tunable.
            value: New value to assign.
            description: New description.
        """
        payload: dict = {"id": tunable_id, "value": value}
        if description is not None:
            payload["descr"] = description
        return ctx.client.put("/system/tunable/", json=payload)

    @mcp.tool()
    @mutating(ctx, "delete_tunable")
    def delete_tunable(tunable_id: str, confirm: bool = False) -> dict:
        """Delete a system tunable. Requires confirm=True.

        Args:
            tunable_id: Name of the tunable to delete.
            confirm: Must be True to proceed.
        """
        ctx.safety.require_confirm(confirm, f"delete tunable {tunable_id}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/system/tunable/", params={"id": tunable_id})
        
        return result

    # -- packages ----------------------------------------------------------

    @mcp.tool()
    def list_packages() -> list:
        """List installed pfSense packages."""
        return ctx.client.get_all("/system/package/")

    @mcp.tool()
    @mutating(ctx, "install_package")
    def install_package(package: str, confirm: bool = False) -> dict:
        """Install a pfSense package. Requires confirm=True.

        Args:
            package: Package internal name, including the 'pfSense-pkg-' prefix.
            confirm: Must be True to proceed.
        """
        ctx.safety.require_confirm(confirm, f"install package {package}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.post("/system/package/", json={"name": package})
        
        return result

    @mcp.tool()
    @mutating(ctx, "delete_package")
    def delete_package(package: str, confirm: bool = False) -> dict:
        """Remove a pfSense package. Requires confirm=True.

        Args:
            package: Package internal name, including the 'pfSense-pkg-' prefix.
            confirm: Must be True to proceed.
        """
        ctx.safety.require_confirm(confirm, f"remove package {package}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/system/package/", params={"name": package})
        
        return result

    # -- ARP table ---------------------------------------------------------

    @mcp.tool()
    def list_arp_table() -> list:
        """List the system ARP table."""
        return ctx.client.get_all("/system/arp/")

    @mcp.tool()
    @mutating(ctx, "delete_arp_entry")
    def delete_arp_entry(ip: str, confirm: bool = False) -> dict:
        """Delete an ARP table entry. Requires confirm=True.

        Args:
            ip: IPv4 address of the entry to delete.
            confirm: Must be True to proceed.
        """
        ctx.safety.require_confirm(confirm, f"delete ARP entry {ip}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/system/arp/", params={"ip": ip})
        
        return result

    # -- tables ------------------------------------------------------------

    @mcp.tool()
    def get_system_table() -> list:
        """Get the system tables (e.g. sshlockout, virusprot)."""
        return ctx.client.get_all("/system/table/")

    # -- API settings ------------------------------------------------------

    @mcp.tool()
    def get_api_settings() -> dict:
        """Get the pfSense REST API configuration."""
        return ctx.client.get("/system/api/")

    @mcp.tool()
    @mutating(ctx, "update_api_settings")
    def update_api_settings(fields: dict[str, Any] | None = None, confirm: bool = False) -> dict:
        """Update the pfSense REST API configuration.

        Args:
            fields: API settings to update. v1 contract fields: access_list,
                allow_options, allowed_interfaces, authmode, custom_headers,
                enable, enable_login_protection, hasync, hasync_hosts,
                hasync_password, hasync_username, jwt_exp, keybytes, keyhash,
                log_successful_auth, persist, readonly. Pass them as a single
                ``fields`` object argument.
            confirm: Must be True when disabling the API (``enable=false``)
                or enabling read-only mode (``readonly=true``) — either
                locks this MCP server out of the router.

        WARNING: setting ``enable=false`` disables the REST API entirely
        and ``readonly=true`` blocks all writes — both lock this server
        out until someone intervenes via the web GUI or console.
        """
        payload = fields or {}
        if payload.get("enable") is False or payload.get("readonly") is True:
            ctx.safety.require_confirm(
                confirm,
                "disable the REST API / enable read-only mode (locks this "
                "server out of the router)",
            )
        return ctx.client.put("/system/api/", json=payload)

    @mcp.tool()
    def get_api_errors() -> list:
        """Get the pfSense REST API error library."""
        return ctx.client.get_all("/system/api/error/")

    @mcp.tool()
    def get_api_version() -> dict:
        """Get the pfSense REST API version."""
        return ctx.client.get("/system/api/version/")

    # -- upgrades ----------------------------------------------------------

    @mcp.tool()
    def get_upgrade_status() -> dict:
        """Check for pfSense system version upgrades."""
        return ctx.client.get("/system/version/upgrade/")

    # -- email notifications ------------------------------------------------

    @mcp.tool()
    def get_email_notifications() -> dict:
        """Get the email notification settings."""
        return ctx.client.get("/system/notifications/email/")

    @mcp.tool()
    @mutating(ctx, "update_email_notifications")
    def update_email_notifications(fields: dict[str, Any] | None = None) -> dict:
        """Update the email notification settings.

        Args:
            fields: Settings to update. The v1 contract requires ipaddress,
                port, fromaddress, notifyemailaddress and
                authentication_mechanism ('PLAIN' or 'LOGIN'); optional
                fields: disabled, password, ssl, sslvalidate, timeout,
                username. Pass them as a single ``fields`` object argument.
        """
        payload = fields or {}
        return ctx.client.put("/system/notifications/email/", json=payload)

    # -- console -----------------------------------------------------------

    @mcp.tool()
    def get_console_settings() -> dict:
        """Get the console settings."""
        return ctx.client.get("/system/console/")

    @mcp.tool()
    @mutating(ctx, "update_console_settings")
    def update_console_settings(fields: dict[str, Any] | None = None) -> dict:
        """Update the console settings.

        Args:
            fields: Settings to update. The v1 contract defines
                ``disableconsolemenu`` (boolean). Pass them as a single
                ``fields`` object argument.
        """
        payload = fields or {}
        return ctx.client.put("/system/console/", json=payload)

    # -- halt --------------------------------------------------------------

    @mcp.tool()
    @mutating(ctx, "halt_system")
    def halt_system(confirm: bool = False) -> dict:
        """Shut down the pfSense router. Requires confirm=True."""
        ctx.safety.require_confirm(confirm, "halt pfSense")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.post("/system/halt/")
        
        return result
