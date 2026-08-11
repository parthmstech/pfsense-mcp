"""OpenVPN tools: servers, clients, client-specific overrides, status."""

from __future__ import annotations

from typing import Any

from mcp.server import MCPServer

from ..safety import ToolContext, mutating




def register(mcp: MCPServer, ctx: ToolContext) -> None:
    @mcp.tool()
    def list_openvpn_servers() -> list:
        """List all OpenVPN server instances."""
        return ctx.client.get_all("/vpn/openvpn/servers")

    @mcp.tool()
    @mutating(ctx, "create_openvpn_server")
    def create_openvpn_server(
        mode: str,
        protocol: str,
        device_mode: str,
        interface: str,
        fields: dict[str, Any] | None = None,
    ) -> dict:
        """Create an OpenVPN server instance.

        Args:
            mode: 'p2p_tls', 'p2p_shared_key', 'server_tls', 'server_user'
                or 'server_tls_user'.
            protocol: 'udp4', 'udp6', 'tcp4', 'tcp6', 'udp' or 'tcp'.
            device_mode: 'tun' or 'tap' (sent as the contract field
                'dev_mode').
            interface: Interface the instance uses (e.g. 'wan').
            fields: Additional contract fields, e.g. local_port,
                description, tls, tls_type, tlsauth_keydir, certref, caref,
                dh_length, ecdh_curve, tunnel_network, local_network,
                remote_network, topology, keepalive_interval,
                keepalive_timeout, disable, ...
        """
        body = {
            "mode": mode,
            "protocol": protocol.upper(),
            "dev_mode": device_mode,
            "interface": interface,
            **(fields or {}),
        }
        return ctx.client.post("/vpn/openvpn/server", json=body)

    @mcp.tool()
    @mutating(ctx, "update_openvpn_server")
    def update_openvpn_server(server_id: str, fields: dict[str, Any] | None = None) -> dict:
        """Update an OpenVPN server instance. Only provided fields change.

        Args:
            server_id: Static vpnid of the server to update.
            fields: Fields to change (see create_openvpn_server).

        v1 targets the instance via a ``vpnid`` field in the request body.
        """
        return ctx.client.patch("/vpn/openvpn/server", json={"id": server_id, **(fields or {})})

    @mcp.tool()
    @mutating(ctx, "delete_openvpn_server")
    def delete_openvpn_server(server_id: str, confirm: bool = False) -> dict:
        """Delete an OpenVPN server instance. Requires confirm=True.

        Args:
            server_id: Static vpnid of the server to delete.
            confirm: Must be True to proceed.

        v1 targets the instance via a ``vpnid`` query parameter.
        """
        ctx.safety.require_confirm(confirm, f"delete OpenVPN server {server_id}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/vpn/openvpn/server", params={"id": server_id})
        
        return result

    @mcp.tool()
    def list_openvpn_clients() -> list:
        """List all OpenVPN client instances."""
        return ctx.client.get_all("/vpn/openvpn/clients")

    @mcp.tool()
    @mutating(ctx, "create_openvpn_client")
    def create_openvpn_client(
        protocol: str,
        device_mode: str,
        server_addr: str,
        server_port: int,
        fields: dict[str, Any] | None = None,
    ) -> dict:
        """Create an OpenVPN client instance.

        Args:
            protocol: 'udp4', 'udp6', 'tcp4', 'tcp6', 'udp' or 'tcp'.
            device_mode: 'tun' or 'tap' (sent as the contract field
                'dev_mode').
            server_addr: IP or hostname of the OpenVPN server to connect to.
            server_port: Port of the OpenVPN server (0-65535; the v1 API
                defaults to 1194 when omitted).
            fields: Additional contract fields, e.g. mode, interface,
                local_port, description, tls, tls_type, certref, caref,
                tunnel_network, remote_network, topology, keepalive_interval,
                keepalive_timeout, disable, ...
        """
        body = {
            "protocol": protocol.upper(),
            "dev_mode": device_mode,
            "server_addr": server_addr,
            "server_port": str(server_port),
            **(fields or {}),
        }
        return ctx.client.post("/vpn/openvpn/client", json=body)

    @mcp.tool()
    @mutating(ctx, "update_openvpn_client")
    def update_openvpn_client(client_id: str, fields: dict[str, Any] | None = None) -> dict:
        """Update an OpenVPN client instance. Only provided fields change.

        Args:
            client_id: Static vpnid of the client to update.
            fields: Fields to change (see create_openvpn_client).

        v1 targets the instance via a ``vpnid`` field in the request body.
        """
        return ctx.client.patch("/vpn/openvpn/client", json={"id": client_id, **(fields or {})})

    @mcp.tool()
    @mutating(ctx, "delete_openvpn_client")
    def delete_openvpn_client(client_id: str, confirm: bool = False) -> dict:
        """Delete an OpenVPN client instance. Requires confirm=True.

        Args:
            client_id: Static vpnid of the client to delete.
            confirm: Must be True to proceed.

        v1 targets the instance via a ``vpnid`` query parameter.
        """
        ctx.safety.require_confirm(confirm, f"delete OpenVPN client {client_id}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/vpn/openvpn/client", params={"id": client_id})
        
        return result

    @mcp.tool()
    def list_openvpn_csc() -> list:
        """List all OpenVPN client-specific overrides (CSC)."""
        return ctx.client.get_all("/vpn/openvpn/csos")

    @mcp.tool()
    @mutating(ctx, "create_openvpn_csc")
    def create_openvpn_csc(common_name: str, fields: dict[str, Any] | None = None) -> dict:
        """Create an OpenVPN client-specific override (CSC).

        Args:
            common_name: X.509 common name of the client certificate (or
                the username for password-authenticated VPNs).
            fields: Additional contract fields, e.g. block, description,
                disable, dns_domain, dns_servers, local_network,
                remote_network, redirect_gateway, server_list,
                tunnel_network, ...
        """
        body = {"common_name": common_name, **(fields or {})}
        return ctx.client.post("/vpn/openvpn/cso", json=body)

    @mcp.tool()
    @mutating(ctx, "update_openvpn_csc")
    def update_openvpn_csc(csc_id: str, fields: dict[str, Any] | None = None) -> dict:
        """Update an OpenVPN client-specific override. Only provided fields change.

        Args:
            csc_id: ID of the override to update.
            fields: Fields to change (see create_openvpn_csc).

        v1 targets the override via an ``id`` field in the request body.
        """
        return ctx.client.patch("/vpn/openvpn/cso", json={"id": csc_id, **(fields or {})})

    @mcp.tool()
    @mutating(ctx, "delete_openvpn_csc")
    def delete_openvpn_csc(csc_id: str, confirm: bool = False) -> dict:
        """Delete an OpenVPN client-specific override. Requires confirm=True.

        Args:
            csc_id: ID of the override to delete.
            confirm: Must be True to proceed.

        v1 targets the override via an ``id`` query parameter.
        """
        ctx.safety.require_confirm(confirm, f"delete OpenVPN client-specific override {csc_id}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/vpn/openvpn/cso", params={"id": csc_id})
        
        return result

    @mcp.tool()
    def get_openvpn_status() -> dict:
        """Get the current OpenVPN status (connected clients, traffic)."""
        return {
            "servers": ctx.client.get("/status/openvpn/servers"),
            "clients": ctx.client.get("/status/openvpn/clients"),
        }
