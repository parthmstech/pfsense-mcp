"""Diagnostics tools: ping, traceroute, DNS lookup, WOL, shell commands."""

from __future__ import annotations

import re
from typing import Any

from mcp.server import MCPServer

from ..safety import ToolContext, mutating

# Hostname/IP characters only: letters, digits, '.', '-', '_', ':' (IPv6).
# Anything else (spaces, ';', '|', '$', backticks, ...) is rejected.
_HOST_RE = re.compile(r"^[A-Za-z0-9._:-]+$")


def _validate_host(host: str) -> str:
    """Reject shell metacharacters in host arguments.

    ping/traceroute/dns_lookup build a shell command that runs on the
    router, so a crafted host value could inject additional commands
    (e.g. ``1.2.3.4; rm -rf /``). Allow only hostname/IP characters.
    """
    if not host or not _HOST_RE.match(host):
        raise ValueError(
            f"invalid host {host!r}: only hostname/IP characters "
            "(letters, digits, '.', '-', '_', ':') are allowed"
        )
    return host


def _run_command(ctx: ToolContext, cmd: str) -> Any:
    """Run a shell command on pfSense via the v2 command_prompt endpoint."""
    data = ctx.client.post("/diagnostics/command_prompt", json={"command": cmd})
    if isinstance(data, dict) and "output" in data:
        return data["output"]
    return data


def register(mcp: MCPServer, ctx: ToolContext) -> None:
    @mcp.tool()
    @mutating(ctx, "ping")
    def ping(host: str, count: int = 4) -> dict:
        """Ping a host from the pfSense router.

        Args:
            host: Hostname or IP address to ping.
            count: Number of ping packets to send (1-100).
        """
        if not 1 <= count <= 100:
            raise ValueError("count must be between 1 and 100")
        data = ctx.client.post(
            "/diagnostics/ping", json={"host": _validate_host(host), "count": count}
        )
        if isinstance(data, dict) and "output" in data:
            return data["output"]
        return data

    @mcp.tool()
    @mutating(ctx, "traceroute")
    def traceroute(host: str, max_hops: int = 20) -> dict:
        """Run a traceroute from the pfSense router to a host.

        Args:
            host: Hostname or IP address to trace.
            max_hops: Maximum number of hops (1-64).
        """
        if not 1 <= max_hops <= 64:
            raise ValueError("max_hops must be between 1 and 64")
        # v2 has no traceroute endpoint, so it runs via command_prompt.
        # command_prompt runs synchronously, so bound the runtime to fit the
        # client's read timeout: -n skips per-hop reverse-DNS lookups
        # (pfSense GUI default), -q 1 sends one probe per hop and -w 2 caps
        # the per-probe wait at 2 s. Worst case (20 fully unresponsive
        # hops): ~40 s, comfortably inside the 90 s timeout.
        return _run_command(
            ctx, f"traceroute -n -q 1 -w 2 -m {max_hops} {_validate_host(host)}"
        )

    @mcp.tool()
    @mutating(ctx, "dns_lookup")
    def dns_lookup(host: str) -> dict:
        """Perform a DNS lookup for a hostname from the pfSense router.

        Args:
            host: Hostname to resolve.
        """
        # v2 has no DNS lookup endpoint, so it runs via command_prompt.
        return _run_command(ctx, f"host {_validate_host(host)}")

    @mcp.tool()
    @mutating(ctx, "wol_send")
    def wol_send(mac: str, interface: str) -> dict:
        """Send a Wake-on-LAN (WOL) magic packet to a host.

        Args:
            mac: MAC address of the host to wake (e.g. 'aa:bb:cc:dd:ee:ff').
            interface: Interface the host is connected to (e.g. 'lan').
        """
        return ctx.client.post(
            "/services/wake_on_lan/send",
            json={"mac_addr": mac, "interface": interface},
        )

    @mcp.tool()
    @mutating(ctx, "run_command")
    def run_command(shell_cmd: str, confirm: bool = False) -> dict:
        """Run an arbitrary shell command on the pfSense firewall. Requires confirm=True.

        WARNING: this executes the command with root privileges on the
        firewall. A mistake can disrupt routing, firewall rules, or the
        system itself. Only use commands you fully understand.

        Args:
            shell_cmd: Shell command to execute (interactive commands are
                not supported).
            confirm: Must be True to proceed.
        """
        ctx.safety.require_confirm(confirm, f"run shell command '{shell_cmd}' on the firewall")
        return _run_command(ctx, shell_cmd)
