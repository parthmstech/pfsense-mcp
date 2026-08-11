"""pfSense MCP server entry point.

Run with:  uv run pfsense-mcp   (or)   uv run python -m pfsense_mcp.server
"""

from __future__ import annotations

import logging
import sys

from mcp.server import MCPServer

from .client import PfSenseClient
from .config import Config
from .safety import MUTATING_TOOLS, Safety, ToolContext
from .tools import (
    aliases,
    certificates,
    dhcp,
    diagnostics,
    dns,
    firewall,
    interfaces,
    ipsec,
    nat,
    ntp,
    openvpn,
    routing,
    services,
    status,
    system,
    users,
    wireguard,
)

logger = logging.getLogger(__name__)

TOOL_MODULES = [
    system,
    interfaces,
    firewall,
    nat,
    aliases,
    dhcp,
    dns,
    routing,
    diagnostics,
    services,
    wireguard,
    certificates,
    users,
    ntp,
    ipsec,
    openvpn,
    status,
]


def build_server(config: Config, client: PfSenseClient | None = None) -> MCPServer:
    """Create the MCP server with all tools registered."""
    client = client or PfSenseClient(config)
    safety = Safety(config)
    ctx = ToolContext(client=client, safety=safety, config=config)

    # MUTATING_TOOLS is populated by the @mutating decorator at registration
    # time; clear it so build_server can be called more than once (e.g. a
    # test suite rebuilding a read-only server) without remove_tool failing
    # on tools already removed by a previous call.
    MUTATING_TOOLS.clear()

    mcp = MCPServer(
        "pfsense-mcp",
        version="0.2.0",
        instructions=(
            "Manage a pfSense router through its REST API. "
            "Destructive operations (delete, reboot, restart) require confirm=True. "
            "After changing firewall rules, call apply_firewall_changes to activate them."
        ),
    )

    for module in TOOL_MODULES:
        module.register(mcp, ctx)

    if config.read_only:
        for name in list(MUTATING_TOOLS):
            mcp.remove_tool(name)
        logger.info("Read-only mode: %d write tools removed", len(MUTATING_TOOLS))

    return mcp


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    try:
        config = Config.from_env()
    except ValueError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        sys.exit(1)

    server = build_server(config)
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
