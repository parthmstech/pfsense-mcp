"""Shared test fixtures.

Tool modules that are still under development are registered by their own
test files, which populates the module-global ``MUTATING_TOOLS`` set with
tool names that a plain ``build_server()`` does not register. Read-only mode
iterates ``MUTATING_TOOLS`` to remove write tools, so leftover names from
unregistered modules break the read-only tests in test_tools.py that run
later in the same session. After every test, reset the set to exactly the
tools a default server registers.
"""

import httpx
import pytest
from mcp.server import MCPServer

from pfsense_mcp.client import PfSenseClient
from pfsense_mcp.config import Config
from pfsense_mcp.safety import MUTATING_TOOLS, Safety, ToolContext
from pfsense_mcp.server import TOOL_MODULES


@pytest.fixture(scope="session", autouse=True)
def _baseline_mutating_tools():
    """The names of the mutating tools a default server registers."""
    cfg = Config(url="https://pfsense.test", api_key="test-key")
    client = PfSenseClient(
        cfg,
        transport=httpx.MockTransport(
            lambda request: httpx.Response(200, json={"data": {}})
        ),
    )
    ctx = ToolContext(client=client, safety=Safety(cfg), config=cfg)
    mcp = MCPServer("pfsense-mcp-test", version="0.0.1")
    for module in TOOL_MODULES:
        module.register(mcp, ctx)
    return set(MUTATING_TOOLS)


@pytest.fixture(autouse=True)
def _restore_mutating_tools(_baseline_mutating_tools):
    yield
    MUTATING_TOOLS.clear()
    MUTATING_TOOLS.update(_baseline_mutating_tools)
