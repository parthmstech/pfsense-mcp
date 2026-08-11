"""Status tool tests: CARP, config history, logs, log settings."""

import json

import httpx
import pytest

from mcp.server import MCPServer

from pfsense_mcp.client import PfSenseClient
from pfsense_mcp.config import Config
from pfsense_mcp.safety import Safety, ToolContext
from pfsense_mcp.tools import status

from test_tools import call, ok, text


def make_server(handler, **cfg_kwargs):
    cfg = Config(url="https://pfsense.test", api_key="test-key", **cfg_kwargs)
    client = PfSenseClient(cfg, transport=httpx.MockTransport(handler))
    safety = Safety(cfg)
    ctx = ToolContext(client=client, safety=safety, config=cfg)
    mcp = MCPServer("pfsense-mcp", version="0.1.0")
    status.register(mcp, ctx)
    return mcp


# -- CARP -------------------------------------------------------------------


def test_get_carp_status_returns_data():
    def handler(request):
        assert request.method == "GET"
        assert request.url.path == "/api/v2/status/carp"
        return ok({"enable": True, "maintenance_mode": False, "carp": []})

    server = make_server(handler)
    result = call(server, "get_carp_status")
    assert not result.is_error
    assert "maintenance_mode" in text(result)


def test_update_carp_status_gets_then_patches_merged():
    captured = {}
    seen = []

    def handler(request):
        seen.append(request.method)
        if request.method == "GET":
            # the tool reads the current status and merges the new fields
            return ok({"enable": False, "maintenance_mode": False, "carp": [{"vhid": 1}]})
        assert request.url.path == "/api/v2/status/carp"
        captured["body"] = json.loads(request.content)
        return ok({"enable": True, "maintenance_mode": True, "carp": [{"vhid": 1}]})

    server = make_server(handler)
    result = call(
        server,
        "update_carp_status",
        {"fields": {"enable": True, "maintenance_mode": True}},
    )
    assert not result.is_error
    # the v2 PATCH contract requires both enable and maintenance_mode,
    # so the tool GETs first, then PATCHes the merged object
    assert seen == ["GET", "PATCH"]
    assert captured["body"] == {
        "enable": True,
        "maintenance_mode": True,
        "carp": [{"vhid": 1}],
    }


# -- logs -------------------------------------------------------------------


@pytest.mark.parametrize(
    "tool_name,path",
    [
        ("get_config_history", "/api/v2/diagnostics/config_history/revisions"),
        ("get_dhcp_log", "/api/v2/status/logs/dhcp"),
        ("get_firewall_log", "/api/v2/status/logs/firewall"),
        ("get_system_log", "/api/v2/status/logs/system"),
    ],
)
def test_log_read_tools_get_correct_path(tool_name, path):
    def handler(request):
        assert request.method == "GET"
        assert request.url.path == path
        return ok([{"line": "entry"}])

    server = make_server(handler)
    result = call(server, tool_name)
    assert not result.is_error
    assert "entry" in text(result)


# -- log settings -----------------------------------------------------------


def test_update_log_settings_patches_fields():
    captured = {}

    def handler(request):
        assert request.method == "PATCH"
        assert request.url.path == "/api/v2/status/logs/settings"
        captured["body"] = json.loads(request.content)
        return ok({"reverseorder": True, "nentries": 50})

    server = make_server(handler)
    result = call(
        server,
        "update_log_settings",
        {"fields": {"reverseorder": True, "nentries": 50, "logfilesize": 500000}},
    )
    assert not result.is_error
    assert captured["body"] == {
        "reverseorder": True,
        "nentries": 50,
        "logfilesize": 500000,
    }
