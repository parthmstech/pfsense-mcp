"""Tests for the NTP tools (ntpd settings, time servers, service)."""

import json

import httpx
import pytest

from pfsense_mcp.client import PfSenseClient
from pfsense_mcp.config import Config
from pfsense_mcp.safety import MUTATING_TOOLS, Safety, ToolContext
from pfsense_mcp.tools import ntp

from test_tools import make_server, call, text, ok

# Mutating tools defined by the ntp module. server.py does not register ntp
# yet, so its names must be scrubbed from the global MUTATING_TOOLS set after
# these tests, or read-only mode in test_tools.py would try to remove tools
# that were never registered on that server.
NTP_MUTATING_TOOLS = {
    "update_ntp_settings",
    "add_time_server",
    "delete_time_server",
    "start_ntpd",
    "stop_ntpd",
    "restart_ntpd",
}


@pytest.fixture(autouse=True)
def _scrub_ntp_mutating_tools():
    yield
    MUTATING_TOOLS.difference_update(NTP_MUTATING_TOOLS)


def make_ntp_server(handler, **cfg_kwargs):
    """make_server + register the ntp module.

    server.py's TOOL_MODULES does not include ntp yet, so tests register it
    on top of the server returned by make_server.
    """
    server = make_server(handler, **cfg_kwargs)
    cfg = Config(url="https://pfsense.test", api_key="test-key", **cfg_kwargs)
    client = PfSenseClient(cfg, transport=httpx.MockTransport(handler))
    ntp.register(server, ToolContext(client=client, safety=Safety(cfg), config=cfg))
    return server


# v2 dropped the full-config backup endpoint; backups now read the config via
# the command_prompt endpoint and expect {"output": "<xml>"}.
BACKUP_PATH = "/api/v2/diagnostics/command_prompt"


def backup_response(request):
    """Mock the config backup call (POST /api/v2/diagnostics/command_prompt)."""
    assert request.method == "POST"
    assert request.url.path == BACKUP_PATH
    assert json.loads(request.content) == {"command": "cat /cf/conf/config.xml"}
    return ok({"output": "<xml>"})


def test_get_ntp_settings_returns_data():
    def handler(request):
        return ok({"enable": True, "interface": ["lan"]})

    server = make_ntp_server(handler)
    result = call(server, "get_ntp_settings")
    assert not result.is_error
    assert "lan" in text(result)


def test_update_ntp_settings_passes_fields():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_ntp_server(handler)
    call(
        server,
        "update_ntp_settings",
        {"fields": {"enable": True, "orphan": 12, "interface": ["lan", "wan"]}},
    )
    # v2 uses PATCH (was PUT)
    assert seen["method"] == "PATCH"
    assert seen["path"] == "/api/v2/services/ntp/settings"
    assert seen["body"] == {"enable": True, "orphan": 12, "interface": ["lan", "wan"]}


def test_list_time_servers_returns_list():
    def handler(request):
        return ok([{"id": 1, "timeserver": "pool.ntp.org", "type": "pool", "prefer": True}])

    server = make_ntp_server(handler)
    result = call(server, "list_time_servers")
    assert not result.is_error
    assert "pool.ntp.org" in text(result)


def test_add_time_server_sends_timeserver():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"id": 2})

    server = make_ntp_server(handler)
    call(
        server,
        "add_time_server",
        {"server": "time.google.com", "fields": {"prefer": True, "type": "server"}},
    )
    assert seen["method"] == "POST"
    assert seen["path"] == "/api/v2/services/ntp/time_server"
    # v2 uses `type` ('server'/'pool'/'peer') instead of v1's `ispool`
    assert seen["body"] == {"timeserver": "time.google.com", "prefer": True, "type": "server"}


def test_delete_time_server_requires_confirm():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_ntp_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_time_server", {"server": "pool.ntp.org"})


def test_delete_time_server_with_confirm():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == BACKUP_PATH:
            return backup_response(request)
        if request.url.path == "/api/v2/services/ntp/time_servers":
            return ok([{"id": 1, "timeserver": "pool.ntp.org", "type": "pool"}])
        return ok({"deleted": True})

    server = make_ntp_server(handler)
    result = call(
        server, "delete_time_server", {"server": "pool.ntp.org", "confirm": True}
    )
    assert not result.is_error
    # v2 resolves the entry's integer id from the list by matching
    # `timeserver`, then targets DELETE with ?id=
    assert ("GET", "/api/v2/services/ntp/time_servers", {}) in calls
    assert ("DELETE", "/api/v2/services/ntp/time_server", {"id": "1"}) in calls
    assert ("POST", BACKUP_PATH, {}) in calls


def test_ntpd_service_control():
    calls = []

    def handler(request):
        body = json.loads(request.content) if request.method == "POST" else None
        calls.append((request.method, request.url.path, body))
        if request.url.path == "/api/v2/status/services":
            return ok([{"id": 7, "name": "ntpd"}])
        return ok({"status": "ok"})

    server = make_ntp_server(handler)
    call(server, "start_ntpd")
    call(server, "stop_ntpd", {"confirm": True})
    call(server, "restart_ntpd", {"confirm": True})
    # v2 finds the ntpd service id via /status/services, then POSTs
    # /status/service with {"id": <numeric id>, "action": ...}
    assert ("GET", "/api/v2/status/services", None) in calls
    assert ("POST", "/api/v2/status/service", {"id": 7, "action": "start"}) in calls
    assert ("POST", "/api/v2/status/service", {"id": 7, "action": "stop"}) in calls
    assert ("POST", "/api/v2/status/service", {"id": 7, "action": "restart"}) in calls
