"""Service tool tests: start/stop, watchdog, sshd, ddns, syslogd, dpinger."""

import json

import httpx
import pytest

from mcp.server import MCPServer

from pfsense_mcp.client import PfSenseClient
from pfsense_mcp.config import Config
from pfsense_mcp.safety import Safety, ToolContext
from pfsense_mcp.tools import services

from test_tools import call, ok, text


def make_server(handler, **cfg_kwargs):
    cfg = Config(url="https://pfsense.test", api_key="test-key", **cfg_kwargs)
    client = PfSenseClient(cfg, transport=httpx.MockTransport(handler))
    safety = Safety(cfg)
    ctx = ToolContext(client=client, safety=safety, config=cfg)
    mcp = MCPServer("pfsense-mcp", version="0.1.0")
    services.register(mcp, ctx)
    return mcp


# -- start/stop services ----------------------------------------------------


def test_start_service_sends_service_body():
    captured = {}

    def handler(request):
        assert request.method == "POST"
        assert request.url.path == "/api/v1/services/start/"
        captured["body"] = json.loads(request.content)
        return ok([{"name": "dhcpd", "status": "started"}])

    server = make_server(handler)
    result = call(server, "start_service", {"service": "dhcpd"})
    assert not result.is_error
    assert captured["body"] == {"service": "dhcpd"}


def test_start_service_without_service_sends_empty_body():
    captured = {}

    def handler(request):
        captured["body"] = json.loads(request.content)
        return ok([{"name": "dhcpd"}])

    server = make_server(handler)
    # Starting ALL services is gated: confirm is required when no service
    # is named.
    result = call(server, "start_service", {"confirm": True})
    assert not result.is_error
    assert captured["body"] == {}


def test_stop_service_sends_service_body():
    captured = {}

    def handler(request):
        assert request.method == "POST"
        assert request.url.path == "/api/v1/services/stop/"
        captured["body"] = json.loads(request.content)
        return ok([{"name": "dhcpd", "status": "stopped"}])

    server = make_server(handler)
    result = call(server, "stop_service", {"service": "dhcpd", "confirm": True})
    assert not result.is_error
    assert captured["body"] == {"service": "dhcpd"}


# -- service watchdog -------------------------------------------------------


def test_get_service_watchdog_returns_data():
    def handler(request):
        assert request.url.path == "/api/v1/services/service_watchdog/"
        return ok({"services": [{"name": "dhcpd", "enabled": True}]})

    server = make_server(handler)
    result = call(server, "get_service_watchdog")
    assert not result.is_error
    assert "dhcpd" in text(result)


def test_update_service_watchdog_sends_fields():
    captured = {}

    def handler(request):
        assert request.method == "PUT"
        assert request.url.path == "/api/v1/services/service_watchdog/"
        captured["body"] = json.loads(request.content)
        return ok({"services": [{"name": "dhcpd"}]})

    server = make_server(handler)
    result = call(server, "update_service_watchdog", {"fields": {"services": [{"name": "dhcpd"}]}})
    assert not result.is_error
    # v1's watchdog field is 'services' (array of objects)
    assert captured["body"] == {"services": [{"name": "dhcpd"}]}


# -- sshd -------------------------------------------------------------------


def test_get_sshd_settings_returns_data():
    def handler(request):
        assert request.url.path == "/api/v1/services/sshd/"
        return ok({"enable": True, "port": 22})

    server = make_server(handler)
    result = call(server, "get_sshd_settings")
    assert not result.is_error
    assert '"port": 22' in text(result)


def test_update_sshd_settings_sends_fields():
    captured = {}

    def handler(request):
        assert request.method == "PUT"
        assert request.url.path == "/api/v1/services/sshd/"
        captured["body"] = json.loads(request.content)
        return ok({"enable": True, "port": 2222})

    server = make_server(handler)
    result = call(server, "update_sshd_settings", {"fields": {"enable": True, "port": 2222}})
    assert not result.is_error
    assert captured["body"] == {"enable": True, "port": 2222}


# -- ddns -------------------------------------------------------------------


def test_get_ddns_settings_returns_data():
    def handler(request):
        assert request.url.path == "/api/v1/services/ddns/"
        return ok({"dnsupdate": [{"host": "home.example.com"}]})

    server = make_server(handler)
    result = call(server, "get_ddns_settings")
    assert not result.is_error
    assert "home.example.com" in text(result)


# -- syslogd / dpinger ------------------------------------------------------


@pytest.mark.parametrize(
    "tool_name,path",
    [
        ("restart_syslogd", "/api/v1/services/syslogd/restart/"),
        ("start_syslogd", "/api/v1/services/syslogd/start/"),
        ("stop_syslogd", "/api/v1/services/syslogd/stop/"),
        ("restart_dpinger", "/api/v1/services/dpinger/restart/"),
        ("start_dpinger", "/api/v1/services/dpinger/start/"),
        ("stop_dpinger", "/api/v1/services/dpinger/stop/"),
    ],
)
def test_service_control_tools_post_to_correct_path(tool_name, path):
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path))
        return ok({"status": "ok"})

    server = make_server(handler)
    result = call(server, tool_name, {"confirm": True})
    assert not result.is_error
    assert ("POST", path) in calls
