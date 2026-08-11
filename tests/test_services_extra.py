"""Service tool tests: list/status, start/stop, watchdog, sshd, syslogd, dpinger."""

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


# -- list / status ----------------------------------------------------------


def test_list_services_returns_array():
    def handler(request):
        assert request.method == "GET"
        assert request.url.path == "/api/v2/status/services"
        return ok(
            [
                {"id": 1, "name": "dhcpd", "status": "running"},
                {"id": 2, "name": "unbound", "status": "stopped"},
            ]
        )

    server = make_server(handler)
    result = call(server, "list_services")
    assert not result.is_error
    output = "\n".join(c.text for c in result.content)
    assert "dhcpd" in output
    assert "unbound" in output


def test_get_service_status_filters_by_name():
    seen = {"calls": 0}

    def handler(request):
        assert request.method == "GET"
        assert request.url.path == "/api/v2/status/services"
        seen["calls"] += 1
        return ok(
            [
                {"id": 1, "name": "dhcpd", "status": "running"},
                {"id": 2, "name": "unbound", "status": "stopped"},
            ]
        )

    server = make_server(handler)
    result = call(server, "get_service_status", {"service": "unbound"})
    assert not result.is_error
    assert "unbound" in text(result)
    assert "dhcpd" not in text(result)


# -- start/stop services ----------------------------------------------------


def test_start_service_resolves_id_then_posts_action():
    captured = {}

    def handler(request):
        if request.method == "GET":
            assert request.url.path == "/api/v2/status/services"
            return ok([{"name": "dhcpd", "id": 1, "status": "stopped"}])
        assert request.method == "POST"
        assert request.url.path == "/api/v2/status/service"
        captured["body"] = json.loads(request.content)
        return ok({"status": "ok"})

    server = make_server(handler)
    result = call(server, "start_service", {"service": "dhcpd", "confirm": True})
    assert not result.is_error
    assert captured["body"] == {"id": 1, "action": "start", "name": "dhcpd"}


def test_start_service_without_service_raises():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="requires a service name"):
        call(server, "start_service", {"confirm": True})


def test_stop_service_resolves_id_then_posts_action():
    captured = {}

    def handler(request):
        if request.method == "GET":
            assert request.url.path == "/api/v2/status/services"
            return ok([{"name": "dhcpd", "id": 1, "status": "running"}])
        assert request.method == "POST"
        assert request.url.path == "/api/v2/status/service"
        captured["body"] = json.loads(request.content)
        return ok({"status": "ok"})

    server = make_server(handler)
    result = call(server, "stop_service", {"service": "dhcpd", "confirm": True})
    assert not result.is_error
    assert captured["body"] == {"id": 1, "action": "stop", "name": "dhcpd"}


def test_stop_service_without_service_raises():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="requires a service name"):
        call(server, "stop_service", {"confirm": True})


def test_restart_service_resolves_id_then_posts_action():
    captured = {}

    def handler(request):
        if request.method == "GET":
            assert request.url.path == "/api/v2/status/services"
            return ok([{"name": "unbound", "id": 2, "status": "running"}])
        assert request.method == "POST"
        assert request.url.path == "/api/v2/status/service"
        captured["body"] = json.loads(request.content)
        return ok({"status": "ok"})

    server = make_server(handler)
    result = call(server, "restart_service", {"service": "unbound", "confirm": True})
    assert not result.is_error
    assert captured["body"] == {"id": 2, "action": "restart", "name": "unbound"}


# -- service watchdog -------------------------------------------------------


def test_get_service_watchdog_returns_data():
    def handler(request):
        assert request.url.path == "/api/v2/services/service_watchdog"
        return ok({"services": [{"name": "dhcpd", "enabled": True}]})

    server = make_server(handler)
    result = call(server, "get_service_watchdog")
    assert not result.is_error
    assert "dhcpd" in text(result)


def test_update_service_watchdog_sends_fields():
    captured = {}

    def handler(request):
        assert request.method == "PATCH"
        assert request.url.path == "/api/v2/services/service_watchdog"
        captured["body"] = json.loads(request.content)
        return ok({"services": [{"name": "dhcpd"}]})

    server = make_server(handler)
    result = call(server, "update_service_watchdog", {"fields": {"services": [{"name": "dhcpd"}]}})
    assert not result.is_error
    # v2's watchdog field is 'services' (array of objects)
    assert captured["body"] == {"services": [{"name": "dhcpd"}]}


# -- sshd -------------------------------------------------------------------


def test_get_sshd_settings_returns_data():
    def handler(request):
        assert request.url.path == "/api/v2/services/ssh"
        return ok({"enable": True, "port": 22})

    server = make_server(handler)
    result = call(server, "get_sshd_settings")
    assert not result.is_error
    assert '"port": 22' in text(result)


def test_update_sshd_settings_sends_fields():
    captured = {}

    def handler(request):
        assert request.method == "PATCH"
        assert request.url.path == "/api/v2/services/ssh"
        captured["body"] = json.loads(request.content)
        return ok({"enable": True, "port": 2222})

    server = make_server(handler)
    result = call(server, "update_sshd_settings", {"fields": {"enable": True, "port": 2222}})
    assert not result.is_error
    assert captured["body"] == {"enable": True, "port": 2222}


# -- syslogd / dpinger ------------------------------------------------------


@pytest.mark.parametrize(
    "tool_name,args,service_name,action",
    [
        ("restart_syslogd", {"confirm": True}, "syslogd", "restart"),
        ("start_syslogd", {}, "syslogd", "start"),
        ("stop_syslogd", {"confirm": True}, "syslogd", "stop"),
        ("restart_dpinger", {"confirm": True}, "dpinger", "restart"),
        ("start_dpinger", {}, "dpinger", "start"),
        ("stop_dpinger", {"confirm": True}, "dpinger", "stop"),
    ],
)
def test_service_control_tools_resolve_id_then_post(tool_name, args, service_name, action):
    calls = []

    def handler(request):
        if request.url.path == "/api/v2/status/services":
            return ok(
                [
                    {"name": "syslogd", "id": 11, "status": "running"},
                    {"name": "dpinger", "id": 12, "status": "running"},
                ]
            )
        calls.append((request.method, request.url.path, json.loads(request.content)))
        return ok({"status": "ok"})

    server = make_server(handler)
    result = call(server, tool_name, args)
    assert not result.is_error
    expected_id = 11 if service_name == "syslogd" else 12
    assert (
        "POST",
        "/api/v2/status/service",
        {"id": expected_id, "action": action, "name": service_name},
    ) in calls
