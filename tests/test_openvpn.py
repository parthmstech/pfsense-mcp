"""OpenVPN tool tests: servers, clients, CSC, status, confirm gates."""

import json

import httpx
import pytest

from mcp.server import MCPServer

from pfsense_mcp.client import PfSenseClient
from pfsense_mcp.config import Config
from pfsense_mcp.safety import Safety, ToolContext
from pfsense_mcp.tools import openvpn

from test_tools import call, ok, text


def make_server(handler, **cfg_kwargs):
    cfg = Config(url="https://pfsense.test", api_key="test-key", **cfg_kwargs)
    client = PfSenseClient(cfg, transport=httpx.MockTransport(handler))
    safety = Safety(cfg)
    ctx = ToolContext(client=client, safety=safety, config=cfg)
    mcp = MCPServer("pfsense-mcp", version="0.1.0")
    openvpn.register(mcp, ctx)
    return mcp


# v2 dropped the full-config backup endpoint; backups now read the config via
# the command_prompt endpoint and expect {"output": "<xml>"}.
BACKUP_PATH = "/api/v2/diagnostics/command_prompt"


def backup_response(request):
    """Mock the config backup call (POST /api/v2/diagnostics/command_prompt)."""
    assert request.method == "POST"
    assert request.url.path == BACKUP_PATH
    assert json.loads(request.content) == {"command": "cat /cf/conf/config.xml"}
    return ok({"output": "<xml>"})


# -- servers ----------------------------------------------------------------


def test_list_openvpn_servers_returns_list():
    def handler(request):
        return ok([{"id": 1, "vpnid": 1, "description": "office-vpn"}])

    server = make_server(handler)
    result = call(server, "list_openvpn_servers")
    assert not result.is_error
    assert "office-vpn" in text(result)


def test_create_openvpn_server_maps_device_mode_to_dev_mode():
    captured = {}

    def handler(request):
        assert request.method == "POST"
        assert request.url.path == "/api/v2/vpn/openvpn/server"
        captured["body"] = json.loads(request.content)
        return ok({"id": 1})

    server = make_server(handler)
    result = call(
        server,
        "create_openvpn_server",
        {
            "mode": "server_tls",
            "protocol": "udp4",
            "device_mode": "tun",
            "interface": "wan",
            "fields": {"local_port": 1194, "description": "remote"},
        },
    )
    assert not result.is_error
    # the contract field is dev_mode (not device_mode); v2 sends protocol
    # uppercase ('UDP4'); vpnid is read-only so it is not part of the payload
    assert captured["body"] == {
        "mode": "server_tls",
        "protocol": "UDP4",
        "dev_mode": "tun",
        "interface": "wan",
        "local_port": 1194,
        "description": "remote",
    }


def test_update_openvpn_server_targets_id_in_body():
    captured = {}

    def handler(request):
        assert request.method == "PATCH"
        assert request.url.path == "/api/v2/vpn/openvpn/server"
        captured["body"] = json.loads(request.content)
        return ok({"id": 1})

    server = make_server(handler)
    result = call(server, "update_openvpn_server", {"server_id": "1", "fields": {"description": "renamed"}})
    assert not result.is_error
    # v2 targets OpenVPN instances by integer id in the body (was vpnid)
    assert captured["body"] == {"id": "1", "description": "renamed"}


def test_delete_openvpn_server_without_confirm_is_refused():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_openvpn_server", {"server_id": "1"})


def test_delete_openvpn_server_with_confirm_uses_id_query_and_backup():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == BACKUP_PATH:
            return backup_response(request)
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_openvpn_server", {"server_id": "1", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v2/vpn/openvpn/server", {"id": "1"}) in calls
    assert ("POST", BACKUP_PATH, {}) in calls


# -- clients ----------------------------------------------------------------


def test_list_openvpn_clients_returns_list():
    def handler(request):
        return ok([{"id": 4, "vpnid": 4, "server_addr": "vpn.example.com"}])

    server = make_server(handler)
    result = call(server, "list_openvpn_clients")
    assert not result.is_error
    assert "vpn.example.com" in text(result)


def test_create_openvpn_client_sends_body():
    captured = {}

    def handler(request):
        assert request.method == "POST"
        assert request.url.path == "/api/v2/vpn/openvpn/client"
        captured["body"] = json.loads(request.content)
        return ok({"id": 4})

    server = make_server(handler)
    result = call(
        server,
        "create_openvpn_client",
        {
            "protocol": "udp",
            "device_mode": "tun",
            "server_addr": "vpn.example.com",
            "server_port": 1194,
            "fields": {"description": "home"},
        },
    )
    assert not result.is_error
    # v2 sends protocol uppercase and server_port as a string
    assert captured["body"] == {
        "protocol": "UDP",
        "dev_mode": "tun",
        "server_addr": "vpn.example.com",
        "server_port": "1194",
        "description": "home",
    }


def test_update_openvpn_client_targets_id_in_body():
    captured = {}

    def handler(request):
        assert request.method == "PATCH"
        assert request.url.path == "/api/v2/vpn/openvpn/client"
        captured["body"] = json.loads(request.content)
        return ok({"id": 4})

    server = make_server(handler)
    result = call(server, "update_openvpn_client", {"client_id": "4", "fields": {"description": "renamed"}})
    assert not result.is_error
    assert captured["body"] == {"id": "4", "description": "renamed"}


def test_delete_openvpn_client_with_confirm_uses_id_query_and_backup():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == BACKUP_PATH:
            return backup_response(request)
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_openvpn_client", {"client_id": "4", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v2/vpn/openvpn/client", {"id": "4"}) in calls
    assert ("POST", BACKUP_PATH, {}) in calls


# -- client-specific overrides ----------------------------------------------


def test_list_openvpn_csc_returns_list():
    def handler(request):
        return ok([{"id": 0, "common_name": "laptop", "description": "dev laptop"}])

    server = make_server(handler)
    result = call(server, "list_openvpn_csc")
    assert not result.is_error
    assert "dev laptop" in text(result)


def test_create_openvpn_csc_sends_common_name():
    captured = {}

    def handler(request):
        assert request.method == "POST"
        assert request.url.path == "/api/v2/vpn/openvpn/cso"
        captured["body"] = json.loads(request.content)
        return ok({"id": 0})

    server = make_server(handler)
    result = call(server, "create_openvpn_csc", {"common_name": "laptop", "fields": {"description": "dev laptop"}})
    assert not result.is_error
    assert captured["body"] == {"common_name": "laptop", "description": "dev laptop"}


def test_update_openvpn_csc_targets_id_in_body():
    captured = {}

    def handler(request):
        assert request.method == "PATCH"
        assert request.url.path == "/api/v2/vpn/openvpn/cso"
        captured["body"] = json.loads(request.content)
        return ok({"id": 0})

    server = make_server(handler)
    result = call(server, "update_openvpn_csc", {"csc_id": "0", "fields": {"description": "renamed"}})
    assert not result.is_error
    assert captured["body"] == {"id": "0", "description": "renamed"}


def test_delete_openvpn_csc_without_confirm_is_refused():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_openvpn_csc", {"csc_id": "0"})


def test_delete_openvpn_csc_with_confirm_uses_id_query_and_backup():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == BACKUP_PATH:
            return backup_response(request)
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_openvpn_csc", {"csc_id": "0", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v2/vpn/openvpn/cso", {"id": "0"}) in calls
    assert ("POST", BACKUP_PATH, {}) in calls


# -- status -----------------------------------------------------------------


def test_get_openvpn_status():
    seen = []

    def handler(request):
        seen.append(request.url.path)
        if request.url.path == "/api/v2/status/openvpn/servers":
            return ok([{"vpnid": 1, "name": "office"}])
        if request.url.path == "/api/v2/status/openvpn/clients":
            return ok([{"vpnid": 4, "name": "laptop"}])
        raise AssertionError(f"unexpected path {request.url.path}")

    server = make_server(handler)
    result = call(server, "get_openvpn_status")
    assert not result.is_error
    # the tool fetches both and returns them together
    assert seen == ["/api/v2/status/openvpn/servers", "/api/v2/status/openvpn/clients"]
    assert "office" in text(result)
    assert "laptop" in text(result)
