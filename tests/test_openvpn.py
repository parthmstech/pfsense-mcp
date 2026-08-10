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


# -- servers ----------------------------------------------------------------


def test_list_openvpn_servers_returns_list():
    def handler(request):
        return ok([{"vpnid": "1", "description": "office-vpn"}])

    server = make_server(handler)
    result = call(server, "list_openvpn_servers")
    assert not result.is_error
    assert "office-vpn" in text(result)


def test_create_openvpn_server_maps_device_mode_to_dev_mode():
    captured = {}

    def handler(request):
        assert request.method == "POST"
        assert request.url.path == "/api/v1/services/openvpn/server/"
        captured["body"] = json.loads(request.content)
        return ok({"vpnid": "1"})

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
    # v1's contract field is dev_mode (not device_mode)
    assert captured["body"] == {
        "mode": "server_tls",
        "protocol": "udp4",
        "dev_mode": "tun",
        "interface": "wan",
        "local_port": 1194,
        "description": "remote",
    }


def test_update_openvpn_server_targets_vpnid_in_body():
    captured = {}

    def handler(request):
        assert request.method == "PUT"
        assert request.url.path == "/api/v1/services/openvpn/server/"
        captured["body"] = json.loads(request.content)
        return ok({"vpnid": "1"})

    server = make_server(handler)
    result = call(server, "update_openvpn_server", {"server_id": "1", "fields": {"description": "renamed"}})
    assert not result.is_error
    # v1 targets OpenVPN instances by vpnid in the body
    assert captured["body"] == {"vpnid": "1", "description": "renamed"}


def test_delete_openvpn_server_without_confirm_is_refused():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_openvpn_server", {"server_id": "1"})


def test_delete_openvpn_server_with_confirm_uses_vpnid_query_and_backup():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v1/system/config/":
            return ok({"config": "backup"})
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_openvpn_server", {"server_id": "1", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v1/services/openvpn/server/", {"vpnid": "1"}) in calls
    assert ("GET", "/api/v1/system/config/", {}) in calls


# -- clients ----------------------------------------------------------------


def test_list_openvpn_clients_returns_list():
    def handler(request):
        return ok([{"vpnid": "4", "server_addr": "vpn.example.com"}])

    server = make_server(handler)
    result = call(server, "list_openvpn_clients")
    assert not result.is_error
    assert "vpn.example.com" in text(result)


def test_create_openvpn_client_sends_body():
    captured = {}

    def handler(request):
        assert request.method == "POST"
        assert request.url.path == "/api/v1/services/openvpn/client/"
        captured["body"] = json.loads(request.content)
        return ok({"vpnid": "4"})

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
    assert captured["body"] == {
        "protocol": "udp",
        "dev_mode": "tun",
        "server_addr": "vpn.example.com",
        "server_port": 1194,
        "description": "home",
    }


def test_delete_openvpn_client_with_confirm_uses_vpnid_query_and_backup():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v1/system/config/":
            return ok({"config": "backup"})
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_openvpn_client", {"client_id": "4", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v1/services/openvpn/client/", {"vpnid": "4"}) in calls
    assert ("GET", "/api/v1/system/config/", {}) in calls


# -- client-specific overrides ----------------------------------------------


def test_create_openvpn_csc_sends_common_name():
    captured = {}

    def handler(request):
        assert request.method == "POST"
        assert request.url.path == "/api/v1/services/openvpn/csc/"
        captured["body"] = json.loads(request.content)
        return ok({"id": "0"})

    server = make_server(handler)
    result = call(server, "create_openvpn_csc", {"common_name": "laptop", "fields": {"description": "dev laptop"}})
    assert not result.is_error
    assert captured["body"] == {"common_name": "laptop", "description": "dev laptop"}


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
        if request.url.path == "/api/v1/system/config/":
            return ok({"config": "backup"})
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_openvpn_csc", {"csc_id": "0", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v1/services/openvpn/csc/", {"id": "0"}) in calls
    assert ("GET", "/api/v1/system/config/", {}) in calls


# -- status -----------------------------------------------------------------


def test_get_openvpn_status():
    def handler(request):
        assert request.url.path == "/api/v1/status/openvpn/"
        return ok({"servers": [], "clients": []})

    server = make_server(handler)
    result = call(server, "get_openvpn_status")
    assert not result.is_error
