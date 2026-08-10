"""Tests for the extended system tools (hostname, DNS, tunables, packages,
ARP, tables, API settings, notifications, console, halt)."""

import json

import httpx
import pytest
from mcp.server import MCPServer

from pfsense_mcp.client import PfSenseClient
from pfsense_mcp.config import Config
from pfsense_mcp.safety import Safety, ToolContext
from pfsense_mcp.tools import system as system_tools
from test_tools import call, ok, text


def make_server(handler, **cfg_kwargs):
    """Build an MCP server with only the system module registered."""
    cfg = Config(url="https://pfsense.test", api_key="test-key", **cfg_kwargs)
    client = PfSenseClient(cfg, transport=httpx.MockTransport(handler))
    mcp = MCPServer("pfsense-mcp", version="0.1.0")
    ctx = ToolContext(client=client, safety=Safety(cfg), config=cfg)
    system_tools.register(mcp, ctx)
    return mcp


# -- hostname ----------------------------------------------------------------


def test_update_system_hostname_sends_put():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"hostname": "fw2"})

    server = make_server(handler)
    result = call(server, "update_system_hostname", {"hostname": "fw2"})
    assert not result.is_error
    assert seen["method"] == "PUT"
    assert seen["path"] == "/api/v1/system/hostname/"
    assert seen["body"] == {"hostname": "fw2"}


# -- DNS ---------------------------------------------------------------------


def test_update_system_dns_sends_put():
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return ok({"dnsserver": ["1.1.1.1", "8.8.8.8"]})

    server = make_server(handler)
    result = call(server, "update_system_dns", {"servers": ["1.1.1.1", "8.8.8.8"]})
    assert not result.is_error
    assert seen["body"] == {"dnsserver": ["1.1.1.1", "8.8.8.8"]}


def test_add_dns_server_sends_post():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"added": True})

    server = make_server(handler)
    result = call(server, "add_dns_server", {"server": "1.1.1.1"})
    assert not result.is_error
    assert seen["method"] == "POST"
    assert seen["path"] == "/api/v1/system/dns/server/"
    assert seen["body"] == {"dnsserver": ["1.1.1.1"]}


def test_delete_dns_server_requires_confirm():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_dns_server", {"server": "1.1.1.1"})


def test_delete_dns_server_with_confirm_backs_up_and_deletes():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v1/system/config/":
            return ok({"config": "backup"})
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_dns_server", {"server": "1.1.1.1", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v1/system/dns/server/", {"dnsserver": "1.1.1.1"}) in calls
    assert ("GET", "/api/v1/system/config/", {}) in calls


# -- tunables ----------------------------------------------------------------


def test_list_tunables_returns_data():
    def handler(request):
        return ok([{"tunable": "net.inet.ip.forwarding", "value": "1"}])

    server = make_server(handler)
    result = call(server, "list_tunables")
    assert not result.is_error
    assert "net.inet.ip.forwarding" in text(result)


def test_create_tunable_sends_post():
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return ok({"created": True})

    server = make_server(handler)
    result = call(
        server,
        "create_tunable",
        {"name": "net.inet.ip.forwarding", "value": "1", "description": "forward"},
    )
    assert not result.is_error
    assert seen["body"] == {"tunable": "net.inet.ip.forwarding", "value": "1", "descr": "forward"}


def test_update_tunable_sends_put_with_id():
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(server, "update_tunable", {"tunable_id": "net.inet.ip.forwarding", "value": "0"})
    assert not result.is_error
    assert seen["body"] == {"id": "net.inet.ip.forwarding", "value": "0"}


def test_delete_tunable_requires_confirm_and_backs_up():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v1/system/config/":
            return ok({"config": "backup"})
        return ok({"deleted": True})

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_tunable", {"tunable_id": "net.inet.ip.forwarding"})
    result = call(server, "delete_tunable", {"tunable_id": "net.inet.ip.forwarding", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v1/system/tunable/", {"id": "net.inet.ip.forwarding"}) in calls
    assert ("GET", "/api/v1/system/config/", {}) in calls


# -- packages -----------------------------------------------------------------


def test_list_packages_returns_data():
    def handler(request):
        return ok([{"name": "pfSense-pkg-ntopng", "version": "1.2"}])

    server = make_server(handler)
    result = call(server, "list_packages")
    assert not result.is_error
    assert "pfSense-pkg-ntopng" in text(result)


def test_install_package_requires_confirm_and_sends_post():
    calls = []

    def handler(request):
        body = json.loads(request.content) if request.content else None
        calls.append((request.method, request.url.path, body))
        if request.url.path == "/api/v1/system/config/":
            return ok({"config": "backup"})
        return ok({"installed": True})

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "install_package", {"package": "pfSense-pkg-ntopng"})
    result = call(server, "install_package", {"package": "pfSense-pkg-ntopng", "confirm": True})
    assert not result.is_error
    assert ("POST", "/api/v1/system/package/", {"name": "pfSense-pkg-ntopng"}) in calls
    assert ("GET", "/api/v1/system/config/", None) in calls


def test_delete_package_sends_delete_with_name():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v1/system/config/":
            return ok({"config": "backup"})
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_package", {"package": "pfSense-pkg-ntopng", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v1/system/package/", {"name": "pfSense-pkg-ntopng"}) in calls
    assert ("GET", "/api/v1/system/config/", {}) in calls


# -- ARP table ----------------------------------------------------------------


def test_list_arp_table_returns_data():
    def handler(request):
        return ok([{"ip": "192.168.1.1", "mac": "aa:bb:cc:dd:ee:ff"}])

    server = make_server(handler)
    result = call(server, "list_arp_table")
    assert not result.is_error
    assert "192.168.1.1" in text(result)


def test_delete_arp_entry_requires_confirm_and_sends_delete():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v1/system/config/":
            return ok({"config": "backup"})
        return ok({"deleted": True})

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_arp_entry", {"ip": "192.168.1.1"})
    result = call(server, "delete_arp_entry", {"ip": "192.168.1.1", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v1/system/arp/", {"ip": "192.168.1.1"}) in calls
    assert ("GET", "/api/v1/system/config/", {}) in calls


# -- tables -------------------------------------------------------------------


def test_get_system_table_returns_data():
    def handler(request):
        return ok([{"name": "sshlockout", "entries": ["1.2.3.4"]}])

    server = make_server(handler)
    result = call(server, "get_system_table")
    assert not result.is_error
    assert "sshlockout" in text(result)


# -- API settings --------------------------------------------------------------


def test_get_api_settings_returns_data():
    def handler(request):
        return ok({"authmode": "token", "readonly": False})

    server = make_server(handler)
    result = call(server, "get_api_settings")
    assert not result.is_error
    assert "token" in text(result)


def test_update_api_settings_sends_put():
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(server, "update_api_settings", {"fields": {"authmode": "jwt", "jwt_exp": 3600}})
    assert not result.is_error
    assert seen["body"] == {"authmode": "jwt", "jwt_exp": 3600}


def test_get_api_errors_returns_data():
    def handler(request):
        return ok([{"code": 4000, "message": "bad request"}])

    server = make_server(handler)
    result = call(server, "get_api_errors")
    assert not result.is_error
    assert "4000" in text(result)


def test_get_api_version_returns_data():
    def handler(request):
        return ok({"version": "1.9.0"})

    server = make_server(handler)
    result = call(server, "get_api_version")
    assert not result.is_error
    assert "1.9.0" in text(result)


# -- upgrades ------------------------------------------------------------------


def test_get_upgrade_status_returns_data():
    def handler(request):
        return ok({"status": "up to date"})

    server = make_server(handler)
    result = call(server, "get_upgrade_status")
    assert not result.is_error
    assert "up to date" in text(result)


# -- email notifications -------------------------------------------------------


def test_get_email_notifications_returns_data():
    def handler(request):
        return ok({"fromaddress": "root@example.com"})

    server = make_server(handler)
    result = call(server, "get_email_notifications")
    assert not result.is_error
    assert "root@example.com" in text(result)


def test_update_email_notifications_sends_put():
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(
        server,
        "update_email_notifications",
        {
            "fields": {
                "ipaddress": "smtp.example.com",
                "port": 587,
                "fromaddress": "a@b.c",
                "notifyemailaddress": "d@e.f",
                "authentication_mechanism": "PLAIN",
            }
        },
    )
    assert not result.is_error
    assert seen["body"]["ipaddress"] == "smtp.example.com"
    assert seen["body"]["authentication_mechanism"] == "PLAIN"


# -- console -------------------------------------------------------------------


def test_get_console_settings_returns_data():
    def handler(request):
        return ok({"disableconsolemenu": False})

    server = make_server(handler)
    result = call(server, "get_console_settings")
    assert not result.is_error
    assert "disableconsolemenu" in text(result)


def test_update_console_settings_sends_put():
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(server, "update_console_settings", {"fields": {"disableconsolemenu": True}})
    assert not result.is_error
    assert seen["body"] == {"disableconsolemenu": True}


# -- halt ----------------------------------------------------------------------


def test_halt_system_requires_confirm():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "halt_system")


def test_halt_system_with_confirm_calls_api():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path))
        if request.url.path == "/api/v1/system/config/":
            return ok({"config": "backup"})
        return ok({"halted": True})

    server = make_server(handler)
    result = call(server, "halt_system", {"confirm": True})
    assert not result.is_error
    assert ("POST", "/api/v1/system/halt/") in calls
    assert ("GET", "/api/v1/system/config/") in calls
