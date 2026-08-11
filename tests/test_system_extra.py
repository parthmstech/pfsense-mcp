"""Tests for the extended system tools (info, hostname, DNS, tunables,
packages, ARP, tables, API settings, notifications, console, reboot, halt)."""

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


def backup_ok():
    """Response for the v2 config-backup endpoint (command_prompt)."""
    return ok({"output": "<xml><config/></xml>"})


# -- system info / version / uptime ------------------------------------------


@pytest.mark.parametrize(
    "tool_name,path",
    [
        ("get_system_info", "/api/v2/status/system"),
        ("get_system_uptime", "/api/v2/status/system"),
        ("get_system_version", "/api/v2/system/version"),
    ],
)
def test_system_read_tools_get_correct_path(tool_name, path):
    def handler(request):
        assert request.method == "GET"
        assert request.url.path == path
        return ok({"hostname": "fw", "platform": "pfSense", "uptime": "5 days"})

    server = make_server(handler)
    result = call(server, tool_name)
    assert not result.is_error
    # get_system_uptime projects only the uptime field; the others return the
    # full status/version payload (which includes hostname "fw" in this mock).
    if tool_name == "get_system_uptime":
        assert "5 days" in text(result)
    else:
        assert "fw" in text(result)


def test_get_system_uptime_returns_only_uptime():
    def handler(request):
        return ok({"hostname": "fw", "uptime": "42 days, 3 hours"})

    server = make_server(handler)
    result = call(server, "get_system_uptime")
    assert not result.is_error
    assert "42 days" in text(result)


# -- hostname ----------------------------------------------------------------


def test_get_system_hostname_gets_correct_path():
    def handler(request):
        assert request.method == "GET"
        assert request.url.path == "/api/v2/system/hostname"
        return ok({"hostname": "fw", "domain": "example.com"})

    server = make_server(handler)
    result = call(server, "get_system_hostname")
    assert not result.is_error
    assert "fw" in text(result)


def test_update_system_hostname_gets_then_patches_with_domain():
    seen = {}

    def handler(request):
        if request.method == "GET":
            # the tool reads the current settings to keep the domain
            return ok({"hostname": "fw", "domain": "example.com"})
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"hostname": "fw2", "domain": "example.com"})

    server = make_server(handler)
    result = call(server, "update_system_hostname", {"hostname": "fw2"})
    assert not result.is_error
    assert seen["method"] == "PATCH"
    assert seen["path"] == "/api/v2/system/hostname"
    # the v2 PATCH contract requires both hostname and domain
    assert seen["body"] == {"hostname": "fw2", "domain": "example.com"}


# -- DNS ---------------------------------------------------------------------


def test_update_system_dns_patches_dnsserver_only():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"dnsserver": ["1.1.1.1", "8.8.8.8"]})

    server = make_server(handler)
    result = call(
        server,
        "update_system_dns",
        {
            "servers": ["1.1.1.1", "8.8.8.8"],
            "domain": "example.com",
            "search": ["corp.example.com"],
        },
    )
    assert not result.is_error
    assert seen["method"] == "PATCH"
    assert seen["path"] == "/api/v2/system/dns"
    # the v2 PATCH contract only defines dnsserver — domain/search are not sent
    assert seen["body"] == {"dnsserver": ["1.1.1.1", "8.8.8.8"]}


def test_add_dns_server_gets_then_patches_full_list():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path))
        if request.method == "GET":
            return ok({"dnsserver": ["8.8.8.8"]})
        return ok({"dnsserver": ["8.8.8.8", "1.1.1.1"]})

    server = make_server(handler)
    result = call(server, "add_dns_server", {"server": "1.1.1.1"})
    assert not result.is_error
    # v2 has no dns-server sub-endpoint: read, append, PATCH the full list
    assert calls == [
        ("GET", "/api/v2/system/dns"),
        ("PATCH", "/api/v2/system/dns"),
    ]


def test_add_dns_server_does_not_duplicate_existing_server():
    seen = {}

    def handler(request):
        if request.method == "GET":
            return ok({"dnsserver": ["1.1.1.1", "8.8.8.8"]})
        seen["body"] = json.loads(request.content)
        return ok({"dnsserver": ["1.1.1.1", "8.8.8.8"]})

    server = make_server(handler)
    result = call(server, "add_dns_server", {"server": "1.1.1.1"})
    assert not result.is_error
    assert seen["body"] == {"dnsserver": ["1.1.1.1", "8.8.8.8"]}


def test_delete_dns_server_requires_confirm():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_dns_server", {"server": "1.1.1.1"})


def test_delete_dns_server_with_confirm_backs_up_and_patches():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, json.loads(request.content) if request.content else None))
        if request.url.path == "/api/v2/diagnostics/command_prompt":
            return backup_ok()
        if request.method == "GET":
            return ok({"dnsserver": ["1.1.1.1", "8.8.8.8"]})
        return ok({"dnsserver": ["8.8.8.8"]})

    server = make_server(handler)
    result = call(server, "delete_dns_server", {"server": "1.1.1.1", "confirm": True})
    assert not result.is_error
    assert ("POST", "/api/v2/diagnostics/command_prompt", {"command": "cat /cf/conf/config.xml"}) in calls
    assert ("GET", "/api/v2/system/dns", None) in calls
    assert ("PATCH", "/api/v2/system/dns", {"dnsserver": ["8.8.8.8"]}) in calls


# -- tunables ----------------------------------------------------------------


def test_list_tunables_returns_data():
    def handler(request):
        assert request.url.path == "/api/v2/system/tunables"
        return ok([{"tunable": "net.inet.ip.forwarding", "value": "1"}])

    server = make_server(handler)
    result = call(server, "list_tunables")
    assert not result.is_error
    assert "net.inet.ip.forwarding" in text(result)


def test_create_tunable_sends_post():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"created": True})

    server = make_server(handler)
    result = call(
        server,
        "create_tunable",
        {"name": "net.inet.ip.forwarding", "value": "1", "description": "forward"},
    )
    assert not result.is_error
    assert seen["method"] == "POST"
    assert seen["path"] == "/api/v2/system/tunable"
    assert seen["body"] == {"tunable": "net.inet.ip.forwarding", "value": "1", "descr": "forward"}


def test_update_tunable_patches_with_id_in_body():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(server, "update_tunable", {"tunable_id": "net.inet.ip.forwarding", "value": "0"})
    assert not result.is_error
    assert seen["method"] == "PATCH"
    assert seen["path"] == "/api/v2/system/tunable"
    assert seen["body"] == {"id": "net.inet.ip.forwarding", "value": "0"}


def test_delete_tunable_requires_confirm_and_backs_up():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v2/diagnostics/command_prompt":
            return backup_ok()
        return ok({"deleted": True})

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_tunable", {"tunable_id": "net.inet.ip.forwarding"})
    result = call(server, "delete_tunable", {"tunable_id": "net.inet.ip.forwarding", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v2/system/tunable", {"id": "net.inet.ip.forwarding"}) in calls
    assert ("POST", "/api/v2/diagnostics/command_prompt", {}) in calls


# -- packages -----------------------------------------------------------------


def test_list_packages_returns_data():
    def handler(request):
        assert request.url.path == "/api/v2/system/packages"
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
        if request.url.path == "/api/v2/diagnostics/command_prompt":
            return backup_ok()
        return ok({"installed": True})

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "install_package", {"package": "pfSense-pkg-ntopng"})
    result = call(server, "install_package", {"package": "pfSense-pkg-ntopng", "confirm": True})
    assert not result.is_error
    assert ("POST", "/api/v2/system/package", {"name": "pfSense-pkg-ntopng"}) in calls
    assert ("POST", "/api/v2/diagnostics/command_prompt", {"command": "cat /cf/conf/config.xml"}) in calls


def test_delete_package_sends_delete_with_id():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v2/diagnostics/command_prompt":
            return backup_ok()
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_package", {"package": "pfSense-pkg-ntopng", "confirm": True})
    assert not result.is_error
    # v2 targets the package by its 'id' query param (the package name)
    assert ("DELETE", "/api/v2/system/package", {"id": "pfSense-pkg-ntopng"}) in calls
    assert ("POST", "/api/v2/diagnostics/command_prompt", {}) in calls


# -- ARP table ----------------------------------------------------------------


def test_list_arp_table_returns_data():
    def handler(request):
        assert request.url.path == "/api/v2/diagnostics/arp_table"
        return ok([{"ip": "192.168.1.1", "mac": "aa:bb:cc:dd:ee:ff"}])

    server = make_server(handler)
    result = call(server, "list_arp_table")
    assert not result.is_error
    assert "192.168.1.1" in text(result)


def test_delete_arp_entry_requires_confirm_and_sends_delete():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v2/diagnostics/command_prompt":
            return backup_ok()
        return ok({"deleted": True})

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_arp_entry", {"ip": "192.168.1.1"})
    result = call(server, "delete_arp_entry", {"ip": "192.168.1.1", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v2/diagnostics/arp_table/entry", {"id": "192.168.1.1"}) in calls
    assert ("POST", "/api/v2/diagnostics/command_prompt", {}) in calls


# -- tables -------------------------------------------------------------------


def test_get_system_table_returns_data():
    def handler(request):
        assert request.url.path == "/api/v2/diagnostics/tables"
        return ok([{"name": "sshlockout", "entries": ["1.2.3.4"]}])

    server = make_server(handler)
    result = call(server, "get_system_table")
    assert not result.is_error
    assert "sshlockout" in text(result)


# -- API settings --------------------------------------------------------------


def test_get_api_settings_returns_data():
    def handler(request):
        assert request.url.path == "/api/v2/system/restapi/settings"
        return ok({"enabled": True, "read_only": False})

    server = make_server(handler)
    result = call(server, "get_api_settings")
    assert not result.is_error
    assert "enabled" in text(result)


def test_update_api_settings_patches_v2_fields():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(server, "update_api_settings", {"fields": {"enabled": True, "read_only": False, "hateoas": True}})
    assert not result.is_error
    assert seen["method"] == "PATCH"
    assert seen["path"] == "/api/v2/system/restapi/settings"
    assert seen["body"] == {"enabled": True, "read_only": False, "hateoas": True}


def test_disable_api_requires_confirm():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "update_api_settings", {"fields": {"enabled": False}})


def test_get_api_errors_returns_data():
    def handler(request):
        assert request.url.path == "/api/v2/status/logs/packages/restapi"
        return ok([{"code": 4000, "message": "bad request"}])

    server = make_server(handler)
    result = call(server, "get_api_errors")
    assert not result.is_error
    assert "4000" in text(result)


def test_get_api_version_returns_data():
    def handler(request):
        assert request.url.path == "/api/v2/system/restapi/version"
        return ok({"version": "2.10"})

    server = make_server(handler)
    result = call(server, "get_api_version")
    assert not result.is_error
    assert "2.10" in text(result)


# -- email notifications -------------------------------------------------------


def test_get_email_notifications_returns_data():
    def handler(request):
        assert request.url.path == "/api/v2/system/notifications/email_settings"
        return ok({"fromaddress": "root@example.com", "username": "smtpuser"})

    server = make_server(handler)
    result = call(server, "get_email_notifications")
    assert not result.is_error
    assert "root@example.com" in text(result)


def test_update_email_notifications_gets_then_patches_merged():
    seen = {}

    def handler(request):
        if request.method == "GET":
            # the tool merges over the current settings, which must include
            # the username/password required by the v2 PATCH contract
            return ok(
                {
                    "username": "smtpuser",
                    "password": "secret",
                    "ipaddress": "old.example.com",
                    "port": 25,
                }
            )
        seen["method"] = request.method
        seen["path"] = request.url.path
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
    assert seen["method"] == "PATCH"
    assert seen["path"] == "/api/v2/system/notifications/email_settings"
    assert seen["body"]["ipaddress"] == "smtp.example.com"
    assert seen["body"]["authentication_mechanism"] == "PLAIN"
    # username/password from the current settings are carried through
    assert seen["body"]["username"] == "smtpuser"
    assert seen["body"]["password"] == "secret"


# -- console -------------------------------------------------------------------


def test_get_console_settings_returns_data():
    def handler(request):
        assert request.url.path == "/api/v2/system/console"
        return ok({"passwd_protect_console": False})

    server = make_server(handler)
    result = call(server, "get_console_settings")
    assert not result.is_error
    assert "passwd_protect_console" in text(result)


def test_update_console_settings_patches_fields():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(server, "update_console_settings", {"fields": {"passwd_protect_console": True}})
    assert not result.is_error
    assert seen["method"] == "PATCH"
    assert seen["path"] == "/api/v2/system/console"
    assert seen["body"] == {"passwd_protect_console": True}


# -- reboot --------------------------------------------------------------------


def test_reboot_system_requires_confirm():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "reboot_system")


def test_reboot_system_with_confirm_backs_up_and_posts():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path))
        if request.url.path == "/api/v2/diagnostics/command_prompt":
            return backup_ok()
        return ok({"status": "ok"})

    server = make_server(handler)
    result = call(server, "reboot_system", {"confirm": True})
    assert not result.is_error
    assert ("POST", "/api/v2/diagnostics/reboot") in calls
    assert ("POST", "/api/v2/diagnostics/command_prompt") in calls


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
        if request.url.path == "/api/v2/diagnostics/command_prompt":
            return backup_ok()
        return ok({"halted": True})

    server = make_server(handler)
    result = call(server, "halt_system", {"confirm": True})
    assert not result.is_error
    assert ("POST", "/api/v2/diagnostics/halt_system") in calls
    assert ("POST", "/api/v2/diagnostics/command_prompt") in calls
