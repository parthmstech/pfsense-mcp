"""Tests for the user tools (users, groups, members, privileges, auth servers)."""

import json

import httpx
import pytest
from mcp.server import MCPServer

from pfsense_mcp.client import PfSenseClient
from pfsense_mcp.config import Config
from pfsense_mcp.safety import Safety, ToolContext
from pfsense_mcp.tools import users
from test_tools import call, ok, text


def make_server(handler, **cfg_kwargs):
    """Build an MCP server with only the users module registered."""
    cfg = Config(url="https://pfsense.test", api_key="test-key", **cfg_kwargs)
    client = PfSenseClient(cfg, transport=httpx.MockTransport(handler))
    mcp = MCPServer("pfsense-mcp", version="0.1.0")
    ctx = ToolContext(client=client, safety=Safety(cfg), config=cfg)
    users.register(mcp, ctx)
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


# -- users ---------------------------------------------------------------------


def test_list_users_returns_data():
    def handler(request):
        return ok([{"id": 1, "name": "admin", "descr": "System Administrator"}])

    server = make_server(handler)
    result = call(server, "list_users")
    assert not result.is_error
    assert "admin" in text(result)


def test_create_user_sends_post():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"id": 2})

    server = make_server(handler)
    result = call(server, "create_user", {"username": "bob", "password": "s3cret", "fields": {"descr": "Bob"}})
    assert not result.is_error
    assert seen["method"] == "POST"
    assert seen["path"] == "/api/v2/user"
    # v2 uses the `name` key (not v1's `username`); name + password required
    assert seen["body"] == {"name": "bob", "password": "s3cret", "descr": "Bob"}


def test_update_user_sends_patch_with_id():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(server, "update_user", {"user_id": "bob", "fields": {"descr": "Robert"}})
    assert not result.is_error
    assert seen["method"] == "PATCH"
    assert seen["path"] == "/api/v2/user"
    assert seen["body"] == {"id": "bob", "descr": "Robert"}


def test_delete_user_requires_confirm_and_backs_up():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == BACKUP_PATH:
            return backup_response(request)
        return ok({"deleted": True})

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_user", {"user_id": "bob"})
    result = call(server, "delete_user", {"user_id": "bob", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v2/user", {"id": "bob"}) in calls
    assert ("POST", BACKUP_PATH, {}) in calls


# -- groups ---------------------------------------------------------------------


def test_list_groups_returns_data():
    def handler(request):
        return ok([{"id": 1, "name": "admins", "scope": "local"}])

    server = make_server(handler)
    result = call(server, "list_groups")
    assert not result.is_error
    assert "admins" in text(result)


def test_create_group_sends_post():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"id": 1})

    server = make_server(handler)
    result = call(server, "create_group", {"name": "admins", "fields": {"scope": "local", "description": "Admins"}})
    assert not result.is_error
    assert seen["method"] == "POST"
    assert seen["path"] == "/api/v2/user/group"
    assert seen["body"] == {"name": "admins", "scope": "local", "description": "Admins"}


def test_update_group_sends_patch_with_id():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(server, "update_group", {"group_id": "admins", "fields": {"description": "All admins"}})
    assert not result.is_error
    assert seen["method"] == "PATCH"
    assert seen["path"] == "/api/v2/user/group"
    assert seen["body"] == {"id": "admins", "description": "All admins"}


def test_delete_group_requires_confirm_and_backs_up():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == BACKUP_PATH:
            return backup_response(request)
        return ok({"deleted": True})

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_group", {"group_id": "admins"})
    result = call(server, "delete_group", {"group_id": "admins", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v2/user/group", {"id": "admins"}) in calls
    assert ("POST", BACKUP_PATH, {}) in calls


# -- group members ---------------------------------------------------------------


def test_add_group_member_gets_group_then_patches():
    seen = {}

    def handler(request):
        seen.setdefault("calls", []).append(
            (request.method, request.url.path, dict(request.url.params))
        )
        if request.method == "GET":
            return ok({"name": "admins", "member": ["alice"]})
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(
        server,
        "add_group_member",
        {"group_id": "admins", "user_id": "bob", "confirm": True},
    )
    assert not result.is_error
    # v2 has no member sub-endpoint: read the group, append the member, and
    # PATCH the full object with id in the body.
    assert seen["calls"][0] == ("GET", "/api/v2/user/group", {"id": "admins"})
    assert seen["calls"][1][:2] == ("PATCH", "/api/v2/user/group")
    assert seen["body"] == {"id": "admins", "name": "admins", "member": ["alice", "bob"]}


def test_delete_group_member_requires_confirm_and_backs_up():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == BACKUP_PATH:
            return backup_response(request)
        if request.method == "GET":
            return ok({"name": "admins", "member": ["alice", "bob"]})
        calls.append(("PATCH_BODY", json.loads(request.content)))
        return ok({"updated": True})

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_group_member", {"group_id": "admins", "user_id": "bob"})
    result = call(server, "delete_group_member", {"group_id": "admins", "user_id": "bob", "confirm": True})
    assert not result.is_error
    assert ("POST", BACKUP_PATH, {}) in calls
    assert ("GET", "/api/v2/user/group", {"id": "admins"}) in calls
    assert ("PATCH", "/api/v2/user/group", {}) in calls
    assert ("PATCH_BODY", {"id": "admins", "name": "admins", "member": ["alice"]}) in calls


# -- privileges ------------------------------------------------------------------


def test_add_user_privilege_gets_user_then_patches():
    seen = {}

    def handler(request):
        seen.setdefault("calls", []).append(
            (request.method, request.url.path, dict(request.url.params))
        )
        if request.method == "GET":
            return ok({"name": "bob", "priv": ["user-shell-access"]})
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(
        server,
        "add_user_privilege",
        {"user_id": "bob", "privilege": "page-all", "confirm": True},
    )
    assert not result.is_error
    # v2 has no privilege sub-endpoint: read the user, append the privilege,
    # and PATCH the full object with id in the body.
    assert seen["calls"][0] == ("GET", "/api/v2/user", {"id": "bob"})
    assert seen["calls"][1][:2] == ("PATCH", "/api/v2/user")
    assert seen["body"] == {
        "id": "bob",
        "name": "bob",
        "priv": ["user-shell-access", "page-all"],
    }


def test_delete_user_privilege_requires_confirm_and_backs_up():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == BACKUP_PATH:
            return backup_response(request)
        if request.method == "GET":
            return ok({"name": "bob", "priv": ["page-all", "user-shell-access"]})
        calls.append(("PATCH_BODY", json.loads(request.content)))
        return ok({"updated": True})

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_user_privilege", {"user_id": "bob", "privilege": "page-all"})
    result = call(server, "delete_user_privilege", {"user_id": "bob", "privilege": "page-all", "confirm": True})
    assert not result.is_error
    assert ("POST", BACKUP_PATH, {}) in calls
    assert ("GET", "/api/v2/user", {"id": "bob"}) in calls
    assert ("PATCH", "/api/v2/user", {}) in calls
    assert ("PATCH_BODY", {"id": "bob", "name": "bob", "priv": ["user-shell-access"]}) in calls


# -- auth servers -----------------------------------------------------------------


def test_list_auth_servers_returns_data():
    def handler(request):
        return ok([{"id": 1, "name": "local", "type": "local"}])

    server = make_server(handler)
    result = call(server, "list_auth_servers")
    assert not result.is_error
    assert "local" in text(result)


def test_list_ldap_servers_returns_data():
    def handler(request):
        # v2 returns all auth servers in one list; ldap/radius are filtered
        # client-side by `type`.
        return ok([
            {"id": 1, "name": "corp-ldap", "host": "ldap.example.com", "type": "ldap"},
            {"id": 2, "name": "corp-radius", "host": "radius.example.com", "type": "radius"},
        ])

    server = make_server(handler)
    result = call(server, "list_ldap_servers")
    assert not result.is_error
    assert "corp-ldap" in text(result)
    assert "corp-radius" not in text(result)


def test_create_ldap_server_sends_post():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"id": 2})

    server = make_server(handler)
    result = call(
        server,
        "create_ldap_server",
        {
            "fields": {
                "name": "corp-ldap",
                "host": "ldap.example.com",
                "ldap_port": 389,
                "ldap_urltype": "standard",
                "ldap_scope": "subtree",
                "ldap_bindpw": "pw",
                "ldap_attr_user": "cn",
                "ldap_attr_group": "cn",
                "ldap_attr_member": "member",
            }
        },
    )
    assert not result.is_error
    assert seen["method"] == "POST"
    assert seen["path"] == "/api/v2/user/auth_server"
    # v2 injects "type": "ldap" into the body
    assert seen["body"]["type"] == "ldap"
    assert seen["body"]["name"] == "corp-ldap"
    assert seen["body"]["ldap_port"] == 389


def test_delete_ldap_server_requires_confirm_and_backs_up():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == BACKUP_PATH:
            return backup_response(request)
        return ok({"deleted": True})

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_ldap_server", {"ldap_id": "corp-ldap"})
    result = call(server, "delete_ldap_server", {"ldap_id": "corp-ldap", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v2/user/auth_server", {"id": "corp-ldap"}) in calls
    assert ("POST", BACKUP_PATH, {}) in calls


def test_list_radius_servers_returns_data():
    def handler(request):
        return ok([
            {"id": 1, "name": "corp-ldap", "host": "ldap.example.com", "type": "ldap"},
            {"id": 2, "name": "corp-radius", "host": "radius.example.com", "type": "radius"},
        ])

    server = make_server(handler)
    result = call(server, "list_radius_servers")
    assert not result.is_error
    assert "corp-radius" in text(result)
    assert "corp-ldap" not in text(result)


def test_create_radius_server_sends_post():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"id": 2})

    server = make_server(handler)
    result = call(
        server,
        "create_radius_server",
        {"fields": {"name": "corp-radius", "host": "radius.example.com", "radius_secret": "sharedsecret"}},
    )
    assert not result.is_error
    assert seen["method"] == "POST"
    assert seen["path"] == "/api/v2/user/auth_server"
    # v2 injects "type": "radius" into the body
    assert seen["body"] == {
        "type": "radius",
        "name": "corp-radius",
        "host": "radius.example.com",
        "radius_secret": "sharedsecret",
    }


def test_delete_radius_server_requires_confirm_and_backs_up():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == BACKUP_PATH:
            return backup_response(request)
        return ok({"deleted": True})

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_radius_server", {"radius_id": "corp-radius"})
    result = call(server, "delete_radius_server", {"radius_id": "corp-radius", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v2/user/auth_server", {"id": "corp-radius"}) in calls
    assert ("POST", BACKUP_PATH, {}) in calls
