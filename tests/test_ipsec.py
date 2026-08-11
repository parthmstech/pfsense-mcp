"""IPsec tool tests: read tools, write tools, confirm gates, backups."""

import json

import httpx
import pytest

from mcp.server import MCPServer

from pfsense_mcp.client import PfSenseClient
from pfsense_mcp.config import Config
from pfsense_mcp.safety import Safety, ToolContext
from pfsense_mcp.tools import ipsec

from test_tools import call, ok, text


def make_server(handler, **cfg_kwargs):
    cfg = Config(url="https://pfsense.test", api_key="test-key", **cfg_kwargs)
    client = PfSenseClient(cfg, transport=httpx.MockTransport(handler))
    safety = Safety(cfg)
    ctx = ToolContext(client=client, safety=safety, config=cfg)
    mcp = MCPServer("pfsense-mcp", version="0.1.0")
    ipsec.register(mcp, ctx)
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


# -- phase 1 ----------------------------------------------------------------


def test_list_ipsec_phase1_returns_list():
    def handler(request):
        return ok([{"id": 1, "ikeid": 1, "iketype": "ikev2", "descr": "site-a"}])

    server = make_server(handler)
    result = call(server, "list_ipsec_phase1")
    assert not result.is_error
    assert "site-a" in text(result)


def test_create_ipsec_phase1_sends_body():
    captured = {}

    def handler(request):
        assert request.method == "POST"
        assert request.url.path == "/api/v2/vpn/ipsec/phase1"
        captured["body"] = json.loads(request.content)
        return ok({"ikeid": 3})

    server = make_server(handler)
    result = call(
        server,
        "create_ipsec_phase1",
        {
            "iketype": "ikev2",
            "interface": "wan",
            "remote_gateway": "203.0.113.1",
            "authentication_method": "pre_shared_key",
            "fields": {"pre_shared_key": "secret", "lifetime": 86400, "protocol": "inet"},
        },
    )
    assert not result.is_error
    # v2 field names: remote_gateway / pre_shared_key (underscores)
    assert captured["body"] == {
        "iketype": "ikev2",
        "interface": "wan",
        "remote_gateway": "203.0.113.1",
        "authentication_method": "pre_shared_key",
        "pre_shared_key": "secret",
        "lifetime": 86400,
        "protocol": "inet",
    }


def test_update_ipsec_phase1_targets_id_in_body():
    captured = {}

    def handler(request):
        assert request.method == "PATCH"
        assert request.url.path == "/api/v2/vpn/ipsec/phase1"
        captured["body"] = json.loads(request.content)
        return ok({"ikeid": 2})

    server = make_server(handler)
    result = call(server, "update_ipsec_phase1", {"phase1_id": 2, "fields": {"descr": "new"}})
    assert not result.is_error
    # v2 targets phase 1 entries by integer id in the body (was ikeid)
    assert captured["body"] == {"id": 2, "descr": "new"}


def test_delete_ipsec_phase1_without_confirm_is_refused():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_ipsec_phase1", {"phase1_id": 2})


def test_delete_ipsec_phase1_with_confirm_uses_id_query_and_backup():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == BACKUP_PATH:
            return backup_response(request)
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_ipsec_phase1", {"phase1_id": 2, "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v2/vpn/ipsec/phase1", {"id": "2"}) in calls
    # backup must be fetched before the destructive call
    assert ("POST", BACKUP_PATH, {}) in calls
    assert calls.index(("POST", BACKUP_PATH, {})) < calls.index(
        ("DELETE", "/api/v2/vpn/ipsec/phase1", {"id": "2"})
    )


def test_add_ipsec_phase1_encryption_sends_body():
    captured = {}

    def handler(request):
        assert request.method == "POST"
        assert request.url.path == "/api/v2/vpn/ipsec/phase1/encryption"
        captured["body"] = json.loads(request.content)
        return ok({"encryption": []})

    server = make_server(handler)
    result = call(
        server,
        "add_ipsec_phase1_encryption",
        {
            "phase1_id": 2,
            "encryption_algorithm": {"name": "aes256", "keylen": 256},
            "hash_algorithm": "sha256",
            "dhgroup": 14,
            "fields": {"prf_algorithm": "sha256"},
        },
    )
    assert not result.is_error
    # v2 targets the parent via parent_id (was ikeid) and flattens the
    # encryption algorithm into *_name / *_keylen fields
    assert captured["body"] == {
        "parent_id": 2,
        "encryption_algorithm_name": "aes256",
        "encryption_algorithm_keylen": 256,
        "hash_algorithm": "sha256",
        "dhgroup": 14,
        "prf_algorithm": "sha256",
    }


# -- phase 2 ----------------------------------------------------------------


def test_list_ipsec_phase2_returns_list():
    def handler(request):
        return ok([{"id": "ab12", "uniqid": "ab12", "mode": "tunnel", "descr": "net-a"}])

    server = make_server(handler)
    result = call(server, "list_ipsec_phase2")
    assert not result.is_error
    assert "net-a" in text(result)


def test_create_ipsec_phase2_sends_body():
    captured = {}

    def handler(request):
        assert request.method == "POST"
        assert request.url.path == "/api/v2/vpn/ipsec/phase2"
        captured["body"] = json.loads(request.content)
        return ok({"uniqid": "ab13"})

    server = make_server(handler)
    result = call(
        server,
        "create_ipsec_phase2",
        {
            "ikeid": 1,
            "mode": "tunnel",
            "fields": {
                "protocol": "esp",
                "pfsgroup": 14,
                "descr": "net-b",
                # v2 uses flat localid fields, not nested localid objects
                "localid_type": "network",
                "localid_address": "10.0.0.0",
                "localid_netbits": 24,
            },
        },
    )
    assert not result.is_error
    assert captured["body"] == {
        "ikeid": 1,
        "mode": "tunnel",
        "protocol": "esp",
        "pfsgroup": 14,
        "descr": "net-b",
        "localid_type": "network",
        "localid_address": "10.0.0.0",
        "localid_netbits": 24,
    }


def test_update_ipsec_phase2_targets_id_in_body():
    captured = {}

    def handler(request):
        assert request.method == "PATCH"
        assert request.url.path == "/api/v2/vpn/ipsec/phase2"
        captured["body"] = json.loads(request.content)
        return ok({"uniqid": "ab12"})

    server = make_server(handler)
    result = call(server, "update_ipsec_phase2", {"phase2_id": "ab12", "fields": {"descr": "new"}})
    assert not result.is_error
    # v2 targets phase 2 entries by id in the body (was uniqid)
    assert captured["body"] == {"id": "ab12", "descr": "new"}


def test_delete_ipsec_phase2_without_confirm_is_refused():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_ipsec_phase2", {"phase2_id": "ab12"})


def test_delete_ipsec_phase2_with_confirm_uses_id_query_and_backup():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == BACKUP_PATH:
            return backup_response(request)
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_ipsec_phase2", {"phase2_id": "ab12", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v2/vpn/ipsec/phase2", {"id": "ab12"}) in calls
    assert ("POST", BACKUP_PATH, {}) in calls


# -- apply + status ---------------------------------------------------------


def test_apply_ipsec_changes_posts_to_apply():
    def handler(request):
        assert request.method == "POST"
        assert request.url.path == "/api/v2/vpn/ipsec/apply"
        return ok({"applied": True})

    server = make_server(handler)
    result = call(server, "apply_ipsec_changes")
    assert not result.is_error


def test_get_ipsec_status():
    def handler(request):
        assert request.url.path == "/api/v2/status/ipsec/sas"
        return ok([{"con_id": "1", "remote_host": "203.0.113.1", "state": "ESTABLISHED"}])

    server = make_server(handler)
    result = call(server, "get_ipsec_status")
    assert not result.is_error
    assert "ESTABLISHED" in text(result)
