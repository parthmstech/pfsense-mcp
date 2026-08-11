"""Tests for the certificate tools (CAs, certificates, CRLs)."""

import json

import httpx
import pytest
from mcp.server import MCPServer

from pfsense_mcp.client import PfSenseClient
from pfsense_mcp.config import Config
from pfsense_mcp.safety import Safety, ToolContext
from pfsense_mcp.tools import certificates
from test_tools import call, ok, text


def make_server(handler, **cfg_kwargs):
    """Build an MCP server with only the certificates module registered."""
    cfg = Config(url="https://pfsense.test", api_key="test-key", **cfg_kwargs)
    client = PfSenseClient(cfg, transport=httpx.MockTransport(handler))
    mcp = MCPServer("pfsense-mcp", version="0.1.0")
    ctx = ToolContext(client=client, safety=Safety(cfg), config=cfg)
    certificates.register(mcp, ctx)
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


# -- CAs ----------------------------------------------------------------------


def test_list_cas_returns_data():
    def handler(request):
        return ok([{"id": 1, "refid": "abc123", "descr": "Root CA"}])

    server = make_server(handler)
    result = call(server, "list_cas")
    assert not result.is_error
    assert "Root CA" in text(result)


def test_create_ca_sends_post():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"id": 2})

    server = make_server(handler)
    result = call(
        server,
        "create_ca",
        {
            "name": "My CA",
            "fields": {"crt": "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t"},
        },
    )
    assert not result.is_error
    assert seen["method"] == "POST"
    assert seen["path"] == "/api/v2/system/certificate_authority"
    # v2 drops the v1 method/keytype/keylen/dn_* fields; descr + crt are the
    # contract's required inputs.
    assert seen["body"] == {
        "descr": "My CA",
        "crt": "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t",
    }


def test_delete_ca_requires_confirm():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_ca", {"ca_id": "abc123"})


def test_delete_ca_with_confirm_backs_up_and_deletes():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == BACKUP_PATH:
            return backup_response(request)
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_ca", {"ca_id": "abc123", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v2/system/certificate_authority", {"id": "abc123"}) in calls
    assert ("POST", BACKUP_PATH, {}) in calls


# -- certificates --------------------------------------------------------------


def test_list_certificates_returns_data():
    def handler(request):
        return ok([{"id": 1, "refid": "cert1", "descr": "Web server cert"}])

    server = make_server(handler)
    result = call(server, "list_certificates")
    assert not result.is_error
    assert "Web server cert" in text(result)


def test_create_certificate_sends_post():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"id": 2})

    server = make_server(handler)
    result = call(
        server,
        "create_certificate",
        {
            "name": "Web Cert",
            "fields": {
                "crt": "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t",
                "prv": "LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0t",
                "type": "server",
                "caref": "abc123",
            },
        },
    )
    assert not result.is_error
    assert seen["method"] == "POST"
    assert seen["path"] == "/api/v2/system/certificate"
    # v2 requires descr + crt + prv; type is 'server'/'user' (v1's
    # method/dn_*/lifetime fields are gone).
    assert seen["body"] == {
        "descr": "Web Cert",
        "crt": "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t",
        "prv": "LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0t",
        "type": "server",
        "caref": "abc123",
    }


def test_update_certificate_sends_patch_with_id():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(
        server,
        "update_certificate",
        {"cert_id": "1", "fields": {"crt": "LS0t...", "prv": "LS0t...", "descr": "Renamed"}},
    )
    assert not result.is_error
    assert seen["method"] == "PATCH"
    assert seen["path"] == "/api/v2/system/certificate"
    # v2 targets by integer id in the body (was refid)
    assert seen["body"] == {"id": "1", "crt": "LS0t...", "prv": "LS0t...", "descr": "Renamed"}


def test_delete_certificate_requires_confirm_and_backs_up():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == BACKUP_PATH:
            return backup_response(request)
        return ok({"deleted": True})

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_certificate", {"cert_id": "1"})
    result = call(server, "delete_certificate", {"cert_id": "1", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v2/system/certificate", {"id": "1"}) in calls
    assert ("POST", BACKUP_PATH, {}) in calls


# -- CRLs ----------------------------------------------------------------------


def test_list_crls_returns_data():
    def handler(request):
        return ok([{"id": 1, "refid": "crl1", "descr": "Revoked list"}])

    server = make_server(handler)
    result = call(server, "list_crls")
    assert not result.is_error
    assert "Revoked list" in text(result)


def test_create_crl_sends_post():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"id": 2})

    server = make_server(handler)
    result = call(
        server,
        "create_crl",
        {
            "name": "My CRL",
            "fields": {
                "caref": "abc123",
                "method": "internal",
                "lifetime": 3650,
                "text": "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t",
            },
        },
    )
    assert not result.is_error
    assert seen["method"] == "POST"
    assert seen["path"] == "/api/v2/system/crl"
    # v2 renamed v1's crl_data to text
    assert seen["body"] == {
        "descr": "My CRL",
        "caref": "abc123",
        "method": "internal",
        "lifetime": 3650,
        "text": "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t",
    }


def test_delete_crl_requires_confirm_and_backs_up():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == BACKUP_PATH:
            return backup_response(request)
        return ok({"deleted": True})

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_crl", {"crl_id": "1"})
    result = call(server, "delete_crl", {"crl_id": "1", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v2/system/crl", {"id": "1"}) in calls
    assert ("POST", BACKUP_PATH, {}) in calls
