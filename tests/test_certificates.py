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


# -- CAs ----------------------------------------------------------------------


def test_list_cas_returns_data():
    def handler(request):
        return ok([{"refid": "abc123", "descr": "Root CA"}])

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
        return ok({"refid": "newca"})

    server = make_server(handler)
    result = call(
        server,
        "create_ca",
        {
            "name": "My CA",
            "fields": {
                "method": "internal",
                "keytype": "RSA",
                "keylen": 2048,
                "dn_commonname": "myca.example.com",
            },
        },
    )
    assert not result.is_error
    assert seen["method"] == "POST"
    assert seen["path"] == "/api/v1/system/ca/"
    assert seen["body"] == {
        "descr": "My CA",
        "method": "internal",
        "keytype": "RSA",
        "keylen": 2048,
        "dn_commonname": "myca.example.com",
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
        if request.url.path == "/api/v1/system/config/":
            return ok({"config": "backup"})
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_ca", {"ca_id": "abc123", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v1/system/ca/", {"refid": "abc123"}) in calls
    assert ("GET", "/api/v1/system/config/", {}) in calls


# -- certificates --------------------------------------------------------------


def test_list_certificates_returns_data():
    def handler(request):
        return ok([{"refid": "cert1", "descr": "Web server cert"}])

    server = make_server(handler)
    result = call(server, "list_certificates")
    assert not result.is_error
    assert "Web server cert" in text(result)


def test_create_certificate_sends_post():
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return ok({"refid": "newcert"})

    server = make_server(handler)
    result = call(
        server,
        "create_certificate",
        {
            "name": "Web Cert",
            "fields": {
                "method": "internal",
                "type": "server",
                "caref": "abc123",
                "keytype": "RSA",
                "keylen": 2048,
                "dn_commonname": "web.example.com",
            },
        },
    )
    assert not result.is_error
    assert seen["body"]["descr"] == "Web Cert"
    assert seen["body"]["method"] == "internal"
    assert seen["body"]["caref"] == "abc123"


def test_update_certificate_sends_put_with_refid():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(
        server,
        "update_certificate",
        {"cert_id": "cert1", "fields": {"crt": "LS0t...", "prv": "LS0t...", "descr": "Renamed"}},
    )
    assert not result.is_error
    assert seen["method"] == "PUT"
    assert seen["body"] == {"refid": "cert1", "crt": "LS0t...", "prv": "LS0t...", "descr": "Renamed"}


def test_delete_certificate_requires_confirm_and_backs_up():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v1/system/config/":
            return ok({"config": "backup"})
        return ok({"deleted": True})

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_certificate", {"cert_id": "cert1"})
    result = call(server, "delete_certificate", {"cert_id": "cert1", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v1/system/certificate/", {"refid": "cert1"}) in calls
    assert ("GET", "/api/v1/system/config/", {}) in calls


# -- CRLs ----------------------------------------------------------------------


def test_list_crls_returns_data():
    def handler(request):
        return ok([{"refid": "crl1", "descr": "Revoked list"}])

    server = make_server(handler)
    result = call(server, "list_crls")
    assert not result.is_error
    assert "Revoked list" in text(result)


def test_create_crl_sends_post():
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return ok({"refid": "newcrl"})

    server = make_server(handler)
    result = call(
        server,
        "create_crl",
        {"name": "My CRL", "fields": {"caref": "abc123", "method": "internal", "lifetime": 3650}},
    )
    assert not result.is_error
    assert seen["body"] == {"descr": "My CRL", "caref": "abc123", "method": "internal", "lifetime": 3650}


def test_delete_crl_requires_confirm_and_backs_up():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v1/system/config/":
            return ok({"config": "backup"})
        return ok({"deleted": True})

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_crl", {"crl_id": "crl1"})
    result = call(server, "delete_crl", {"crl_id": "crl1", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v1/system/crl/", {"refid": "crl1"}) in calls
    assert ("GET", "/api/v1/system/config/", {}) in calls
