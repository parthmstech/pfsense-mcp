"""Unit tests for the pfSense REST API v2 client, using mocked HTTP."""

import base64

import httpx
import pytest

from pfsense_mcp.client import PfSenseClient, PfSenseError
from pfsense_mcp.config import Config


def make_client(handler, **cfg_kwargs):
    cfg_kwargs.setdefault("api_key", "test-key")
    cfg = Config(url="https://pfsense.test", **cfg_kwargs)
    return PfSenseClient(cfg, transport=httpx.MockTransport(handler))


def ok(data):
    return httpx.Response(
        200,
        json={"status": "ok", "code": 200, "return": 0, "message": "Success", "data": data},
    )


def test_api_key_header_sent():
    seen = {}

    def handler(request):
        seen["auth"] = request.headers.get("Authorization")
        seen["x_api_key"] = request.headers.get("X-API-Key")
        return ok({"hostname": "fw"})

    # v2 API-key auth: a single opaque string in an X-API-Key header
    # (v1's "Authorization: <client_id> <secret>" is gone)
    client = make_client(handler, api_key="test-key")
    assert client.get("/system/hostname") == {"hostname": "fw"}
    assert seen["x_api_key"] == "test-key"
    assert seen["auth"] is None


def test_no_trailing_slash_appended():
    seen = {}

    def handler(request):
        seen["path"] = request.url.path
        return ok({})

    client = make_client(handler)
    client.get("/system/version")
    # v2 paths have no trailing slash (v1 appended one automatically)
    assert seen["path"] == "/api/v2/system/version"


def test_basic_auth_header_sent():
    seen = {}

    def handler(request):
        seen["auth"] = request.headers.get("Authorization")
        return ok({})

    cfg = Config(url="https://pfsense.test", username="admin", password="secret")
    client = PfSenseClient(cfg, transport=httpx.MockTransport(handler))
    client.get("/system/info")
    expected = "Basic " + base64.b64encode(b"admin:secret").decode()
    assert seen["auth"] == expected


def test_success_envelope_unwrapped():
    def handler(request):
        return ok({"uptime": "1 day"})

    client = make_client(handler)
    assert client.get("/system/status/uptime") == {"uptime": "1 day"}


def test_list_envelope_returns_list():
    def handler(request):
        return ok([{"id": 1}, {"id": 2}])

    client = make_client(handler)
    assert client.get("/firewall/rule") == [{"id": 1}, {"id": 2}]


def test_error_raises_pfsense_error():
    def handler(request):
        return httpx.Response(
            400,
            json={"status": "error", "code": 400, "return": 4047, "message": "invalid rule"},
        )

    client = make_client(handler)
    with pytest.raises(PfSenseError) as exc:
        client.get("/firewall/rule/1")
    assert exc.value.status_code == 400
    assert "invalid rule" in str(exc.value)


def test_http_error_without_json_body():
    def handler(request):
        return httpx.Response(500, text="Internal Server Error")

    client = make_client(handler)
    with pytest.raises(PfSenseError) as exc:
        client.get("/system/info")
    assert exc.value.status_code == 500


def test_post_sends_json():
    seen = {}

    def handler(request):
        seen["body"] = request.content
        return ok({"id": "42"})

    client = make_client(handler)
    result = client.post("/firewall/alias", json={"name": "TEST", "address": "1.2.3.4"})
    assert result == {"id": "42"}
    assert b'"name"' in seen["body"]


def test_patch_sends_json():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = request.content
        return ok({"id": "42"})

    client = make_client(handler)
    result = client.patch("/firewall/rule", json={"id": "42", "type": "block"})
    assert result == {"id": "42"}
    assert seen["method"] == "PATCH"
    assert seen["path"] == "/api/v2/firewall/rule"
    assert b'"type"' in seen["body"]


def test_put_sends_json():
    """client.put remains for plural replace-all endpoints."""
    seen = {}

    def handler(request):
        seen["method"] = request.method
        return ok([{"id": 1}])

    client = make_client(handler)
    assert client.put("/firewall/rules", json=[{"id": 1}]) == [{"id": 1}]
    assert seen["method"] == "PUT"


def test_get_all_no_pagination_params():
    """v2 list endpoints return the full collection in one response —
    get_all must not send limit/offset (passing them would change the
    response)."""
    seen = {}

    def handler(request):
        seen["params"] = dict(request.url.params)
        return ok([{"id": i} for i in range(150)])

    client = make_client(handler)
    results = client.get_all("/firewall/rule")
    assert len(results) == 150
    assert results[0]["id"] == 0
    assert results[-1]["id"] == 149
    assert "limit" not in seen["params"]
    assert "offset" not in seen["params"]


def test_get_all_single_page():
    def handler(request):
        return ok([{"id": 1}])

    client = make_client(handler)
    assert client.get_all("/services") == [{"id": 1}]
