"""Extra routing tool tests: gateway CRUD, default gateway, static routes."""

import json

import pytest

from test_tools import make_server, call, text, ok


def test_list_gateways():
    def handler(request):
        assert request.method == "GET"
        assert request.url.path == "/api/v2/routing/gateways"
        return ok([{"name": "WANGW", "gateway": "192.168.1.1"}])

    server = make_server(handler)
    result = call(server, "list_gateways")
    assert not result.is_error
    assert "WANGW" in text(result)


def test_get_gateway_status():
    def handler(request):
        assert request.method == "GET"
        assert request.url.path == "/api/v2/status/gateways"
        return ok([{"name": "WANGW", "status": "up", "delay": 0.5}])

    server = make_server(handler)
    result = call(server, "get_gateway_status")
    assert not result.is_error
    assert "WANGW" in text(result)


def test_create_gateway_sends_post():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"created": True})

    server = make_server(handler)
    result = call(
        server,
        "create_gateway",
        {"name": "WANGW", "interface": "wan", "gateway": "192.168.1.1", "fields": {"descr": "upstream"}},
    )
    assert not result.is_error
    assert seen["method"] == "POST"
    assert seen["path"] == "/api/v2/routing/gateway"
    # ipprotocol is required by the API and defaults to inet
    assert seen["body"] == {
        "name": "WANGW",
        "interface": "wan",
        "gateway": "192.168.1.1",
        "ipprotocol": "inet",
        "descr": "upstream",
    }


def test_create_gateway_fields_override_ipprotocol_default():
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return ok({"created": True})

    server = make_server(handler)
    result = call(
        server,
        "create_gateway",
        {"name": "WANGW6", "interface": "wan", "gateway": "fd00::1", "fields": {"ipprotocol": "inet6"}},
    )
    assert not result.is_error
    assert seen["body"]["ipprotocol"] == "inet6"


def test_update_gateway_puts_id_in_body():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(server, "update_gateway", {"gateway_id": "WANGW", "fields": {"gateway": "192.168.1.254"}})
    assert not result.is_error
    assert seen["method"] == "PATCH"
    assert seen["path"] == "/api/v2/routing/gateway"
    assert seen["body"] == {"id": "WANGW", "gateway": "192.168.1.254"}


def test_delete_gateway_without_confirm_is_refused():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_gateway", {"gateway_id": "WANGW"})


def test_delete_gateway_with_confirm_calls_api_and_backup():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v2/diagnostics/command_prompt":
            return ok({"output": "<configxml>"})
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_gateway", {"gateway_id": "WANGW", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v2/routing/gateway", {"id": "WANGW"}) in calls
    assert ("POST", "/api/v2/diagnostics/command_prompt", {}) in calls


def test_set_default_gateway_puts_defaultgw4():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(server, "set_default_gateway", {"gateway": "WANGW"})
    assert not result.is_error
    assert seen["method"] == "PATCH"
    assert seen["path"] == "/api/v2/routing/gateway/default"
    # the v2 API stores the default in the 'defaultgw4' field, not 'gateway'
    assert seen["body"] == {"defaultgw4": "WANGW"}


def test_get_gateway_detail_filters_by_gateway():
    seen = {}

    def handler(request):
        assert request.method == "GET"
        assert request.url.path == "/api/v2/routing/gateway"
        seen["params"] = dict(request.url.params)
        return ok({"name": "WANGW", "gateway": "192.168.1.1"})

    server = make_server(handler)
    result = call(server, "get_gateway_detail", {"gateway": "WANGW"})
    assert not result.is_error
    assert "192.168.1.1" in text(result)
    # v2 targets the gateway via the 'id' query param
    assert seen["params"].get("id") == "WANGW"


def test_list_routes():
    def handler(request):
        assert request.method == "GET"
        assert request.url.path == "/api/v2/routing/static_routes"
        return ok([{"id": "0", "network": "10.0.0.0/24", "gateway": "WANGW"}])

    server = make_server(handler)
    result = call(server, "list_routes")
    assert not result.is_error
    assert "10.0.0.0/24" in text(result)


def test_create_static_route_sends_post():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"created": True})

    server = make_server(handler)
    result = call(
        server,
        "create_static_route",
        {"network": "10.0.0.0/24", "gateway": "WANGW", "fields": {"descr": "office", "disabled": False}},
    )
    assert not result.is_error
    assert seen["method"] == "POST"
    assert seen["path"] == "/api/v2/routing/static_route"
    assert seen["body"] == {
        "network": "10.0.0.0/24",
        "gateway": "WANGW",
        "descr": "office",
        "disabled": False,
    }


def test_update_static_route_puts_id_in_body():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(server, "update_static_route", {"route_id": "0", "fields": {"gateway": "LANGW"}})
    assert not result.is_error
    assert seen["method"] == "PATCH"
    assert seen["body"] == {"id": "0", "gateway": "LANGW"}


def test_delete_static_route_with_confirm_calls_api():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v2/diagnostics/command_prompt":
            return ok({"output": "<configxml>"})
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_static_route", {"route_id": "0", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v2/routing/static_route", {"id": "0"}) in calls
    assert ("POST", "/api/v2/diagnostics/command_prompt", {}) in calls


def test_delete_static_route_without_confirm_is_refused():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_static_route", {"route_id": "0"})


def test_apply_routing_changes_posts():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        return ok({"applied": True})

    server = make_server(handler)
    result = call(server, "apply_routing_changes")
    assert not result.is_error
    assert seen["method"] == "POST"
    assert seen["path"] == "/api/v2/routing/apply"
