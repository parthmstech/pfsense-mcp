"""Extra NAT tool tests: 1:1 mappings, outbound NAT, outbound mappings."""

import json

import pytest

from test_tools import make_server, call, text, ok


# -- 1:1 mappings ----------------------------------------------------------


def test_list_one_to_one_rules_returns_data():
    def handler(request):
        return ok([{"external": "203.0.113.5", "dst": "10.0.0.5"}])

    server = make_server(handler)
    result = call(server, "list_one_to_one_rules")
    assert not result.is_error
    assert "203.0.113.5" in text(result)


def test_create_one_to_one_rule_sends_post():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"created": True})

    server = make_server(handler)
    result = call(
        server,
        "create_one_to_one_rule",
        {"interface": "wan", "external": "203.0.113.5", "internal": "10.0.0.5"},
    )
    assert not result.is_error
    assert seen["method"] == "POST"
    assert seen["path"] == "/api/v1/firewall/nat/one_to_one/"
    # the API's required fields are interface/src/dst/external; 'internal'
    # maps to the dst field
    assert seen["body"] == {
        "interface": "wan",
        "external": "203.0.113.5",
        "dst": "10.0.0.5",
        "src": "any",
        "disabled": False,
        "nobinat": False,
        "top": False,
    }


def test_update_one_to_one_rule_sends_put_with_id():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(server, "update_one_to_one_rule", {"rule_id": "0", "description": "web"})
    assert not result.is_error
    assert seen["method"] == "PUT"
    assert seen["path"] == "/api/v1/firewall/nat/one_to_one/"
    assert seen["body"] == {"id": "0", "descr": "web"}


def test_delete_one_to_one_rule_without_confirm_is_refused():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_one_to_one_rule", {"rule_id": "0"})


def test_delete_one_to_one_rule_with_confirm_calls_api():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v1/system/config/":
            return ok({"config": "backup"})
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_one_to_one_rule", {"rule_id": "0", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v1/firewall/nat/one_to_one/", {"id": "0"}) in calls
    assert ("GET", "/api/v1/system/config/", {}) in calls


# -- outbound NAT ----------------------------------------------------------


def test_get_outbound_nat_returns_data():
    def handler(request):
        return ok({"mode": "automatic"})

    server = make_server(handler)
    result = call(server, "get_outbound_nat")
    assert not result.is_error
    assert "automatic" in text(result)


def test_update_outbound_nat_sends_put():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(server, "update_outbound_nat", {"mode": "hybrid"})
    assert not result.is_error
    assert seen["method"] == "PUT"
    assert seen["path"] == "/api/v1/firewall/nat/outbound/"
    assert seen["body"] == {"mode": "hybrid", "apply": False}


# -- outbound mappings -----------------------------------------------------


def test_list_outbound_mappings_returns_data():
    def handler(request):
        return ok([{"target": "203.0.113.10", "src": "10.0.0.0/24"}])

    server = make_server(handler)
    result = call(server, "list_outbound_mappings")
    assert not result.is_error
    assert "203.0.113.10" in text(result)


def test_create_outbound_mapping_sends_post():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"created": True})

    server = make_server(handler)
    result = call(
        server,
        "create_outbound_mapping",
        {
            "interface": "wan",
            "source": "10.0.0.0/24",
            "destination": "any",
            "target": "203.0.113.10",
        },
    )
    assert not result.is_error
    assert seen["method"] == "POST"
    assert seen["path"] == "/api/v1/firewall/nat/outbound/mapping/"
    assert seen["body"] == {
        "interface": "wan",
        "src": "10.0.0.0/24",
        "dst": "any",
        "target": "203.0.113.10",
        "protocol": "any",
        "disabled": False,
        "nonat": False,
        "top": False,
    }


def test_update_outbound_mapping_sends_put_with_id():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(server, "update_outbound_mapping", {"mapping_id": "0", "natport": "50000"})
    assert not result.is_error
    assert seen["method"] == "PUT"
    assert seen["path"] == "/api/v1/firewall/nat/outbound/mapping/"
    assert seen["body"] == {"id": "0", "natport": "50000"}


def test_delete_outbound_mapping_with_confirm_calls_api():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v1/system/config/":
            return ok({"config": "backup"})
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_outbound_mapping", {"mapping_id": "0", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v1/firewall/nat/outbound/mapping/", {"id": "0"}) in calls
    assert ("GET", "/api/v1/system/config/", {}) in calls
