"""Extra NAT tool tests: port forwards, 1:1 mappings, outbound NAT, outbound mappings."""

import json

import pytest

from test_tools import make_server, call, text, ok


# -- port forwards ---------------------------------------------------------


def test_list_nat_rules_returns_data():
    def handler(request):
        return ok([{"destination": "203.0.113.5", "target": "10.0.0.5"}])

    server = make_server(handler)
    result = call(server, "list_nat_rules")
    assert not result.is_error
    assert "203.0.113.5" in text(result)


def test_create_nat_rule_sends_post():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"created": True})

    server = make_server(handler)
    result = call(
        server,
        "create_nat_rule",
        {
            "interface": "wan",
            "destination": "203.0.113.5",
            "destination_port": "443",
            "target": "10.0.0.5",
        },
    )
    assert not result.is_error
    assert seen["method"] == "POST"
    assert seen["path"] == "/api/v2/firewall/nat/port_forward"
    # v2 field names: source/destination (was src/dst); 'any' ports are sent
    # as null; POST requires local_port (defaults to the destination port)
    assert seen["body"] == {
        "interface": "wan",
        "protocol": "tcp",
        "source": "any",
        "source_port": None,
        "destination": "203.0.113.5",
        "target": "10.0.0.5",
        "destination_port": "443",
        "local_port": "443",
    }


def test_create_nat_rule_local_port_defaults_to_target_port():
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return ok({"created": True})

    server = make_server(handler)
    result = call(
        server,
        "create_nat_rule",
        {
            "interface": "wan",
            "destination": "203.0.113.5",
            "destination_port": "443",
            "target_port": "8443",
            "target": "10.0.0.5",
        },
    )
    assert not result.is_error
    assert seen["body"]["local_port"] == "8443"


def test_delete_nat_rule_without_confirm_is_refused():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_nat_rule", {"rule_id": "0"})


def test_delete_nat_rule_with_confirm_calls_api():
    calls = []

    def handler(request):
        body = json.loads(request.content) if request.content else None
        calls.append((request.method, request.url.path, dict(request.url.params), body))
        if request.url.path == "/api/v2/diagnostics/command_prompt":
            return ok({"output": "<xml>"})
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_nat_rule", {"rule_id": "0", "confirm": True})
    assert not result.is_error
    # v2 targets the rule via an id query param (its index in the list)
    assert ("DELETE", "/api/v2/firewall/nat/port_forward", {"id": "0"}, {"id": 0}) in calls
    assert (
        "POST",
        "/api/v2/diagnostics/command_prompt",
        {},
        {"command": "cat /cf/conf/config.xml"},
    ) in calls


# -- 1:1 mappings ----------------------------------------------------------


def test_list_one_to_one_rules_returns_data():
    def handler(request):
        return ok([{"external": "203.0.113.5", "destination": "10.0.0.5"}])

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
    assert seen["path"] == "/api/v2/firewall/nat/one_to_one/mapping"
    # v2 field names: 'internal' maps to the destination field; there is no
    # 'top' field in the v2 API
    assert seen["body"] == {
        "interface": "wan",
        "external": "203.0.113.5",
        "destination": "10.0.0.5",
        "source": "any",
        "disabled": False,
        "nobinat": False,
    }


def test_update_one_to_one_rule_sends_patch_with_id():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(server, "update_one_to_one_rule", {"rule_id": "0", "description": "web"})
    assert not result.is_error
    assert seen["method"] == "PATCH"
    assert seen["path"] == "/api/v2/firewall/nat/one_to_one/mapping"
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
        body = json.loads(request.content) if request.content else None
        calls.append((request.method, request.url.path, dict(request.url.params), body))
        if request.url.path == "/api/v2/diagnostics/command_prompt":
            return ok({"output": "<xml>"})
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_one_to_one_rule", {"rule_id": "0", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v2/firewall/nat/one_to_one/mapping", {"id": "0"}, {"id": 0}) in calls
    assert (
        "POST",
        "/api/v2/diagnostics/command_prompt",
        {},
        {"command": "cat /cf/conf/config.xml"},
    ) in calls


# -- outbound NAT ----------------------------------------------------------


def test_get_outbound_nat_returns_data():
    def handler(request):
        return ok({"mode": "automatic"})

    server = make_server(handler)
    result = call(server, "get_outbound_nat")
    assert not result.is_error
    assert "automatic" in text(result)


def test_update_outbound_nat_sends_patch():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(server, "update_outbound_nat", {"mode": "hybrid"})
    assert not result.is_error
    assert seen["method"] == "PATCH"
    assert seen["path"] == "/api/v2/firewall/nat/outbound/mode"
    # the v2 mode endpoint takes the mode only
    assert seen["body"] == {"mode": "hybrid"}


# -- outbound mappings -----------------------------------------------------


def test_list_outbound_mappings_returns_data():
    def handler(request):
        return ok([{"target": "203.0.113.10", "source": "10.0.0.0/24"}])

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
            "natport": "50000",
        },
    )
    assert not result.is_error
    assert seen["method"] == "POST"
    assert seen["path"] == "/api/v2/firewall/nat/outbound/mapping"
    # v2 field names: source/destination (was src/dst), nat_port (was
    # natport); there is no 'top' field in the v2 API
    assert seen["body"] == {
        "interface": "wan",
        "source": "10.0.0.0/24",
        "destination": "any",
        "target": "203.0.113.10",
        "protocol": "any",
        "disabled": False,
        "nonat": False,
        "nat_port": "50000",
    }


def test_update_outbound_mapping_sends_patch_with_id():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(server, "update_outbound_mapping", {"mapping_id": "0", "natport": "50000"})
    assert not result.is_error
    assert seen["method"] == "PATCH"
    assert seen["path"] == "/api/v2/firewall/nat/outbound/mapping"
    # v2 targets the item via an 'id' field in the body and renames
    # natport to nat_port
    assert seen["body"] == {"id": "0", "nat_port": "50000"}


def test_delete_outbound_mapping_with_confirm_calls_api():
    calls = []

    def handler(request):
        body = json.loads(request.content) if request.content else None
        calls.append((request.method, request.url.path, dict(request.url.params), body))
        if request.url.path == "/api/v2/diagnostics/command_prompt":
            return ok({"output": "<xml>"})
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_outbound_mapping", {"mapping_id": "0", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v2/firewall/nat/outbound/mapping", {"id": "0"}, {"id": 0}) in calls
    assert (
        "POST",
        "/api/v2/diagnostics/command_prompt",
        {},
        {"command": "cat /cf/conf/config.xml"},
    ) in calls
