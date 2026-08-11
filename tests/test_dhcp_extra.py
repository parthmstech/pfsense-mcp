"""Tests for the expanded DHCP tools (leases, reservations, settings, service)."""

import json

import pytest

from test_tools import make_server, call, text, ok


# -- leases & reservations --------------------------------------------------


def test_list_dhcp_leases():
    def handler(request):
        assert request.method == "GET"
        assert request.url.path == "/api/v2/status/dhcp_server/leases"
        return ok([{"ip": "10.0.0.50", "mac": "aa:bb:cc:dd:ee:ff", "hostname": "printer"}])

    server = make_server(handler)
    result = call(server, "list_dhcp_leases")
    assert not result.is_error
    assert "printer" in text(result)


def test_list_dhcp_reservations_returns_all_interfaces():
    seen = {}

    def handler(request):
        assert request.method == "GET"
        assert request.url.path == "/api/v2/services/dhcp_server/static_mappings"
        seen["params"] = dict(request.url.params)
        return ok(
            [
                {"id": 1, "mac": "aa:bb:cc:dd:ee:ff", "ipaddr": "10.0.0.50"},
                {"id": 2, "mac": "11:22:33:44:55:66", "ipaddr": "10.0.1.50"},
            ]
        )

    server = make_server(handler)
    result = call(server, "list_dhcp_reservations", {"interface": "lan"})
    assert not result.is_error
    # v2 returns mappings for all interfaces: no interface query param is
    # sent, and the tool returns the full list unfiltered
    assert seen["params"] == {}
    output = "\n".join(c.text for c in result.content)
    assert "10.0.0.50" in output
    assert "10.0.1.50" in output


def test_create_dhcp_reservation_sends_parent_id_and_ipaddr():
    seen = {}

    def handler(request):
        assert request.method == "POST"
        assert request.url.path == "/api/v2/services/dhcp_server/static_mapping"
        seen["body"] = json.loads(request.content)
        return ok({"id": 1})

    server = make_server(handler)
    result = call(
        server,
        "create_dhcp_reservation",
        {
            "interface": "lan",
            "mac": "aa:bb:cc:dd:ee:ff",
            "ip_address": "10.0.0.50",
            "hostname": "printer",
            "description": "office",
        },
    )
    assert not result.is_error
    # v2 nests the mapping under the interface via parent_id (not 'if') and
    # names the address field ipaddr (not ip_address)
    assert seen["body"] == {
        "parent_id": "lan",
        "mac": "aa:bb:cc:dd:ee:ff",
        "ipaddr": "10.0.0.50",
        "hostname": "printer",
        "descr": "office",
    }


def test_delete_dhcp_reservation_requires_confirm():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_dhcp_reservation", {"reservation_id": "1"})


def test_delete_dhcp_reservation_with_confirm():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v2/diagnostics/command_prompt":
            return ok({"output": "<configxml>"})
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(
        server,
        "delete_dhcp_reservation",
        {"reservation_id": "1", "interface": "lan", "confirm": True},
    )
    assert not result.is_error
    assert (
        "DELETE",
        "/api/v2/services/dhcp_server/static_mapping",
        {"parent_id": "lan", "id": "1"},
    ) in calls
    assert ("POST", "/api/v2/diagnostics/command_prompt", {}) in calls


# -- server settings --------------------------------------------------------


def test_get_dhcpd_settings_queries_interface():
    seen = {}

    def handler(request):
        assert request.method == "GET"
        assert request.url.path == "/api/v2/services/dhcp_server"
        seen["params"] = dict(request.url.params)
        return ok({"enable": True, "range_from": "192.168.1.100"})

    server = make_server(handler)
    result = call(server, "get_dhcpd_settings", {"interface": "lan"})
    assert not result.is_error
    # v2 targets the interface via the 'id' query param
    assert seen["params"].get("id") == "lan"
    assert "192.168.1.100" in text(result)


def test_get_dhcpd_settings_defaults_to_lan():
    seen = {}

    def handler(request):
        seen["params"] = dict(request.url.params)
        return ok({})

    server = make_server(handler)
    call(server, "get_dhcpd_settings")
    assert seen["params"].get("id") == "lan"


def test_update_dhcpd_settings_puts_interface_and_fields():
    seen = {}

    def handler(request):
        assert request.method == "PATCH"
        assert request.url.path == "/api/v2/services/dhcp_server"
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    call(
        server,
        "update_dhcpd_settings",
        {
            "interface": "lan",
            "fields": {
                "enable": True,
                "range_from": "192.168.1.100",
                "range_to": "192.168.1.200",
            },
        },
    )
    assert seen["body"] == {
        "id": "lan",
        "enable": True,
        "range_from": "192.168.1.100",
        "range_to": "192.168.1.200",
    }


def test_update_dhcpd_settings_custom_interface():
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    call(server, "update_dhcpd_settings", {"interface": "opt1", "fields": {"enable": False}})
    assert seen["body"] == {"id": "opt1", "enable": False}


def test_add_dhcpd_option_sends_number_type_value():
    seen = {}

    def handler(request):
        assert request.method == "POST"
        assert request.url.path == "/api/v2/services/dhcp_server/custom_option"
        seen["body"] = json.loads(request.content)
        return ok({"created": True})

    server = make_server(handler)
    call(
        server,
        "add_dhcpd_option",
        {"interface": "lan", "option": 66, "value": "10.0.0.1"},
    )
    # v2 nests the option under the interface via parent_id
    assert seen["body"] == {
        "parent_id": "lan",
        "number": 66,
        "type": "text",
        "value": "10.0.0.1",
    }


def test_add_dhcpd_option_custom_type():
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return ok({"created": True})

    server = make_server(handler)
    call(
        server,
        "add_dhcpd_option",
        {"interface": "lan", "option": 42, "value": True, "type": "boolean"},
    )
    assert seen["body"] == {
        "parent_id": "lan",
        "number": 42,
        "type": "boolean",
        "value": True,
    }


def test_dhcpd_service_control():
    calls = []

    def handler(request):
        body = json.loads(request.content) if request.content else None
        calls.append((request.method, request.url.path, body))
        if request.url.path == "/api/v2/status/services":
            return ok([{"name": "dhcpd", "id": 4, "status": "running"}])
        return ok({"status": "ok"})

    server = make_server(handler)
    call(server, "start_dhcpd", {"interface": "lan"})
    call(server, "stop_dhcpd", {"interface": "lan", "confirm": True})
    call(server, "restart_dhcpd", {"interface": "opt1", "confirm": True})
    # each action resolves the dhcpd service id from /status/services, then
    # posts the action to /status/service
    assert calls.count(("GET", "/api/v2/status/services", None)) == 3
    assert ("POST", "/api/v2/status/service", {"id": 4, "action": "start"}) in calls
    assert ("POST", "/api/v2/status/service", {"id": 4, "action": "stop"}) in calls
    assert ("POST", "/api/v2/status/service", {"id": 4, "action": "restart"}) in calls
