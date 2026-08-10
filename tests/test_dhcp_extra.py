"""Tests for the expanded DHCP tools (server settings, options, service)."""

import json

from test_tools import make_server, call, text, ok


def test_get_dhcpd_settings_queries_interface():
    seen = {}

    def handler(request):
        seen["params"] = dict(request.url.params)
        return ok({"enable": True, "range_from": "192.168.1.100"})

    server = make_server(handler)
    result = call(server, "get_dhcpd_settings", {"interface": "lan"})
    assert not result.is_error
    assert seen["params"].get("interface") == "lan"
    assert "192.168.1.100" in text(result)


def test_get_dhcpd_settings_defaults_to_lan():
    seen = {}

    def handler(request):
        seen["params"] = dict(request.url.params)
        return ok({})

    server = make_server(handler)
    call(server, "get_dhcpd_settings")
    assert seen["params"].get("interface") == "lan"


def test_update_dhcpd_settings_puts_interface_and_fields():
    seen = {}

    def handler(request):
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
        "interface": "lan",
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
    assert seen["body"] == {"interface": "opt1", "enable": False}


def test_add_dhcpd_option_sends_number_type_value():
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return ok({"created": True})

    server = make_server(handler)
    call(
        server,
        "add_dhcpd_option",
        {"interface": "lan", "option": 66, "value": "10.0.0.1"},
    )
    assert seen["body"] == {
        "interface": "lan",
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
        "interface": "lan",
        "number": 42,
        "type": "boolean",
        "value": True,
    }


def test_dhcpd_service_control():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, json.loads(request.content)))
        return ok({"status": "ok"})

    server = make_server(handler)
    call(server, "start_dhcpd", {"interface": "lan"})
    call(server, "stop_dhcpd", {"interface": "lan", "confirm": True})
    call(server, "restart_dhcpd", {"interface": "opt1", "confirm": True})
    assert ("POST", "/api/v1/services/dhcpd/start/", {"interface": "lan"}) in calls
    assert ("POST", "/api/v1/services/dhcpd/stop/", {"interface": "lan"}) in calls
    assert ("POST", "/api/v1/services/dhcpd/restart/", {"interface": "opt1"}) in calls
