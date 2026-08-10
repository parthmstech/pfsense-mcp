"""Tests for the expanded DNS tools (settings, resolver, forwarder, overrides)."""

import json

import pytest

from test_tools import make_server, call, text, ok


# -- system DNS settings ----------------------------------------------------


def test_update_dns_settings_puts_dnsserver():
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(server, "update_dns_settings", {"servers": ["1.1.1.1", "9.9.9.9"]})
    assert not result.is_error
    assert seen["body"] == {"dnsserver": ["1.1.1.1", "9.9.9.9"]}


def test_update_dns_settings_includes_domain_and_search():
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    call(
        server,
        "update_dns_settings",
        {
            "servers": ["1.1.1.1"],
            "domain": "example.com",
            "search": ["corp.example.com"],
        },
    )
    assert seen["body"]["dnsserver"] == ["1.1.1.1"]
    assert seen["body"]["domain"] == "example.com"
    assert seen["body"]["search"] == ["corp.example.com"]


# -- resolver / forwarder settings ------------------------------------------


def test_update_dns_resolver_passes_fields():
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    call(server, "update_dns_resolver", {"fields": {"enable": True, "dnssec": True}})
    assert seen["body"] == {"enable": True, "dnssec": True}


def test_update_dns_forwarder_passes_fields():
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    call(server, "update_dns_forwarder", {"fields": {"enable": True, "port": 53}})
    assert seen["body"] == {"enable": True, "port": 53}


def test_apply_dns_resolver_and_forwarder():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path))
        return ok({"applied": True})

    server = make_server(handler)
    call(server, "apply_dns_resolver")
    call(server, "apply_dns_forwarder")
    assert ("POST", "/api/v1/services/unbound/apply/") in calls
    assert ("POST", "/api/v1/services/dnsmasq/apply/") in calls


# -- dnsmasq host overrides -------------------------------------------------


def test_list_dnsmasq_host_overrides():
    def handler(request):
        return ok([{"id": 0, "host": "www", "domain": "example.com", "ip": "10.0.0.5"}])

    server = make_server(handler)
    result = call(server, "list_dnsmasq_host_overrides")
    assert not result.is_error
    assert "www" in text(result)


def test_create_dnsmasq_host_override():
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return ok({"id": 1})

    server = make_server(handler)
    call(
        server,
        "create_dnsmasq_host_override",
        {
            "host": "www",
            "ip": "10.0.0.5",
            "domain": "example.com",
            "fields": {"descr": "web"},
        },
    )
    assert seen["body"] == {
        "host": "www",
        "ip": "10.0.0.5",
        "domain": "example.com",
        "descr": "web",
    }


def test_update_dnsmasq_host_override_puts_id_in_body():
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    call(
        server,
        "update_dnsmasq_host_override",
        {"override_id": 3, "fields": {"ip": "10.0.0.6"}},
    )
    assert seen["body"] == {"id": 3, "ip": "10.0.0.6"}


def test_delete_dnsmasq_host_override_requires_confirm():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_dnsmasq_host_override", {"override_id": 3})


def test_delete_dnsmasq_host_override_with_confirm():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v1/system/config/":
            return ok({"config": "backup"})
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(
        server, "delete_dnsmasq_host_override", {"override_id": 3, "confirm": True}
    )
    assert not result.is_error
    assert ("DELETE", "/api/v1/services/dnsmasq/host_override/", {"id": "3"}) in calls
    assert ("GET", "/api/v1/system/config/", {}) in calls


def test_add_dnsmasq_host_override_alias():
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return ok({"created": True})

    server = make_server(handler)
    call(
        server,
        "add_dnsmasq_host_override_alias",
        {"override_id": 3, "host": "mail", "domain": "example.com"},
    )
    assert seen["body"] == {"id": 3, "host": "mail", "domain": "example.com"}


# -- unbound host overrides -------------------------------------------------


def test_list_unbound_host_overrides():
    def handler(request):
        return ok([{"id": 0, "host": "www", "domain": "example.com", "ip": ["10.0.0.5"]}])

    server = make_server(handler)
    result = call(server, "list_unbound_host_overrides")
    assert not result.is_error
    assert "www" in text(result)


def test_create_unbound_host_override():
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return ok({"id": 1})

    server = make_server(handler)
    call(
        server,
        "create_unbound_host_override",
        {"host": "www", "ip": "10.0.0.5", "domain": "example.com"},
    )
    assert seen["body"] == {"host": "www", "ip": "10.0.0.5", "domain": "example.com"}


def test_update_unbound_host_override_puts_id_in_body():
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    call(
        server,
        "update_unbound_host_override",
        {"override_id": 2, "fields": {"ip": ["10.0.0.6"]}},
    )
    assert seen["body"] == {"id": 2, "ip": ["10.0.0.6"]}


def test_delete_unbound_host_override_with_confirm():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v1/system/config/":
            return ok({"config": "backup"})
        return ok({"deleted": True})

    server = make_server(handler)
    call(server, "delete_unbound_host_override", {"override_id": 2, "confirm": True})
    assert ("DELETE", "/api/v1/services/unbound/host_override/", {"id": "2"}) in calls
    assert ("GET", "/api/v1/system/config/", {}) in calls


def test_add_unbound_host_override_alias():
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return ok({"created": True})

    server = make_server(handler)
    call(
        server,
        "add_unbound_host_override_alias",
        {"override_id": 2, "host": "mail", "domain": "example.com"},
    )
    assert seen["body"] == {"id": 2, "host": "mail", "domain": "example.com"}


def test_flush_unbound_host_overrides_requires_confirm():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "flush_unbound_host_overrides")


def test_flush_unbound_host_overrides_with_confirm():
    calls = []
    seen = {}

    def handler(request):
        calls.append((request.method, request.url.path))
        if request.url.path == "/api/v1/system/config/":
            return ok({"config": "backup"})
        seen["body"] = json.loads(request.content)
        return ok({"flushed": True})

    server = make_server(handler)
    result = call(server, "flush_unbound_host_overrides", {"confirm": True})
    assert not result.is_error
    assert ("PUT", "/api/v1/services/unbound/host_override/flush/") in calls
    assert ("GET", "/api/v1/system/config/") in calls
    assert seen["body"] == {"host_overrides": []}


# -- unbound access lists ---------------------------------------------------


def test_list_unbound_access_lists():
    def handler(request):
        return ok([{"id": 0, "aclname": "lan-clients", "aclaction": "allow"}])

    server = make_server(handler)
    result = call(server, "list_unbound_access_lists")
    assert not result.is_error
    assert "lan-clients" in text(result)


def test_create_unbound_access_list_maps_name_to_aclname():
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return ok({"id": 1})

    server = make_server(handler)
    call(
        server,
        "create_unbound_access_list",
        {
            "name": "lan-clients",
            "aclaction": "allow",
            "row": [{"acl_network": "192.168.1.0", "mask": 24}],
        },
    )
    assert seen["body"]["aclname"] == "lan-clients"
    assert seen["body"]["aclaction"] == "allow"
    assert seen["body"]["row"] == [{"acl_network": "192.168.1.0", "mask": 24}]


def test_update_unbound_access_list_puts_id_in_body():
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    call(
        server,
        "update_unbound_access_list",
        {"list_id": 1, "fields": {"aclaction": "deny"}},
    )
    assert seen["body"] == {"id": 1, "aclaction": "deny"}


def test_delete_unbound_access_list_with_confirm():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v1/system/config/":
            return ok({"config": "backup"})
        return ok({"deleted": True})

    server = make_server(handler)
    call(server, "delete_unbound_access_list", {"list_id": 1, "confirm": True})
    assert ("DELETE", "/api/v1/services/unbound/access_list/", {"id": "1"}) in calls
    assert ("GET", "/api/v1/system/config/", {}) in calls


def test_add_unbound_access_list_row_maps_row_to_acl_network():
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return ok({"created": True})

    server = make_server(handler)
    call(
        server,
        "add_unbound_access_list_row",
        {"list_id": 1, "row": "192.168.1.0", "mask": 24},
    )
    assert seen["body"] == {"id": 1, "acl_network": "192.168.1.0", "mask": 24}


def test_delete_unbound_access_list_row_with_confirm():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v1/system/config/":
            return ok({"config": "backup"})
        return ok({"deleted": True})

    server = make_server(handler)
    call(
        server,
        "delete_unbound_access_list_row",
        {"list_id": 1, "row_id": 0, "confirm": True},
    )
    assert (
        "DELETE",
        "/api/v1/services/unbound/access_list/row/",
        {"id": "1", "row": "0"},
    ) in calls
    assert ("GET", "/api/v1/system/config/", {}) in calls
