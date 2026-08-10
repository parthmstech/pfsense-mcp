"""Extra alias tool tests: advanced settings, alias entries."""

import json

import pytest

from test_tools import make_server, call, text, ok


def test_get_alias_advanced_returns_data():
    def handler(request):
        return ok({"aliasesresolveinterval": 300})

    server = make_server(handler)
    result = call(server, "get_alias_advanced")
    assert not result.is_error
    assert "300" in text(result)


def test_update_alias_advanced_sends_put():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(server, "update_alias_advanced", {"aliasesresolveinterval": 300})
    assert not result.is_error
    assert seen["method"] == "PUT"
    assert seen["path"] == "/api/v1/firewall/alias/advanced/"
    assert seen["body"] == {"aliasesresolveinterval": 300}


def test_add_alias_entry_sends_post():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"added": True})

    server = make_server(handler)
    result = call(
        server,
        "add_alias_entry",
        {"alias": "TEST", "address": "1.2.3.4", "detail": "web"},
    )
    assert not result.is_error
    assert seen["method"] == "POST"
    assert seen["path"] == "/api/v1/firewall/alias/entry/"
    # the API's body field for the alias name is 'name', not 'alias'
    assert seen["body"] == {"name": "TEST", "address": ["1.2.3.4"], "detail": ["web"]}


def test_delete_alias_entry_without_confirm_is_refused():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_alias_entry", {"alias": "TEST", "address": "1.2.3.4"})


def test_delete_alias_entry_with_confirm_calls_api():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v1/system/config/":
            return ok({"config": "backup"})
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(
        server,
        "delete_alias_entry",
        {"alias": "TEST", "address": "1.2.3.4", "confirm": True},
    )
    assert not result.is_error
    assert ("DELETE", "/api/v1/firewall/alias/entry/", {"name": "TEST", "address": "1.2.3.4"}) in calls
    assert ("GET", "/api/v1/system/config/", {}) in calls
