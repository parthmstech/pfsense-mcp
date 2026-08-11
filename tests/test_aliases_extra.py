"""Extra alias tool tests: aliases, advanced settings, alias entries."""

import json

import pytest

from test_tools import make_server, call, text, ok


# -- aliases ---------------------------------------------------------------


def test_list_aliases_returns_data():
    def handler(request):
        return ok([{"name": "TEST", "type": "host", "address": ["1.2.3.4"]}])

    server = make_server(handler)
    result = call(server, "list_aliases")
    assert not result.is_error
    assert "TEST" in text(result)


def test_get_alias_returns_data():
    seen = {}

    def handler(request):
        seen["params"] = dict(request.url.params)
        return ok({"name": "TEST", "type": "host", "address": ["1.2.3.4"]})

    server = make_server(handler)
    result = call(server, "get_alias", {"alias_id": "TEST"})
    assert not result.is_error
    # v2 targets the alias via an id query param — an alias's id is its name
    assert seen["params"] == {"id": "TEST"}
    assert "1.2.3.4" in text(result)


def test_create_alias_sends_post():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"created": True})

    server = make_server(handler)
    result = call(
        server,
        "create_alias",
        {
            "name": "TEST",
            "type": "host",
            "address": "1.2.3.4,1.2.3.5",
            "description": "web",
        },
    )
    assert not result.is_error
    assert seen["method"] == "POST"
    assert seen["path"] == "/api/v2/firewall/alias"
    assert seen["body"] == {
        "name": "TEST",
        "type": "host",
        "address": ["1.2.3.4", "1.2.3.5"],
        "descr": "web",
    }


def test_update_alias_sends_patch_with_id():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(
        server,
        "update_alias",
        {"alias_id": "TEST", "address": "5.6.7.8", "description": "new"},
    )
    assert not result.is_error
    assert seen["method"] == "PATCH"
    assert seen["path"] == "/api/v2/firewall/alias"
    # v2 targets the item via an 'id' field in the request body
    assert seen["body"] == {"id": "TEST", "address": ["5.6.7.8"], "descr": "new"}


def test_delete_alias_without_confirm_is_refused():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_alias", {"alias_id": "TEST"})


def test_delete_alias_with_confirm_calls_api():
    calls = []

    def handler(request):
        body = json.loads(request.content) if request.content else None
        calls.append((request.method, request.url.path, dict(request.url.params), body))
        if request.url.path == "/api/v2/diagnostics/command_prompt":
            return ok({"output": "<xml>"})
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_alias", {"alias_id": "TEST", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v2/firewall/alias", {"id": "TEST"}, {"id": "TEST"}) in calls
    assert (
        "POST",
        "/api/v2/diagnostics/command_prompt",
        {},
        {"command": "cat /cf/conf/config.xml"},
    ) in calls


# -- advanced settings -----------------------------------------------------


def test_get_alias_advanced_returns_data():
    def handler(request):
        return ok({"aliasesresolveinterval": 300})

    server = make_server(handler)
    result = call(server, "get_alias_advanced")
    assert not result.is_error
    assert "300" in text(result)


def test_update_alias_advanced_sends_patch():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(server, "update_alias_advanced", {"aliasesresolveinterval": 300})
    assert not result.is_error
    assert seen["method"] == "PATCH"
    assert seen["path"] == "/api/v2/firewall/advanced_settings"
    assert seen["body"] == {"aliasesresolveinterval": 300}


# -- alias entries ---------------------------------------------------------


def test_add_alias_entry_patches_alias():
    """v2 has no alias-entry sub-endpoint — the alias is fetched, its
    address/detail lists extended, and the full object PATCHed back."""
    calls = []
    state = {"name": "TEST", "type": "host", "address": ["1.2.3.4"], "detail": ["web"]}

    def handler(request):
        body = json.loads(request.content) if request.content else None
        calls.append((request.method, request.url.path, dict(request.url.params), body))
        if request.method == "GET":
            return ok(state)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(
        server,
        "add_alias_entry",
        {"alias": "TEST", "address": "5.6.7.8", "detail": "db"},
    )
    assert not result.is_error
    assert ("GET", "/api/v2/firewall/alias", {"id": "TEST"}, None) in calls
    patch = [c for c in calls if c[0] == "PATCH"][0]
    assert patch[1] == "/api/v2/firewall/alias"
    assert patch[3] == {"id": "TEST", "address": ["1.2.3.4", "5.6.7.8"], "detail": ["web", "db"]}


def test_delete_alias_entry_without_confirm_is_refused():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_alias_entry", {"alias": "TEST", "address": "1.2.3.4"})


def test_delete_alias_entry_with_confirm_patches_alias():
    """v2 has no alias-entry sub-endpoint — the alias is fetched, the
    matching entry removed from address/detail, and the full object
    PATCHed back."""
    calls = []
    state = {
        "name": "TEST",
        "type": "host",
        "address": ["1.2.3.4", "5.6.7.8"],
        "detail": ["web", "db"],
    }

    def handler(request):
        body = json.loads(request.content) if request.content else None
        calls.append((request.method, request.url.path, dict(request.url.params), body))
        if request.url.path == "/api/v2/diagnostics/command_prompt":
            return ok({"output": "<xml>"})
        if request.method == "GET":
            return ok(state)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(
        server,
        "delete_alias_entry",
        {"alias": "TEST", "address": "1.2.3.4", "confirm": True},
    )
    assert not result.is_error
    assert (
        "POST",
        "/api/v2/diagnostics/command_prompt",
        {},
        {"command": "cat /cf/conf/config.xml"},
    ) in calls
    assert ("GET", "/api/v2/firewall/alias", {"id": "TEST"}, None) in calls
    patch = [c for c in calls if c[0] == "PATCH"][0]
    assert patch[1] == "/api/v2/firewall/alias"
    assert patch[3] == {"id": "TEST", "address": ["5.6.7.8"], "detail": ["db"]}
