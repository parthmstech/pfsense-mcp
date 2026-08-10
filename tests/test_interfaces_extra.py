"""Extra interface tool tests: create/update/delete, VLANs, bridges, groups."""

import json

import pytest

from test_tools import make_server, call, text, ok


def test_list_available_interfaces_returns_data():
    def handler(request):
        return ok(["igb0", "igb1"])

    server = make_server(handler)
    result = call(server, "list_available_interfaces")
    assert not result.is_error
    # the SDK emits each list element as its own text block
    assert [c.text for c in result.content] == ["igb0", "igb1"]


def test_list_vlans_returns_data():
    def handler(request):
        return ok([{"if": "igb0", "tag": 100, "descr": "mgmt"}])

    server = make_server(handler)
    result = call(server, "list_vlans")
    assert not result.is_error
    assert "mgmt" in text(result)


def test_list_bridges_and_groups_return_data():
    def handler(request):
        return ok([{"bridgeif": "bridge0", "members": ["em0"]}])

    server = make_server(handler)
    result = call(server, "list_bridges")
    assert not result.is_error
    assert "bridge0" in text(result)

    handler2 = lambda req: ok([{"ifname": "LAN_NET", "members": ["lan"]}])  # noqa: E731
    server2 = make_server(handler2)
    result2 = call(server2, "list_interface_groups")
    assert not result2.is_error
    assert "LAN_NET" in text(result2)


def test_create_interface_sends_post():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"created": True})

    server = make_server(handler)
    result = call(
        server,
        "create_interface",
        {"if_name": "igb1", "fields": {"enable": True, "type": "staticv4", "ipaddr": "10.0.1.1", "subnet": 24}},
    )
    assert not result.is_error
    assert seen["method"] == "POST"
    assert seen["path"] == "/api/v1/interface/"
    # descr is required by the v1 API and defaults to the interface ID
    assert seen["body"] == {
        "if": "igb1",
        "enable": True,
        "type": "staticv4",
        "ipaddr": "10.0.1.1",
        "subnet": 24,
        "descr": "igb1",
    }


def test_update_interface_puts_id_in_body():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(
        server,
        "update_interface",
        {"if_name": "igb1", "fields": {"ipaddr": "10.0.1.2", "descr": "uplink"}},
    )
    assert not result.is_error
    assert seen["method"] == "PUT"
    assert seen["path"] == "/api/v1/interface/"
    # v1 targets the item via an 'id' field in the JSON body
    assert seen["body"] == {"id": "igb1", "ipaddr": "10.0.1.2", "descr": "uplink"}


def test_delete_interface_without_confirm_is_refused():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_interface", {"if_name": "igb1"})


def test_delete_interface_with_confirm_calls_api_and_backup():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v1/system/config/":
            return ok({"config": "backup"})
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_interface", {"if_name": "igb1", "confirm": True})
    assert not result.is_error
    # v1 targets the interface via an 'if' query param, not 'id'
    assert ("DELETE", "/api/v1/interface/", {"if": "igb1"}) in calls
    assert ("GET", "/api/v1/system/config/", {}) in calls


def test_create_vlan_sends_post():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"created": True})

    server = make_server(handler)
    result = call(server, "create_vlan", {"if_name": "igb0", "tag": 100, "fields": {"pcp": 0, "descr": "mgmt"}})
    assert not result.is_error
    assert seen["method"] == "POST"
    assert seen["path"] == "/api/v1/interface/vlan/"
    assert seen["body"] == {"if": "igb0", "tag": 100, "pcp": 0, "descr": "mgmt"}


def test_update_vlan_puts_id_in_body():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(server, "update_vlan", {"vlan_id": "0", "fields": {"tag": 200}})
    assert not result.is_error
    assert seen["method"] == "PUT"
    assert seen["body"] == {"id": "0", "tag": 200}


def test_delete_vlan_with_confirm_calls_api():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v1/system/config/":
            return ok({"config": "backup"})
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_vlan", {"vlan_id": "0", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v1/interface/vlan/", {"id": "0"}) in calls
    assert ("GET", "/api/v1/system/config/", {}) in calls


def test_delete_vlan_without_confirm_is_refused():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_vlan", {"vlan_id": "0"})


def test_create_bridge_maps_name_to_description():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"created": True})

    server = make_server(handler)
    result = call(server, "create_bridge", {"if_name": "core", "members": ["em0", "em1"], "fields": {}})
    assert not result.is_error
    assert seen["method"] == "POST"
    assert seen["path"] == "/api/v1/interface/bridge/"
    # the v1 bridge POST has no 'if' field — the descriptive name goes to descr
    assert seen["body"] == {"members": ["em0", "em1"], "descr": "core"}


def test_delete_bridge_with_confirm_calls_api():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v1/system/config/":
            return ok({"config": "backup"})
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_bridge", {"bridge_id": "bridge0", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v1/interface/bridge/", {"id": "bridge0"}) in calls
    assert ("GET", "/api/v1/system/config/", {}) in calls


def test_create_interface_group_sends_post():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"created": True})

    server = make_server(handler)
    result = call(
        server,
        "create_interface_group",
        {"name": "GUESTS", "members": ["opt1", "opt2"], "fields": {"descr": "guest wifi"}},
    )
    assert not result.is_error
    assert seen["method"] == "POST"
    assert seen["path"] == "/api/v1/interface/group/"
    # the v1 API's group name field is 'ifname'
    assert seen["body"] == {"ifname": "GUESTS", "members": ["opt1", "opt2"], "descr": "guest wifi"}


def test_delete_interface_group_with_confirm_calls_api():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v1/system/config/":
            return ok({"config": "backup"})
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_interface_group", {"group_id": "GUESTS", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v1/interface/group/", {"id": "GUESTS"}) in calls
    assert ("GET", "/api/v1/system/config/", {}) in calls


def test_apply_interface_changes_posts():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        return ok({"applied": True})

    server = make_server(handler)
    result = call(server, "apply_interface_changes")
    assert not result.is_error
    assert seen["method"] == "POST"
    assert seen["path"] == "/api/v1/interface/apply/"
