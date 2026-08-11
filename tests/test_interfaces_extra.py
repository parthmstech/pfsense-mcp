"""Extra interface tool tests: list/get, statistics/status, create/update/
delete, apply, VLANs, bridges, groups."""

import json

import pytest

from test_tools import make_server, call, text, ok


def backup_ok():
    """Response for the v2 config-backup endpoint (command_prompt)."""
    return ok({"output": "<xml><config/></xml>"})


# -- list / get ---------------------------------------------------------------


def test_list_interfaces_maps_id_to_name():
    def handler(request):
        assert request.url.path == "/api/v2/interfaces"
        # v2 returns an array whose elements carry the pfSense ID as 'id'
        return ok(
            [
                {"id": "wan", "if": "igb0", "descr": "WAN", "enable": True},
                {"id": "lan", "if": "igb1", "descr": "LAN", "enable": True},
            ]
        )

    server = make_server(handler)
    result = call(server, "list_interfaces")
    assert not result.is_error
    # the tool maps each element to {"name": item["id"], **item}
    blocks = [c.text for c in result.content]
    assert any('"name": "wan"' in block and '"id": "wan"' in block for block in blocks)
    assert any('"name": "lan"' in block for block in blocks)


def test_get_interface_filters_list_by_id():
    def handler(request):
        assert request.url.path == "/api/v2/interfaces"
        return ok(
            [
                {"id": "wan", "if": "igb0", "descr": "WAN"},
                {"id": "lan", "if": "igb1", "descr": "LAN"},
            ]
        )

    server = make_server(handler)
    result = call(server, "get_interface", {"interface": "lan"})
    assert not result.is_error
    assert '"descr": "LAN"' in text(result)
    assert "WAN" not in text(result)


def test_get_interface_unknown_interface_raises():
    def handler(request):
        return ok([{"id": "wan", "descr": "WAN"}])

    server = make_server(handler)
    with pytest.raises(Exception, match="not found"):
        call(server, "get_interface", {"interface": "nope"})


@pytest.mark.parametrize("tool_name", ["get_interface_statistics", "get_interface_status"])
def test_interface_status_tools_filter_by_name(tool_name):
    def handler(request):
        assert request.url.path == "/api/v2/status/interfaces"
        return ok(
            [
                {"name": "wan", "status": "up", "inbytes": 100},
                {"name": "lan", "status": "down", "inbytes": 200},
            ]
        )

    server = make_server(handler)
    result = call(server, tool_name, {"interface": "lan"})
    assert not result.is_error
    assert '"status": "down"' in text(result)
    assert "wan" not in text(result)


def test_interface_status_tools_unknown_interface_raises():
    def handler(request):
        return ok([{"name": "wan", "status": "up"}])

    server = make_server(handler)
    with pytest.raises(Exception, match="not found"):
        call(server, "get_interface_status", {"interface": "nope"})


def test_list_available_interfaces_returns_data():
    def handler(request):
        assert request.url.path == "/api/v2/interface/available_interfaces"
        return ok(["igb0", "igb1"])

    server = make_server(handler)
    result = call(server, "list_available_interfaces")
    assert not result.is_error
    # the SDK emits each list element as its own text block
    assert [c.text for c in result.content] == ["igb0", "igb1"]


def test_list_vlans_returns_data():
    def handler(request):
        assert request.url.path == "/api/v2/interface/vlans"
        return ok([{"if": "igb0", "tag": 100, "descr": "mgmt"}])

    server = make_server(handler)
    result = call(server, "list_vlans")
    assert not result.is_error
    assert "mgmt" in text(result)


def test_list_bridges_and_groups_return_data():
    def handler(request):
        assert request.url.path == "/api/v2/interface/bridges"
        return ok([{"bridgeif": "bridge0", "members": ["em0"]}])

    server = make_server(handler)
    result = call(server, "list_bridges")
    assert not result.is_error
    assert "bridge0" in text(result)

    def handler2(request):
        assert request.url.path == "/api/v2/interface/groups"
        return ok([{"ifname": "LAN_NET", "members": ["lan"]}])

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
    assert seen["path"] == "/api/v2/interface"
    # descr is required by the v2 API and defaults to the interface ID
    assert seen["body"] == {
        "if": "igb1",
        "enable": True,
        "type": "staticv4",
        "ipaddr": "10.0.1.1",
        "subnet": 24,
        "descr": "igb1",
    }


def test_update_interface_patches_id_in_body():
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
    assert seen["method"] == "PATCH"
    assert seen["path"] == "/api/v2/interface"
    # v2 targets the item via an 'id' field in the JSON body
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
        if request.url.path == "/api/v2/diagnostics/command_prompt":
            return backup_ok()
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_interface", {"if_name": "igb1", "confirm": True})
    assert not result.is_error
    # v2 targets the interface via an 'id' query param
    assert ("DELETE", "/api/v2/interface", {"id": "igb1"}) in calls
    assert ("POST", "/api/v2/diagnostics/command_prompt", {}) in calls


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
    assert seen["path"] == "/api/v2/interface/vlan"
    assert seen["body"] == {"if": "igb0", "tag": 100, "pcp": 0, "descr": "mgmt"}


def test_update_vlan_patches_id_in_body():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(server, "update_vlan", {"vlan_id": "0", "fields": {"tag": 200}})
    assert not result.is_error
    assert seen["method"] == "PATCH"
    assert seen["path"] == "/api/v2/interface/vlan"
    assert seen["body"] == {"id": "0", "tag": 200}


def test_delete_vlan_with_confirm_calls_api():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v2/diagnostics/command_prompt":
            return backup_ok()
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_vlan", {"vlan_id": "0", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v2/interface/vlan", {"id": "0"}) in calls
    assert ("POST", "/api/v2/diagnostics/command_prompt", {}) in calls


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
    assert seen["path"] == "/api/v2/interface/bridge"
    # the v2 bridge POST has no 'if' field — the descriptive name goes to descr
    assert seen["body"] == {"members": ["em0", "em1"], "descr": "core"}


def test_delete_bridge_with_confirm_calls_api():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v2/diagnostics/command_prompt":
            return backup_ok()
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_bridge", {"bridge_id": "bridge0", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v2/interface/bridge", {"id": "bridge0"}) in calls
    assert ("POST", "/api/v2/diagnostics/command_prompt", {}) in calls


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
    assert seen["path"] == "/api/v2/interface/group"
    # the v2 API's group name field is 'ifname'
    assert seen["body"] == {"ifname": "GUESTS", "members": ["opt1", "opt2"], "descr": "guest wifi"}


def test_delete_interface_group_with_confirm_calls_api():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v2/diagnostics/command_prompt":
            return backup_ok()
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_interface_group", {"group_id": "GUESTS", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v2/interface/group", {"id": "GUESTS"}) in calls
    assert ("POST", "/api/v2/diagnostics/command_prompt", {}) in calls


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
    assert seen["path"] == "/api/v2/interface/apply"
