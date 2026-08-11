"""Extra firewall tool tests: rules, flush, sort, states, schedules, virtual IPs."""

import json

import pytest

from test_tools import make_server, call, text, ok


# -- rules ----------------------------------------------------------------


def test_list_firewall_rules_returns_list():
    def handler(request):
        return ok([{"id": "1", "type": "pass", "interface": ["wan"]}])

    server = make_server(handler)
    result = call(server, "list_firewall_rules")
    assert not result.is_error
    assert '"type": "pass"' in text(result)


def test_list_firewall_rules_interface_filter_is_client_side():
    """v2 list endpoints take no query params — the GET returns the full
    array and the tool filters by interface itself."""
    seen = {}

    def handler(request):
        seen["params"] = dict(request.url.params)
        return ok(
            [
                {"id": "1", "interface": ["wan"]},
                {"id": "2", "interface": ["lan"]},
                {"id": "3", "interface": []},
            ]
        )

    server = make_server(handler)
    result = call(server, "list_firewall_rules", {"interface": "wan"})
    assert not result.is_error
    assert seen["params"] == {}
    out = text(result)
    assert '"id": "1"' in out
    assert '"id": "2"' not in out


def test_get_firewall_rule_returns_data():
    seen = {}

    def handler(request):
        seen["params"] = dict(request.url.params)
        return ok({"id": "1", "type": "pass", "descr": "web"})

    server = make_server(handler)
    result = call(server, "get_firewall_rule", {"rule_id": "1"})
    assert not result.is_error
    # v2 targets the rule via the id query param (its config index)
    assert seen["params"] == {"id": "1"}
    assert "web" in text(result)


def test_create_firewall_rule_sends_post():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"created": True})

    server = make_server(handler)
    result = call(
        server,
        "create_firewall_rule",
        {
            "interface": "wan",
            "action": "block",
            "protocol": "tcp",
            "source": "10.0.0.0/24",
            "destination": "any",
            "description": "web",
            "log": True,
            "srcport": "any",
            "dstport": "443",
        },
    )
    assert not result.is_error
    assert seen["method"] == "POST"
    assert seen["path"] == "/api/v2/firewall/rule"
    # v2 field names: type (was action), source/destination (was src/dst),
    # source_port/destination_port (was srcport/dstport); 'any' ports are
    # sent as null and there is no tracker field.
    assert seen["body"] == {
        "type": "block",
        "interface": ["wan"],
        "ipprotocol": "inet",
        "protocol": "tcp",
        "source": "10.0.0.0/24",
        "destination": "any",
        "source_port": None,
        "destination_port": "443",
        "log": True,
        "descr": "web",
    }


def test_update_firewall_rule_sends_patch_with_id():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(
        server,
        "update_firewall_rule",
        {"rule_id": "1", "action": "block", "description": "blocked"},
    )
    assert not result.is_error
    assert seen["method"] == "PATCH"
    assert seen["path"] == "/api/v2/firewall/rule"
    # v2 targets the rule via an 'id' field in the request body
    assert seen["body"] == {"id": "1", "type": "block", "descr": "blocked"}


def test_delete_firewall_rule_without_confirm_is_refused():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_firewall_rule", {"rule_id": "1"})


def test_delete_firewall_rule_with_confirm_calls_api():
    calls = []

    def handler(request):
        body = json.loads(request.content) if request.content else None
        calls.append((request.method, request.url.path, dict(request.url.params), body))
        if request.url.path == "/api/v2/diagnostics/command_prompt":
            return ok({"output": "<xml>"})
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_firewall_rule", {"rule_id": "1", "confirm": True})
    assert not result.is_error
    # v2 targets the rule via an id query param
    assert ("DELETE", "/api/v2/firewall/rule", {"id": "1"}, {"id": 1}) in calls
    assert (
        "POST",
        "/api/v2/diagnostics/command_prompt",
        {},
        {"command": "cat /cf/conf/config.xml"},
    ) in calls


def test_apply_firewall_changes_sends_post():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        return ok({"applied": True})

    server = make_server(handler)
    result = call(server, "apply_firewall_changes")
    assert not result.is_error
    assert seen["method"] == "POST"
    assert seen["path"] == "/api/v2/firewall/apply"


# -- read tools ------------------------------------------------------------


def test_get_firewall_states_returns_data():
    def handler(request):
        return ok([{"state": "tcp", "src": "10.0.0.5:1234"}])

    server = make_server(handler)
    result = call(server, "get_firewall_states")
    assert not result.is_error
    assert "10.0.0.5" in text(result)


def test_get_firewall_states_size_returns_data():
    def handler(request):
        return ok({"maximumstates": "100000"})

    server = make_server(handler)
    result = call(server, "get_firewall_states_size")
    assert not result.is_error
    assert "100000" in text(result)


def test_list_schedules_returns_data():
    def handler(request):
        return ok([{"name": "workhours", "descr": "9-5"}])

    server = make_server(handler)
    result = call(server, "list_schedules")
    assert not result.is_error
    assert "workhours" in text(result)


def test_list_virtual_ips_returns_data():
    def handler(request):
        return ok([{"mode": "ipalias", "subnet": "10.0.0.1/32"}])

    server = make_server(handler)
    result = call(server, "list_virtual_ips")
    assert not result.is_error
    assert "ipalias" in text(result)


# -- flush / sort ----------------------------------------------------------


def test_flush_firewall_rules_without_confirm_is_refused():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "flush_firewall_rules")


def test_flush_firewall_rules_with_confirm_calls_api():
    calls = []

    def handler(request):
        body = json.loads(request.content) if request.content else None
        calls.append((request.method, request.url.path, dict(request.url.params), body))
        if request.url.path == "/api/v2/diagnostics/command_prompt":
            return ok({"output": "<xml>"})
        return ok({"flushed": True})

    server = make_server(handler)
    result = call(server, "flush_firewall_rules", {"confirm": True})
    assert not result.is_error
    # v2 flushes the ruleset via the plural DELETE with all=true
    assert ("DELETE", "/api/v2/firewall/rules", {"all": "true"}, None) in calls
    assert (
        "POST",
        "/api/v2/diagnostics/command_prompt",
        {},
        {"command": "cat /cf/conf/config.xml"},
    ) in calls


def test_sort_firewall_rules_fetches_then_puts():
    """v2 has no sort endpoint — the rules are fetched, sorted client-side,
    and the full ordered array PUT back to the plural endpoint."""
    calls = []

    def handler(request):
        body = json.loads(request.content) if request.content else None
        calls.append((request.method, request.url.path, body))
        if request.method == "GET":
            return ok([{"tracker": "10", "descr": "b"}, {"tracker": "2", "descr": "a"}])
        return ok({"sorted": True})

    server = make_server(handler)
    result = call(server, "sort_firewall_rules", {"field": "tracker"})
    assert not result.is_error
    assert ("GET", "/api/v2/firewall/rules", None) in calls
    put = [c for c in calls if c[0] == "PUT"][0]
    assert put[1] == "/api/v2/firewall/rules"
    # natural sort of '10' and '2' treats them as numbers: 2, 10
    assert [r["tracker"] for r in put[2]] == ["2", "10"]


def test_sort_firewall_rules_dry_run_does_not_put():
    calls = []

    def handler(request):
        body = json.loads(request.content) if request.content else None
        calls.append((request.method, request.url.path, body))
        return ok([{"tracker": "10"}, {"tracker": "2"}])

    server = make_server(handler)
    result = call(server, "sort_firewall_rules", {"field": "tracker", "dry_run": True})
    assert not result.is_error
    assert ("GET", "/api/v2/firewall/rules", None) in calls
    assert [c[0] for c in calls] == ["GET"]
    assert "dry_run" in text(result)


# -- states ----------------------------------------------------------------


def test_delete_firewall_states_without_confirm_is_refused():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_firewall_states")


def test_delete_firewall_states_with_confirm_calls_api():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v2/diagnostics/command_prompt":
            return ok({"output": "<xml>"})
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_firewall_states", {"confirm": True})
    assert not result.is_error
    # v2 resets the whole table via all=true on the plural DELETE
    assert ("DELETE", "/api/v2/firewall/states", {"all": "true"}) in calls
    assert ("POST", "/api/v2/diagnostics/command_prompt", {}) in calls


def test_delete_firewall_states_specific_source():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v2/diagnostics/command_prompt":
            return ok({"output": "<xml>"})
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(
        server,
        "delete_firewall_states",
        {"confirm": True, "reset": False, "source": "10.0.0.5", "destination": "10.0.0.9"},
    )
    assert not result.is_error
    assert ("DELETE", "/api/v2/firewall/states", {"source": "10.0.0.5", "destination": "10.0.0.9"}) in calls


def test_update_firewall_states_size_sends_patch():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(server, "update_firewall_states_size", {"maximumstates": "500000"})
    assert not result.is_error
    assert seen["method"] == "PATCH"
    assert seen["path"] == "/api/v2/firewall/states/size"
    # the v2 API takes maximumstates as an integer
    assert seen["body"] == {"maximumstates": 500000}


# -- schedules -------------------------------------------------------------


def test_create_schedule_sends_post():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"created": True})

    server = make_server(handler)
    result = call(
        server,
        "create_schedule",
        {
            "name": "workhours",
            "timerange": [{"start": "09:00", "stop": "17:00", "day": "mon"}],
            "description": "9-5",
        },
    )
    assert not result.is_error
    assert seen["method"] == "POST"
    assert seen["path"] == "/api/v2/firewall/schedule"
    assert seen["body"] == {
        "name": "workhours",
        "timerange": [{"start": "09:00", "stop": "17:00", "day": "mon"}],
        "descr": "9-5",
    }


def test_update_schedule_sends_patch_with_name():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(server, "update_schedule", {"name": "workhours", "description": "new"})
    assert not result.is_error
    assert seen["method"] == "PATCH"
    assert seen["path"] == "/api/v2/firewall/schedule"
    # v2 targets the schedule by id in the body — a schedule's name is its id
    assert seen["body"] == {"id": "workhours", "descr": "new"}


def test_delete_schedule_without_confirm_is_refused():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_schedule", {"name": "workhours"})


def test_delete_schedule_with_confirm_calls_api():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v2/diagnostics/command_prompt":
            return ok({"output": "<xml>"})
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_schedule", {"name": "workhours", "confirm": True})
    assert not result.is_error
    # v2 targets the schedule via an id query param (its name)
    assert ("DELETE", "/api/v2/firewall/schedule", {"id": "workhours"}) in calls
    assert ("POST", "/api/v2/diagnostics/command_prompt", {}) in calls


def test_add_schedule_time_range_sends_post():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"created": True})

    server = make_server(handler)
    result = call(
        server,
        "add_schedule_time_range",
        {"name": "workhours", "hour": "08:00-17:00", "day": "1,15", "month": "1"},
    )
    assert not result.is_error
    assert seen["method"] == "POST"
    assert seen["path"] == "/api/v2/firewall/schedule/time_range"
    # v2 targets the schedule by name as parent_id and takes day/month as
    # integer arrays
    assert seen["body"] == {
        "parent_id": "workhours",
        "hour": "08:00-17:00",
        "day": [1, 15],
        "month": [1],
    }


def test_add_schedule_time_range_with_position():
    seen = {}

    def handler(request):
        seen["body"] = json.loads(request.content)
        return ok({"created": True})

    server = make_server(handler)
    result = call(
        server,
        "add_schedule_time_range",
        {"name": "workhours", "hour": "08:00-17:00", "position": "1,5"},
    )
    assert not result.is_error
    assert seen["body"] == {
        "parent_id": "workhours",
        "hour": "08:00-17:00",
        "position": [1, 5],
    }


def test_add_schedule_time_range_requires_day_and_month():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="day"):
        call(server, "add_schedule_time_range", {"name": "workhours", "hour": "08:00-17:00"})


def test_delete_schedule_time_range_with_confirm_calls_api():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v2/diagnostics/command_prompt":
            return ok({"output": "<xml>"})
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(
        server,
        "delete_schedule_time_range",
        {"name": "workhours", "time_range_id": "0", "confirm": True},
    )
    assert not result.is_error
    # v2 targets the range via parent_id and id query params
    assert (
        "DELETE",
        "/api/v2/firewall/schedule/time_range",
        {"parent_id": "workhours", "id": "0"},
    ) in calls
    assert ("POST", "/api/v2/diagnostics/command_prompt", {}) in calls


# -- virtual IPs -----------------------------------------------------------


def test_create_virtual_ip_sends_post_and_apply():
    calls = []

    def handler(request):
        body = json.loads(request.content) if request.content else None
        calls.append((request.method, request.url.path, body))
        return ok({"created": True})

    server = make_server(handler)
    result = call(
        server,
        "create_virtual_ip",
        {"mode": "ipalias", "interface": "wan", "subnet": "10.0.0.1/32"},
    )
    assert not result.is_error
    # v2 splits the CIDR into subnet + subnet_bits and applies after create
    assert (
        "POST",
        "/api/v2/firewall/virtual_ip",
        {"mode": "ipalias", "interface": "wan", "subnet": "10.0.0.1", "subnet_bits": 32},
    ) in calls
    assert ("POST", "/api/v2/firewall/virtual_ip/apply", None) in calls


def test_update_virtual_ip_sends_patch_with_id():
    calls = []

    def handler(request):
        body = json.loads(request.content) if request.content else None
        calls.append((request.method, request.url.path, body))
        return ok({"updated": True})

    server = make_server(handler)
    result = call(
        server,
        "update_virtual_ip",
        {"vip_id": "0", "description": "web", "subnet": "10.0.0.2/24"},
    )
    assert not result.is_error
    # v2 targets the item via an 'id' field in the body and applies after
    assert (
        "PATCH",
        "/api/v2/firewall/virtual_ip",
        {"id": "0", "descr": "web", "subnet": "10.0.0.2", "subnet_bits": 24},
    ) in calls
    assert ("POST", "/api/v2/firewall/virtual_ip/apply", None) in calls


def test_delete_virtual_ip_with_confirm_calls_api():
    calls = []

    def handler(request):
        body = json.loads(request.content) if request.content else None
        calls.append((request.method, request.url.path, dict(request.url.params), body))
        if request.url.path == "/api/v2/diagnostics/command_prompt":
            return ok({"output": "<xml>"})
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_virtual_ip", {"vip_id": "0", "confirm": True})
    assert not result.is_error
    # v2 targets the item via an id query param and applies immediately
    assert ("DELETE", "/api/v2/firewall/virtual_ip", {"id": "0", "apply": "true"}, {"id": 0}) in calls
    assert (
        "POST",
        "/api/v2/diagnostics/command_prompt",
        {},
        {"command": "cat /cf/conf/config.xml"},
    ) in calls
