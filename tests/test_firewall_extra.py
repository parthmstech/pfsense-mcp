"""Extra firewall tool tests: flush, sort, states, schedules, virtual IPs."""

import json

import pytest

from test_tools import make_server, call, text, ok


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
        calls.append((request.method, request.url.path, body))
        if request.url.path == "/api/v1/system/config/":
            return ok({"config": "backup"})
        return ok({"flushed": True})

    server = make_server(handler)
    result = call(server, "flush_firewall_rules", {"confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v1/firewall/rule/flush/", None) in calls
    assert ("GET", "/api/v1/system/config/", None) in calls


def test_sort_firewall_rules_sends_put():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"sorted": True})

    server = make_server(handler)
    result = call(server, "sort_firewall_rules", {"field": "tracker"})
    assert not result.is_error
    assert seen["method"] == "PUT"
    assert seen["path"] == "/api/v1/firewall/rule/sort/"
    # the v1 contract's required body field is 'field', not 'rules'
    assert seen["body"] == {"field": "tracker", "option": "natural", "dry_run": False}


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
        if request.url.path == "/api/v1/system/config/":
            return ok({"config": "backup"})
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_firewall_states", {"confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v1/firewall/states/", {"reset": "true"}) in calls
    assert ("GET", "/api/v1/system/config/", {}) in calls


def test_update_firewall_states_size_sends_put():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(server, "update_firewall_states_size", {"maximumstates": "500000"})
    assert not result.is_error
    assert seen["method"] == "PUT"
    assert seen["path"] == "/api/v1/firewall/states/size/"
    # the v1 contract's required body field is 'maximumstates'
    assert seen["body"] == {"maximumstates": "500000"}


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
    assert seen["path"] == "/api/v1/firewall/schedule/"
    assert seen["body"] == {
        "name": "workhours",
        "timerange": [{"start": "09:00", "stop": "17:00", "day": "mon"}],
        "descr": "9-5",
    }


def test_update_schedule_sends_put_with_name():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(server, "update_schedule", {"name": "workhours", "description": "new"})
    assert not result.is_error
    assert seen["method"] == "PUT"
    assert seen["path"] == "/api/v1/firewall/schedule/"
    # v1 targets schedules by name, not id
    assert seen["body"] == {"name": "workhours", "descr": "new"}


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
        if request.url.path == "/api/v1/system/config/":
            return ok({"config": "backup"})
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_schedule", {"name": "workhours", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v1/firewall/schedule/", {"name": "workhours"}) in calls
    assert ("GET", "/api/v1/system/config/", {}) in calls


def test_add_schedule_time_range_sends_post():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"created": True})

    server = make_server(handler)
    result = call(server, "add_schedule_time_range", {"name": "workhours", "hour": "08:00-17:00"})
    assert not result.is_error
    assert seen["method"] == "POST"
    assert seen["path"] == "/api/v1/firewall/schedule/time_range/"
    assert seen["body"] == {"name": "workhours", "hour": "08:00-17:00"}


def test_delete_schedule_time_range_with_confirm_calls_api():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v1/system/config/":
            return ok({"config": "backup"})
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(
        server,
        "delete_schedule_time_range",
        {"name": "workhours", "time_range_id": "0", "confirm": True},
    )
    assert not result.is_error
    assert (
        "DELETE",
        "/api/v1/firewall/schedule/time_range/",
        {"name": "workhours", "id": "0"},
    ) in calls
    assert ("GET", "/api/v1/system/config/", {}) in calls


# -- virtual IPs -----------------------------------------------------------


def test_create_virtual_ip_sends_post():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"created": True})

    server = make_server(handler)
    result = call(
        server,
        "create_virtual_ip",
        {"mode": "ipalias", "interface": "wan", "subnet": "10.0.0.1/32"},
    )
    assert not result.is_error
    assert seen["method"] == "POST"
    assert seen["path"] == "/api/v1/firewall/virtual_ip/"
    assert seen["body"] == {"mode": "ipalias", "interface": "wan", "subnet": "10.0.0.1/32"}


def test_update_virtual_ip_sends_put_with_id():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"updated": True})

    server = make_server(handler)
    result = call(server, "update_virtual_ip", {"vip_id": "0", "description": "web"})
    assert not result.is_error
    assert seen["method"] == "PUT"
    assert seen["path"] == "/api/v1/firewall/virtual_ip/"
    assert seen["body"] == {"id": "0", "descr": "web"}


def test_delete_virtual_ip_with_confirm_calls_api():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v1/system/config/":
            return ok({"config": "backup"})
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_virtual_ip", {"vip_id": "0", "confirm": True})
    assert not result.is_error
    assert ("DELETE", "/api/v1/firewall/virtual_ip/", {"id": "0"}) in calls
    assert ("GET", "/api/v1/system/config/", {}) in calls
