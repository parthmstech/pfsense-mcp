"""Diagnostics tool tests: ping, traceroute, DNS lookup, WOL, shell commands."""

import json

import httpx
import pytest

from mcp.server import MCPServer

from pfsense_mcp.client import PfSenseClient
from pfsense_mcp.config import Config
from pfsense_mcp.safety import Safety, ToolContext
from pfsense_mcp.tools import diagnostics

from test_tools import call, ok, text


def make_server(handler, **cfg_kwargs):
    cfg = Config(url="https://pfsense.test", api_key="test-key", **cfg_kwargs)
    client = PfSenseClient(cfg, transport=httpx.MockTransport(handler))
    safety = Safety(cfg)
    ctx = ToolContext(client=client, safety=safety, config=cfg)
    mcp = MCPServer("pfsense-mcp", version="0.1.0")
    diagnostics.register(mcp, ctx)
    return mcp


# -- ping --------------------------------------------------------------------


def test_ping_posts_host_and_count():
    captured = {}

    def handler(request):
        assert request.method == "POST"
        assert request.url.path == "/api/v2/diagnostics/ping"
        captured["body"] = json.loads(request.content)
        return ok({"output": "64 bytes from 1.2.3.4", "result_code": 0})

    server = make_server(handler)
    result = call(server, "ping", {"host": "1.2.3.4", "count": 2})
    assert not result.is_error
    assert captured["body"] == {"host": "1.2.3.4", "count": 2}
    assert "64 bytes from 1.2.3.4" in text(result)


def test_ping_defaults_count():
    captured = {}

    def handler(request):
        captured["body"] = json.loads(request.content)
        return ok({"output": "ok", "result_code": 0})

    server = make_server(handler)
    call(server, "ping", {"host": "8.8.8.8"})
    assert captured["body"] == {"host": "8.8.8.8", "count": 4}


# -- traceroute / DNS lookup ------------------------------------------------


def test_traceroute_posts_command():
    captured = {}

    def handler(request):
        assert request.method == "POST"
        assert request.url.path == "/api/v2/diagnostics/command_prompt"
        captured["body"] = json.loads(request.content)
        return ok({"output": "traceroute output"})

    server = make_server(handler)
    result = call(server, "traceroute", {"host": "1.2.3.4", "max_hops": 10})
    assert not result.is_error
    assert captured["body"] == {"command": "traceroute -n -q 1 -w 2 -m 10 1.2.3.4"}
    assert "traceroute output" in text(result)


def test_dns_lookup_posts_command():
    captured = {}

    def handler(request):
        assert request.method == "POST"
        assert request.url.path == "/api/v2/diagnostics/command_prompt"
        captured["body"] = json.loads(request.content)
        return ok({"output": "example.com has address 93.184.216.34"})

    server = make_server(handler)
    result = call(server, "dns_lookup", {"host": "example.com"})
    assert not result.is_error
    assert captured["body"] == {"command": "host example.com"}
    assert "93.184.216.34" in text(result)


# -- WOL --------------------------------------------------------------------


def test_wol_send_sends_mac_and_interface():
    captured = {}

    def handler(request):
        assert request.method == "POST"
        assert request.url.path == "/api/v2/services/wake_on_lan/send"
        captured["body"] = json.loads(request.content)
        return ok({"status": "ok"})

    server = make_server(handler)
    result = call(server, "wol_send", {"mac": "aa:bb:cc:dd:ee:ff", "interface": "lan"})
    assert not result.is_error
    # v2 renames the field to 'mac_addr' and requires 'interface'
    assert captured["body"] == {"mac_addr": "aa:bb:cc:dd:ee:ff", "interface": "lan"}


def test_wol_send_requires_interface():
    # v2's contract requires 'interface' — the tool rejects calls without it.
    server = make_server(lambda request: ok({"status": "ok"}))
    with pytest.raises(Exception, match="interface"):
        call(server, "wol_send", {"mac": "aa:bb:cc:dd:ee:ff"})


# -- run_command ------------------------------------------------------------


def test_run_command_without_confirm_is_refused():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "run_command", {"shell_cmd": "rm -rf /etc"})


def test_run_command_with_confirm_calls_command_prompt_without_backup():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path))
        return ok({"output": "command output"})

    server = make_server(handler)
    result = call(server, "run_command", {"shell_cmd": "ls -la", "confirm": True})
    assert not result.is_error
    # exactly one call, to the command prompt endpoint — no config backup
    assert calls == [("POST", "/api/v2/diagnostics/command_prompt")]
    assert "command output" in text(result)


def test_run_command_sends_shell_cmd_in_body():
    captured = {}

    def handler(request):
        captured["body"] = json.loads(request.content)
        return ok({"output": "done"})

    server = make_server(handler)
    result = call(server, "run_command", {"shell_cmd": "uptime", "confirm": True})
    assert not result.is_error
    # v2's contract names the field 'command'
    assert captured["body"] == {"command": "uptime"}


def test_run_command_without_confirm_does_not_backup_or_execute():
    calls = []

    def handler(request):
        calls.append(request)
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "run_command", {"shell_cmd": "shutdown"})
    assert calls == []
