"""Diagnostics tool tests: WOL and arbitrary shell commands."""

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


# -- WOL --------------------------------------------------------------------


def test_wol_send_sends_mac_and_interface():
    captured = {}

    def handler(request):
        assert request.method == "POST"
        assert request.url.path == "/api/v1/services/wol/send/"
        captured["body"] = json.loads(request.content)
        return ok({"status": "ok"})

    server = make_server(handler)
    result = call(server, "wol_send", {"mac": "aa:bb:cc:dd:ee:ff", "interface": "lan"})
    assert not result.is_error
    # v1's contract requires 'interface' and 'mac'
    assert captured["body"] == {"mac": "aa:bb:cc:dd:ee:ff", "interface": "lan"}


def test_wol_send_requires_interface():
    # v1's contract requires 'interface' — the tool rejects calls without it.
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
    assert calls == [("POST", "/api/v1/diagnostics/command_prompt/")]
    assert "command output" in text(result)


def test_run_command_sends_shell_cmd_in_body():
    captured = {}

    def handler(request):
        captured["body"] = json.loads(request.content)
        return ok({"output": "done"})

    server = make_server(handler)
    result = call(server, "run_command", {"shell_cmd": "uptime", "confirm": True})
    assert not result.is_error
    assert captured["body"] == {"shell_cmd": "uptime"}


def test_run_command_without_confirm_does_not_backup_or_execute():
    calls = []

    def handler(request):
        calls.append(request)
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "run_command", {"shell_cmd": "shutdown"})
    assert calls == []
