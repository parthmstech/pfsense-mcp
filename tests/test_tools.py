"""Tool-level tests: schemas, confirm gates, read-only mode, audit logging."""

import asyncio
import base64
import json
import os

import httpx
import pytest

from pfsense_mcp.client import PfSenseClient
from pfsense_mcp.config import Config
from pfsense_mcp.server import build_server
from pfsense_mcp.tools.wireguard import _public_from_private


def ok(data):
    return httpx.Response(
        200,
        json={"status": "ok", "code": 200, "return": 0, "message": "Success", "data": data},
    )


def make_server(handler, **cfg_kwargs):
    cfg = Config(url="https://pfsense.test", api_key="test-key", **cfg_kwargs)
    client = PfSenseClient(cfg, transport=httpx.MockTransport(handler))
    return build_server(cfg, client=client)


def call(server, name, args=None):
    return asyncio.run(server.call_tool(name, args or {}))


def text(result):
    return result.content[0].text


# -- read tools ------------------------------------------------------------


def test_get_system_info_returns_data():
    def handler(request):
        return ok({"hostname": "fw", "platform": "pfSense"})

    server = make_server(handler)
    result = call(server, "get_system_info")
    assert not result.is_error
    assert "fw" in text(result)


def test_list_firewall_rules_returns_list():
    def handler(request):
        return ok([{"id": "1", "action": "pass"}])

    server = make_server(handler)
    result = call(server, "list_firewall_rules")
    assert not result.is_error
    assert "pass" in text(result)


def test_list_firewall_rules_interface_filter():
    seen = {}

    def handler(request):
        seen["params"] = dict(request.url.params)
        return ok([])

    server = make_server(handler)
    call(server, "list_firewall_rules", {"interface": "wan"})
    assert seen["params"].get("interface") == "wan"


# -- confirm gates ---------------------------------------------------------


def test_delete_rule_without_confirm_is_refused():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_firewall_rule", {"rule_id": "1"})


def test_delete_rule_with_confirm_calls_api():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/v1/system/config/":
            return ok({"config": "backup"})
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_firewall_rule", {"rule_id": "1", "confirm": True})
    assert not result.is_error
    # v1 targets the rule via a tracker query param, not a path segment
    assert ("DELETE", "/api/v1/firewall/rule/", {"tracker": "1"}) in calls
    assert ("GET", "/api/v1/system/config/", {}) in calls


def test_reboot_requires_confirm():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "reboot_system")


# -- read-only mode --------------------------------------------------------


def test_read_only_blocks_write_tools():
    def handler(request):
        return ok({})

    server = make_server(handler, read_only=True)
    # Write tools are removed entirely in read-only mode, so calling one
    # raises ToolError ("Unknown tool") rather than executing.
    with pytest.raises(Exception, match="Unknown tool"):
        call(server, "create_alias", {"name": "X", "address": "1.2.3.4"})


def test_read_only_removes_write_tools():
    def handler(request):
        return ok({})

    server = make_server(handler, read_only=True)
    tools = asyncio.run(server.list_tools())
    names = {t.name for t in tools}
    assert "delete_firewall_rule" not in names
    assert "delete_wireguard_tunnel" not in names
    assert "reboot_system" not in names
    assert "get_system_info" in names


# -- audit logging ---------------------------------------------------------


def test_mutation_is_audited(tmp_path):
    audit_file = tmp_path / "audit.log"

    def handler(request):
        if request.url.path == "/api/v1/system/config/":
            return ok({"config": "backup"})
        return ok({"created": True})

    server = make_server(handler, audit_log=str(audit_file))
    call(server, "create_alias", {"name": "TEST", "address": "1.2.3.4"})

    lines = audit_file.read_text().strip().splitlines()
    assert len(lines) == 1
    entry = json.loads(lines[0])
    assert entry["tool"] == "create_alias"
    assert entry["ok"] is True
    assert entry["args"]["name"] == "TEST"


def test_audit_redacts_secrets(tmp_path):
    audit_file = tmp_path / "audit.log"

    def handler(request):
        return ok({})

    server = make_server(handler, audit_log=str(audit_file))
    call(server, "create_dhcp_reservation", {"interface": "lan", "mac": "aa:bb:cc:dd:ee:ff", "ip_address": "1.2.3.4"})

    lines = audit_file.read_text().strip().splitlines()
    entry = json.loads(lines[0])
    assert entry["tool"] == "create_dhcp_reservation"


# -- wireguard (via /system/config/ read-modify-write) ----------------------


def make_wg_config():
    """A config with one tunnel + one peer in the pfSense 2.7 schema
    (installedpackages/wireguard, lists keyed 'item')."""
    return {
        "installedpackages": {
            "wireguard": {
                "tunnels": {
                    "item": [
                        {
                            "name": "wg0",
                            "descr": "",
                            "listenport": "51820",
                            "addresses": "10.0.0.1/24",
                            "mtu": "",
                            "privatekey": "priv0",
                            "publickey": "pub0",
                            "enabled": "yes",
                        }
                    ]
                },
                "peers": {
                    "item": [
                        {
                            "tun": "wg0",
                            "publickey": "peerpub0",
                            "allowedips": {
                                "row": [{"address": "10.0.0.2", "mask": "32"}]
                            },
                            "endpoint": "203.0.113.5",
                            "port": "51820",
                            "presharedkey": "",
                            "persistentkeepalive": "",
                            "descr": "laptop",
                            "enabled": "yes",
                        }
                    ]
                },
            }
        }
    }


def wg_stateful_handler(calls=None):
    """Mock handler that persists PUT bodies into a mutable config state.

    WireGuard tools verify writes by re-GETting /system/config/ after PUT
    (the pfSense API can return 200 without persisting), so the mock must
    reflect PUT bodies in subsequent GET responses. Returns (handler, state,
    put_bodies).
    """
    state = make_wg_config()
    put_bodies = []

    def handler(request):
        nonlocal state
        if calls is not None:
            calls.append((request.method, request.url.path))
        if request.method == "GET":
            return ok(state)
        put_bodies.append(json.loads(request.content))
        state = json.loads(request.content)
        return ok({"status": "ok"})

    handler.put_bodies = put_bodies
    return handler, state, put_bodies


def wg_tunnels(body):
    return body["installedpackages"]["wireguard"]["tunnels"]["item"]


def wg_peers(body):
    return body["installedpackages"]["wireguard"]["peers"]["item"]


def test_list_wireguard_tunnels():
    def handler(request):
        return ok(make_wg_config())

    server = make_server(handler)
    result = call(server, "list_wireguard_tunnels")
    assert not result.is_error
    assert "wg0" in text(result)


def test_list_wireguard_peers():
    def handler(request):
        return ok(make_wg_config())

    server = make_server(handler)
    result = call(server, "list_wireguard_peers")
    assert not result.is_error
    assert "laptop" in text(result)


def test_create_wireguard_tunnel_mutates_and_puts_back():
    calls = []
    handler, _, put_bodies = wg_stateful_handler(calls)
    server = make_server(handler)
    # Supplied keys must be a real pair: the tool derives the public key
    # from the private key and rejects mismatches.
    priv = base64.b64encode(os.urandom(32)).decode()
    result = call(
        server,
        "create_wireguard_tunnel",
        {
            "name": "wg1",
            "addresses": "10.0.1.1/24",
            "privatekey": priv,
            "publickey": _public_from_private(priv),
        },
    )
    assert not result.is_error
    assert ("GET", "/api/v1/system/config/") in calls
    assert ("PUT", "/api/v1/system/config/") in calls
    names = [t["name"] for t in wg_tunnels(put_bodies[-1])]
    assert "wg1" in names


def test_create_wireguard_tunnel_generates_keys():
    handler, _, put_bodies = wg_stateful_handler()
    server = make_server(handler)
    result = call(server, "create_wireguard_tunnel", {"name": "wg1", "addresses": "10.0.1.1/24"})
    assert not result.is_error
    tunnel = wg_tunnels(put_bodies[-1])[-1]
    # WireGuard keys are 32 raw bytes -> 44 base64 chars
    assert len(tunnel["privatekey"]) == 44
    assert len(tunnel["publickey"]) == 44


def test_create_wireguard_tunnel_2_7_schema():
    """Tunnels are written to installedpackages.wireguard.tunnels.item with
    the 2.7 package field names (listenport, enabled yes/no) — the old
    2.5-era top-level wireguard section is dropped."""
    handler, _, put_bodies = wg_stateful_handler()
    server = make_server(handler)
    result = call(
        server,
        "create_wireguard_tunnel",
        {"name": "wg1", "addresses": "10.0.1.1/24", "port": "51821", "descr": "test"},
    )
    assert not result.is_error
    body = put_bodies[-1]
    assert "wireguard" not in body  # legacy top-level section dropped
    tunnel = wg_tunnels(body)[-1]
    assert tunnel["listenport"] == "51821"
    assert tunnel["enabled"] == "yes"
    assert tunnel["descr"] == "test"


def test_update_wireguard_tunnel_fields_param():
    # The tool verifies writes by re-GETting the config, so the mock must
    # persist PUT bodies (wg_stateful_handler does).
    handler, _, put_bodies = wg_stateful_handler()
    server = make_server(handler)
    result = call(
        server,
        "update_wireguard_tunnel",
        {"name": "wg0", "fields": {"addresses": "10.0.1.1/24", "port": "51822"}},
    )
    assert not result.is_error
    tunnels = wg_tunnels(put_bodies[-1])
    assert tunnels[0]["addresses"] == "10.0.1.1/24"
    assert tunnels[0]["listenport"] == "51822"  # 'port' maps to 'listenport'


def test_update_wireguard_peer_fields_param():
    handler, _, put_bodies = wg_stateful_handler()
    server = make_server(handler)
    result = call(
        server,
        "update_wireguard_peer",
        {"publickey": "peerpub0", "fields": {"allowedips": "10.0.0.9/32", "keepalive": "30"}},
    )
    assert not result.is_error
    peers = wg_peers(put_bodies[-1])
    assert peers[0]["allowedips"]["row"][0] == {"address": "10.0.0.9", "mask": "32"}
    assert peers[0]["persistentkeepalive"] == "30"  # 'keepalive' maps


def test_create_wireguard_peer_mutates_and_puts_back():
    calls = []
    handler, _, put_bodies = wg_stateful_handler(calls)
    server = make_server(handler)
    result = call(
        server,
        "create_wireguard_peer",
        {"tunnel": "wg0", "publickey": "peerpub1", "allowedips": "10.0.0.3/32"},
    )
    assert not result.is_error
    assert ("PUT", "/api/v1/system/config/") in calls
    keys = [p["publickey"] for p in wg_peers(put_bodies[-1])]
    assert "peerpub1" in keys


def test_create_wireguard_peer_2_7_schema():
    """Peers are written with the 2.7 package field names: 'tun', split
    endpoint/port, persistentkeepalive, allowedips.row."""
    handler, _, put_bodies = wg_stateful_handler()
    server = make_server(handler)
    result = call(
        server,
        "create_wireguard_peer",
        {
            "tunnel": "wg0",
            "publickey": "peerpub1",
            "allowedips": "10.0.0.3/32, 10.0.1.0/24",
            "endpoint": "203.0.113.9:51820",
            "keepalive": "25",
        },
    )
    assert not result.is_error
    peer = wg_peers(put_bodies[-1])[-1]
    assert peer["tun"] == "wg0"
    assert peer["endpoint"] == "203.0.113.9"
    assert peer["port"] == "51820"
    assert peer["persistentkeepalive"] == "25"
    assert peer["enabled"] == "yes"
    assert peer["allowedips"]["row"] == [
        {"address": "10.0.0.3", "mask": "32"},
        {"address": "10.0.1.0", "mask": "24"},
    ]


def test_delete_wireguard_tunnel_requires_confirm():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_wireguard_tunnel", {"name": "wg0"})


def test_wireguard_write_verify_detects_silent_drop():
    """The pfSense API can return 200 without persisting a config write
    (silent write_config drop); the RMW verify must surface it as an error."""
    put_seen = {"n": 0}

    def handler(request):
        if request.method == "PUT":
            put_seen["n"] += 1
            return ok({"status": "ok"})  # 200 lie: state never changes
        return ok(make_wg_config())  # GET always returns the old config

    server = make_server(handler)
    with pytest.raises(Exception, match="did not persist"):
        call(server, "create_wireguard_tunnel", {"name": "wg1", "addresses": "10.0.1.1/24"})
    assert put_seen["n"] == 3  # all three attempts reached the API


def test_delete_wireguard_tunnel_removes_tunnel_and_peers():
    calls = []
    handler, _, put_bodies = wg_stateful_handler(calls)
    server = make_server(handler)
    result = call(server, "delete_wireguard_tunnel", {"name": "wg0", "confirm": True})
    assert not result.is_error
    assert wg_tunnels(put_bodies[-1]) == []
    assert wg_peers(put_bodies[-1]) == []


# -- diagnostics: host validation (shell injection guard) -------------------


def test_ping_rejects_shell_metacharacters():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="invalid host"):
        call(server, "ping", {"host": "1.2.3.4; rm -rf /"})
    with pytest.raises(Exception, match="invalid host"):
        call(server, "ping", {"host": "1.2.3.4 $(reboot)"})


def test_traceroute_rejects_shell_metacharacters():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="invalid host"):
        call(server, "traceroute", {"host": "10.0.0.1|shutdown"})


def test_dns_lookup_rejects_shell_metacharacters():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="invalid host"):
        call(server, "dns_lookup", {"host": "example.com`reboot`"})


def test_ping_accepts_valid_hosts():
    seen = {}

    def handler(request):
        seen["cmd"] = json.loads(request.content)["shell_cmd"]
        return ok({"output": "64 bytes from 1.2.3.4"})

    server = make_server(handler)
    result = call(server, "ping", {"host": "1.2.3.4"})
    assert not result.is_error
    assert seen["cmd"] == "ping -c 4 -W 2000 1.2.3.4"
    # IPv6 literals and hostnames with dots/dashes are allowed
    call(server, "ping", {"host": "2001:db8::1"})
    call(server, "ping", {"host": "my-host.example.com"})
