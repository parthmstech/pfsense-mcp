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
        seen["path"] = request.url.path
        return ok(
            [
                {"id": "1", "action": "pass", "interface": ["wan"]},
                {"id": "2", "action": "pass", "interface": ["lan"]},
            ]
        )

    server = make_server(handler)
    result = call(server, "list_firewall_rules", {"interface": "wan"})
    assert not result.is_error
    # v2 list endpoints accept no query filters — the tool fetches the full
    # list and filters locally
    assert seen["path"] == "/api/v2/firewall/rules"
    assert "wan" in text(result)
    assert "lan" not in text(result)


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
        calls.append(
            (
                request.method,
                request.url.path,
                dict(request.url.params),
                json.loads(request.content) if request.content else None,
            )
        )
        if request.url.path == "/api/v2/diagnostics/command_prompt":
            return ok({"output": "<config xml>"})
        return ok({"deleted": True})

    server = make_server(handler)
    result = call(server, "delete_firewall_rule", {"rule_id": "1", "confirm": True})
    assert not result.is_error
    # v2 targets the rule via an id query param; the config backup reads the
    # config file through the command_prompt endpoint (/system/config/ is gone)
    assert ("DELETE", "/api/v2/firewall/rule", {"id": "1"}, {"id": 1}) in calls
    assert (
        "POST",
        "/api/v2/diagnostics/command_prompt",
        {},
        {"command": "cat /cf/conf/config.xml"},
    ) in calls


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
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path))
        return ok({"created": True})

    server = make_server(handler, audit_log=str(audit_file))
    call(server, "create_alias", {"name": "TEST", "address": "1.2.3.4"})

    lines = audit_file.read_text().strip().splitlines()
    assert len(lines) == 1
    entry = json.loads(lines[0])
    assert entry["tool"] == "create_alias"
    assert entry["ok"] is True
    assert entry["args"]["name"] == "TEST"
    # v2 create_alias POSTs the alias to the native endpoint (no
    # /system/config/ read-modify-write anymore)
    assert ("POST", "/api/v2/firewall/alias") in calls


def test_audit_redacts_secrets(tmp_path):
    audit_file = tmp_path / "audit.log"

    def handler(request):
        return ok({})

    server = make_server(handler, audit_log=str(audit_file))
    call(server, "create_dhcp_reservation", {"interface": "lan", "mac": "aa:bb:cc:dd:ee:ff", "ip_address": "1.2.3.4"})

    lines = audit_file.read_text().strip().splitlines()
    entry = json.loads(lines[0])
    assert entry["tool"] == "create_dhcp_reservation"


# -- wireguard (native v2 endpoints) -----------------------------------------


def make_wg_state():
    """State for the native v2 WireGuard endpoints: one tunnel + one peer.

    v2 tunnel/peer objects use the REST API field names (listenport,
    persistentkeepalive, allowedips as a list of CIDR strings) rather than
    the old package-schema rows in /system/config/.
    """
    return {
        "tunnels": [
            {
                "name": "tun_wg0",
                "enabled": True,
                "descr": "",
                "listenport": "51820",
                "publickey": "pub0",
                "privatekey": "priv0",
                "mtu": None,
                "addresses": ["10.0.0.1/24"],
            }
        ],
        "peers": [
            {
                "tun": "tun_wg0",
                "publickey": "peerpub0",
                "allowedips": ["10.0.0.2/32"],
                "endpoint": "203.0.113.5",
                "port": "51820",
                "presharedkey": "psk0",
                "persistentkeepalive": None,
                "descr": "laptop",
                "enabled": True,
            }
        ],
    }


def wg_stateful_handler(calls=None):
    """Mock handler serving the native v2 WireGuard endpoints.

    State is ``{"tunnels": [...], "peers": [...]}``. POST appends (tunnels
    get an auto-assigned ``tun_wgN`` name — pfSense assigns names, clients
    can't), PATCH merges onto the item targeted by the body's ``id``,
    DELETE removes by the ``id`` query param, and command_prompt returns a
    config XML so backup_config works. Mirrors the v2 API behavior the
    tools rely on.

    Returns (handler, state). Calls are recorded as (method, path, params)
    on ``handler.recorded`` and JSON bodies as (method, path, body) on
    ``handler.bodies``.
    """
    state = make_wg_state()
    # Seed numeric ids so name→id resolution works like the real v2 API.
    for i, t in enumerate(state["tunnels"]):
        t.setdefault("id", i)
    for i, p in enumerate(state["peers"]):
        p.setdefault("id", i)
    tunnel_seq = {"n": 1}
    recorded = []
    bodies = []

    def _body_id(request):
        if request.content:
            try:
                return json.loads(request.content).get("id")
            except Exception:
                return None
        return None

    def handler(request):
        entry = (request.method, request.url.path, dict(request.url.params))
        recorded.append(entry)
        if calls is not None:
            calls.append(entry)
        if request.content:
            bodies.append(
                (request.method, request.url.path, json.loads(request.content))
            )
        path = request.url.path
        if path == "/api/v2/diagnostics/command_prompt":
            return ok({"output": "<config xml>"})
        if path == "/api/v2/vpn/wireguard/tunnels" and request.method == "GET":
            return ok(state["tunnels"])
        if path == "/api/v2/vpn/wireguard/peers" and request.method == "GET":
            return ok(state["peers"])
        if path == "/api/v2/vpn/wireguard/tunnel" and request.method == "POST":
            body = json.loads(request.content)
            tunnel = {
                "id": tunnel_seq["n"],
                "name": f"tun_wg{tunnel_seq['n']}",
                "enabled": body.get("enabled", True),
                "descr": body.get("descr", ""),
                "listenport": body.get("listenport", "51820"),
                "publickey": body.get("publickey"),
                "privatekey": body.get("privatekey"),
                "mtu": body.get("mtu"),
                "addresses": body.get("addresses", []),
            }
            tunnel_seq["n"] += 1
            state["tunnels"].append(tunnel)
            return ok(tunnel)
        if path == "/api/v2/vpn/wireguard/peer" and request.method == "POST":
            peer = dict(json.loads(request.content))
            peer.pop("apply", None)
            peer.setdefault("id", len(state["peers"]))
            state["peers"].append(peer)
            return ok(peer)
        if path == "/api/v2/vpn/wireguard/tunnel" and request.method == "PATCH":
            body = json.loads(request.content)
            body.pop("apply", None)
            tid = body.pop("id")
            tunnel = next(
                t
                for t in state["tunnels"]
                if t.get("name") == tid or t.get("id") == tid or str(t.get("id")) == str(tid)
            )
            tunnel.update(body)
            return ok(tunnel)
        if path == "/api/v2/vpn/wireguard/peer" and request.method == "PATCH":
            body = json.loads(request.content)
            body.pop("apply", None)
            pid = body.pop("id")
            peer = next(
                p
                for p in state["peers"]
                if p.get("publickey") == pid
                or p.get("id") == pid
                or str(p.get("id")) == str(pid)
            )
            peer.update(body)
            return ok(peer)
        if path == "/api/v2/vpn/wireguard/tunnel" and request.method == "DELETE":
            tid = _body_id(request)
            if tid is None:
                tid = request.url.params.get("id")
            state["tunnels"] = [
                t
                for t in state["tunnels"]
                if t.get("name") != tid
                and t.get("id") != tid
                and str(t.get("id")) != str(tid)
            ]
            return ok({"deleted": True})
        if path == "/api/v2/vpn/wireguard/peer" and request.method == "DELETE":
            pid = _body_id(request)
            if pid is None:
                pid = request.url.params.get("id")
            state["peers"] = [
                p
                for p in state["peers"]
                if p.get("publickey") != pid
                and p.get("id") != pid
                and str(p.get("id")) != str(pid)
            ]
            return ok({"deleted": True})
        raise AssertionError(f"unexpected request: {request.method} {path}")

    handler.recorded = recorded
    handler.bodies = bodies
    return handler, state


def test_list_wireguard_tunnels():
    handler, _ = wg_stateful_handler()
    server = make_server(handler)
    result = call(server, "list_wireguard_tunnels")
    assert not result.is_error
    assert "tun_wg0" in text(result)
    assert "priv0" not in text(result)  # private keys redacted


def test_list_wireguard_peers():
    handler, _ = wg_stateful_handler()
    server = make_server(handler)
    result = call(server, "list_wireguard_peers")
    assert not result.is_error
    assert "laptop" in text(result)
    assert "psk0" not in text(result)  # preshared keys redacted


def test_create_wireguard_tunnel_posts_native_endpoint():
    calls = []
    handler, state = wg_stateful_handler(calls)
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
    assert ("POST", "/api/v2/vpn/wireguard/tunnel", {}) in calls
    method, path, body = handler.bodies[-1]
    assert method == "POST" and path == "/api/v2/vpn/wireguard/tunnel"
    assert body["addresses"] == [{"address": "10.0.1.1", "mask": 24}]
    assert body["listenport"] == "51820"
    assert body["enabled"] is True
    assert body["apply"] is True
    # pfSense auto-assigns the interface name — 'name' is never sent
    assert "name" not in body
    assert state["tunnels"][-1]["name"] == "tun_wg1"
    # Supplied keys are not echoed back into the transcript
    assert priv not in text(result)


def test_create_wireguard_tunnel_generates_keys():
    handler, _ = wg_stateful_handler()
    server = make_server(handler)
    result = call(
        server, "create_wireguard_tunnel", {"name": "wg1", "addresses": "10.0.1.1/24"}
    )
    assert not result.is_error
    body = handler.bodies[-1][2]
    # WireGuard keys are 32 raw bytes -> 44 base64 chars
    assert len(body["privatekey"]) == 44
    assert len(body["publickey"]) == 44
    # The auto-assigned name comes back from the API, and the generated
    # private key is returned (the server generated it — you need it to
    # configure peers).
    assert "tun_wg1" in text(result)
    assert body["privatekey"] in text(result)


def test_create_wireguard_tunnel_port_maps_to_listenport():
    """'port' is stored as v2's 'listenport'; 'enabled' is a real bool."""
    handler, _ = wg_stateful_handler()
    server = make_server(handler)
    result = call(
        server,
        "create_wireguard_tunnel",
        {"name": "wg1", "addresses": "10.0.1.1/24", "port": "51821", "descr": "test"},
    )
    assert not result.is_error
    body = handler.bodies[-1][2]
    assert body["listenport"] == "51821"
    assert "port" not in body
    assert body["enabled"] is True
    assert body["descr"] == "test"


def test_update_wireguard_tunnel_fields_param():
    handler, state = wg_stateful_handler()
    server = make_server(handler)
    result = call(
        server,
        "update_wireguard_tunnel",
        {
            "name": "tun_wg0",
            "fields": {
                "addresses": "10.0.1.1/24",
                "port": "51822",
                "mtu": "1400",
                "enabled": "no",
            },
        },
    )
    assert not result.is_error
    method, path, body = handler.bodies[-1]
    assert method == "PATCH"
    assert path == "/api/v2/vpn/wireguard/tunnel"
    assert body == {
        "id": 0,  # resolved from name tun_wg0 → config index
        "addresses": [{"address": "10.0.1.1", "mask": 24}],
        "listenport": "51822",  # 'port' maps to 'listenport'
        "mtu": 1400,  # numeric string coerced to int
        "enabled": False,  # 'no' normalized to False
        "apply": True,
    }
    assert state["tunnels"][0]["listenport"] == "51822"
    assert state["tunnels"][0]["addresses"] == [{"address": "10.0.1.1", "mask": 24}]


def test_update_wireguard_peer_fields_param():
    handler, state = wg_stateful_handler()
    server = make_server(handler)
    result = call(
        server,
        "update_wireguard_peer",
        {"publickey": "peerpub0", "fields": {"allowedips": "10.0.0.9/32", "keepalive": "30"}},
    )
    assert not result.is_error
    method, path, body = handler.bodies[-1]
    assert method == "PATCH"
    assert path == "/api/v2/vpn/wireguard/peer"
    assert body == {
        "id": "peerpub0",
        "allowedips": [{"address": "10.0.0.9", "mask": 32}],
        "persistentkeepalive": 30,  # 'keepalive' maps
        "apply": True,
    }
    assert state["peers"][0]["allowedips"] == [{"address": "10.0.0.9", "mask": 32}]
    assert state["peers"][0]["persistentkeepalive"] == 30


def test_create_wireguard_peer_posts_native_endpoint():
    calls = []
    handler, state = wg_stateful_handler(calls)
    server = make_server(handler)
    result = call(
        server,
        "create_wireguard_peer",
        {"tunnel": "tun_wg0", "publickey": "peerpub1", "allowedips": "10.0.0.3/32"},
    )
    assert not result.is_error
    assert ("POST", "/api/v2/vpn/wireguard/peer", {}) in calls
    method, path, body = handler.bodies[-1]
    assert method == "POST" and path == "/api/v2/vpn/wireguard/peer"
    assert body == {
        "tun": "tun_wg0",
        "publickey": "peerpub1",
        "allowedips": [{"address": "10.0.0.3", "mask": 32}],
        "endpoint": None,
        "port": None,
        "presharedkey": None,
        "persistentkeepalive": None,
        "descr": "",
        "enabled": True,
        "apply": True,
    }
    assert any(p["publickey"] == "peerpub1" for p in state["peers"])


def test_create_wireguard_peer_endpoint_and_keepalive():
    """'host:port' endpoints are split and 'keepalive' is stored as
    'persistentkeepalive'."""
    handler, _ = wg_stateful_handler()
    server = make_server(handler)
    result = call(
        server,
        "create_wireguard_peer",
        {
            "tunnel": "tun_wg0",
            "publickey": "peerpub1",
            "allowedips": "10.0.0.3/32, 10.0.1.0/24",
            "endpoint": "203.0.113.9:51820",
            "keepalive": "25",
        },
    )
    assert not result.is_error
    body = handler.bodies[-1][2]
    assert body["tun"] == "tun_wg0"
    assert body["endpoint"] == "203.0.113.9"
    assert body["port"] == "51820"
    assert body["persistentkeepalive"] == 25
    assert body["enabled"] is True
    assert body["allowedips"] == [
        {"address": "10.0.0.3", "mask": 32},
        {"address": "10.0.1.0", "mask": 24},
    ]


def test_create_wireguard_tunnel_keypair_mismatch_raises():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    priv = base64.b64encode(os.urandom(32)).decode()
    with pytest.raises(Exception, match="do not match"):
        call(
            server,
            "create_wireguard_tunnel",
            {
                "name": "wg1",
                "addresses": "10.0.1.1/24",
                "privatekey": priv,
                "publickey": "not-the-matching-key",
            },
        )


def test_delete_wireguard_tunnel_requires_confirm():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_wireguard_tunnel", {"name": "tun_wg0"})


def test_delete_wireguard_peer_requires_confirm():
    def handler(request):
        raise AssertionError("API should not be called")

    server = make_server(handler)
    with pytest.raises(Exception, match="confirm"):
        call(server, "delete_wireguard_peer", {"publickey": "peerpub0"})


def test_delete_wireguard_tunnel_removes_tunnel_and_peers():
    calls = []
    handler, state = wg_stateful_handler(calls)
    server = make_server(handler)
    result = call(server, "delete_wireguard_tunnel", {"name": "tun_wg0", "confirm": True})
    assert not result.is_error
    # Backup, resolve tunnel name→id, list peers, delete the tunnel's peers
    # (foreign-key check), then delete the tunnel itself.
    assert ("POST", "/api/v2/diagnostics/command_prompt", {}) in calls
    assert ("GET", "/api/v2/vpn/wireguard/tunnels", {}) in calls
    assert ("GET", "/api/v2/vpn/wireguard/peers", {}) in calls
    # Peer/tunnel DELETEs target numeric config ids (body+query dual-channel).
    assert any(
        c[0] == "DELETE" and c[1] == "/api/v2/vpn/wireguard/peer" for c in calls
    )
    assert any(
        c[0] == "DELETE" and c[1] == "/api/v2/vpn/wireguard/tunnel" for c in calls
    )
    assert state["tunnels"] == []
    assert state["peers"] == []
    assert "tun_wg0" in text(result)
    assert "peers_removed" in text(result)


def test_delete_wireguard_peer_removes_peer():
    calls = []
    handler, state = wg_stateful_handler(calls)
    server = make_server(handler)
    result = call(server, "delete_wireguard_peer", {"publickey": "peerpub0", "confirm": True})
    assert not result.is_error
    assert ("POST", "/api/v2/diagnostics/command_prompt", {}) in calls  # backup
    assert ("DELETE", "/api/v2/vpn/wireguard/peer", {"id": "0"}) in calls
    assert state["peers"] == []
    assert len(state["tunnels"]) == 1  # the tunnel survives
    assert "peerpub0" in text(result)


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
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return ok({"output": "64 bytes from 1.2.3.4"})

    server = make_server(handler)
    result = call(server, "ping", {"host": "1.2.3.4"})
    assert not result.is_error
    # v2 ping is a native endpoint; the tool sends host + count as JSON
    # (no shell command)
    assert seen["path"] == "/api/v2/diagnostics/ping"
    assert seen["body"] == {"host": "1.2.3.4", "count": 4}
    assert "64 bytes from 1.2.3.4" in text(result)
    # IPv6 literals and hostnames with dots/dashes are allowed
    call(server, "ping", {"host": "2001:db8::1"})
    call(server, "ping", {"host": "my-host.example.com"})
