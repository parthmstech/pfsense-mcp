#!/usr/bin/env python3
"""Live integration test: exercise the MCP server tools against a real pfSense.

Run against a disposable test router (e.g. through an SSH tunnel):

    PFSENSE_URL=https://127.0.0.1:8443 \
    PFSENSE_API_KEY="<opaque-v2-key>" \
    uv run python scripts/live_integration_test.py

Read tools are exercised against the live router; write tools create and
clean up test objects on the router. reboot_system runs last (use a
disposable router) and the script waits for it to come back.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import re
import sys
import tempfile

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ENV = {
    "PFSENSE_URL": os.environ.get("PFSENSE_URL", "https://127.0.0.1:8443"),
    "PFSENSE_API_KEY": os.environ.get("PFSENSE_API_KEY"),
    "PFSENSE_VERIFY_SSL": "false",
}

if not ENV["PFSENSE_API_KEY"]:
    sys.exit(
        "PFSENSE_API_KEY is required (v2 key: a single opaque string). "
        "Set it in the environment — never commit a real key."
    )

PASS = 0
FAIL = 0


def text(result) -> str:
    """Join all content blocks — the MCP SDK flattens list returns into
    one block per item, so content[0] alone would truncate the output."""
    if not result.content:
        return ""
    return "\n".join(c.text for c in result.content if hasattr(c, "text"))


def check(name: str, ok: bool, detail: str = "") -> None:
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"  ✅ {name}")
    else:
        FAIL += 1
        print(f"  ❌ {name} {detail}")


async def spawn(env_extra: dict | None = None) -> tuple:
    """Spawn an MCP server subprocess with optional extra env vars."""
    env = {**os.environ, **ENV, **(env_extra or {})}
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "pfsense_mcp.server"],
        env=env,
    )
    client = stdio_client(params)
    read, write = await client.__aenter__()
    session = ClientSession(read, write)
    await session.__aenter__()
    await session.initialize()
    return client, session


async def close(client, session) -> None:
    await session.__aexit__(None, None, None)
    await client.__aexit__(None, None, None)


async def main() -> int:
    client, session = await spawn()
    tools = await session.list_tools()
    names = [t.name for t in tools.tools]
    print(f"### {len(names)} tools registered")
    check("wireguard tools present", "list_wireguard_tunnels" in names)
    check("firewall tools present", "list_firewall_rules" in names)
    check("diagnostics tools present", "ping" in names)

    # -- read tools ---------------------------------------------------------
    r = await session.call_tool("get_system_version", {})
    txt = text(r)
    check("get_system_version", "2.8.1" in txt, txt[:120])

    r = await session.call_tool("get_system_info", {})
    txt = text(r)
    check("get_system_info", "QEMU" in txt, txt[:120])

    r = await session.call_tool("list_interfaces", {})
    txt = text(r)
    check("list_interfaces", "wan" in txt and "lan" in txt, txt[:120])

    r = await session.call_tool("list_firewall_rules", {})
    check("list_firewall_rules", not r.is_error, text(r)[:120])

    r = await session.call_tool("list_aliases", {})
    check("list_aliases", not r.is_error)

    r = await session.call_tool("list_dhcp_leases", {})
    check("list_dhcp_leases", not r.is_error)

    r = await session.call_tool("list_gateways", {})
    check("list_gateways", not r.is_error, text(r)[:120])

    r = await session.call_tool("list_services", {})
    txt = text(r)
    check("list_services", "unbound" in txt, txt[:120])

    r = await session.call_tool("get_dns_settings", {})
    check("get_dns_settings", not r.is_error, text(r)[:120])

    r = await session.call_tool("ping", {"host": "192.168.1.1"})
    txt = text(r)
    check("ping", "bytes from" in txt or "packets" in txt, txt[:120])

    r = await session.call_tool("traceroute", {"host": "192.168.1.1"})
    txt = text(r)
    check("traceroute", "192.168.1.1" in txt, txt[:120])

    r = await session.call_tool("dns_lookup", {"host": "localhost"})
    txt = text(r)
    check("dns_lookup", "127.0.0.1" in txt, txt[:120])

    # -- write tools (create + cleanup) -------------------------------------
    r = await session.call_tool(
        "create_alias",
        {"name": "mcp_test_alias", "type": "host", "address": "10.99.99.99", "description": "MCP integration test"},
    )
    txt = text(r)
    check("create_alias", "mcp_test_alias" in txt, txt[:120])

    # v2 aliases use a numeric config-index id (not the name) for DELETE.
    m = re.search(r"['\"]id['\"]\s*:\s*(\d+)", txt)
    if m:
        aid = m.group(1)
        r = await session.call_tool("delete_alias", {"alias_id": aid, "confirm": True})
        check("delete_alias", not r.is_error, f"id={aid} {text(r)[:120]}")
    else:
        check("delete_alias", False, "no numeric id in create response")

    r = await session.call_tool(
        "create_firewall_rule",
        {
            "action": "pass",
            "interface": "wan",
            "ipprotocol": "inet",
            "protocol": "tcp",
            "source": "10.99.99.0/24",
            "srcport": "any",
            "destination": "any",
            "dstport": "any",
            "description": "MCP integration test rule",
        },
    )
    txt = text(r)
    check("create_firewall_rule", "MCP integration test rule" in txt, txt[:120])

    # v2 firewall rules DELETE by config-index ``id``, not ``tracker``.
    m = re.search(r"['\"]id['\"]\s*:\s*(\d+)", txt)
    if m:
        rid = m.group(1)
        r = await session.call_tool("delete_firewall_rule", {"rule_id": rid, "confirm": True})
        check("delete_firewall_rule", not r.is_error, f"id={rid} {text(r)[:120]}")
        r = await session.call_tool("list_firewall_rules", {})
        check(
            "delete_firewall_rule verified",
            "MCP integration test rule" not in text(r),
        )
    else:
        check("delete_firewall_rule", False, "no numeric id in create response")

    # NAT rule (port forward) — create + delete by config index
    r = await session.call_tool(
        "create_nat_rule",
        {
            "interface": "wan",
            "protocol": "tcp",
            "source": "any",
            "source_port": "any",
            "destination": "any",
            "destination_port": "59999",
            "target": "10.99.99.99",
            "target_port": "59999",
            "description": "MCP integration test NAT",
        },
    )
    txt = text(r)
    check("create_nat_rule", "MCP integration test NAT" in txt, txt[:120])

    r = await session.call_tool("list_nat_rules", {})
    idx = None
    # SDK flattens the list into one content block per item (config order),
    # so the block position == the config index the delete tool needs.
    for i, block in enumerate(r.content):
        if hasattr(block, "text") and "MCP integration test NAT" in block.text:
            idx = i
            break
    if idx is not None:
        r = await session.call_tool("delete_nat_rule", {"rule_id": str(idx), "confirm": True})
        check("delete_nat_rule", not r.is_error, f"index={idx} {text(r)[:120]}")
        r = await session.call_tool("list_nat_rules", {})
        check("delete_nat_rule verified", "MCP integration test NAT" not in text(r))
    else:
        check("delete_nat_rule", False, "test NAT rule not found in list")

    # DHCP reservation — create + delete (self-healing: clear any stale
    # reservation from a previous failed run first)
    r = await session.call_tool("list_dhcp_reservations", {"interface": "lan"})
    for block in r.content:
        if hasattr(block, "text") and "02:00:00:00:00:99" in block.text:
            try:
                stale = json.loads(block.text)
                sid = str(stale["id"]) if "id" in stale else stale.get("mac")
            except (json.JSONDecodeError, TypeError):
                sid = None
            if sid:
                await session.call_tool(
                    "delete_dhcp_reservation",
                    {"reservation_id": sid, "interface": "lan", "confirm": True},
                )
            break

    r = await session.call_tool(
        "create_dhcp_reservation",
        {
            "interface": "lan",
            "mac": "02:00:00:00:00:99",
            "ip_address": "192.168.1.99",
            "hostname": "mcp-test",
            "description": "MCP integration test",
        },
    )
    txt = text(r)
    check("create_dhcp_reservation", "mcp-test" in txt or "192.168.1.99" in txt, txt[:120])

    r = await session.call_tool("list_dhcp_reservations", {"interface": "lan"})
    rid = None
    for block in r.content:
        if hasattr(block, "text") and "02:00:00:00:00:99" in block.text:
            try:
                item = json.loads(block.text)
                # id may legitimately be 0 — `or` chains would skip it
                rid = str(item["id"]) if "id" in item else item.get("mac")
            except (json.JSONDecodeError, TypeError):
                rid = None
            break
    if rid:
        r = await session.call_tool(
            "delete_dhcp_reservation", {"reservation_id": rid, "interface": "lan", "confirm": True}
        )
        check("delete_dhcp_reservation", not r.is_error, f"id={rid} {text(r)[:120]}")
        r = await session.call_tool("list_dhcp_reservations", {"interface": "lan"})
        check("delete_dhcp_reservation verified", "02:00:00:00:00:99" not in text(r))
    else:
        check("delete_dhcp_reservation", False, "reservation id not found")

    # -- wireguard (tunnel + peer, create + delete) -------------------------
    # pfSense assigns the real interface name (tun_wgN); the tool's ``name``
    # arg is only used as the description when empty. Capture the returned
    # name for subsequent peer/delete calls.
    r = await session.call_tool(
        "create_wireguard_tunnel",
        {"name": "wgtest", "addresses": "10.200.0.1/24", "port": "51820"},
    )
    txt = text(r)
    m = re.search(r"['\"]name['\"]\s*:\s*['\"]([^'\"]+)['\"]", txt)
    wg_name = m.group(1) if m else ""
    check("create_wireguard_tunnel", bool(wg_name), txt[:120])

    r = await session.call_tool("list_wireguard_tunnels", {})
    txt = text(r)
    check("list_wireguard_tunnels", wg_name in txt, txt[:120])

    # peer: generate a REAL Curve25519 keypair — an arbitrary 32-byte value
    # is not a valid public key, and pfSense's WireGuard apply rejects it
    # mid-config-write (which can even leave a stale config-write lock)
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    wg_priv = X25519PrivateKey.generate()
    wg_pub = wg_priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    wg_pub = base64.b64encode(wg_pub).decode()
    r = await session.call_tool(
        "create_wireguard_peer",
        {
            "tunnel": wg_name or "tun_wg0",
            "publickey": wg_pub,
            "allowedips": "10.200.0.2/32",
            "descr": "MCP integration test peer",
        },
    )
    txt = text(r)
    check("create_wireguard_peer", wg_pub in txt, txt[:120])

    r = await session.call_tool("list_wireguard_peers", {})
    txt = text(r)
    check("list_wireguard_peers", wg_pub in txt, txt[:120])

    r = await session.call_tool(
        "delete_wireguard_peer",
        {"publickey": wg_pub, "confirm": True},
    )
    check("delete_wireguard_peer", not r.is_error, text(r)[:120])

    r = await session.call_tool(
        "delete_wireguard_tunnel", {"name": wg_name or "tun_wg0", "confirm": True}
    )
    check("delete_wireguard_tunnel", not r.is_error, text(r)[:120])

    # -- service restart -----------------------------------------------------
    r = await session.call_tool(
        "restart_service", {"service": "unbound", "confirm": True}
    )
    check("restart_service", not r.is_error, text(r)[:120])

    # -- read-only mode ------------------------------------------------------
    ro_client, ro_session = await spawn({"PFSENSE_READ_ONLY": "true"})
    ro_tools = await ro_session.list_tools()
    ro_names = [t.name for t in ro_tools.tools]
    check(
        "read-only removes write tools",
        "delete_firewall_rule" not in ro_names and "create_alias" not in ro_names,
        f"{len(ro_names)} tools remain",
    )
    check("read-only keeps read tools", "get_system_info" in ro_names)
    await close(ro_client, ro_session)

    # -- audit log -----------------------------------------------------------
    with tempfile.NamedTemporaryFile(suffix=".log", delete=False) as tf:
        audit_path = tf.name
    au_client, au_session = await spawn({"PFSENSE_AUDIT_LOG": audit_path})
    # Clear any leftover alias from a previous failed run.
    r = await au_session.call_tool("list_aliases", {})
    for block in r.content:
        if not hasattr(block, "text") or "mcp_audit_alias" not in block.text:
            continue
        try:
            item = json.loads(block.text)
            if item.get("name") == "mcp_audit_alias" and "id" in item:
                await au_session.call_tool(
                    "delete_alias", {"alias_id": str(item["id"]), "confirm": True}
                )
        except (json.JSONDecodeError, TypeError):
            pass
        break
    r = await au_session.call_tool(
        "create_alias",
        {"name": "mcp_audit_alias", "type": "host", "address": "10.99.99.98", "description": "audit test"},
    )
    check("audit write tool ran", not r.is_error)
    m = re.search(r"['\"]id['\"]\s*:\s*(\d+)", text(r))
    if m:
        await au_session.call_tool(
            "delete_alias", {"alias_id": m.group(1), "confirm": True}
        )
    await close(au_client, au_session)
    lines = open(audit_path).read().strip().splitlines()
    entries = [json.loads(l) for l in lines]
    # At least one successful write (create) should be in the audit log.
    create_entries = [e for e in entries if e.get("tool") == "create_alias"]
    check("audit log written", len(create_entries) >= 1, f"{len(entries)} entries")
    check(
        "audit entry has tool+ok",
        bool(create_entries) and create_entries[0].get("ok") is True,
        str(create_entries[0] if create_entries else entries[:1])[:120],
    )
    os.unlink(audit_path)

    # -- reboot (last — the VM is disposable) --------------------------------
    r = await session.call_tool("reboot_system", {"confirm": True})
    check("reboot_system", not r.is_error, text(r)[:120])
    await close(client, session)

    print("  waiting for pfSense to come back after reboot...")
    import httpx

    ok = False
    for _ in range(60):
        await asyncio.sleep(5)
        try:
            resp = httpx.get(
                f"{ENV['PFSENSE_URL']}/api/v2/system/version",
                headers={"X-API-Key": ENV["PFSENSE_API_KEY"]},
                verify=False,
                timeout=5,
            )
            if resp.status_code == 200:
                ok = True
                break
        except Exception:
            pass
    check("pfSense recovered after reboot", ok)

    print(f"\n### RESULT: {PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
