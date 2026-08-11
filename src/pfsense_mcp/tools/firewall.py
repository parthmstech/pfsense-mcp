"""Firewall rule tools: list, get, create, update, delete, apply."""

from __future__ import annotations

import re

from mcp.server import MCPServer

from ..safety import ToolContext, mutating


def _natural_key(value: str) -> list:
    """Split a string into (int, str) chunks for natural (alphanumeric) sorting."""
    return [
        int(part) if part.isdigit() else part.lower()
        for part in re.split(r"(\d+)", value)
    ]


def _numeric_key(value) -> float:
    """Numeric sort key; non-numeric values sort as 0."""
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _split_subnet(subnet: str) -> tuple[str, int]:
    """Split an 'IP/CIDR' value into the address and subnet bits for v2."""
    if "/" in subnet:
        addr, bits = subnet.rsplit("/", 1)
        return addr, int(bits)
    return subnet, 128 if ":" in subnet else 32


def register(mcp: MCPServer, ctx: ToolContext) -> None:
    @mcp.tool()
    def list_firewall_rules(interface: str | None = None) -> list:
        """List firewall rules, optionally filtered by interface (wan/lan/optN).

        v2 list endpoints do not filter by query params — the full
        collection is fetched and filtered here.
        """
        rules = ctx.client.get_all("/firewall/rules")
        if interface:
            rules = [
                r for r in rules if interface in (r.get("interface") or [])
            ]
        return rules

    @mcp.tool()
    def get_firewall_rule(rule_id: str) -> dict:
        """Get a single firewall rule by its ID.

        v2 targets the rule via the ``id`` query parameter — the rule's
        config index (the ``tracker`` field is read-only in v2).
        """
        return ctx.client.get("/firewall/rule", params={"id": rule_id})

    @mcp.tool()
    @mutating(ctx, "create_firewall_rule")
    def create_firewall_rule(
        interface: str,
        action: str = "pass",
        protocol: str | None = None,
        source: str | None = None,
        destination: str | None = None,
        description: str | None = None,
        log: bool = False,
        ipprotocol: str = "inet",
        srcport: str = "any",
        dstport: str = "any",
    ) -> dict:
        """Create a firewall rule.

        Args:
            interface: Interface the rule applies to (wan/lan/optN).
            action: pass, block, or reject.
            protocol: tcp, udp, icmp, or None for any.
            source: source address/alias (e.g. 'any', '192.168.1.0/24', 'LAN net').
            destination: destination address/alias.
            description: Human-readable description.
            log: Whether to log matches.
            ipprotocol: inet, inet6, or inet46.
            srcport: Source port, range, alias, or 'any' (sent as null).
            dstport: Destination port, range, alias, or 'any' (sent as null).
        """
        payload: dict = {
            "type": action,
            "interface": [interface],
            "ipprotocol": ipprotocol,
            "protocol": protocol or None,
            "source": source or "any",
            "destination": destination or "any",
            "source_port": srcport if srcport and srcport != "any" else None,
            "destination_port": dstport if dstport and dstport != "any" else None,
            "log": log,
        }
        if description:
            payload["descr"] = description
        return ctx.client.post("/firewall/rule", json=payload)

    @mcp.tool()
    @mutating(ctx, "update_firewall_rule")
    def update_firewall_rule(
        rule_id: str,
        action: str | None = None,
        protocol: str | None = None,
        source: str | None = None,
        destination: str | None = None,
        description: str | None = None,
        log: bool | None = None,
        srcport: str | None = None,
        dstport: str | None = None,
    ) -> dict:
        """Update an existing firewall rule. Only provided fields are changed.

        Args:
            rule_id: ID of the rule to update (its config index).
            action: pass, block, or reject.
            protocol: tcp, udp, icmp, or None for any.
            source: source address/alias.
            destination: destination address/alias.
            description: Human-readable description.
            log: Whether to log matches.
            srcport: Source port, range, alias, or 'any' (sent as null).
            dstport: Destination port, range, alias, or 'any' (sent as null).

        v2 targets the rule via an ``id`` field in the request body.
        """
        payload: dict = {"id": rule_id}
        if action is not None:
            payload["type"] = action
        if protocol is not None:
            payload["protocol"] = protocol
        if source is not None:
            payload["source"] = source
        if destination is not None:
            payload["destination"] = destination
        if description is not None:
            payload["descr"] = description
        if log is not None:
            payload["log"] = log
        if srcport is not None:
            payload["source_port"] = srcport if srcport != "any" else None
        if dstport is not None:
            payload["destination_port"] = dstport if dstport != "any" else None
        return ctx.client.patch("/firewall/rule", json=payload)

    @mcp.tool()
    @mutating(ctx, "delete_firewall_rule")
    def delete_firewall_rule(rule_id: str, confirm: bool = False) -> dict:
        """Delete a firewall rule. Requires confirm=True.

        v2 targets the rule via an ``id`` query parameter.
        """
        ctx.safety.require_confirm(confirm, f"delete firewall rule {rule_id}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/firewall/rule", params={"id": rule_id})

        return result

    @mcp.tool()
    @mutating(ctx, "apply_firewall_changes")
    def apply_firewall_changes() -> dict:
        """Apply pending firewall rule changes to the running config."""
        return ctx.client.post("/firewall/apply")

    @mcp.tool()
    @mutating(ctx, "flush_firewall_rules")
    def flush_firewall_rules(confirm: bool = False) -> dict:
        """Delete all firewall rules. Requires confirm=True.

        v2 flushes the ruleset via the plural DELETE with ``all=true``
        (the plural DELETE without ``all`` requires query params).
        """
        ctx.safety.require_confirm(confirm, "flush all firewall rules")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/firewall/rules", params={"all": "true"})

        return result

    @mcp.tool()
    @mutating(ctx, "sort_firewall_rules")
    def sort_firewall_rules(field: str, option: str = "natural", dry_run: bool = False) -> dict:
        """Sort existing firewall rules by a rule field.

        Args:
            field: Firewall rule field to sort by (e.g. 'tracker', 'descr').
            option: ascend, descend, natural, numeric, or string.
            dry_run: If true, report the sort without writing it to config.

        v2 has no sort endpoint — the rules are fetched, sorted here, and
        the full ordered array PUT back to the plural endpoint.
        """
        rules = ctx.client.get_all("/firewall/rules")
        if option == "ascend":
            ordered = sorted(rules, key=lambda r: r.get(field) or "")
        elif option == "descend":
            ordered = sorted(rules, key=lambda r: r.get(field) or "", reverse=True)
        elif option == "numeric":
            ordered = sorted(rules, key=lambda r: _numeric_key(r.get(field)))
        elif option == "string":
            ordered = sorted(rules, key=lambda r: str(r.get(field) or ""))
        else:  # natural
            ordered = sorted(rules, key=lambda r: _natural_key(str(r.get(field) or "")))
        if dry_run:
            return {"dry_run": True, "sorted_rules": ordered}
        return ctx.client.put("/firewall/rules", json=ordered)

    @mcp.tool()
    def get_firewall_states() -> list:
        """List the current firewall states table."""
        return ctx.client.get_all("/firewall/states")

    @mcp.tool()
    @mutating(ctx, "delete_firewall_states")
    def delete_firewall_states(
        confirm: bool = False,
        reset: bool = True,
        source: str | None = None,
        destination: str | None = None,
    ) -> dict:
        """Delete firewall states. Requires confirm=True.

        Args:
            reset: Reset the entire states table (default True). When
                False, pass source/destination to kill specific states.
            source: Source address of the states to kill (used when
                reset=False; the API requires it in that mode).
            destination: Destination address of the states to kill (used
                when reset=False).

        v2 resets the whole table via ``all=true`` on the plural DELETE;
        specific states are killed by filtering on the state's source and
        destination fields.
        """
        ctx.safety.require_confirm(confirm, "delete firewall states")
        backup = ctx.safety.backup_config(ctx.client)
        if reset:
            params = {"all": "true"}
        else:
            if not source:
                raise ValueError(
                    "delete_firewall_states(reset=False) requires a 'source' "
                    "address to kill specific states"
                )
            params = {"source": source}
            if destination:
                params["destination"] = destination
        result = ctx.client.delete("/firewall/states", params=params)

        return result

    @mcp.tool()
    def get_firewall_states_size() -> dict:
        """Get the maximum number of firewall state entries."""
        return ctx.client.get("/firewall/states/size")

    @mcp.tool()
    @mutating(ctx, "update_firewall_states_size")
    def update_firewall_states_size(maximumstates: str) -> dict:
        """Update the maximum number of firewall state entries.

        Args:
            maximumstates: Maximum state entries (integer, min 10).
        """
        return ctx.client.patch(
            "/firewall/states/size", json={"maximumstates": int(maximumstates)}
        )

    @mcp.tool()
    def list_schedules() -> list:
        """List all firewall schedules."""
        return ctx.client.get_all("/firewall/schedules")

    @mcp.tool()
    @mutating(ctx, "create_schedule")
    def create_schedule(
        name: str,
        timerange: list,
        description: str | None = None,
    ) -> dict:
        """Create a firewall schedule.

        Args:
            name: Schedule name (1-32 chars, alphanumeric/underscore).
            timerange: List of time range objects for the schedule
                (required by the API, e.g. [{"start": "00:00",
                "stop": "23:59", "day": "mon"}]).
            description: Human-readable description.
        """
        payload: dict = {"name": name, "timerange": timerange}
        if description:
            payload["descr"] = description
        return ctx.client.post("/firewall/schedule", json=payload)

    @mcp.tool()
    @mutating(ctx, "update_schedule")
    def update_schedule(
        name: str,
        description: str | None = None,
        timerange: list | None = None,
    ) -> dict:
        """Update an existing firewall schedule. Only provided fields change.

        Args:
            name: Name of the schedule to update (a schedule's name
                serves as its id in v2).
            description: New description.
            timerange: New list of time range objects.
        """
        payload: dict = {"id": name}
        if description is not None:
            payload["descr"] = description
        if timerange is not None:
            payload["timerange"] = timerange
        return ctx.client.patch("/firewall/schedule", json=payload)

    @mcp.tool()
    @mutating(ctx, "delete_schedule")
    def delete_schedule(name: str, confirm: bool = False) -> dict:
        """Delete a firewall schedule. Requires confirm=True.

        v2 targets the schedule via an ``id`` query parameter (the
        schedule's name serves as its id).
        """
        ctx.safety.require_confirm(confirm, f"delete schedule {name}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/firewall/schedule", params={"id": name})

        return result

    @mcp.tool()
    @mutating(ctx, "add_schedule_time_range")
    def add_schedule_time_range(
        name: str,
        hour: str,
        day: str | None = None,
        month: str | None = None,
        position: str | None = None,
        rangedescr: str | None = None,
    ) -> dict:
        """Add a time range to a firewall schedule.

        Args:
            name: Name of the schedule to add the range to (the API's
                ``parent_id``).
            hour: Hour range, two 24-hour times (e.g. '08:00-17:00').
            day: Comma-separated days of the month the range is active
                (required by the v2 API unless ``position`` is set).
            month: Comma-separated months the range is active (required
                by the v2 API unless ``position`` is set).
            position: Comma-separated week days (1=Monday ... 7=Sunday).
            rangedescr: Description for this time range.

        v2 requires ``month`` and ``day`` (or ``position``) and takes
        them as integer arrays; the schedule is targeted by its name as
        ``parent_id``.
        """
        payload: dict = {"parent_id": name, "hour": hour}
        if position is not None:
            payload["position"] = [
                int(p.strip()) for p in position.split(",") if p.strip()
            ]
        else:
            if not day or not month:
                raise ValueError(
                    "add_schedule_time_range requires 'day' and 'month' "
                    "(or 'position') in the v2 API"
                )
            payload["day"] = [int(d.strip()) for d in day.split(",") if d.strip()]
            payload["month"] = [int(m.strip()) for m in month.split(",") if m.strip()]
        if rangedescr is not None:
            payload["rangedescr"] = rangedescr
        return ctx.client.post("/firewall/schedule/time_range", json=payload)

    @mcp.tool()
    @mutating(ctx, "delete_schedule_time_range")
    def delete_schedule_time_range(name: str, time_range_id: str, confirm: bool = False) -> dict:
        """Delete a time range from a firewall schedule. Requires confirm=True.

        Args:
            name: Name of the schedule to remove the range from (the
                API's ``parent_id``).
            time_range_id: Config array index of the time range to delete.

        v2 targets the range via ``parent_id`` and ``id`` query parameters.
        """
        ctx.safety.require_confirm(confirm, f"delete time range {time_range_id} from schedule {name}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete(
            "/firewall/schedule/time_range", params={"parent_id": name, "id": time_range_id}
        )

        return result

    @mcp.tool()
    def list_virtual_ips() -> list:
        """List all virtual IPs."""
        return ctx.client.get_all("/firewall/virtual_ips")

    @mcp.tool()
    @mutating(ctx, "create_virtual_ip")
    def create_virtual_ip(
        mode: str,
        interface: str,
        subnet: str,
        vhid: int | None = None,
        advskew: int | None = None,
        advbase: int | None = None,
        password: str | None = None,
        description: str | None = None,
        noexpand: bool | None = None,
    ) -> dict:
        """Create a virtual IP.

        Args:
            mode: ipalias, carp, proxyarp, or other.
            interface: Interface to assign the virtual IP to.
            subnet: IP or CIDR of the virtual IP (a CIDR is split into
                the address and ``subnet_bits`` for the v2 API).
            vhid: VHID for CARP mode (auto-detected if omitted).
            advskew: Advertisement skew for CARP mode.
            advbase: Advertisement base for CARP mode.
            password: CARP password (required for carp mode).
            description: Human-readable description.
            noexpand: Disable IP expansion (proxyarp mode).

        v2 requires the subnet address and its bits separately and
        applies virtual IP changes via a dedicated apply endpoint.
        """
        addr, bits = _split_subnet(subnet)
        payload: dict = {
            "mode": mode,
            "interface": interface,
            "subnet": addr,
            "subnet_bits": bits,
        }
        if vhid is not None:
            payload["vhid"] = vhid
        if advskew is not None:
            payload["advskew"] = advskew
        if advbase is not None:
            payload["advbase"] = advbase
        if password is not None:
            payload["password"] = password
        if description is not None:
            payload["descr"] = description
        if noexpand is not None:
            payload["noexpand"] = noexpand
        result = ctx.client.post("/firewall/virtual_ip", json=payload)
        ctx.client.post("/firewall/virtual_ip/apply")
        return result

    @mcp.tool()
    @mutating(ctx, "update_virtual_ip")
    def update_virtual_ip(
        vip_id: str,
        mode: str | None = None,
        interface: str | None = None,
        subnet: str | None = None,
        vhid: int | None = None,
        advskew: int | None = None,
        advbase: int | None = None,
        password: str | None = None,
        description: str | None = None,
        noexpand: bool | None = None,
    ) -> dict:
        """Update an existing virtual IP. Only provided fields change.

        Args:
            vip_id: ID of the virtual IP to update.
            mode: ipalias, carp, proxyarp, or other.
            interface: Interface to assign the virtual IP to.
            subnet: IP or CIDR of the virtual IP (a CIDR is split into
                the address and ``subnet_bits`` for the v2 API).
            vhid: VHID for CARP mode.
            advskew: Advertisement skew for CARP mode.
            advbase: Advertisement base for CARP mode.
            password: CARP password.
            description: Human-readable description.
            noexpand: Disable IP expansion (proxyarp mode).

        v2 targets the item via an ``id`` field in the request body and
        applies virtual IP changes via a dedicated apply endpoint.
        """
        payload: dict = {"id": vip_id}
        if mode is not None:
            payload["mode"] = mode
        if interface is not None:
            payload["interface"] = interface
        if subnet is not None:
            addr, bits = _split_subnet(subnet)
            payload["subnet"] = addr
            payload["subnet_bits"] = bits
        if vhid is not None:
            payload["vhid"] = vhid
        if advskew is not None:
            payload["advskew"] = advskew
        if advbase is not None:
            payload["advbase"] = advbase
        if password is not None:
            payload["password"] = password
        if description is not None:
            payload["descr"] = description
        if noexpand is not None:
            payload["noexpand"] = noexpand
        result = ctx.client.patch("/firewall/virtual_ip", json=payload)
        ctx.client.post("/firewall/virtual_ip/apply")
        return result

    @mcp.tool()
    @mutating(ctx, "delete_virtual_ip")
    def delete_virtual_ip(vip_id: str, confirm: bool = False) -> dict:
        """Delete a virtual IP. Requires confirm=True.

        v2 targets the item via an ``id`` query parameter and applies
        the deletion immediately via the ``apply`` parameter.
        """
        ctx.safety.require_confirm(confirm, f"delete virtual IP {vip_id}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete(
            "/firewall/virtual_ip", params={"id": vip_id, "apply": "true"}
        )

        return result
