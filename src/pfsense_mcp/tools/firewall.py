"""Firewall rule tools: list, get, create, update, delete, apply."""

from __future__ import annotations

from mcp.server import MCPServer

from ..safety import ToolContext, mutating


def register(mcp: MCPServer, ctx: ToolContext) -> None:
    @mcp.tool()
    def list_firewall_rules(interface: str | None = None) -> list:
        """List firewall rules, optionally filtered by interface (wan/lan/optN)."""
        params = {"interface": interface} if interface else None
        return ctx.client.get_all("/firewall/rule", params=params)

    @mcp.tool()
    def get_firewall_rule(rule_id: str) -> dict:
        """Get a single firewall rule by its tracker ID.

        v1 has no path-based lookup — GET filters the collection by the
        ``tracker`` field (``?tracker=``).
        """
        results = ctx.client.get("/firewall/rule/", params={"tracker": rule_id})
        if not results:
            raise ValueError(f"Firewall rule '{rule_id}' not found")
        if len(results) > 1:
            # Tracker collisions can occur after a config restore; acting on
            # the wrong rule silently is worse than refusing.
            raise ValueError(
                f"Firewall rule tracker '{rule_id}' is ambiguous: "
                f"{len(results)} rules match. List rules and target by a "
                "unique tracker."
            )
        return results[0]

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
            srcport: Source port, range, alias, or 'any'.
            dstport: Destination port, range, alias, or 'any'.
        """
        payload: dict = {
            "type": action,
            "interface": [interface],
            "ipprotocol": ipprotocol,
            "protocol": protocol or "any",
            "src": source or "any",
            "dst": destination or "any",
            "srcport": srcport,
            "dstport": dstport,
            "log": log,
        }
        if description:
            payload["descr"] = description
        result = ctx.client.post("/firewall/rule", json=payload)
        if isinstance(result, dict) and "tracker" in result:
            result.setdefault("id", result["tracker"])
        return result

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
            rule_id: Tracker ID of the rule to update.
            action: pass, block, or reject.
            protocol: tcp, udp, icmp, or None for any.
            source: source address/alias.
            destination: destination address/alias.
            description: Human-readable description.
            log: Whether to log matches.
            srcport: Source port, range, alias, or 'any'. Required by the
                API when the rule's protocol is tcp/udp (error return 4047
                if missing) — set it when switching a rule to tcp/udp.
            dstport: Destination port, range, alias, or 'any'.

        v1 targets the rule via a ``tracker`` field in the request body
        (query params are ignored when the body is JSON).
        """
        payload: dict = {"tracker": rule_id}
        if action is not None:
            payload["type"] = action
        if protocol is not None:
            payload["protocol"] = protocol
        if source is not None:
            payload["src"] = source
        if destination is not None:
            payload["dst"] = destination
        if description is not None:
            payload["descr"] = description
        if log is not None:
            payload["log"] = log
        if srcport is not None:
            payload["srcport"] = srcport
        if dstport is not None:
            payload["dstport"] = dstport
        return ctx.client.put("/firewall/rule/", json=payload)

    @mcp.tool()
    @mutating(ctx, "delete_firewall_rule")
    def delete_firewall_rule(rule_id: str, confirm: bool = False) -> dict:
        """Delete a firewall rule. Requires confirm=True.

        v1 targets the rule via a ``tracker`` query parameter.
        """
        ctx.safety.require_confirm(confirm, f"delete firewall rule {rule_id}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/firewall/rule/", params={"tracker": rule_id})
        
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

        v1 exposes the flush as ``DELETE /firewall/rule/flush/`` (the PUT
        variant replaces the ruleset with a provided array — a bulk
        operation intentionally not exposed as a tool).
        """
        ctx.safety.require_confirm(confirm, "flush all firewall rules")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/firewall/rule/flush/")
        
        return result

    @mcp.tool()
    @mutating(ctx, "sort_firewall_rules")
    def sort_firewall_rules(field: str, option: str = "natural", dry_run: bool = False) -> dict:
        """Sort existing firewall rules by a rule field.

        Args:
            field: Firewall rule field to sort by (e.g. 'tracker', 'descr').
            option: ascend, descend, natural, numeric, or string.
            dry_run: If true, report the sort without writing it to config.
        """
        payload = {"field": field, "option": option, "dry_run": dry_run}
        return ctx.client.put("/firewall/rule/sort/", json=payload)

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

        v1 kills states via query params; ``reset=true`` clears the whole
        table (the API requires ``source`` otherwise).
        """
        ctx.safety.require_confirm(confirm, "delete firewall states")
        backup = ctx.safety.backup_config(ctx.client)
        if reset:
            params = {"reset": "true"}
        else:
            if not source:
                raise ValueError(
                    "delete_firewall_states(reset=False) requires a 'source' "
                    "address to kill specific states"
                )
            params = {"source": source}
            if destination:
                params["destination"] = destination
        result = ctx.client.delete("/firewall/states/", params=params)
        
        return result

    @mcp.tool()
    def get_firewall_states_size() -> dict:
        """Get the maximum number of firewall state entries."""
        return ctx.client.get("/firewall/states/size/")

    @mcp.tool()
    @mutating(ctx, "update_firewall_states_size")
    def update_firewall_states_size(maximumstates: str) -> dict:
        """Update the maximum number of firewall state entries.

        Args:
            maximumstates: Maximum state entries (numeric string, min 10,
                or 'auto').
        """
        return ctx.client.put("/firewall/states/size/", json={"maximumstates": maximumstates})

    @mcp.tool()
    def list_schedules() -> list:
        """List all firewall schedules."""
        return ctx.client.get_all("/firewall/schedule")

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
        return ctx.client.post("/firewall/schedule/", json=payload)

    @mcp.tool()
    @mutating(ctx, "update_schedule")
    def update_schedule(
        name: str,
        description: str | None = None,
        timerange: list | None = None,
    ) -> dict:
        """Update an existing firewall schedule. Only provided fields change.

        Args:
            name: Name of the schedule to update (v1 targets schedules by
                name, not id).
            description: New description.
            timerange: New list of time range objects.
        """
        payload: dict = {"name": name}
        if description is not None:
            payload["descr"] = description
        if timerange is not None:
            payload["timerange"] = timerange
        return ctx.client.put("/firewall/schedule/", json=payload)

    @mcp.tool()
    @mutating(ctx, "delete_schedule")
    def delete_schedule(name: str, confirm: bool = False) -> dict:
        """Delete a firewall schedule. Requires confirm=True.

        v1 targets the schedule via a ``name`` query parameter.
        """
        ctx.safety.require_confirm(confirm, f"delete schedule {name}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/firewall/schedule/", params={"name": name})
        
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
            name: Name of the schedule to add the range to.
            hour: Hour range, two 24-hour times (e.g. '08:00-17:00').
            day: Comma-separated days the range is active.
            month: Comma-separated months the range is active.
            position: Comma-separated week days (1=Monday ... 7=Sunday).
            rangedescr: Description for this time range.
        """
        payload: dict = {"name": name, "hour": hour}
        if day is not None:
            payload["day"] = day
        if month is not None:
            payload["month"] = month
        if position is not None:
            payload["position"] = position
        if rangedescr is not None:
            payload["rangedescr"] = rangedescr
        return ctx.client.post("/firewall/schedule/time_range/", json=payload)

    @mcp.tool()
    @mutating(ctx, "delete_schedule_time_range")
    def delete_schedule_time_range(name: str, time_range_id: str, confirm: bool = False) -> dict:
        """Delete a time range from a firewall schedule. Requires confirm=True.

        Args:
            name: Name of the schedule to remove the range from.
            time_range_id: Config array index of the time range to delete.

        v1 targets the range via ``name`` and ``id`` query parameters.
        """
        ctx.safety.require_confirm(confirm, f"delete time range {time_range_id} from schedule {name}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete(
            "/firewall/schedule/time_range/", params={"name": name, "id": time_range_id}
        )
        
        return result

    @mcp.tool()
    def list_virtual_ips() -> list:
        """List all virtual IPs."""
        return ctx.client.get_all("/firewall/virtual_ip")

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
            subnet: IP or CIDR of the virtual IP.
            vhid: VHID for CARP mode (auto-detected if omitted).
            advskew: Advertisement skew for CARP mode.
            advbase: Advertisement base for CARP mode.
            password: CARP password (required for carp mode).
            description: Human-readable description.
            noexpand: Disable IP expansion (proxyarp mode).
        """
        payload: dict = {"mode": mode, "interface": interface, "subnet": subnet}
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
        return ctx.client.post("/firewall/virtual_ip/", json=payload)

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
            subnet: IP or CIDR of the virtual IP.
            vhid: VHID for CARP mode.
            advskew: Advertisement skew for CARP mode.
            advbase: Advertisement base for CARP mode.
            password: CARP password.
            description: Human-readable description.
            noexpand: Disable IP expansion (proxyarp mode).

        v1 targets the item via an ``id`` field in the request body.
        """
        payload: dict = {"id": vip_id}
        if mode is not None:
            payload["mode"] = mode
        if interface is not None:
            payload["interface"] = interface
        if subnet is not None:
            payload["subnet"] = subnet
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
        return ctx.client.put("/firewall/virtual_ip/", json=payload)

    @mcp.tool()
    @mutating(ctx, "delete_virtual_ip")
    def delete_virtual_ip(vip_id: str, confirm: bool = False) -> dict:
        """Delete a virtual IP. Requires confirm=True.

        v1 targets the item via an ``id`` query parameter.
        """
        ctx.safety.require_confirm(confirm, f"delete virtual IP {vip_id}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/firewall/virtual_ip/", params={"id": vip_id})
        
        return result
