"""NAT tools: list, create, delete NAT rules."""

from __future__ import annotations

from mcp.server import MCPServer

from ..safety import ToolContext, mutating


def register(mcp: MCPServer, ctx: ToolContext) -> None:
    @mcp.tool()
    def list_nat_rules() -> list:
        """List all NAT rules (port forwards, outbound, 1:1)."""
        return ctx.client.get_all("/firewall/nat/port_forward")

    @mcp.tool()
    @mutating(ctx, "create_nat_rule")
    def create_nat_rule(
        interface: str,
        destination: str,
        target: str,
        protocol: str = "tcp",
        source: str = "any",
        source_port: str = "any",
        destination_port: str | None = None,
        target_port: str | None = None,
        description: str | None = None,
    ) -> dict:
        """Create a NAT port-forward rule.

        Args:
            interface: Interface the rule applies to (wan/lan/optN).
            protocol: tcp, udp, or tcp/udp.
            source: Source address (default 'any').
            source_port: Source port, range, or 'any' (required for tcp/udp).
            destination: Destination address (e.g. 'WAN address').
            destination_port: Destination port or range (e.g. '443').
            target: Internal target IP to forward to (required by the API).
            target_port: Internal target port (defaults to destination_port).
            description: Human-readable description.
        """
        payload: dict = {
            "interface": interface,
            "protocol": protocol,
            "src": source,
            "srcport": source_port,
            "dst": destination,
            "target": target,
        }
        if destination_port:
            payload["dstport"] = destination_port
        if target_port:
            payload["local-port"] = target_port
        if description:
            payload["descr"] = description
        return ctx.client.post("/firewall/nat/port_forward/", json=payload)

    @mcp.tool()
    @mutating(ctx, "delete_nat_rule")
    def delete_nat_rule(rule_id: str, confirm: bool = False) -> dict:
        """Delete a NAT rule. Requires confirm=True.

        v1 targets the rule via an ``id`` query parameter — the 0-based
        index of the rule in ``list_nat_rules`` (the API does not expose
        NAT rule trackers).
        """
        ctx.safety.require_confirm(confirm, f"delete NAT rule {rule_id}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/firewall/nat/port_forward/", params={"id": rule_id})
        
        return result

    @mcp.tool()
    def list_one_to_one_rules() -> list:
        """List all NAT 1:1 mappings."""
        return ctx.client.get_all("/firewall/nat/one_to_one")

    @mcp.tool()
    @mutating(ctx, "create_one_to_one_rule")
    def create_one_to_one_rule(
        interface: str,
        external: str,
        internal: str,
        source: str = "any",
        description: str | None = None,
        disabled: bool = False,
        nobinat: bool = False,
        natreflection: str | None = None,
        top: bool = False,
    ) -> dict:
        """Create a NAT 1:1 mapping.

        Args:
            interface: Interface the mapping applies to (wan/lan/optN).
            external: External IP or subnet to map traffic to.
            internal: Internal IP/network the external address maps to
                (the API's ``dst`` field).
            source: Source address of the mapping (default 'any').
            description: Human-readable description.
            disabled: Disable the mapping.
            nobinat: Exclude the address from a later, more general rule.
            natreflection: enable or disable NAT reflection.
            top: Place the mapping at the top of the list.
        """
        payload: dict = {
            "interface": interface,
            "external": external,
            "dst": internal,
            "src": source,
            "disabled": disabled,
            "nobinat": nobinat,
            "top": top,
        }
        if description:
            payload["descr"] = description
        if natreflection is not None:
            payload["natreflection"] = natreflection
        return ctx.client.post("/firewall/nat/one_to_one/", json=payload)

    @mcp.tool()
    @mutating(ctx, "update_one_to_one_rule")
    def update_one_to_one_rule(
        rule_id: str,
        interface: str | None = None,
        external: str | None = None,
        internal: str | None = None,
        source: str | None = None,
        description: str | None = None,
        disabled: bool | None = None,
        nobinat: bool | None = None,
        natreflection: str | None = None,
        top: bool | None = None,
    ) -> dict:
        """Update an existing NAT 1:1 mapping. Only provided fields change.

        Args:
            rule_id: ID of the mapping to update.
            interface: Interface the mapping applies to.
            external: External IP or subnet to map traffic to.
            internal: Internal IP/network the external address maps to
                (the API's ``dst`` field).
            source: Source address of the mapping.
            description: Human-readable description.
            disabled: Disable the mapping.
            nobinat: Exclude the address from a later, more general rule.
            natreflection: enable or disable NAT reflection.
            top: Place the mapping at the top of the list.

        v1 targets the item via an ``id`` field in the request body.
        """
        payload: dict = {"id": rule_id}
        if interface is not None:
            payload["interface"] = interface
        if external is not None:
            payload["external"] = external
        if internal is not None:
            payload["dst"] = internal
        if source is not None:
            payload["src"] = source
        if description is not None:
            payload["descr"] = description
        if disabled is not None:
            payload["disabled"] = disabled
        if nobinat is not None:
            payload["nobinat"] = nobinat
        if natreflection is not None:
            payload["natreflection"] = natreflection
        if top is not None:
            payload["top"] = top
        return ctx.client.put("/firewall/nat/one_to_one/", json=payload)

    @mcp.tool()
    @mutating(ctx, "delete_one_to_one_rule")
    def delete_one_to_one_rule(rule_id: str, confirm: bool = False) -> dict:
        """Delete a NAT 1:1 mapping. Requires confirm=True.

        v1 targets the item via an ``id`` query parameter.
        """
        ctx.safety.require_confirm(confirm, f"delete NAT 1:1 rule {rule_id}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/firewall/nat/one_to_one/", params={"id": rule_id})
        
        return result

    @mcp.tool()
    def get_outbound_nat() -> dict:
        """Get the outbound NAT settings."""
        return ctx.client.get("/firewall/nat/outbound/")

    @mcp.tool()
    @mutating(ctx, "update_outbound_nat")
    def update_outbound_nat(mode: str, apply: bool = False) -> dict:
        """Update the outbound NAT mode.

        Args:
            mode: automatic, hybrid, or advanced.
            apply: Apply the change immediately (default False).
        """
        return ctx.client.put("/firewall/nat/outbound/", json={"mode": mode, "apply": apply})

    @mcp.tool()
    def list_outbound_mappings() -> list:
        """List all outbound NAT mappings."""
        return ctx.client.get_all("/firewall/nat/outbound/mapping")

    @mcp.tool()
    @mutating(ctx, "create_outbound_mapping")
    def create_outbound_mapping(
        interface: str,
        source: str,
        destination: str,
        target: str,
        protocol: str = "any",
        natport: str | None = None,
        description: str | None = None,
        disabled: bool = False,
        nonat: bool = False,
        top: bool = False,
    ) -> dict:
        """Create an outbound NAT mapping.

        Args:
            interface: Interface the mapping applies to (wan/lan/optN).
            source: Source address (IP, CIDR, alias, or 'any').
            destination: Destination address (IP, CIDR, alias, or 'any').
            target: External IP to map traffic to.
            protocol: any, tcp, udp, tcp/udp, icmp, etc.
            natport: External source port or range for remapping.
            description: Human-readable description.
            disabled: Disable the mapping.
            nonat: Do not NAT traffic matching this mapping.
            top: Place the mapping at the top of the list.
        """
        payload: dict = {
            "interface": interface,
            "src": source,
            "dst": destination,
            "target": target,
            "protocol": protocol,
            "disabled": disabled,
            "nonat": nonat,
            "top": top,
        }
        if natport is not None:
            payload["natport"] = natport
        if description:
            payload["descr"] = description
        return ctx.client.post("/firewall/nat/outbound/mapping/", json=payload)

    @mcp.tool()
    @mutating(ctx, "update_outbound_mapping")
    def update_outbound_mapping(
        mapping_id: str,
        interface: str | None = None,
        source: str | None = None,
        destination: str | None = None,
        target: str | None = None,
        protocol: str | None = None,
        natport: str | None = None,
        description: str | None = None,
        disabled: bool | None = None,
        nonat: bool | None = None,
        top: bool | None = None,
    ) -> dict:
        """Update an existing outbound NAT mapping. Only provided fields change.

        Args:
            mapping_id: ID of the mapping to update.
            interface: Interface the mapping applies to.
            source: Source address (IP, CIDR, alias, or 'any').
            destination: Destination address (IP, CIDR, alias, or 'any').
            target: External IP to map traffic to.
            protocol: any, tcp, udp, tcp/udp, icmp, etc.
            natport: External source port or range for remapping.
            description: Human-readable description.
            disabled: Disable the mapping.
            nonat: Do not NAT traffic matching this mapping.
            top: Place the mapping at the top of the list.

        v1 targets the item via an ``id`` field in the request body.
        """
        payload: dict = {"id": mapping_id}
        if interface is not None:
            payload["interface"] = interface
        if source is not None:
            payload["src"] = source
        if destination is not None:
            payload["dst"] = destination
        if target is not None:
            payload["target"] = target
        if protocol is not None:
            payload["protocol"] = protocol
        if natport is not None:
            payload["natport"] = natport
        if description is not None:
            payload["descr"] = description
        if disabled is not None:
            payload["disabled"] = disabled
        if nonat is not None:
            payload["nonat"] = nonat
        if top is not None:
            payload["top"] = top
        return ctx.client.put("/firewall/nat/outbound/mapping/", json=payload)

    @mcp.tool()
    @mutating(ctx, "delete_outbound_mapping")
    def delete_outbound_mapping(mapping_id: str, confirm: bool = False) -> dict:
        """Delete an outbound NAT mapping. Requires confirm=True.

        v1 targets the item via an ``id`` query parameter.
        """
        ctx.safety.require_confirm(confirm, f"delete outbound NAT mapping {mapping_id}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/firewall/nat/outbound/mapping/", params={"id": mapping_id})
        
        return result
