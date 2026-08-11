"""User tools: users, groups, group members, privileges, auth servers."""

from __future__ import annotations

from typing import Any

from mcp.server import MCPServer

from ..safety import ToolContext, mutating


def register(mcp: MCPServer, ctx: ToolContext) -> None:
    # -- users -------------------------------------------------------------

    @mcp.tool()
    def list_users() -> list:
        """List all local users."""
        return ctx.client.get_all("/users")

    @mcp.tool()
    @mutating(ctx, "create_user")
    def create_user(username: str, password: str, fields: dict[str, Any] | None = None) -> dict:
        """Create a local user.

        Args:
            username: Username for the new user.
            password: Password for the new user.
            fields: Additional user fields: authorizedkeys, cert, descr,
                disabled, expires, ipsecpsk, priv. Pass them as a single
                ``fields`` object argument.
        """
        payload = fields or {}
        return ctx.client.post("/user", json={"name": username, "password": password, **payload})

    @mcp.tool()
    @mutating(ctx, "update_user")
    def update_user(user_id: str, fields: dict[str, Any] | None = None) -> dict:
        """Update an existing user.

        Args:
            user_id: Username of the user to update. The v1 API targets users
                by username (the username itself cannot be changed).
            fields: Fields to change: authorizedkeys, cert, descr, disabled,
                expires, ipsecpsk, password, priv. Pass them as a single
                ``fields`` object argument.
        """
        payload = fields or {}
        return ctx.client.patch("/user", json={"id": user_id, **payload})

    @mcp.tool()
    @mutating(ctx, "delete_user")
    def delete_user(user_id: str, confirm: bool = False) -> dict:
        """Delete a local user. Requires confirm=True.

        Args:
            user_id: Username of the user to delete.
            confirm: Must be True to proceed.
        """
        ctx.safety.require_confirm(confirm, f"delete user {user_id}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/user", params={"id": user_id})
        
        return result

    # -- groups ------------------------------------------------------------

    @mcp.tool()
    def list_groups() -> list:
        """List all user groups."""
        return ctx.client.get_all("/user/groups")

    @mcp.tool()
    @mutating(ctx, "create_group")
    def create_group(name: str, fields: dict[str, Any] | None = None) -> dict:
        """Create a user group.

        Args:
            name: Name of the group.
            fields: Additional group fields: description, member, priv, scope.
                Pass them as a single ``fields`` object argument.
        """
        payload = fields or {}
        return ctx.client.post("/user/group", json={"name": name, **payload})

    @mcp.tool()
    @mutating(ctx, "update_group")
    def update_group(group_id: str, fields: dict[str, Any] | None = None) -> dict:
        """Update an existing user group.

        Args:
            group_id: Name of the group to update.
            fields: Fields to change: description, member, name, priv, scope.
                Pass them as a single ``fields`` object argument.
        """
        payload = fields or {}
        return ctx.client.patch("/user/group", json={"id": group_id, **payload})

    @mcp.tool()
    @mutating(ctx, "delete_group")
    def delete_group(group_id: str, confirm: bool = False) -> dict:
        """Delete a user group. Requires confirm=True.

        Args:
            group_id: Name of the group to delete.
            confirm: Must be True to proceed.
        """
        ctx.safety.require_confirm(confirm, f"delete group {group_id}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/user/group", params={"id": group_id})
        
        return result

    # -- group members ------------------------------------------------------

    @mcp.tool()
    @mutating(ctx, "add_group_member")
    def add_group_member(group_id: str, user_id: str, confirm: bool = False) -> dict:
        """Assign a user to a group. Requires confirm=True.

        Adding a user to a privileged group (e.g. 'admins') is a privilege
        escalation, so it is gated like a destructive operation.

        Args:
            group_id: Name of the group to assign the user to.
            user_id: Username of the user to assign.
            confirm: Must be True to proceed.
        """
        ctx.safety.require_confirm(confirm, f"add user {user_id} to group {group_id}")
        group = ctx.client.get("/user/group", params={"id": group_id})
        members = list(group.get("member") or [])
        if user_id not in members:
            members.append(user_id)
        group["member"] = members
        return ctx.client.patch("/user/group", json={"id": group_id, **group})

    @mcp.tool()
    @mutating(ctx, "delete_group_member")
    def delete_group_member(group_id: str, user_id: str, confirm: bool = False) -> dict:
        """Remove a user from a group. Requires confirm=True.

        Args:
            group_id: Name of the group to remove the user from.
            user_id: Username of the user to remove.
            confirm: Must be True to proceed.
        """
        ctx.safety.require_confirm(confirm, f"remove user {user_id} from group {group_id}")
        backup = ctx.safety.backup_config(ctx.client)
        group = ctx.client.get("/user/group", params={"id": group_id})
        members = list(group.get("member") or [])
        if user_id in members:
            members.remove(user_id)
        group["member"] = members
        return ctx.client.patch("/user/group", json={"id": group_id, **group})

    # -- privileges ---------------------------------------------------------

    @mcp.tool()
    @mutating(ctx, "add_user_privilege")
    def add_user_privilege(user_id: str, privilege: str, confirm: bool = False) -> dict:
        """Grant a privilege to a user. Requires confirm=True.

        Granting a privilege (e.g. 'page-all' full GUI admin, or
        'user-shell-access' root shell) is a privilege escalation, so it is
        gated like a destructive operation.

        Args:
            user_id: Username of the user to grant the privilege to.
            privilege: Name of the privilege to grant (e.g. 'page-all').
            confirm: Must be True to proceed.
        """
        ctx.safety.require_confirm(confirm, f"grant privilege {privilege} to user {user_id}")
        user = ctx.client.get("/user", params={"id": user_id})
        privs = list(user.get("priv") or [])
        if privilege not in privs:
            privs.append(privilege)
        user["priv"] = privs
        return ctx.client.patch("/user", json={"id": user_id, **user})

    @mcp.tool()
    @mutating(ctx, "delete_user_privilege")
    def delete_user_privilege(user_id: str, privilege: str, confirm: bool = False) -> dict:
        """Remove a privilege from a user. Requires confirm=True.

        Args:
            user_id: Username of the user to remove the privilege from.
            privilege: Name of the privilege to remove.
            confirm: Must be True to proceed.
        """
        ctx.safety.require_confirm(confirm, f"remove privilege {privilege} from user {user_id}")
        backup = ctx.safety.backup_config(ctx.client)
        user = ctx.client.get("/user", params={"id": user_id})
        privs = list(user.get("priv") or [])
        if privilege in privs:
            privs.remove(privilege)
        user["priv"] = privs
        return ctx.client.patch("/user", json={"id": user_id, **user})

    # -- auth servers -------------------------------------------------------

    @mcp.tool()
    def list_auth_servers() -> list:
        """List all authentication servers."""
        return ctx.client.get_all("/user/auth_servers")

    @mcp.tool()
    def list_ldap_servers() -> list:
        """List all LDAP authentication servers."""
        return [
            s for s in ctx.client.get_all("/user/auth_servers")
            if s.get("type") == "ldap"
        ]

    @mcp.tool()
    @mutating(ctx, "create_ldap_server")
    def create_ldap_server(fields: dict[str, Any] | None = None) -> dict:
        """Create an LDAP authentication server.

        Args:
            fields: LDAP server settings. The v1 contract requires name, host,
                ldap_port, ldap_urltype, ldap_scope, ldap_bindpw,
                ldap_attr_user, ldap_attr_group, ldap_attr_member and accepts
                active, ldap_attr_groupobj, ldap_authcn, ldap_basedn,
                ldap_binddn, ldap_extended_query, ldap_nostrip_at,
                ldap_protver, ldap_timeout, ldap_utf8. Pass them as a single
                ``fields`` object argument.
        """
        payload = fields or {}
        return ctx.client.post("/user/auth_server", json={"type": "ldap", **payload})

    @mcp.tool()
    @mutating(ctx, "delete_ldap_server")
    def delete_ldap_server(ldap_id: str, confirm: bool = False) -> dict:
        """Delete an LDAP authentication server. Requires confirm=True.

        Args:
            ldap_id: Name of the LDAP authentication server to delete.
            confirm: Must be True to proceed.
        """
        ctx.safety.require_confirm(confirm, f"delete LDAP server {ldap_id}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/user/auth_server", params={"id": ldap_id})
        
        return result

    @mcp.tool()
    def list_radius_servers() -> list:
        """List all RADIUS authentication servers."""
        return [
            s for s in ctx.client.get_all("/user/auth_servers")
            if s.get("type") == "radius"
        ]

    @mcp.tool()
    @mutating(ctx, "create_radius_server")
    def create_radius_server(fields: dict[str, Any] | None = None) -> dict:
        """Create a RADIUS authentication server.

        Args:
            fields: RADIUS server settings. The v1 contract requires name,
                host, radius_secret and accepts active, radius_acct_port,
                radius_auth_port, radius_nasip_attribute, radius_protocol,
                radius_timeout. Pass them as a single ``fields`` object
                argument.
        """
        payload = fields or {}
        return ctx.client.post("/user/auth_server", json={"type": "radius", **payload})

    @mcp.tool()
    @mutating(ctx, "delete_radius_server")
    def delete_radius_server(radius_id: str, confirm: bool = False) -> dict:
        """Delete a RADIUS authentication server. Requires confirm=True.

        Args:
            radius_id: Name of the RADIUS authentication server to delete.
            confirm: Must be True to proceed.
        """
        ctx.safety.require_confirm(confirm, f"delete RADIUS server {radius_id}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/user/auth_server", params={"id": radius_id})
        
        return result
