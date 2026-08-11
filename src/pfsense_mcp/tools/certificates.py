"""Certificate tools: certificate authorities, certificates, CRLs."""

from __future__ import annotations

from typing import Any

from mcp.server import MCPServer

from ..safety import ToolContext, mutating


def register(mcp: MCPServer, ctx: ToolContext) -> None:
    # -- certificate authorities -------------------------------------------

    @mcp.tool()
    def list_cas() -> list:
        """List all certificate authorities (CAs)."""
        return ctx.client.get_all("/system/certificate_authorities")

    @mcp.tool()
    @mutating(ctx, "create_ca")
    def create_ca(name: str, fields: dict[str, Any] | None = None) -> dict:
        """Create or import a certificate authority.

        Args:
            name: Descriptive name for the CA (maps to the contract's ``descr``).
            fields: Additional CA fields. The v1 contract requires ``method``
                ('import', 'existing', 'internal', 'intermediate') and accepts
                caref, crt, digest_alg, dn_city, dn_commonname, dn_country,
                dn_organization, dn_organizationalunit, dn_state, ecname,
                keylen, keytype, lifetime, prv, randomserial, serial, trust.
                Pass them as a single ``fields`` object argument.
        """
        payload = fields or {}
        return ctx.client.post("/system/certificate_authority", json={"descr": name, **payload})

    @mcp.tool()
    @mutating(ctx, "delete_ca")
    def delete_ca(ca_id: str, confirm: bool = False) -> dict:
        """Delete a certificate authority. Requires confirm=True.

        Args:
            ca_id: The ``refid`` of the CA to delete.
            confirm: Must be True to proceed.
        """
        ctx.safety.require_confirm(confirm, f"delete CA {ca_id}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/system/certificate_authority", params={"id": ca_id})
        
        return result

    # -- certificates ------------------------------------------------------

    @mcp.tool()
    def list_certificates() -> list:
        """List all certificates."""
        return ctx.client.get_all("/system/certificates")

    @mcp.tool()
    @mutating(ctx, "create_certificate")
    def create_certificate(name: str, fields: dict[str, Any] | None = None) -> dict:
        """Create or import a certificate.

        Args:
            name: Descriptive name for the certificate (maps to ``descr``).
            fields: Additional certificate fields. The v1 contract requires
                ``method`` ('import', 'existing', 'internal') and accepts
                active, altnames, caref, crt, digest_alg, dn_city,
                dn_commonname, dn_country, dn_organization,
                dn_organizationalunit, dn_state, ecname, keylen, keytype,
                lifetime, prv, type. Pass them as a single ``fields`` object
                argument.
        """
        payload = fields or {}
        return ctx.client.post("/system/certificate", json={"descr": name, **payload})

    @mcp.tool()
    @mutating(ctx, "update_certificate")
    def update_certificate(cert_id: str, fields: dict[str, Any] | None = None) -> dict:
        """Update an existing certificate.

        Args:
            cert_id: The ``refid`` of the certificate to update.
            fields: Fields to change. The v1 contract requires ``crt`` and
                ``prv`` (base64 PEM) and accepts ``active`` and ``descr``.
                Pass them as a single ``fields`` object argument.
        """
        payload = fields or {}
        return ctx.client.patch("/system/certificate", json={"id": cert_id, **payload})

    @mcp.tool()
    @mutating(ctx, "delete_certificate")
    def delete_certificate(cert_id: str, confirm: bool = False) -> dict:
        """Delete a certificate. Requires confirm=True.

        Args:
            cert_id: The ``refid`` of the certificate to delete.
            confirm: Must be True to proceed.
        """
        ctx.safety.require_confirm(confirm, f"delete certificate {cert_id}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/system/certificate", params={"id": cert_id})
        
        return result

    # -- CRLs --------------------------------------------------------------

    @mcp.tool()
    def list_crls() -> list:
        """List all certificate revocation lists (CRLs)."""
        return ctx.client.get_all("/system/crls")

    @mcp.tool()
    @mutating(ctx, "create_crl")
    def create_crl(name: str, fields: dict[str, Any] | None = None) -> dict:
        """Create a certificate revocation list.

        Args:
            name: Descriptive name for the CRL (maps to ``descr``).
            fields: Additional CRL fields. The v1 contract requires ``caref``
                and ``method`` ('existing', 'internal') and accepts
                crl_data, lifetime, serial. Pass them as a single ``fields``
                object argument.
        """
        payload = fields or {}
        return ctx.client.post("/system/crl", json={"descr": name, **payload})

    @mcp.tool()
    @mutating(ctx, "delete_crl")
    def delete_crl(crl_id: str, confirm: bool = False) -> dict:
        """Delete a certificate revocation list. Requires confirm=True.

        Args:
            crl_id: The ``refid`` of the CRL to delete.
            confirm: Must be True to proceed.
        """
        ctx.safety.require_confirm(confirm, f"delete CRL {crl_id}")
        backup = ctx.safety.backup_config(ctx.client)
        result = ctx.client.delete("/system/crl", params={"id": crl_id})
        
        return result
