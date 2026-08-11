"""Safety layer: read-only mode, confirm gates, config backup, audit logging."""

from __future__ import annotations

import datetime as _dt
import functools
import json
import logging
import os
import re
from dataclasses import dataclass
from typing import Any, Callable, TypeVar

from .client import PfSenseClient
from .config import Config

logger = logging.getLogger(__name__)

# Keys whose values are secrets and must be redacted from logs/errors.
# Covers the v2 field names too: 'privatekey' (WireGuard), 'presharedkey',
# 'ldap_bindpw' (LDAP bind password), 'tls' (OpenVPN static key),
# 'shared_key' (OpenVPN p2p shared key).
_SECRET_KEYS = re.compile(
    r"(password|passwd|api[_-]?key|secret|psk|pre[_-]?shared[_-]?key|"
    r"token|auth[_-]?key|private[_-]?key|client[_-]?secret|"
    r"bindpw|passphrase|shared[_-]?key|\bprv\b|\btls\b)",
    re.IGNORECASE,
)


def redact_text(text: str) -> str:
    """Redact secret-looking substrings from a free-form string."""
    return _SECRET_KEYS.sub("<redacted>", text)


def redact(value: Any) -> Any:
    """Recursively replace secret values with '<redacted>'."""
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            if str(k).lower() == "shell_cmd" and isinstance(v, str):
                # run_command: the command itself may embed secrets
                # (e.g. 'curl -u user:pass ...'); redact secret-shaped
                # substrings rather than the whole command.
                out[k] = redact_text(v)
            else:
                out[k] = "<redacted>" if _SECRET_KEYS.search(str(k)) else redact(v)
        return out
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value


@dataclass
class ToolContext:
    """Shared context passed to every tool module."""

    client: PfSenseClient
    safety: "Safety"
    config: Config


class Safety:
    """Enforces read-only mode, confirm gates, backups, and audit logging."""

    def __init__(self, config: Config):
        self.config = config
        self._audit_path = (
            os.path.expanduser(config.audit_log) if config.audit_log else None
        )

    # -- read-only ---------------------------------------------------------

    @property
    def read_only(self) -> bool:
        return self.config.read_only

    def assert_writable(self, tool_name: str) -> None:
        if self.read_only:
            raise ValueError(
                f"Server is in read-only mode (PFSENSE_READ_ONLY=true); "
                f"'{tool_name}' is a write operation and is disabled"
            )

    # -- confirm gate ------------------------------------------------------

    def require_confirm(self, confirm: bool, action: str) -> None:
        """Refuse a destructive action unless the caller passed confirm=True."""
        if not confirm:
            raise ValueError(
                f"Refusing destructive action '{action}'. "
                f"Pass confirm=True to proceed."
            )

    # -- config backup -----------------------------------------------------

    def backup_config(self, client: PfSenseClient) -> str:
        """Fetch the current pfSense config and save it to a local file.

        v2 has no full-config endpoint (``/system/config/`` was removed), so
        the backup reads the config file directly via the command_prompt
        endpoint — a read-only shell command, no mutation.

        Returns the path of the saved backup. Call before any destructive
        operation so the change can be rolled back.
        """
        data = client.post(
            "/diagnostics/command_prompt",
            json={"command": "cat /cf/conf/config.xml"},
        )
        output = data.get("output", "") if isinstance(data, dict) else ""
        if not output:
            raise ValueError(
                "Config backup failed: command_prompt returned no output "
                "(the API key may lack command_prompt privileges)"
            )

        # Backups contain the full router config — every secret in it
        # (WireGuard keys, PSKs, password hashes) — so the directory and
        # files must be private to the current user.
        backup_dir = os.path.join(os.path.expanduser("~"), ".pfsense-mcp", "backups")
        os.makedirs(backup_dir, exist_ok=True, mode=0o700)
        os.chmod(backup_dir, 0o700)
        stamp = _dt.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        path = os.path.join(backup_dir, f"config-{stamp}.xml")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(output)
        logger.info("Config backup saved to %s", path)
        return path

    # -- audit log ---------------------------------------------------------

    def audit(self, tool_name: str, args: dict[str, Any], ok: bool, detail: str = "") -> None:
        """Append a redacted audit entry for a tool invocation."""
        if not self._audit_path:
            return
        entry = {
            "ts": _dt.datetime.now().isoformat(timespec="seconds"),
            "tool": tool_name,
            "args": redact(args),
            "ok": ok,
            "detail": redact_text(detail),
        }
        try:
            parent = os.path.dirname(self._audit_path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            # O_NOFOLLOW: never append through a symlink (a local attacker
            # with write access to the log's directory could otherwise
            # redirect appends to an arbitrary file). 0600: the log can
            # contain sensitive command text.
            fd = os.open(
                self._audit_path,
                os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW,
                0o600,
            )
            with os.fdopen(fd, "a") as fh:
                fh.write(json.dumps(entry) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
        except OSError as exc:
            logger.error("Could not write audit log: %s", exc)


_F = TypeVar("_F", bound=Callable[..., Any])

# Names of every tool wrapped with @mutating, populated at registration time.
# Read-only mode uses this to unregister write tools from the server.
MUTATING_TOOLS: set[str] = set()


def mutating(ctx: ToolContext, tool_name: str) -> Callable[[_F], _F]:
    """Decorator for write tools: enforce read-only mode and audit every call.

    Usage (decorator order matters — mutating must be innermost):

        @mcp.tool()
        @mutating(ctx, "create_alias")
        def create_alias(...) -> dict: ...
    """

    def deco(fn: _F) -> _F:
        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            ctx.safety.assert_writable(tool_name)
            try:
                result = fn(*args, **kwargs)
                ctx.safety.audit(tool_name, kwargs, True)
                return result
            except Exception as exc:
                ctx.safety.audit(tool_name, kwargs, False, str(exc))
                raise

        # Marker so read-only mode can filter mutating tools at registration.
        wrapper._pfsense_mutating = True  # type: ignore[attr-defined]
        MUTATING_TOOLS.add(tool_name)
        return wrapper  # type: ignore[return-value]

    return deco
