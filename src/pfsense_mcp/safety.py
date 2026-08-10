"""Safety layer: read-only mode, confirm gates, config backup, audit logging."""

from __future__ import annotations

import contextlib
import datetime as _dt
import fcntl
import functools
import json
import logging
import os
import re
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Iterator, TypeVar

from .client import PfSenseClient
from .config import Config

logger = logging.getLogger(__name__)

# Keys whose values are secrets and must be redacted from logs/errors.
# Covers the v1 field names too: 'prv' (certificate private key),
# 'ldap_bindpw' (LDAP bind password), 'tls' (OpenVPN static key),
# 'shared_key' (OpenVPN p2p shared key).
_SECRET_KEYS = re.compile(
    r"(password|passwd|api[_-]?key|secret|psk|pre[_-]?shared[_-]?key|"
    r"token|auth[_-]?key|private[_-]?key|client[_-]?secret|"
    r"bindpw|passphrase|shared[_-]?key|\bprv\b|\btls\b)",
    re.IGNORECASE,
)


def _mutate_label(mutate: Callable[..., Any]) -> str:
    """Short human label for a mutate closure (e.g. 'create_wireguard_tunnel')."""
    qual = getattr(mutate, "__qualname__", repr(mutate))
    if "<locals>" in qual:
        parts = qual.split(".<locals>.")
        # parts[-1] is the innermost closure; the tool function is the
        # segment before the final .<locals>. (e.g. 'register.<locals>.
        # create_wireguard_tunnel.<locals>.mutate' -> 'create_wireguard_tunnel')
        return parts[-2].split(".")[-1] if len(parts) >= 2 else parts[-1]
    return qual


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

        v1 has no dedicated backup endpoint — ``GET /api/v1/system/config/``
        returns the full config object, which we save as JSON.

        Returns the path of the saved backup. Call before any destructive
        operation so the change can be rolled back.
        """
        data = client.get("/system/config/")
        payload = data if isinstance(data, str) else json.dumps(data, indent=2)

        # Backups contain the full router config — every secret in it
        # (WireGuard keys, PSKs, password hashes) — so the directory and
        # files must be private to the current user.
        backup_dir = os.path.join(os.path.expanduser("~"), ".pfsense-mcp", "backups")
        os.makedirs(backup_dir, exist_ok=True, mode=0o700)
        os.chmod(backup_dir, 0o700)
        stamp = _dt.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        path = os.path.join(backup_dir, f"config-{stamp}.json")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(payload)
        logger.info("Config backup saved to %s", path)
        return path

    # -- config read-modify-write ------------------------------------------

    def rmw_config(
        self,
        client: PfSenseClient,
        mutate: Callable[[dict[str, Any]], None],
        verify: Callable[[dict[str, Any]], bool] | None = None,
        attempts: int = 3,
    ) -> dict[str, Any]:
        """Read the full config, mutate it, and write it back — atomically.

        pfSense has no per-resource endpoints for some features (WireGuard,
        …), so tools must GET ``/system/config/``, modify the object, and
        PUT it back. A concurrent RMW would clobber the other's changes, so
        the whole sequence runs under a per-process lock.

        ``mutate`` receives the config dict and modifies it in place.

        ``verify`` is a predicate applied to a freshly re-GET config after
        the write. The pfSense API package's ``write_config()`` can silently
        drop a write (it polls /tmp/.api.write_config.lock for ~60 s, then
        gives up and still returns HTTP 200 echoing the request payload), so
        without verification a dropped write looks like success. When
        ``verify`` is given and the mutation did not stick, the RMW is
        retried (the lock may be transiently held) and finally raises with
        the stale-lock diagnosis.

        Returns the last (verified) config read.
        """
        # Two locks: a per-process threading lock (fast path) and a
        # cross-process flock on a lockfile, so two MCP server processes
        # (e.g. one per Claude client) cannot interleave GET/PUT and
        # clobber each other's changes.
        with _CONFIG_RMW_LOCK, _cross_process_lock():
            for attempt in range(1, attempts + 1):
                data = client.get("/system/config/")
                if not isinstance(data, dict):
                    raise ValueError(
                        "Expected /system/config/ to return an object, got "
                        f"{type(data).__name__}"
                    )
                mutate(data)
                client.put("/system/config/", json=data)
                if verify is None:
                    return data
                fresh = client.get("/system/config/")
                if verify(fresh):
                    return fresh
                if attempt < attempts:
                    logger.warning(
                        "Config write for %s did not persist after attempt "
                        "%d/%d — retrying",
                        _mutate_label(mutate),
                        attempt,
                        attempts,
                    )
                    time.sleep(attempt)  # 1s, 2s …
            raise ValueError(
                f"Config write did not persist after {attempts} attempts "
                f"(mutation: {_mutate_label(mutate)}). The pfSense REST API "
                "package silently drops config writes while "
                "/tmp/.api.write_config.lock exists on the router. If the "
                "lock is stale (left by a crashed write), remove it "
                "(`rm /tmp/.api.write_config.lock` on the router, e.g. via "
                "run_command) and retry."
            )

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


# Serializes config read-modify-write sequences (see Safety.rmw_config).
_CONFIG_RMW_LOCK = threading.Lock()


@contextlib.contextmanager
def _cross_process_lock() -> Iterator[None]:
    """Advisory flock serializing RMW sequences across MCP server processes.

    The pfSense API has no per-resource endpoints for some features
    (WireGuard), so tools GET the full config, mutate it, and PUT it back.
    Two processes doing that concurrently would clobber each other's
    changes; the flock makes the GET→mutate→PUT→verify sequence exclusive
    per host. (The pfSense GUI or another admin tool can still interleave
    — that window is inherent to the v1 API and documented in the README.)
    """
    path = os.path.join(os.path.expanduser("~"), ".pfsense-mcp", "rmw.lock")
    os.makedirs(os.path.dirname(path), exist_ok=True, mode=0o700)
    fh = open(path, "a+")
    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        fh.close()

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
