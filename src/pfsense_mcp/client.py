"""HTTP client for the pfSense REST API v1 (pfSense-pkg-API 1.9.0).

The v1 package (the last release supporting pfSense CE 2.7.x) serves only
``/api/v1/``. Auth is the v1 token scheme: an ``Authorization`` header of
``<client_id_hex> <client_secret>`` (space-separated, no ``Bearer``), where
``client_id_hex`` is the hex encoding of the username (``admin`` →
``61646d696e``).
"""

from __future__ import annotations

import base64
import logging
import time
from typing import Any

import httpx

from .config import Config

logger = logging.getLogger(__name__)

API_PREFIX = "/api/v1"

# Retry policy: transient failures (connection errors, 5xx) are retried with
# exponential backoff. Non-GET requests are only retried on connection errors
# — a retried POST/PUT/DELETE could otherwise be applied twice.
MAX_RETRIES = 3
RETRY_BACKOFF = (0.5, 1.0, 2.0)  # seconds between attempts


class PfSenseError(Exception):
    """Raised when the pfSense REST API returns an error."""

    def __init__(self, status_code: int, message: str, data: Any = None):
        self.status_code = status_code
        self.message = message
        self.data = data
        super().__init__(f"pfSense API error {status_code}: {message}")


class PfSenseClient:
    """Thin wrapper around the pfSense REST API v1.

    Handles authentication (v1 token header or basic auth), TLS
    verification, pagination, and error normalization. v1 paths require a
    trailing slash — ``_path()`` appends one when missing.
    """

    def __init__(self, config: Config, transport: httpx.BaseTransport | None = None):
        self.config = config
        self._headers: dict[str, str] = {}
        if config.api_key:
            # v1 token auth: "Authorization: <client_id_hex> <client_secret>"
            self._headers["Authorization"] = config.api_key
        elif config.username and config.password:
            token = base64.b64encode(
                f"{config.username}:{config.password}".encode()
            ).decode()
            self._headers["Authorization"] = f"Basic {token}"

        if not config.verify_ssl:
            logger.warning(
                "TLS certificate verification is DISABLED "
                "(PFSENSE_VERIFY_SSL=false) — the API key and config data "
                "travel without server authentication. Set it to true and "
                "trust the router's CA for production use."
            )
        if config.url.startswith("http://"):
            logger.warning(
                "PFSENSE_URL uses http:// — the API key is sent in cleartext. "
                "Use https:// (or an SSH tunnel) in production."
            )

        self._client = httpx.Client(
            base_url=config.url.rstrip("/") + API_PREFIX,
            headers=self._headers,
            verify=config.verify_ssl,
            timeout=config.timeout,
            transport=transport,
        )

    @staticmethod
    def _path(path: str) -> str:
        """Ensure the v1 trailing-slash convention."""
        if not path.endswith("/"):
            path += "/"
        return path

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "PfSenseClient":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # -- low-level request -------------------------------------------------

    def _request(self, method: str, path: str, **kwargs: Any) -> Any:
        url = self._path(path)
        last_exc: Exception | None = None
        for attempt in range(MAX_RETRIES + 1):
            try:
                resp = self._client.request(method, url, **kwargs)
            except httpx.TransportError as exc:
                last_exc = exc
                if attempt >= MAX_RETRIES:
                    break
                # Only retry non-GET on connect errors, where the request
                # provably never reached the server. A timeout or other
                # transport error may mean the request WAS applied — a
                # retried POST/PUT/DELETE could otherwise be applied twice
                # (duplicate rules, re-run commands, double reboots).
                if method != "GET" and not isinstance(exc, httpx.ConnectError):
                    break
                delay = RETRY_BACKOFF[min(attempt, len(RETRY_BACKOFF) - 1)]
                logger.warning(
                    "Request %s %s failed (attempt %d): %s — retrying in %.1fs",
                    method, url, attempt + 1, exc, delay,
                )
                time.sleep(delay)
                continue
            if resp.status_code < 500 or attempt >= MAX_RETRIES or method != "GET":
                return self._parse(resp)
            delay = RETRY_BACKOFF[min(attempt, len(RETRY_BACKOFF) - 1)]
            logger.warning(
                "Request %s %s returned %d (attempt %d) — retrying in %.1fs",
                method, url, resp.status_code, attempt + 1, delay,
            )
            time.sleep(delay)
        # Only reachable via the TransportError break above.
        raise PfSenseError(0, f"connection failed after {MAX_RETRIES + 1} attempts: {last_exc}")

    def _parse(self, resp: httpx.Response) -> Any:
        try:
            body = resp.json()
        except ValueError:
            body = None

        if resp.status_code >= 400:
            message = "unknown error"
            data = None
            if isinstance(body, dict):
                message = body.get("message") or body.get("error") or message
                data = body.get("data")
            raise PfSenseError(resp.status_code, message, data)

        # Success envelope: {"code": 200, "status": "ok", "data": ...}
        if isinstance(body, dict) and "data" in body:
            status = body.get("status")
            code = body.get("code")
            if (status is not None and status != "ok") or (
                isinstance(code, int) and code >= 400
            ):
                raise PfSenseError(
                    resp.status_code,
                    body.get("message") or "API error",
                    body.get("data"),
                )
            return body["data"]
        return body

    # -- public verbs ------------------------------------------------------

    def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        return self._request("GET", path, params=params)

    def post(self, path: str, json: dict[str, Any] | None = None) -> Any:
        return self._request("POST", path, json=json)

    def put(self, path: str, json: dict[str, Any] | None = None) -> Any:
        return self._request("PUT", path, json=json)

    def delete(self, path: str, params: dict[str, Any] | None = None) -> Any:
        return self._request("DELETE", path, params=params)

    # -- pagination --------------------------------------------------------

    def get_all(self, path: str, params: dict[str, Any] | None = None) -> list[Any]:
        """Fetch a list endpoint.

        The v1 API does not support limit/offset pagination — passing
        ``limit`` makes endpoints like ``/firewall/rule/`` return an empty
        list. v1 returns the full collection in one response, so we just
        normalize the shape (list, or a dict with a ``data`` key).
        """
        page = self.get(path, params=params)
        if isinstance(page, list):
            return page
        if isinstance(page, dict) and "data" in page:
            return page["data"]
        return [page]
