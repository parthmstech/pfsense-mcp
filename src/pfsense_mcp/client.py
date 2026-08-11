"""HTTP client for the pfSense REST API v2 (pfSense-pkg-RESTAPI 2.10).

The v2 package (pfSense 2.8+/24.x) serves ``/api/v2/``. Auth is the v2
API-key scheme: an ``X-API-Key`` header containing a single opaque key
string (created in System → REST API → Keys). Basic auth is supported as a
fallback.
"""

from __future__ import annotations

import base64
import logging
import time
from typing import Any

import httpx

from .config import Config

logger = logging.getLogger(__name__)

API_PREFIX = "/api/v2"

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
    """Thin wrapper around the pfSense REST API v2.

    Handles authentication (X-API-Key header or basic auth), TLS
    verification, and error normalization. v2 paths need no trailing slash.
    """

    def __init__(self, config: Config, transport: httpx.BaseTransport | None = None):
        self.config = config
        self._headers: dict[str, str] = {}
        if config.api_key:
            # v2 API-key auth: "X-API-Key: <key>" (single opaque string)
            self._headers["X-API-Key"] = config.api_key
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

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "PfSenseClient":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # -- low-level request -------------------------------------------------

    def _request(self, method: str, path: str, **kwargs: Any) -> Any:
        last_exc: Exception | None = None
        for attempt in range(MAX_RETRIES + 1):
            try:
                resp = self._client.request(method, path, **kwargs)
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
                    method, path, attempt + 1, exc, delay,
                )
                time.sleep(delay)
                continue
            if resp.status_code < 500 or attempt >= MAX_RETRIES or method != "GET":
                return self._parse(resp)
            delay = RETRY_BACKOFF[min(attempt, len(RETRY_BACKOFF) - 1)]
            logger.warning(
                "Request %s %s returned %d (attempt %d) — retrying in %.1fs",
                method, path, resp.status_code, attempt + 1, delay,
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

    def patch(self, path: str, json: dict[str, Any] | None = None) -> Any:
        return self._request("PATCH", path, json=json)

    def delete(
        self,
        path: str,
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
    ) -> Any:
        """DELETE a resource.

        pfSense REST API v2 targets single-object DELETEs with an ``id`` in
        the JSON body. Putting ``id`` only in the query string triggers
        ``MODEL_ID_REQUIRED_FOR_REFRESH`` on several endpoints (aliases,
        firewall rules, …). Mass-delete filters (``all``, parent selectors,
        etc.) stay as query params.
        """
        params = dict(params or {})
        body = dict(json or {})

        def _coerce_id(raw: Any) -> Any:
            # Numeric config indexes must be real ints. Non-digit strings
            # (tunnel names, package names, public keys, …) stay strings.
            if isinstance(raw, bool):
                return raw
            if isinstance(raw, int):
                return raw
            if isinstance(raw, str) and raw.isdigit():
                return int(raw)
            return raw

        # Single-object targeting fields must be in the JSON body.
        # Query-string-only ``id`` triggers MODEL_ID_REQUIRED_FOR_REFRESH on
        # several endpoints; nested models also need ``parent_id`` in the
        # body (MODEL_PARENT_ID_REQUIRED_FOR_REFRESH). We still leave the
        # original query params in place — harmless, and keeps call sites
        # that only pass params working without a dual-channel rewrite.
        for key in ("id", "parent_id"):
            if key in params and key not in body:
                body[key] = _coerce_id(params[key])
        return self._request(
            "DELETE",
            path,
            params=params or None,
            json=body or None,
        )

    # -- pagination --------------------------------------------------------

    def get_all(self, path: str, params: dict[str, Any] | None = None) -> list[Any]:
        """Fetch a list endpoint.

        v2 list endpoints return the full collection in one response by
        default (``limit=0`` means no limit), so a single call suffices; we
        just normalize the shape (list, or a dict with a ``data`` key).
        Callers that need bounded fetches can pass ``limit``/``offset``
        query params themselves.
        """
        page = self.get(path, params=params)
        if isinstance(page, list):
            return page
        if isinstance(page, dict) and "data" in page:
            return page["data"]
        return [page]
