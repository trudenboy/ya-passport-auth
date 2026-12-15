"""Security-hardened async HTTP client used by every Yandex flow.

``SafeHttpClient`` is a thin wrapper around :class:`aiohttp.ClientSession`
that enforces the library's network invariants on every request:

* Host allow-list — the response URL's host must be in
  :attr:`ClientConfig.allowed_hosts` (T4). Redirects are disabled by
  default; :meth:`get_text_follow_redirects` follows them while
  validating each hop's host against the allow-list.
* Response size caps — JSON bodies are capped at 1 MiB and HTML
  bodies at 2 MiB (T5).
* Rate limiting — every request goes through an injected
  :class:`AsyncMinDelayLimiter` (T7).
* HTTP 429 → :class:`RateLimitedError`, no retry. Network errors
  (connection refused, TLS failure) → :class:`NetworkError`.
* Structured errors — every exception carries the request endpoint
  (sanitised by the exception constructor so query strings do not
  leak).
"""

from __future__ import annotations

import json as _json
from typing import TYPE_CHECKING, Final

import aiohttp
from yarl import URL

from ya_passport_auth.exceptions import (
    NetworkError,
    RateLimitedError,
    UnexpectedHostError,
)
from ya_passport_auth.logging import get_logger

if TYPE_CHECKING:
    from ya_passport_auth.config import ClientConfig
    from ya_passport_auth.rate_limit import AsyncMinDelayLimiter

__all__ = ["HTML_MAX_BYTES", "JSON_MAX_BYTES", "SafeHttpClient"]

_log = get_logger("http")

JSON_MAX_BYTES: Final = 1 * 1024 * 1024
HTML_MAX_BYTES: Final = 2 * 1024 * 1024
_HTTPS_PORT: Final = 443

_JSON_CONTENT_TYPES: Final = frozenset(
    {"application/json", "application/x-javascript", "text/json"},
)


def _content_type(response: aiohttp.ClientResponse) -> str:
    raw = response.headers.get("Content-Type", "")
    return raw.split(";", 1)[0].strip().lower()


class SafeHttpClient:
    """Hardened aiohttp wrapper enforcing the library's network policy."""

    __slots__ = ("_config", "_limiter", "_session")

    def __init__(
        self,
        *,
        session: aiohttp.ClientSession,
        config: ClientConfig,
        limiter: AsyncMinDelayLimiter,
    ) -> None:
        self._session = session
        self._config = config
        self._limiter = limiter

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #
    async def get_json(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
    ) -> dict[str, object]:
        """GET a JSON endpoint and return the parsed body."""
        return await self._request_json("GET", url, headers=headers, data=None, json=None)

    async def post_json(
        self,
        url: str,
        *,
        data: dict[str, object] | None = None,
        json: dict[str, object] | None = None,
        headers: dict[str, str] | None = None,
    ) -> dict[str, object]:
        """POST and return the parsed JSON body.

        Exactly one of *data* (form-urlencoded) or *json* (JSON body) may
        be provided. Both may be ``None`` for an empty POST body.
        """
        if data is not None and json is not None:
            raise ValueError("post_json: pass only one of data= or json=")
        return await self._request_json("POST", url, headers=headers, data=data, json=json)

    async def get_json_with_headers(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
    ) -> tuple[dict[str, object], dict[str, str]]:
        """GET a JSON endpoint and return ``(parsed_body, response_headers)``."""
        response = await self._execute("GET", url, headers=headers, data=None, json=None)
        try:
            content_type = _content_type(response)
            if content_type not in _JSON_CONTENT_TYPES:
                raise NetworkError(
                    f"unexpected content-type {content_type!r}",
                    status_code=response.status,
                    endpoint=url,
                )
            body = await self._read_capped(response, JSON_MAX_BYTES, url)
            resp_headers = {k.lower(): v for k, v in response.headers.items()}
        finally:
            response.release()

        try:
            parsed = _json.loads(body)
        except _json.JSONDecodeError as exc:
            raise NetworkError(
                f"invalid JSON body: {exc}",
                status_code=response.status,
                endpoint=url,
            ) from exc
        if not isinstance(parsed, dict):
            raise NetworkError(
                f"expected JSON object, got {type(parsed).__name__}",
                status_code=response.status,
                endpoint=url,
            )
        return parsed, resp_headers

    async def get_text(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
    ) -> str:
        """GET an HTML/text endpoint and return the body as a string."""
        response = await self._execute("GET", url, headers=headers, data=None, json=None)
        status = response.status
        try:
            body = await self._read_capped(response, HTML_MAX_BYTES, url)
        finally:
            response.release()
        try:
            return body.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise NetworkError(
                f"response is not valid UTF-8: {exc}",
                status_code=status,
                endpoint=url,
            ) from exc

    async def get_text_follow_redirects(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        max_redirects: int = 10,
    ) -> str:
        """GET *url* following redirects with host validation on each hop.

        Custom *headers* are sent only on the first request; redirect hops
        carry only the default ``User-Agent`` (plus cookies from the jar).

        Each hop's ``Location`` target is validated against
        :attr:`ClientConfig.allowed_hosts` before following. This is used
        by the session refresh flow where the redirect chain sets cookies
        on broader domains (e.g. ``.yandex.ru``).
        """
        self._check_host(url)

        current_url = url
        merged: dict[str, str] = {
            "User-Agent": self._config.user_agent,
            **(headers or {}),
        }
        timeout = aiohttp.ClientTimeout(
            total=self._config.total_timeout_seconds,
            connect=self._config.connect_timeout_seconds,
        )

        for _ in range(max_redirects + 1):
            await self._limiter.acquire()
            try:
                response = await self._session.request(
                    "GET",
                    current_url,
                    headers=merged,
                    timeout=timeout,
                    allow_redirects=False,
                )
            except aiohttp.ClientError as exc:
                raise NetworkError(
                    f"GET request failed: {exc}",
                    endpoint=current_url,
                ) from exc

            if 300 <= response.status < 400:
                location = response.headers.get("Location")
                response.release()
                if not location:
                    raise NetworkError(
                        f"redirect ({response.status}) without Location header",
                        status_code=response.status,
                        endpoint=current_url,
                    )
                resolved = str(URL(current_url).join(URL(location)))
                self._check_host(resolved)
                current_url = resolved
                # Drop custom headers after first hop — only User-Agent persists.
                merged = {"User-Agent": self._config.user_agent}
                continue

            try:
                self._check_host(str(response.url))
            except UnexpectedHostError:
                response.release()
                raise

            if response.status == 429:
                response.release()
                raise RateLimitedError(
                    "rate limited by upstream",
                    status_code=429,
                    endpoint=current_url,
                )

            if response.status >= 400:
                response.release()
                raise NetworkError(
                    f"HTTP {response.status} from redirect chain",
                    status_code=response.status,
                    endpoint=current_url,
                )

            status = response.status
            try:
                body = await self._read_capped(response, HTML_MAX_BYTES, current_url)
            finally:
                response.release()
            try:
                return body.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise NetworkError(
                    f"response is not valid UTF-8: {exc}",
                    status_code=status,
                    endpoint=current_url,
                ) from exc

        raise NetworkError(
            f"too many redirects (>{max_redirects})",
            endpoint=url,
        )

    # ------------------------------------------------------------------ #
    # Internals
    # ------------------------------------------------------------------ #
    async def _request_json(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None,
        data: dict[str, object] | None,
        json: dict[str, object] | None,
    ) -> dict[str, object]:
        response = await self._execute(method, url, headers=headers, data=data, json=json)
        try:
            content_type = _content_type(response)
            if content_type not in _JSON_CONTENT_TYPES:
                raise NetworkError(
                    f"unexpected content-type {content_type!r}",
                    status_code=response.status,
                    endpoint=url,
                )
            body = await self._read_capped(response, JSON_MAX_BYTES, url)
        finally:
            response.release()

        try:
            parsed = _json.loads(body)
        except _json.JSONDecodeError as exc:
            raise NetworkError(
                f"invalid JSON body: {exc}",
                status_code=response.status,
                endpoint=url,
            ) from exc
        if not isinstance(parsed, dict):
            raise NetworkError(
                f"expected JSON object, got {type(parsed).__name__}",
                status_code=response.status,
                endpoint=url,
            )
        return parsed

    async def _execute(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None,
        data: dict[str, object] | None,
        json: dict[str, object] | None,
    ) -> aiohttp.ClientResponse:
        self._check_host(url)
        await self._limiter.acquire()

        merged_headers = {
            "User-Agent": self._config.user_agent,
            **(headers or {}),
        }
        timeout = aiohttp.ClientTimeout(
            total=self._config.total_timeout_seconds,
            connect=self._config.connect_timeout_seconds,
        )

        try:
            response = await self._session.request(
                method,
                url,
                headers=merged_headers,
                data=data,
                json=json,
                timeout=timeout,
                allow_redirects=False,
            )
        except aiohttp.ClientError as exc:
            raise NetworkError(
                f"{method} request failed: {exc}",
                endpoint=url,
            ) from exc

        # Re-check the host of the actual response URL — aiohttp with
        # ``allow_redirects=False`` will still surface a 3xx; we refuse it.
        if 300 <= response.status < 400:
            response.release()
            raise NetworkError(
                f"unexpected redirect ({response.status})",
                status_code=response.status,
                endpoint=url,
            )
        # Defence-in-depth: validate the final response URL host too.
        # ``_check_host`` can raise ``UnexpectedHostError`` here; the
        # response must be released first to avoid leaking a connection
        # back into the pool in a half-read state.
        try:
            self._check_host(str(response.url))
        except UnexpectedHostError:
            response.release()
            raise

        if response.status == 429:
            response.release()
            raise RateLimitedError(
                "rate limited by upstream",
                status_code=429,
                endpoint=url,
            )
        return response

    def _check_host(self, url: str) -> None:
        parsed = URL(url)
        if parsed.scheme != "https":
            raise UnexpectedHostError(
                f"non-HTTPS scheme {parsed.scheme!r} is not allowed",
                endpoint=url,
            )
        if parsed.port not in (None, _HTTPS_PORT):
            raise UnexpectedHostError(
                f"non-default HTTPS port {parsed.port!r} is not allowed",
                endpoint=url,
            )
        host = parsed.host
        if host is None or not self._config.is_host_allowed(host):
            raise UnexpectedHostError(
                f"host {host!r} is not in the allow-list",
                endpoint=url,
            )

    async def _read_capped(
        self,
        response: aiohttp.ClientResponse,
        cap: int,
        url: str,
    ) -> bytes:
        # Read incrementally so oversized responses are rejected before
        # the entire body is buffered in memory.
        chunks: list[bytes] = []
        total = 0
        async for chunk in response.content.iter_chunked(65536):
            total += len(chunk)
            if total > cap:
                raise NetworkError(
                    f"response size exceeds cap {cap}",
                    status_code=response.status,
                    endpoint=url,
                )
            chunks.append(chunk)
        return b"".join(chunks)
