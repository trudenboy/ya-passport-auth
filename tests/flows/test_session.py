"""Tests for ``PassportSessionRefresher`` — cookie refresh via x_token."""

from __future__ import annotations

from collections.abc import AsyncGenerator

import aiohttp
import pytest
from aioresponses import aioresponses

from ya_passport_auth.config import ClientConfig
from ya_passport_auth.credentials import SecretStr
from ya_passport_auth.exceptions import InvalidCredentialsError
from ya_passport_auth.flows.session import PassportSessionRefresher
from ya_passport_auth.http import SafeHttpClient
from ya_passport_auth.rate_limit import AsyncMinDelayLimiter

_AUTH_URL = "https://mobileproxy.passport.yandex.net/1/bundle/auth/x_token/"
_SESSION_URL = "https://passport.yandex.ru/auth/session/"
_SESSION_URL_WITH_TRACK = f"{_SESSION_URL}?track_id=test-track-id"
_JSON_CT = {"Content-Type": "application/json"}
_HTML_CT = {"Content-Type": "text/html; charset=utf-8"}
_TEST_X_TOKEN = "test-xtoken-0123456789abcdef"


@pytest.fixture
def config() -> ClientConfig:
    return ClientConfig(min_request_interval_seconds=0.001)


@pytest.fixture
async def session() -> AsyncGenerator[aiohttp.ClientSession, None]:
    jar = aiohttp.CookieJar(unsafe=True)
    async with aiohttp.ClientSession(cookie_jar=jar) as s:
        yield s


@pytest.fixture
def http(session: aiohttp.ClientSession, config: ClientConfig) -> SafeHttpClient:
    limiter = AsyncMinDelayLimiter(min_interval_seconds=0.001)
    return SafeHttpClient(session=session, config=config, limiter=limiter)


@pytest.fixture
def refresher(http: SafeHttpClient) -> PassportSessionRefresher:
    return PassportSessionRefresher(http=http)


class TestRefreshCookies:
    async def test_success(self, refresher: PassportSessionRefresher) -> None:
        with aioresponses() as m:
            m.post(
                _AUTH_URL,
                status=200,
                payload={
                    "status": "ok",
                    "passport_host": "https://passport.yandex.ru",
                    "track_id": "test-track-id",
                },
                headers=_JSON_CT,
            )
            m.get(
                _SESSION_URL_WITH_TRACK,
                status=302,
                headers={**_HTML_CT, "Location": "https://www.yandex.ru/"},
            )
            m.get(
                "https://www.yandex.ru/",
                status=200,
                body="<html>ok</html>",
                headers=_HTML_CT,
            )
            await refresher.refresh(SecretStr(_TEST_X_TOKEN))

    async def test_success_via_sso_redirect(self, refresher: PassportSessionRefresher) -> None:
        """Passport may route the session step through sso.passport.yandex.ru."""
        with aioresponses() as m:
            m.post(
                _AUTH_URL,
                status=200,
                payload={
                    "status": "ok",
                    "passport_host": "https://passport.yandex.ru",
                    "track_id": "test-track-id",
                },
                headers=_JSON_CT,
            )
            m.get(
                _SESSION_URL_WITH_TRACK,
                status=302,
                headers={**_HTML_CT, "Location": "https://sso.passport.yandex.ru/"},
            )
            m.get(
                "https://sso.passport.yandex.ru/",
                status=302,
                headers={**_HTML_CT, "Location": "https://www.yandex.ru/"},
            )
            m.get(
                "https://www.yandex.ru/",
                status=200,
                body="<html>ok</html>",
                headers=_HTML_CT,
            )
            await refresher.refresh(SecretStr(_TEST_X_TOKEN))

    async def test_success_via_regional_sso_redirect(
        self,
        refresher: PassportSessionRefresher,
    ) -> None:
        """Passport may route the session step through regional SSO and portal domains."""
        with aioresponses() as m:
            m.post(
                _AUTH_URL,
                status=200,
                payload={
                    "status": "ok",
                    "passport_host": "https://passport.yandex.ru",
                    "track_id": "test-track-id",
                },
                headers=_JSON_CT,
            )
            m.get(
                _SESSION_URL_WITH_TRACK,
                status=302,
                headers={**_HTML_CT, "Location": "https://sso2.passport.yandex.kz/sync"},
            )
            m.get(
                "https://sso2.passport.yandex.kz/sync",
                status=302,
                headers={**_HTML_CT, "Location": "https://yandex.kz/"},
            )
            m.get(
                "https://yandex.kz/",
                status=200,
                body="<html>ok</html>",
                headers=_HTML_CT,
            )
            await refresher.refresh(SecretStr(_TEST_X_TOKEN))

    async def test_success_no_redirect(self, refresher: PassportSessionRefresher) -> None:
        """Session endpoint may respond with 200 directly."""
        with aioresponses() as m:
            m.post(
                _AUTH_URL,
                status=200,
                payload={
                    "status": "ok",
                    "passport_host": "https://passport.yandex.ru",
                    "track_id": "test-track-id",
                },
                headers=_JSON_CT,
            )
            m.get(
                _SESSION_URL_WITH_TRACK,
                status=200,
                body="<html>ok</html>",
                headers=_HTML_CT,
            )
            await refresher.refresh(SecretStr(_TEST_X_TOKEN))

    async def test_missing_track_id_raises(self, refresher: PassportSessionRefresher) -> None:
        with aioresponses() as m:
            m.post(
                _AUTH_URL,
                status=200,
                payload={"status": "ok", "passport_host": "https://passport.yandex.ru"},
                headers=_JSON_CT,
            )
            with pytest.raises(InvalidCredentialsError, match="missing track_id"):
                await refresher.refresh(SecretStr(_TEST_X_TOKEN))

    async def test_auth_failure_raises(self, refresher: PassportSessionRefresher) -> None:
        with aioresponses() as m:
            m.post(
                _AUTH_URL,
                status=200,
                payload={"status": "error", "errors": ["token.invalid"]},
                headers=_JSON_CT,
            )
            with pytest.raises(InvalidCredentialsError):
                await refresher.refresh(SecretStr(_TEST_X_TOKEN))

    async def test_ignores_passport_host_from_response(
        self,
        refresher: PassportSessionRefresher,
    ) -> None:
        """``passport_host`` in the JSON body is attacker-controllable and
        MUST be ignored — the refresher always hits the well-known
        session URL (T4 / SSRF)."""
        with aioresponses() as m:
            m.post(
                _AUTH_URL,
                status=200,
                payload={
                    "status": "ok",
                    # Hostile host — a naive implementation would build
                    # ``https://evil.example.com/auth/session/`` from this.
                    "passport_host": "https://evil.example.com",
                    "track_id": "test-track-id",
                },
                headers=_JSON_CT,
            )
            m.get(
                _SESSION_URL_WITH_TRACK,
                status=200,
                body="<html>ok</html>",
                headers=_HTML_CT,
            )
            # Does NOT register evil.example.com — the only way this
            # test passes is if the refresher ignores ``passport_host``
            # entirely and uses the constant session URL.
            await refresher.refresh(SecretStr(_TEST_X_TOKEN))
