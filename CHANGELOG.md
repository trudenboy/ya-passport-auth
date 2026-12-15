# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.3.0] - 2026-12-15

### Added

- `ClientConfig.is_host_allowed(host)` for unified, DNS-label-boundary host
  matching across `SafeHttpClient` and `QrLoginFlow`, supporting exact hosts
  and leading-wildcard patterns (`*.example.com`).
- `ClientConfig.extra_allowed_hosts` to append custom allowed hosts or
  wildcard patterns without overriding `DEFAULT_ALLOWED_HOSTS`.

### Changed

- Generalized `DEFAULT_ALLOWED_HOSTS` to cover official regional Yandex
  domains (`yandex.com`, `yandex.kz`, `yandex.by`, `yandex.uz`,
  `yandex.com.tr`, `yandex.az`, `yandex.co.il`, `yandex.com.am`,
  `yandex.com.ge`, `yandex.kg`, `yandex.md`, `yandex.tj`, `yandex.tm`),
  the `ya.ru` SSO/ID family, and scoped `*.passport.<domain>` /
  `*.sso.<domain>` auth subtrees while keeping `.yandex.net` strictly exact.

### Security

- `SafeHttpClient._check_host()` and `QrLoginFlow._validate_link()` now
  reject non-default HTTPS ports (anything other than port 443).
- `ClientConfig` validates all entries in `allowed_hosts` and
  `extra_allowed_hosts`, rejecting malformed hostnames, bare TLD wildcards,
  and multi-label public suffix wildcards.

## [2.2.1] - 2026-12-15

### Fixed

- Allow `sso.passport.yandex.ru` in `DEFAULT_ALLOWED_HOSTS` so
  `refresh_passport_cookies()` succeeds when Yandex Passport routes the
  `/auth/session/` redirect chain through the SSO host.

### Security

- Raised the `aiohttp` minimum version to `>=3.14.4,<4` (locking `3.14.5`) to
  address upstream vulnerabilities in `3.14.3`, and updated vulnerable
  transitive dependencies in `uv.lock` (`certifi`, `filelock`, `msgpack`,
  `virtualenv`).

## [2.2.0] - 2026-10-06

### Changed

- `list_yandex_music_instances` skips disabled Yandex Music instances, so every
  Music Assistant provider offers the same account choices.

### Security

- The development lock file pins `multidict` 6.9.1 (CVE-2026-104874).

## [2.1.0] - 2026-10-05

### Added

- `SharedTokenResolver` lets any application share one Yandex account
  read-only. One consumer rotates the tokens, the others resolve a usable music
  token from it without Music Assistant. Implement `CredentialReader` over the
  owner's storage. `resolve()` returns a music token and the matching x_token
  from a single read. Minted tokens are cached in memory, and concurrent 401s
  cause a single Passport call.
- `NoUsableCredentialsError` and `CredentialSourceUnavailableError` exceptions.
- `BorrowedCredentialSource.resolve_credentials()` returns a consistent music
  token and x_token pair from one read of the linked Yandex Music instance.

### Changed

- The `ma` extra now requires Music Assistant 2.10.0 or newer
  (`music-assistant-models>=1.1.204`).

### Fixed

- Borrowed credentials now follow the linked Yandex Music instance's setup
  data, where Music Assistant 2.10 stores rotated tokens. Previously, an older
  token left in the instance's configuration kept being used after rotation,
  and tokens cleared by the owner were still borrowed.

## [2.0.1] - 2026-08-28

### Changed

- Updated the pinned GitHub Actions used for CI, security scanning, build,
  signing, and release publishing.

### Fixed

- `AsyncMinDelayLimiter` now rechecks the monotonic clock after a sleep before
  returning, preventing an early event-loop wake-up from violating its minimum
  request interval.

## [2.0.0] - 2026-08-28

### Changed

- Music Assistant providers now present QR and Device Flow logins themselves
  through `PassportClient.start_device_login`,
  `PassportClient.poll_device_until_confirmed`,
  `PassportClient.start_qr_login`, and
  `PassportClient.poll_qr_until_confirmed`. The remaining `ya_passport_auth.ma`
  package is limited to credential, token, cascade, and borrowed-account
  helpers.
- `login_with_cookies` and `require_music_token` remain available from both
  `ya_passport_auth.ma` and `ya_passport_auth.ma.flow`.

### Removed

- The obsolete Music Assistant `AuthenticationHelper` integration:
  `run_device_flow`, `run_qr_flow`, and `run_oauth_device_flow`.
- The hosted device-code page/routes and standard authentication config-entry
  builders that only supported those flows.

### Migration

- Present QR and Device Flow in the owning provider's setup UI with
  `PassportClient` or `OAuthDeviceClient`; these public clients retain the
  corresponding login primitives.
- Keep using the remaining `ya_passport_auth.ma` credential, token, cascade,
  and borrowed-account helpers unchanged.

## [1.8.0] - 2026-07-22

### Added

- Public `OAuthDeviceClient` for the official Yandex OAuth Device
  Authorization Flow with caller-owned `client_id`, `client_secret` and
  optional `scope`. It returns service OAuth tokens unchanged and supports
  refresh-token rotation, without Passport or Yandex Music token exchange.
- `ya_passport_auth.ma.run_oauth_device_flow`, a provider-neutral Music
  Assistant config-action helper. All MA providers can now reuse one hosted
  confirmation page, popup, polling loop, route lifecycle and error mapping
  while supplying their own OAuth application and page text.
- `ya_passport_auth.ma.refresh_oauth_tokens` for shared, safely mapped
  refresh-token rotation using a provider-owned OAuth application.

### Changed

- `DeviceCodeFlow` now contains the shared RFC 8628 polling implementation;
  both `PassportClient` and `OAuthDeviceClient` use it.

## [1.7.0] - 2026-07-09

### Added

- **`ya_passport_auth.ma.borrow` — shared-account credentials** (extracted
  from the yandex_ynison plugin's borrow mode, spec 0004).
  `BorrowedCredentialSource` gives any MA yandex provider read-only access
  to a linked `yandex_music` instance's tokens: the owner stays the single
  writer/rotator of persisted credentials (single-use refresh tokens are
  never burned by a second party); borrowers mint music tokens in memory
  from the owner's x_token with a TTL cache (50 min, LRU-bounded,
  SHA-256-hashed keys) and lock-coalesced refreshes so 401 storms cost one
  Passport call. Plus `list_yandex_music_instances` and the
  `BORROW_SOURCE_OWN` sentinel for account-source dropdowns.
  `invalidate(token)` accepts whichever token got the 401 — x_token,
  minted or the owner's *persisted* music token; a rejected persisted
  token is skipped (borrower falls back to minting from x_token) until
  the owner rotates it. `read_tokens()` returns `SecretStr` values; an
  owner instance that is not loaded raises
  `ResourceTemporarilyUnavailable` (startup ordering) rather than a
  terminal `LoginFailed`.

## [1.6.0] - 2026-07-09

### Added

- **`ya_passport_auth.ma` — Music Assistant integration layer** (install
  via the new `ma` extra: `pip install ya-passport-auth[ma]`). Extracts the
  MA-side auth plumbing the five yandex providers each carried themselves:
  - `ma.page` / `ma.strings` — the localized (EN/RU + MA translations
    catalog) device-code login page: tap-to-copy code with `execCommand`
    fallback, honest per-request countdown, dark theme, terminal states
    with failure reasons, optional provider context paragraph.
  - `ma.routes` — webserver route lifecycle: idempotent registration,
    takeover on rapid retry, deferred non-blocking teardown with a
    30-second terminal-state grace window.
  - `ma.flow` — blocking `run_device_flow` / `run_qr_flow` /
    `login_with_cookies` behind MA config actions, with session-id
    validation on every flow.
  - `ma.tokens` / `ma.errors` — token maintenance with unified error
    mapping (transient → `ResourceTemporarilyUnavailable`, terminal →
    `LoginFailed`; messages carry class names only, never library detail).
  - `ma.cascade` — the silent credential-refresh cascade
    (fast-path → x_token refresh → refresh-token rotation → clear),
    parameterized by provider config keys and hooks; all rotation is
    serialized (single-use refresh tokens are storm-safe).
  - `ma.config` — the standard auth config-entry block and ACTION
    dispatch with canonical `auth_device`/`auth_qr`/`auth_cookies`/
    `clear_auth` action keys.
  The core library keeps zero MA dependencies — guarded by import-purity
  tests; the MA *server* package is only imported lazily inside the flows.

### Changed

- `AccountInfoFetcher.validate` / `PassportClient.validate_x_token` now
  re-raise `RateLimitedError` instead of reporting `False` — an HTTP 429
  is a Passport outage signal, not a verdict on the token, and a `False`
  return caused callers to clear a still-valid x_token.
- `ma.tokens.refresh_music_token` / `ma.tokens.refresh_credentials` treat
  only an explicit rejection (`InvalidCredentialsError`, e.g. OAuth
  `invalid_grant`) as terminal; any other server response maps to
  `ResourceTemporarilyUnavailable` so a Yandex-side incident can no longer
  wipe stored credentials.

## [1.5.0] - 2026-05-27

### Added

- `LoginTimeoutError(AuthFailedError)` — common supertype for
  `QRTimeoutError` and `DeviceCodeTimeoutError`, so callers that don't
  care which polling flow timed out can `except LoginTimeoutError` once.
  Both subclasses now inherit from it (backwards compatible: existing
  `except QRTimeoutError` / `except DeviceCodeTimeoutError` /
  `except AuthFailedError` still work).
- `PassportClient.poll_qr_until_confirmed` now accepts an optional
  `should_cancel` callback, matching `poll_device_until_confirmed` —
  when it returns truthy the poll loop aborts with
  `InvalidCredentialsError("login cancelled")`.

### Changed

- Internal: unified the QR and device-code polling loops behind a
  generic `drive_login()` driver in `flows/_polling.py`, with a
  `PollResult` ADT (`Pending` / `SlowDown(increment_s)` /
  `Confirmed(payload)`). No behavior change beyond the QR `should_cancel`
  addition above.
- Internal: `flows/cookie_login.py` removed; its single method merged
  into `flows/_token_exchange.py` as
  `exchange_cookie_string_for_x_token()`. `PassportClient.login_cookies`
  is unchanged at the public surface; the removed class was internal.
- Internal: `require_str()` / `require_int()` deduplicated from `qr.py`
  and `device_code.py` into `flows/_payload.py`.

## [1.4.1] - 2026-05-26

### Fixed

- **QR login restored.** Passport now returns an empty body `{}` from
  `/pwl-yandex/api/passport/auth/magic/code/status` while the QR is
  unscanned, instead of `{"state": "auth_wait_user_action"}`. The
  previous "missing/empty `state`" branch raised `AuthFailedError` on
  the very first poll, making QR login impossible against the live
  service. Any non-confirmation `state` (including absent/empty) is
  now treated as pending; only `otp_auth_finished` advances to the
  token-exchange step.

### Changed

- `InvalidCredentialsError` raised from `cookie_login.login` and
  `_token_exchange.exchange_cookies_for_x_token` now surfaces the
  server-provided `errors[]` / `error` markers (e.g.
  `sessionid.invalid`, `invalid_grant`), making "wrong cookie"
  diagnostics dramatically easier. New shared helper
  `format_token_error()` in `flows/_token_exchange.py`.

### Security

- Bumped transitive `idna` from 3.11 → 3.16 to clear CVE-2026-45409
  (moderate). Reaches us via `yarl` (runtime) and `requests` (dev).

### Verified

- End-to-end against a real Yandex account: QR + Cookie login + Device
  Code + `refresh_credentials` + full post-auth chain
  (`refresh_music_token`, `refresh_passport_cookies`,
  `get_quasar_csrf_token`, `fetch_account_info`).

## [1.4.0] - 2026-05-13

### Changed

- **QR login fully migrated to the `/pwl-yandex` BFF.** Replaces the
  hybrid legacy + BFF QR flow with the modern endpoints Yandex Passport
  ships in 2026 (`/pwl-yandex/api/passport/auth/password/submit`,
  `/auth/magic/code`, `/auth/magic/code/status`,
  `/sessions/get_session`). Drops the legacy
  `POST /auth/new/magic/status/` polling endpoint and the deprecated
  registration-validations dependency.
- `QrSession` gains an optional `auth_state` field (default `()`) to
  carry the opaque server state across polling calls. Existing
  constructors keep working; `csrf_token` semantics shift from
  per-track to page-level (still opaque to consumers).
- `SafeHttpClient.post_json` gains an optional `json=` kwarg (mutually
  exclusive with `data=`), mirroring aiohttp's semantics.

### Security

- QR `link` returned by `magic/code` is validated against
  `ClientConfig.allowed_hosts` (HTTPS + allow-listed host) before
  being shown to the user — defends against a malicious response
  substituting a phishing URL (T4).
- `QrSession.__repr__` redacts the new `auth_state` field in addition
  to `csrf_token`.

## [1.3.0] - 2026-04-19

### Added

- **OAuth Device Flow** (RFC 8628) as a third login method alongside QR and
  cookie login. `PassportClient.login_device_code(on_code=...)` runs the full
  flow; `start_device_login()` + `poll_device_until_confirmed()` expose the
  two phases separately for UI-driven integrations. Device Flow uses
  `PASSPORT_CLIENT_ID` against `oauth.yandex.ru`, yielding a full x\_token
  equivalent to QR/cookie login.
- **Silent re-auth** via `PassportClient.refresh_credentials(creds)` — device
  flow returns a long-lived `refresh_token` that mints a fresh x\_token
  without user interaction. Only device-flow credentials carry a
  `refresh_token`; QR/cookie credentials leave it `None`.
- `DeviceCodeSession`, `OAuthTokens` models (frozen+slotted, token-redacted
  `__repr__`).
- `Credentials.refresh_token: SecretStr | None` — trailing, defaults to
  `None` (backwards compatible for QR/cookie callers).
- `DeviceCodeTimeoutError` exception (subclass of `AuthFailedError`).
- `DEVICE_CODE_URL`, `OAUTH_TOKEN_URL` constants.
- RFC 8628 §3.5 `slow_down` handling — `poll_device_until_confirmed()`
  increases the poll interval by 5 s when the server asks the client to
  back off, instead of aborting with `AuthFailedError`.
- 42 new tests (24 unit + 14 integration + 4 log-leak/repr additions).

### Verified

- End-to-end against a real Yandex account: device-code exchange,
  x\_token → music\_token, `short_info`, and `refresh_token` re-issue all
  work as documented.

## [1.2.3] - 2026-04-12

### Fixed

- Added `ya.ru` and `www.ya.ru` to `DEFAULT_ALLOWED_HOSTS`. Yandex Passport
  redirects through `ya.ru` for users in Russia (geo-specific shortlink),
  causing `UnexpectedHostError` on all redirect-following flows.

## [1.2.2] - 2026-04-11

### Fixed

- `PassportSessionRefresher` now sends `track_id` as a **query parameter**
  (`?track_id=...`) instead of an HTTP header. The `/auth/session/` endpoint
  ignores the header, resulting in generic cookies without auth context —
  downstream services like Quasar IoT returned 401.

## [1.2.1] - 2026-04-11

### Fixed

- `PassportSessionRefresher` now uses `retpath=https://www.yandex.ru` instead
  of `https://passport.yandex.ru`, so the redirect chain sets session cookies
  on the broad `.yandex.ru` domain. Previously Quasar IoT
  (`iot.quasar.yandex.ru`) returned 401 because cookies were scoped to
  `passport.yandex.ru` only.
- Added `www.yandex.ru` to `DEFAULT_ALLOWED_HOSTS`.

## [1.2.0] - 2026-04-11

### Added

- **Cookie login flow** (`CookieLoginFlow`, `PassportClient.login_cookies()`) —
  authenticate with existing Yandex session cookies → x\_token → music\_token.
  Uses `Ya-Client-Cookie` header via `mobileproxy.passport.yandex.net`.
- `SafeHttpClient.get_text_follow_redirects()` — follows 3xx redirect chains
  with per-hop host validation, rate limiting, custom-header stripping, and
  max-redirect cap. Used by `PassportSessionRefresher` so session cookies land
  on the broad `.yandex.ru` domain (fixes Quasar IoT 401s).
- `PassportClient.refresh_music_token()` — standalone music token refresh from
  an existing x\_token.
- HTTPS scheme enforcement in `_check_host()` — rejects any non-`https` URL,
  preventing protocol-downgrade attacks via redirect `Location` headers.
- 221 tests, 97.8 % branch coverage.

### Changed

- **Shared token exchange** (`_token_exchange.py`) — extracted
  `exchange_cookies_for_x_token()` and `exchange_x_token_for_music_token()`
  from the QR flow. Both QR and Cookie flows now share the same code path.
- `_build_credentials()` helper in `PassportClient` eliminates duplicated
  credential-assembly logic between QR and Cookie flows.
- `PASSPORT_TOKEN_BY_SESSIONID_URL` centralised in `constants.py`.

### Removed

- **Password login flow** — all `/registration-validations/` endpoints now
  return HTTP 403; removed `PasswordLoginFlow` and related models
  (`AuthSession`, `CaptchaChallenge`) and exceptions (`AccountNotFoundError`,
  `PasswordError`, `CaptchaRequiredError`).
- SMS auth, magic link, and captcha flows (no BFF alternatives exist).
- Stale E2E debug/test scripts (`e2e_debug.py`, `e2e_test.py`).

### Fixed

- `get_text_follow_redirects()` now validates 4xx/5xx status codes at each hop.
- Rate limiter is acquired per redirect hop (not only before the first request).

## [1.0.0] - 2026-04-10

### Changed

- **Breaking (internal endpoints):** QR login now targets the new Passport
  web BFF at `/pwl-yandex/api/passport/`. The flow became three steps —
  `GET /am` (CSRF scrape) → `POST /auth/multistep_start` → `POST
  /auth/password/submit` — with the page CSRF delivered via the
  `X-CSRF-Token` header instead of the form body. The legacy
  `/registration-validations/auth/password/submit` endpoint started
  returning `403` and is no longer used.
- `AccountInfoFetcher` now sends `?avatar_size=islands-300` to
  `/1/bundle/account/short_info/`. Without this query parameter the
  endpoint now responds with `{"status":"error","errors":["avatar_size.empty"]}`
  and all user fields come back empty.
- `QuasarCsrfFetcher` switched from the old
  `iot.quasar.yandex.ru/m/v3/user/devices` (`x-csrf-token` response
  header) to the dedicated `https://quasar.yandex.ru/csrf_token`
  endpoint that returns `{"status":"ok","token":"…"}`. The public
  `PassportClient.get_quasar_csrf_token()` API is unchanged.
- `ClientConfig.allowed_hosts` gained `quasar.yandex.ru`.

### Fixed

- QR `password/submit` now rejects any non-`ok` status (not just `"error"`),
  preventing misleading "missing csrf_token" errors for captcha/validation states.
- `QuasarCsrfFetcher` error messages now include the actual status value
  returned by the endpoint for easier diagnosis.
- `PASSPORT_BFF_URL` added to `constants.__all__`.

### Added

- `.github/copilot-instructions.md` with architecture, commands, security
  invariants, and conventions for Copilot context.
- E2E scripts (`e2e_test.py`, `e2e_debug.py`) for live endpoint validation.
- 201 tests, 99% branch coverage.

### Verified

- Full end-to-end flow re-validated against a real Yandex account:
  QR login, `validate_x_token`, `fetch_account_info`,
  `refresh_music_token`, `refresh_passport_cookies`,
  `get_quasar_csrf_token`, and `SecretStr`/`Credentials` invariants all
  pass against live endpoints.

## [0.1.0] - Unreleased

### Added

- `PassportClient` facade with full async API for all Yandex Passport flows.
- QR login flow: `start_qr_login()`, `poll_qr_until_confirmed()`, `complete_qr_login()`.
- Token operations: `refresh_music_token()`, `refresh_passport_cookies()`.
- Quasar CSRF: `get_quasar_csrf_token()`.
- Glagol device token: `get_glagol_device_token()`.
- Account info: `fetch_account_info()`, `validate_x_token()`.
- `SecretStr` — opaque token wrapper that redacts in repr/str/format, blocks pickling.
- `Credentials` — frozen+slotted dataclass for token bundles.
- `MemoryCredentialStore` — async-safe in-process credential store.
- `ClientConfig` — frozen configuration with validated defaults.
- `SafeHttpClient` — host allow-list, size caps, rate limiting, error wrapping.
- `AsyncMinDelayLimiter` — minimum-delay rate limiter with injectable clock.
- `RedactingFilter` + `get_logger()` — log redaction for OAuth headers and hex tokens.
- Full exception hierarchy rooted at `YaPassportError`.
- `AccountInfo` model.
- CI pipeline: ruff, mypy --strict, pytest (py3.12+3.13 x ubuntu+macos), coverage gate.
- Pre-commit hooks: ruff, mypy, gitleaks.
- Dependabot for pip + github-actions.
- SECURITY.md with threat model.
- 189 tests, 100% branch coverage.
