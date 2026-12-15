"""Library-wide configuration for :class:`PassportClient`.

``ClientConfig`` is a frozen dataclass. All network, retry, rate-limit,
and host-allow-list policy flows through it. There is no mutable
runtime override path — every field is immutable after construction so
a misbehaving call site cannot weaken a security invariant for the
whole process.

Host matching is unified via :meth:`ClientConfig.is_host_allowed`, which
supports exact hostnames and scoped leading-wildcard entries
(``*.passport.yandex.ru``). :data:`DEFAULT_ALLOWED_HOSTS` covers official
regional Yandex domains, the ``ya.ru`` SSO/ID family, and scoped auth
subtrees while keeping ``.yandex.net`` API hosts strictly exact. Callers
can append hosts without overriding defaults via
:attr:`ClientConfig.extra_allowed_hosts`.

TLS verification is **always on**. There is no public field, kwarg, or
environment variable to disable it; see the threat model (T3).

The :attr:`pinned_fingerprints` and :attr:`max_retries` fields are
validated at construction time but not yet enforced by the HTTP
client; they are reserved for a future release.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from itertools import chain
from typing import Final

__all__ = ["DEFAULT_ALLOWED_HOSTS", "DEFAULT_MOBILE_UA", "ClientConfig"]

# Public Yandex mobile client UA — reused from the existing MA provider.
# The string is cosmetic; Yandex does not authenticate on UA.
DEFAULT_MOBILE_UA = "com.yandex.mobile.auth.sdk/7.42.0 (Xiaomi Redmi; Android 10) Yandex"

_MAX_HOSTNAME_LENGTH: Final = 253
_MIN_HOST_LABELS: Final = 2
_DNS_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

_TWO_LABEL_PUBLIC_SUFFIXES: Final[frozenset[str]] = frozenset(
    {
        "co.il",
        "co.uk",
        "com.am",
        "com.au",
        "com.br",
        "com.ge",
        "com.tr",
        "net.au",
        "org.uk",
    },
)

_YANDEX_REGIONAL_DOMAINS: Final[tuple[str, ...]] = (
    "yandex.ru",
    "yandex.com",
    "yandex.kz",
    "yandex.by",
    "yandex.uz",
    "yandex.com.tr",
    "yandex.az",
    "yandex.co.il",
    "yandex.com.am",
    "yandex.com.ge",
    "yandex.kg",
    "yandex.md",
    "yandex.tj",
    "yandex.tm",
)

# Infrastructure/API hosts on .yandex.net must remain exact-only (T4).
_EXACT_API_HOSTS: Final[frozenset[str]] = frozenset(
    {
        "mobileproxy.passport.yandex.net",
        "oauth.mobile.yandex.net",
        "quasar.yandex.net",
        "quasar.yandex.ru",
        "iot.quasar.yandex.ru",
    },
)


def _build_default_allowed_hosts() -> frozenset[str]:
    hosts: set[str] = {
        *_EXACT_API_HOSTS,
        # Preserved explicitly for callers checking exact membership.
        "sso.passport.yandex.ru",
        # ya.ru short-domain family
        "ya.ru",
        "www.ya.ru",
        "sso.ya.ru",
        "passport.ya.ru",
        "id.ya.ru",
        "*.passport.ya.ru",
        "*.sso.ya.ru",
    }
    for domain in _YANDEX_REGIONAL_DOMAINS:
        hosts.update(
            {
                domain,
                f"www.{domain}",
                f"passport.{domain}",
                f"sso.{domain}",
                f"id.{domain}",
                f"oauth.{domain}",
                f"*.passport.{domain}",
                f"*.sso.{domain}",
            },
        )
    return frozenset(hosts)


DEFAULT_ALLOWED_HOSTS: frozenset[str] = _build_default_allowed_hosts()

_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")


def _ensure_positive(name: str, value: float) -> None:
    if not value > 0:
        raise ValueError(f"ClientConfig.{name} must be > 0, got {value!r}")


def _is_valid_hostname(host: str) -> bool:
    if not host or len(host) > _MAX_HOSTNAME_LENGTH:
        return False
    labels = host.split(".")
    return len(labels) >= _MIN_HOST_LABELS and all(
        _DNS_LABEL.match(label) is not None for label in labels
    )


def _validate_host_entry(field_name: str, entry: str) -> None:
    if entry.startswith("*."):
        base = entry[2:]
        if "*" in base or not _is_valid_hostname(base) or base in _TWO_LABEL_PUBLIC_SUFFIXES:
            raise ValueError(
                f"ClientConfig.{field_name} contains invalid wildcard host entry {entry!r}",
            )
    elif "*" in entry or not _is_valid_hostname(entry):
        raise ValueError(
            f"ClientConfig.{field_name} contains invalid host entry {entry!r}",
        )


@dataclass(frozen=True, slots=True)
class ClientConfig:
    """Immutable configuration for a :class:`PassportClient`."""

    user_agent: str = DEFAULT_MOBILE_UA
    total_timeout_seconds: float = 30.0
    connect_timeout_seconds: float = 10.0
    min_request_interval_seconds: float = 0.2
    max_retries: int = 2  # reserved for future retry policy
    qr_poll_interval_seconds: float = 2.0
    qr_poll_total_timeout_seconds: float = 120.0
    allowed_hosts: frozenset[str] = field(default=DEFAULT_ALLOWED_HOSTS)
    pinned_fingerprints: frozenset[str] | None = None  # reserved for future SPKI pinning
    extra_allowed_hosts: frozenset[str] = field(default=frozenset())

    def __post_init__(self) -> None:
        if not self.user_agent:
            raise ValueError("ClientConfig.user_agent must not be empty")

        _ensure_positive("total_timeout_seconds", self.total_timeout_seconds)
        _ensure_positive("connect_timeout_seconds", self.connect_timeout_seconds)
        _ensure_positive("min_request_interval_seconds", self.min_request_interval_seconds)
        _ensure_positive("qr_poll_interval_seconds", self.qr_poll_interval_seconds)
        _ensure_positive("qr_poll_total_timeout_seconds", self.qr_poll_total_timeout_seconds)

        if self.max_retries < 0:
            raise ValueError(
                f"ClientConfig.max_retries must be >= 0, got {self.max_retries!r}",
            )

        if self.connect_timeout_seconds > self.total_timeout_seconds:
            raise ValueError(
                "ClientConfig.connect_timeout_seconds must be <= total_timeout_seconds",
            )

        if self.qr_poll_interval_seconds > self.qr_poll_total_timeout_seconds:
            raise ValueError(
                "ClientConfig.qr_poll_interval_seconds must be <= qr_poll_total_timeout_seconds",
            )

        if not self.allowed_hosts:
            raise ValueError("ClientConfig.allowed_hosts must not be empty")

        for entry in self.allowed_hosts:
            _validate_host_entry("allowed_hosts", entry)

        for entry in self.extra_allowed_hosts:
            _validate_host_entry("extra_allowed_hosts", entry)

        if self.pinned_fingerprints is not None:
            if not self.pinned_fingerprints:
                raise ValueError(
                    "ClientConfig.pinned_fingerprints must be None or a "
                    "non-empty frozenset — pass None to opt out",
                )
            for fp in self.pinned_fingerprints:
                if not _SHA256_HEX.match(fp):
                    raise ValueError(
                        f"ClientConfig.pinned_fingerprints entry {fp!r} is "
                        f"not a lowercase hex SHA-256 fingerprint",
                    )

    def is_host_allowed(self, host: str) -> bool:
        """Return whether *host* matches ``allowed_hosts`` or ``extra_allowed_hosts``.

        Matching is case-insensitive on *host*. Exact entries match only the
        identical hostname; leading-wildcard entries (``*.example.com``) match
        one or more DNS labels strictly beneath ``example.com`` (never
        ``example.com`` itself and never ``evilexample.com``).
        """
        normalized = host.lower()
        if not _is_valid_hostname(normalized):
            return False
        if normalized in self.allowed_hosts or normalized in self.extra_allowed_hosts:
            return True
        for entry in chain(self.allowed_hosts, self.extra_allowed_hosts):
            if entry.startswith("*."):
                suffix = entry[1:]  # leading "." + base domain
                if len(normalized) > len(suffix) and normalized.endswith(suffix):
                    return True
        return False
