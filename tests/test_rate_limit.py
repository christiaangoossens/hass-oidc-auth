"""Tests for the wrong device code rate limit."""

from datetime import timedelta

from freezegun.api import FrozenDateTimeFactory

from custom_components.auth_oidc.stores.rate_limit import (
    GLOBAL_LIMIT,
    GLOBAL_WINDOW,
    NETWORK_LIMIT,
    NETWORK_WINDOW,
    WrongCodeRateLimit,
)

IP = "192.0.2.1"
OTHER_IP = "198.51.100.1"


def record(rate_limit: WrongCodeRateLimit, ip: str | None, count: int) -> list[bool]:
    """Record wrong codes, checking the limit first as the code entry page does."""
    results = []
    for _ in range(count):
        assert not rate_limit.is_limited(ip)
        results.append(rate_limit.record_wrong_code(ip))

    return results


def test_network_is_limited_after_its_wrong_codes():
    """A network that used its attempts is limited, other networks are not."""
    rate_limit = WrongCodeRateLimit()

    results = record(rate_limit, IP, NETWORK_LIMIT)

    assert rate_limit.is_limited(IP)
    assert not rate_limit.is_limited(OTHER_IP)
    assert results == [False] * (NETWORK_LIMIT - 1) + [True]


def test_network_limit_slides(freezer: FrozenDateTimeFactory):
    """Old wrong codes leave the window one by one, the newer ones still count."""
    rate_limit = WrongCodeRateLimit()
    record(rate_limit, IP, NETWORK_LIMIT - 1)

    freezer.tick(NETWORK_WINDOW - timedelta(seconds=1))
    record(rate_limit, IP, 1)
    assert rate_limit.is_limited(IP)

    freezer.tick(timedelta(seconds=2))
    assert not rate_limit.is_limited(IP)

    record(rate_limit, IP, NETWORK_LIMIT - 1)
    assert rate_limit.is_limited(IP)


def test_ipv6_addresses_count_per_64():
    """Every address in an IPv6 /64 belongs to one client."""
    rate_limit = WrongCodeRateLimit()

    for host in range(NETWORK_LIMIT):
        record(rate_limit, f"2001:db8:1:1::{host + 1:x}", 1)

    assert rate_limit.is_limited("2001:db8:1:1::ffff")
    assert not rate_limit.is_limited("2001:db8:1:2::1")


def test_unknown_addresses_share_a_limit():
    """Requests without an address are counted together."""
    rate_limit = WrongCodeRateLimit()

    record(rate_limit, None, NETWORK_LIMIT)

    assert rate_limit.is_limited(None)
    assert not rate_limit.is_limited(IP)


def test_global_limit_covers_all_networks(freezer: FrozenDateTimeFactory):
    """Many networks together are limited, until their codes leave the window."""
    rate_limit = WrongCodeRateLimit()

    for host in range(GLOBAL_LIMIT):
        record(rate_limit, f"203.0.113.{host + 1}", 1)

    assert rate_limit.is_limited(IP)

    freezer.tick(GLOBAL_WINDOW + timedelta(seconds=1))
    assert not rate_limit.is_limited(IP)


def test_networks_without_recent_codes_are_forgotten(freezer: FrozenDateTimeFactory):
    """Memory only holds networks with wrong codes in their window."""
    rate_limit = WrongCodeRateLimit()
    record(rate_limit, IP, 1)
    record(rate_limit, OTHER_IP, 1)

    freezer.tick(NETWORK_WINDOW + timedelta(seconds=1))
    rate_limit.is_limited(IP)

    assert not rate_limit._networks  # pylint: disable=protected-access
