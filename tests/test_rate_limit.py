"""Tests for the wrong device code rate limit."""

from datetime import timedelta

from freezegun.api import FrozenDateTimeFactory

from custom_components.auth_oidc.stores.rate_limit import (
    GLOBAL_LIMIT,
    GLOBAL_WINDOW,
    MAX_NETWORKS,
    NETWORK_LIMIT,
    NETWORK_WINDOW,
    Limit,
    WrongCodeRateLimit,
)

IP = "192.0.2.1"
OTHER_IP = "198.51.100.1"


def record(
    rate_limit: WrongCodeRateLimit, ip: str | None, count: int
) -> list[Limit | None]:
    """Record wrong codes, checking the network limit first as the code page does."""
    results = []
    for _ in range(count):
        assert rate_limit.limit_for(ip) != "network"
        results.append(rate_limit.record_wrong_code(ip))

    return results


def record_from_networks(rate_limit: WrongCodeRateLimit, count: int) -> list:
    """Record one wrong code from each of count networks."""
    return [
        rate_limit.record_wrong_code(f"203.0.{host // 250}.{host % 250 + 1}")
        for host in range(count)
    ]


def test_network_is_limited_after_its_wrong_codes():
    """A network that used its attempts is limited, other networks are not."""
    rate_limit = WrongCodeRateLimit()

    results = record(rate_limit, IP, NETWORK_LIMIT)

    assert rate_limit.limit_for(IP) == "network"
    assert rate_limit.limit_for(OTHER_IP) is None
    assert results == [None] * (NETWORK_LIMIT - 1) + ["network"]


def test_network_limit_slides(freezer: FrozenDateTimeFactory):
    """Old wrong codes leave the window one by one, the newer ones still count."""
    rate_limit = WrongCodeRateLimit()
    record(rate_limit, IP, NETWORK_LIMIT - 1)

    freezer.tick(NETWORK_WINDOW - timedelta(seconds=1))
    record(rate_limit, IP, 1)
    assert rate_limit.limit_for(IP) == "network"

    freezer.tick(timedelta(seconds=2))
    assert rate_limit.limit_for(IP) != "network"

    record(rate_limit, IP, NETWORK_LIMIT - 1)
    assert rate_limit.limit_for(IP) == "network"


def test_ipv6_addresses_count_per_64():
    """Every address in an IPv6 /64 belongs to one client."""
    rate_limit = WrongCodeRateLimit()

    for host in range(NETWORK_LIMIT):
        record(rate_limit, f"2001:db8:1:1::{host + 1:x}", 1)

    assert rate_limit.limit_for("2001:db8:1:1::ffff") == "network"
    assert rate_limit.limit_for("2001:db8:1:2::1") is None


def test_unknown_addresses_share_a_limit():
    """Requests without an address are counted together."""
    rate_limit = WrongCodeRateLimit()

    record(rate_limit, None, NETWORK_LIMIT)

    assert rate_limit.limit_for(None) == "network"
    assert rate_limit.limit_for(IP) is None


def test_global_limit_covers_all_networks(freezer: FrozenDateTimeFactory):
    """Many networks together reach the global limit, until their codes leave it."""
    rate_limit = WrongCodeRateLimit()

    results = record_from_networks(rate_limit, GLOBAL_LIMIT + 5)

    assert results.count("global") == 1
    assert rate_limit.limit_for(IP) == "global"

    freezer.tick(GLOBAL_WINDOW + timedelta(seconds=1))
    assert rate_limit.limit_for(IP) is None


def test_networks_beyond_memory_only_reach_their_own_network(
    freezer: FrozenDateTimeFactory,
):
    """Only so many networks are remembered. Others can still reach an app on their
    own network, and their wrong codes count in the total."""
    rate_limit = WrongCodeRateLimit()

    record_from_networks(rate_limit, MAX_NETWORKS)
    freezer.tick(GLOBAL_WINDOW + timedelta(seconds=1))

    assert rate_limit.limit_for(IP) == "global"
    assert rate_limit.record_wrong_code(IP) is None
    assert rate_limit.limit_for(IP) == "global"
    assert len(rate_limit._all) == 1  # pylint: disable=protected-access

    freezer.tick(NETWORK_WINDOW)
    assert rate_limit.limit_for(IP) is None
