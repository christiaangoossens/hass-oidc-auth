"""Tests for the state store."""

from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import patch

import pytest
from freezegun.api import FrozenDateTimeFactory
from homeassistant.core import HomeAssistant

from custom_components.auth_oidc.stores.device_signin import MAX_DEVICE_LIFETIME
from custom_components.auth_oidc.stores.state_store import (
    MAX_STATES,
    STATE_TTL,
    StateStore,
)
from custom_components.auth_oidc.tools.network import client_network
from custom_components.auth_oidc.tools.types import DeviceLabel, OIDCFlow, UserDetails

TEST_IP = "127.0.0.1"
BROWSER_IP = "192.168.1.20"
TEST_FLOW: OIDCFlow = {"code_verifier": "verifier", "nonce": "nonce"}
PIXEL: DeviceLabel = {
    "model": "Pixel 8",
    "platform": "Android",
    "system": "Android 15",
    "app_version": None,
}


@pytest.fixture(name="state_store")
def fixture_state_store(hass: HomeAssistant) -> StateStore:
    """Return an empty state store."""
    return StateStore(hass)


def expire(state_store: StateStore, state_id: str) -> None:
    """Let a state expire."""
    state_store.get_data()[state_id]["expiration"] = (
        datetime.now(UTC) - timedelta(minutes=10)
    ).isoformat()


def create_states(state_store: StateStore, count: int, ip: str = TEST_IP) -> list[str]:
    """Create pending states, as visits to the welcome page do."""
    return [
        state_store.create_state("https://example.com/pending", ip)
        for _ in range(count)
    ]


def make_user(sub: str) -> UserDetails:
    """Return user details for the given subject."""
    return {
        "sub": sub,
        "display_name": f"User {sub}",
        "username": sub,
        "role": "system-users",
    }


def create_device_state(state_store: StateStore) -> tuple[str, str]:
    """Create a state with a device code, as a mobile device would."""
    state_id = state_store.create_state("https://example.com/device", TEST_IP)
    code = state_store.create_device_code(state_id, PIXEL)
    assert code is not None

    return state_id, code


def create_ready_state(state_store: StateStore, user: UserDetails) -> str:
    """Create a state that completed the OIDC login, as a desktop browser would."""
    state_id = state_store.create_state("https://example.com/browser", TEST_IP)
    assert state_store.set_userinfo_for_state(state_id, user)

    return state_id


def log_in_for_device(
    state_store: StateStore, device_state: str, code: str, user: UserDetails
) -> str:
    """Enter the code and log in on a browser, as the callback does.

    Returns the browser's state, which waits for the confirmation."""
    browser_state = state_store.link_device_code(code, BROWSER_IP)
    assert browser_state is not None
    assert state_store.hold_for_confirmation(device_state, browser_state, user)

    return browser_state


def get_confirm_token(state_store: StateStore, browser_state: str) -> str:
    """Show the confirmation on the browser and return its token."""
    confirmation = state_store.start_confirmation(browser_state, BROWSER_IP)
    assert confirmation is not None

    return confirmation["token"]


def other_code(code: str) -> str:
    """Return a code that differs from the given one."""
    return "000000" if code != "000000" else "111111"


def expiration(state_store: StateStore, state_id: str) -> datetime:
    """Return when a state expires."""
    return datetime.fromisoformat(state_store.get_data()[state_id]["expiration"])


async def test_state_store_generate_and_receive_state(state_store: StateStore):
    """Test creating a state, storing user info, and receiving it once."""
    assert state_store.get_data() == {}

    redirect_uri = "https://example.com/callback"
    state_id = state_store.create_state(redirect_uri, TEST_IP)
    assert state_id in state_store.get_data()
    assert state_store.get_redirect_uri_for_state(state_id, TEST_IP) == redirect_uri

    user = make_user("user1")
    assert state_store.set_userinfo_for_state(state_id, user) is True
    assert state_store.is_state_ready(state_id, TEST_IP) is True
    assert state_id in state_store.get_data()

    result = state_store.pop_userinfo_for_state(state_id, TEST_IP)
    assert result == user
    assert state_id not in state_store.get_data()


async def test_state_store_signs_in_a_device_after_confirmation(
    state_store: StateStore,
):
    """A browser enters the code and logs in, the device gets the user on Confirm."""
    user = make_user("user2")
    device_state, code = create_device_state(state_store)
    assert len(code) == 6
    assert code.isdigit()

    browser_state = log_in_for_device(state_store, device_state, code, user)
    assert state_store.get_linked_device(browser_state) == device_state

    confirmation = state_store.start_confirmation(browser_state, BROWSER_IP)
    assert confirmation is not None
    assert confirmation["device_code"] == code
    assert confirmation["device_label"] == PIXEL
    assert confirmation["device_ip"] == TEST_IP
    assert confirmation["user_details"] == user

    assert state_store.confirm_device(browser_state, BROWSER_IP, confirmation["token"])
    assert browser_state not in state_store.get_data()
    assert state_store.is_state_ready(device_state, TEST_IP)
    assert state_store.pop_userinfo_for_state(device_state, TEST_IP) == user


async def test_state_store_wrong_code_creates_no_state(state_store: StateStore):
    """A wrong code gives no state, so wrong codes can't fill the store."""
    device_state, code = create_device_state(state_store)
    wrong_code = "000000" if code != "000000" else "111111"

    assert state_store.link_device_code(wrong_code, BROWSER_IP) is None
    assert list(state_store.get_data()) == [device_state]


async def test_state_store_device_waiting_for_confirmation_cannot_log_in(
    state_store: StateStore,
):
    """Until Confirm, the device is not ready, keeps its state and can't start over."""
    device_state, code = create_device_state(state_store)
    log_in_for_device(state_store, device_state, code, make_user("waiting"))

    assert not state_store.is_state_ready(device_state, TEST_IP)
    assert state_store.pop_userinfo_for_state(device_state, TEST_IP) is None
    assert not state_store.set_flow_for_state(device_state, TEST_FLOW, TEST_IP)
    assert device_state in state_store.get_data()


async def test_state_store_confirm_token_with_other_characters_is_wrong(
    state_store: StateStore,
):
    """A token with non-ASCII characters is a wrong token, not an error."""
    device_state, code = create_device_state(state_store)
    browser_state = log_in_for_device(state_store, device_state, code, make_user("t"))
    token = get_confirm_token(state_store, browser_state)

    assert not state_store.confirm_device(browser_state, BROWSER_IP, "ü" + token)


async def test_state_store_only_the_logged_in_browser_confirms(
    state_store: StateStore,
):
    """The confirmation belongs to the browser state and IP that logged in."""
    device_state, code = create_device_state(state_store)
    browser_state = log_in_for_device(state_store, device_state, code, make_user("b"))
    token = get_confirm_token(state_store, browser_state)

    assert state_store.start_confirmation(browser_state, "10.0.0.1") is None
    assert not state_store.confirm_device(browser_state, "10.0.0.1", token)
    assert not state_store.confirm_device(device_state, TEST_IP, token)
    assert state_store.start_confirmation("unknown", BROWSER_IP) is None


async def test_state_store_signing_in_extends_the_device_within_its_lifetime(
    state_store: StateStore, freezer: FrozenDateTimeFactory
):
    """Entering the code and confirming give the device more time, up to a limit."""
    start = datetime.now(UTC)
    device_state, code = create_device_state(state_store)

    freezer.tick(timedelta(minutes=4))
    state_store.link_device_code(code, BROWSER_IP)
    assert expiration(state_store, device_state) == start + timedelta(minutes=9)

    freezer.tick(timedelta(minutes=4))
    state_store.link_device_code(code, BROWSER_IP)
    assert expiration(state_store, device_state) == start + timedelta(minutes=13)

    freezer.tick(timedelta(minutes=4))
    browser_state = log_in_for_device(state_store, device_state, code, make_user("x"))
    assert expiration(state_store, device_state) == start + MAX_DEVICE_LIFETIME

    token = get_confirm_token(state_store, browser_state)
    assert state_store.confirm_device(browser_state, BROWSER_IP, token)
    assert expiration(state_store, device_state) == start + MAX_DEVICE_LIFETIME


async def test_state_store_confirming_gives_the_device_time_to_finish(
    state_store: StateStore, freezer: FrozenDateTimeFactory
):
    """A device confirmed just before it expires still has time to finish its login."""
    start = datetime.now(UTC)
    device_state, code = create_device_state(state_store)
    browser_state = log_in_for_device(state_store, device_state, code, make_user("y"))

    freezer.tick(timedelta(minutes=4))
    token = get_confirm_token(state_store, browser_state)
    assert state_store.confirm_device(browser_state, BROWSER_IP, token)

    assert expiration(state_store, device_state) == start + timedelta(minutes=6)


async def test_state_store_desktop_logins_are_not_extended(
    state_store: StateStore, freezer: FrozenDateTimeFactory
):
    """Only a device that is being signed in gets more time."""
    start = datetime.now(UTC)
    [state_id] = create_states(state_store, 1)

    freezer.tick(timedelta(minutes=4))
    state_store.link_device_code("123456", BROWSER_IP)

    assert expiration(state_store, state_id) == start + STATE_TTL


async def test_state_store_browser_that_logs_in_again_replaces_its_user(
    state_store: StateStore,
):
    """The browser that holds the device may log in again, another browser may not."""
    device_state, code = create_device_state(state_store)
    other_browser = state_store.link_device_code(code, BROWSER_IP)
    assert other_browser is not None
    browser_state = log_in_for_device(state_store, device_state, code, make_user("a"))

    second = make_user("b")
    assert state_store.hold_for_confirmation(device_state, browser_state, second)
    assert not state_store.hold_for_confirmation(
        device_state, other_browser, make_user("c")
    )
    assert state_store.get_data()[device_state]["user_details"] == second


async def test_state_store_device_holding_a_user_keeps_it(state_store: StateStore):
    """A user that waits for confirmation isn't replaced by another login."""
    user = make_user("held")
    device_state, code = create_device_state(state_store)
    log_in_for_device(state_store, device_state, code, user)

    assert not state_store.set_userinfo_for_state(device_state, make_user("other"))
    assert state_store.get_data()[device_state]["user_details"] == user


async def test_state_store_logging_in_gives_time_to_confirm(
    state_store: StateStore, freezer: FrozenDateTimeFactory
):
    """After a slow login, the device and the browser still have time to confirm."""
    start = datetime.now(UTC)
    device_state, code = create_device_state(state_store)
    browser_state = state_store.link_device_code(code, BROWSER_IP)
    assert browser_state is not None

    freezer.tick(timedelta(minutes=4, seconds=30))
    assert state_store.hold_for_confirmation(
        device_state, browser_state, make_user("slow")
    )

    expected = start + timedelta(minutes=6, seconds=30)
    assert expiration(state_store, device_state) == expected
    assert expiration(state_store, browser_state) == expected


async def test_state_store_finds_only_devices_on_the_same_network_when_asked(
    state_store: StateStore,
):
    """During a flood, a code only reaches a device on the browser's own network."""
    _, code = create_device_state(state_store)

    assert (
        state_store.link_device_code(code, BROWSER_IP, same_network_only=True) is None
    )
    assert state_store.link_device_code(code, None, same_network_only=True) is None
    assert state_store.link_device_code(code, TEST_IP, same_network_only=True)


async def test_state_store_entering_a_code_never_evicts_its_device(
    state_store: StateStore,
):
    """In a full store, a wrong code evicts nothing, and the right one keeps its device."""
    device_state, code = create_device_state(state_store)
    create_states(state_store, MAX_STATES - 1)
    states = list(state_store.get_data())

    assert state_store.link_device_code(other_code(code), BROWSER_IP) is None
    assert list(state_store.get_data()) == states

    assert state_store.link_device_code(code, BROWSER_IP) is not None
    assert device_state in state_store.get_data()


async def test_state_store_new_login_forgets_previous_user(state_store: StateStore):
    """Starting a new identity provider login on a ready state makes it not ready."""
    state_id = create_ready_state(state_store, make_user("first-user"))

    assert state_store.set_flow_for_state(state_id, TEST_FLOW, TEST_IP)

    assert state_store.is_state_ready(state_id, TEST_IP) is False


async def test_state_store_device_codes_are_unique(state_store: StateStore):
    """A new device code never reuses the code of another active state."""
    with patch.object(
        state_store, "_generate_code", side_effect=["111111", "111111", "222222"]
    ):
        _, first_code = create_device_state(state_store)
        _, second_code = create_device_state(state_store)

    assert first_code == "111111"
    assert second_code == "222222"


async def test_state_store_reuses_codes_of_expired_states(state_store: StateStore):
    """Codes of expired states may be handed out again."""
    with patch.object(state_store, "_generate_code", return_value="111111"):
        expired_state, _ = create_device_state(state_store)
        expire(state_store, expired_state)

        _, code = create_device_state(state_store)

    assert code == "111111"


async def test_state_store_duplicate_codes_link_nothing(state_store: StateStore):
    """Duplicate codes (from before codes were unique) are a wrong code, not an error."""
    _, code = create_device_state(state_store)
    second_state, _ = create_device_state(state_store)
    state_store.get_data()[second_state]["device_code"] = code

    assert state_store.link_device_code(code, BROWSER_IP) is None


async def test_state_store_expired_state(state_store: StateStore):
    """Test that expired states are treated as invalid."""
    state_id = state_store.create_state("https://example.com/expired", TEST_IP)
    expire(state_store, state_id)

    assert state_store.get_redirect_uri_for_state(state_id, TEST_IP) is None
    assert state_store.is_state_ready(state_id, TEST_IP) is False
    assert state_store.pop_userinfo_for_state(state_id, TEST_IP) is None


async def test_state_store_state_is_only_valid_for_its_ip(state_store: StateStore):
    """A state is only valid for the client that created it, until it expires."""
    state_id = state_store.create_state("https://example.com/valid", TEST_IP)

    assert state_store.is_state_valid(state_id, TEST_IP)
    assert not state_store.is_state_valid(state_id, "10.0.0.1")
    assert not state_store.is_state_valid(state_id, None)
    assert not state_store.is_state_valid("unknown", TEST_IP)

    expire(state_store, state_id)
    assert not state_store.is_state_valid(state_id, TEST_IP)


async def test_state_store_other_ip_cannot_use_up_a_login(state_store: StateStore):
    """Someone with the state id but another IP can't throw away the login."""
    user = make_user("ip-bound")
    state_id = create_ready_state(state_store, user)

    assert state_store.pop_userinfo_for_state(state_id, "10.0.0.1") is None

    assert state_store.pop_userinfo_for_state(state_id, TEST_IP) == user


async def test_state_store_keeps_states_in_memory(
    state_store: StateStore, hass: HomeAssistant, hass_storage: dict[str, Any]
):
    """Logins never write to disk."""
    state_id = state_store.create_state("https://example.com/memory", TEST_IP)
    state_store.set_userinfo_for_state(state_id, make_user("user7"))
    await hass.async_block_till_done()

    assert not [
        key for key in hass_storage if key.startswith("auth_provider.auth_oidc")
    ]


async def test_state_store_prunes_expired_states(state_store: StateStore):
    """Expired states are removed when a new state is created."""
    expired_state, kept_state = create_states(state_store, 2)
    expire(state_store, expired_state)

    new_state = state_store.create_state("https://example.com/new", TEST_IP)

    assert list(state_store.get_data()) == [kept_state, new_state]


async def test_state_store_evicts_oldest_pending_state_when_full(
    state_store: StateStore,
):
    """A full store makes room by removing the oldest pending login."""
    ready_state = create_ready_state(state_store, make_user("user8"))
    pending_states = create_states(state_store, MAX_STATES - 1)

    new_state = state_store.create_state("https://example.com/new", TEST_IP)

    assert len(state_store.get_data()) == MAX_STATES
    assert pending_states[0] not in state_store.get_data()
    assert ready_state in state_store.get_data()
    assert new_state in state_store.get_data()


async def test_state_store_evicts_oldest_ready_state_when_all_ready(
    state_store: StateStore,
):
    """Only when every login is ready, the oldest ready login is removed."""
    ready_states = [
        create_ready_state(state_store, make_user(f"user{i}"))
        for i in range(MAX_STATES)
    ]

    new_state = state_store.create_state("https://example.com/new", TEST_IP)

    assert len(state_store.get_data()) == MAX_STATES
    assert ready_states[0] not in state_store.get_data()
    assert new_state in state_store.get_data()


async def test_state_store_flood_only_evicts_its_own_logins(state_store: StateStore):
    """A flood from one IP address can't push out the pending login of another."""
    [victim_state] = create_states(state_store, 1, ip="192.168.1.10")
    flood_states = create_states(state_store, MAX_STATES * 3)

    assert victim_state in state_store.get_data()
    assert len(state_store.get_data()) == MAX_STATES
    assert flood_states[-1] in state_store.get_data()


async def test_state_store_evicts_from_the_ip_with_most_pending_logins(
    state_store: StateStore,
):
    """A full store evicts from the busiest IP address, also for a request from another IP."""
    [victim_state] = create_states(state_store, 1, ip="192.168.1.10")
    flood_states = create_states(state_store, MAX_STATES - 1)

    [new_state] = create_states(state_store, 1, ip="192.168.1.10")

    assert victim_state in state_store.get_data()
    assert new_state in state_store.get_data()
    assert flood_states[0] not in state_store.get_data()


async def test_state_store_ipv6_flood_only_evicts_its_own_logins(
    state_store: StateStore,
):
    """A flood that uses another address of its IPv6 /64 for every request is one client."""
    [victim_state] = create_states(state_store, 1, ip="2001:db8:1::10")
    for i in range(MAX_STATES * 3):
        create_states(state_store, 1, ip=f"2001:db8:2::{i:x}")

    assert victim_state in state_store.get_data()
    assert len(state_store.get_data()) == MAX_STATES


@pytest.mark.parametrize(
    ("ip", "network"),
    [
        ("192.168.1.10", "192.168.1.10"),
        ("2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64"),
        ("2001:db8:1:2::1", "2001:db8:1:2::/64"),
        ("fe80::1%eth0", "fe80::/64"),
        ("::ffff:192.168.1.10", "192.168.1.10"),
        ("not-an-ip", "not-an-ip"),
        (None, None),
    ],
)
def test_client_network(ip: str | None, network: str | None):
    """IPv4 addresses count on their own, IPv6 addresses per /64."""
    assert client_network(ip) == network


async def test_state_store_spares_a_device_that_is_being_signed_in(
    state_store: StateStore,
):
    """A full store doesn't evict a device while a browser logs in for it."""
    device_state, code = create_device_state(state_store)
    state_store.link_device_code(code, BROWSER_IP)

    create_states(state_store, MAX_STATES)

    assert device_state in state_store.get_data()


async def test_state_store_never_exceeds_max_states(state_store: StateStore):
    """A flood of new logins never grows the store past its cap."""
    create_states(state_store, MAX_STATES * 3)

    assert len(state_store.get_data()) == MAX_STATES


async def test_state_store_flow_can_be_used_once(state_store: StateStore):
    """The PKCE verifier and nonce are handed out once."""
    [state_id] = create_states(state_store, 1)
    assert state_store.set_flow_for_state(state_id, TEST_FLOW, TEST_IP)

    assert state_store.pop_flow_for_state(state_id, TEST_IP) == TEST_FLOW
    assert state_store.pop_flow_for_state(state_id, TEST_IP) is None


async def test_state_store_flow_requires_valid_state(state_store: StateStore):
    """Flows are bound to an active state from the same IP."""
    assert not state_store.set_flow_for_state("missing", TEST_FLOW, TEST_IP)

    [state_id] = create_states(state_store, 1)
    assert not state_store.set_flow_for_state(state_id, TEST_FLOW, "10.0.0.1")

    assert state_store.set_flow_for_state(state_id, TEST_FLOW, TEST_IP)
    assert state_store.pop_flow_for_state(state_id, "10.0.0.1") is None

    expire(state_store, state_id)
    assert state_store.pop_flow_for_state(state_id, TEST_IP) is None


async def test_state_store_flow_is_evicted_with_its_state(state_store: StateStore):
    """An evicted state takes its flow with it, so flows are bounded too."""
    [state_id] = create_states(state_store, 1)
    state_store.set_flow_for_state(state_id, TEST_FLOW, TEST_IP)

    create_states(state_store, MAX_STATES)

    assert state_store.pop_flow_for_state(state_id, TEST_IP) is None


async def test_state_store_missing_keys(state_store: StateStore):
    """Test that missing keys raise correct responses."""
    assert state_store.create_device_code("nonexistent", PIXEL) is None
    assert (
        state_store.set_userinfo_for_state("nonexistent", make_user("user5")) is False
    )
    assert state_store.get_linked_device("nonexistent") is None
    assert not state_store.hold_for_confirmation(
        "nonexistent", "nonexistent", make_user("user5")
    )
