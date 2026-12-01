"""State Store, keeps the authentication states (redirect_uri) in memory."""

import secrets
import string
from collections import Counter
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address, IPv6Network, ip_address

from homeassistant.core import HomeAssistant
from homeassistant.helpers.storage import Store

from ..tools.types import (
    DeviceConfirmation,
    DeviceLabel,
    OIDCFlow,
    OIDCState,
    UserDetails,
)

# States used to be saved to disk, this file is removed on startup
LEGACY_STORAGE_KEY = "auth_provider.auth_oidc.states"

STATE_TTL = timedelta(minutes=5)
MAX_STATES = 100

# A device that is being signed in gets more time, but never more than its lifetime
DEVICE_LINK_TTL = STATE_TTL
DEVICE_CONFIRM_TTL = timedelta(minutes=2)
MAX_DEVICE_LIFETIME = timedelta(minutes=15)


def client_network(ip: str | None) -> str | None:
    """Return the addresses one client controls: its IPv4 address, or its IPv6 /64.

    Providers hand out a whole IPv6 /64 per customer, so a client can send every
    request from another address in it.
    """
    if ip is None:
        return None

    try:
        address = ip_address(ip)
    except ValueError:
        return ip

    if isinstance(address, IPv4Address):
        return str(address)

    if address.ipv4_mapped:
        return str(address.ipv4_mapped)

    return str(IPv6Network((int(address), 64), strict=False))


class StateStore:
    """Holds the authentication states and associated data.

    A state belongs to one browser. Desktop logins and devices showing a code have a
    redirect_uri to finish their login with. A browser that enters a device code gets
    a state with device_state_id instead: the device it signs in.
    """

    def __init__(self, hass: HomeAssistant) -> None:
        """Initialize the state store."""
        self.hass = hass
        self._data: dict[str, OIDCState] = {}

    async def async_remove_legacy_storage(self) -> None:
        """Remove the states file that older versions saved to disk."""
        await Store(self.hass, 1, LEGACY_STORAGE_KEY, private=True).async_remove()

    def _generate_id(self) -> str:
        """Generate a random identifier."""
        return secrets.token_urlsafe(32)

    def _generate_code(self) -> str:
        """Generate a random six-digit code."""
        return "".join(secrets.choice(string.digits) for _ in range(6))

    def _generate_unique_code(self) -> str:
        """Generate a six-digit code that no active state uses."""
        in_use = {
            state["device_code"]
            for state in self._data.values()
            if not self._is_expired(state)
        }

        while (code := self._generate_code()) in in_use:
            continue

        return code

    def _is_expired(self, state: OIDCState) -> bool:
        """Check if a state is expired."""
        return datetime.fromisoformat(state["expiration"]) < datetime.now(UTC)

    def _is_valid(self, state: OIDCState, ip: str | None) -> bool:
        """Check if a state is valid"""
        return (
            not self._is_expired(state)
            and bool(state["redirect_uri"] or state["device_state_id"])
            and ip is not None
            and state["ip_address"] == ip
        )

    def _make_room(self, keep: str | None = None) -> None:
        """Remove expired states, then evict states until there is room for one more.

        The state to keep is never evicted."""
        for state_id in [
            state_id
            for state_id, state in self._data.items()
            if self._is_expired(state)
        ]:
            del self._data[state_id]

        while len(self._data) >= MAX_STATES:
            del self._data[self._choose_eviction(keep)]

    def _choose_eviction(self, keep: str | None) -> str:
        """Return the state to remove from a full store.

        The oldest pending login of the client with the most pending logins goes first,
        so a flood from one client only pushes out its own logins. Ready logins need a
        real login at the identity provider, so they only go when all are ready. A
        device that a browser is signing in is not pending either.
        """
        being_signed_in = {state["device_state_id"] for state in self._data.values()}
        being_signed_in.add(keep)

        # Dicts keep insertion order, so the first match is the oldest state
        pending = [
            (state_id, client_network(state["ip_address"]))
            for state_id, state in self._data.items()
            if state["user_details"] is None and state_id not in being_signed_in
        ]
        if not pending:
            return next(state_id for state_id in self._data if state_id != keep)

        busiest, _ = Counter(network for _, network in pending).most_common(1)[0]
        return next(state_id for state_id, network in pending if network == busiest)

    def _add_state(
        self,
        ip: str | None,
        redirect_uri: str | None = None,
        device_state_id: str | None = None,
    ) -> str:
        """Add a new state valid for STATE_TTL, the caller makes room first."""
        now = datetime.now(UTC)
        state_id = self._generate_id()
        self._data[state_id] = {
            "id": state_id,
            "redirect_uri": redirect_uri,
            "device_state_id": device_state_id,
            "device_code": None,
            "device_label": None,
            "linked_by": None,
            "awaiting_confirmation": False,
            "confirm_token": None,
            "user_details": None,
            "flow": None,
            "created_at": now.isoformat(),
            "expiration": (now + STATE_TTL).isoformat(),
            "ip_address": ip,
        }

        return state_id

    def create_state(self, redirect_uri: str, ip: str | None) -> str:
        """Create a new state for the redirect_uri, valid for STATE_TTL."""
        self._make_room()
        return self._add_state(ip, redirect_uri=redirect_uri)

    def create_device_code(
        self, state_id: str, device_label: DeviceLabel
    ) -> str | None:
        """Generates a one time code for the state to link device clients.

        The device label is shown to the user who enters the code."""
        state = self._data.get(state_id)
        if state is None:
            return None

        state["device_label"] = device_label
        state["device_code"] = self._generate_unique_code()
        return state["device_code"]

    def set_flow_for_state(self, state_id: str, flow: OIDCFlow, ip: str | None) -> bool:
        """Store the PKCE code verifier and nonce on the state.

        This starts a new identity provider login, so a user from an
        earlier login on this state is forgotten."""
        state = self._data.get(state_id)
        if (
            state is None
            or not self._is_valid(state, ip)
            or state["awaiting_confirmation"]
        ):
            return False

        state["flow"] = flow
        state["user_details"] = None
        return True

    def pop_flow_for_state(self, state_id: str, ip: str | None) -> OIDCFlow | None:
        """Retrieve the PKCE code verifier and nonce of the state, they can only be used once."""
        state = self._data.get(state_id)
        if state is None or not self._is_valid(state, ip):
            return None

        flow, state["flow"] = state["flow"], None
        return flow

    def set_userinfo_for_state(self, state_id: str, user_info: UserDetails) -> bool:
        """Add userinfo to existing state to complete login.

        A device that holds a user for confirmation keeps that user."""
        state = self._data.get(state_id)
        if state is None or state["awaiting_confirmation"]:
            return False

        state["user_details"] = user_info
        return True

    def get_redirect_uri_for_state(self, state_id: str, ip: str | None) -> str | None:
        """Get the redirect_uri for a given state_id."""
        state = self._data.get(state_id)
        if state and self._is_valid(state, ip):
            return state["redirect_uri"]

        return None

    def is_state_valid(self, state_id: str, ip: str | None) -> bool:
        """Check if a state exists, belongs to this IP, and is not expired."""
        state = self._data.get(state_id)
        return state is not None and self._is_valid(state, ip)

    def is_state_ready(self, state_id: str, ip: str | None) -> bool:
        """Check if the state has a user that may log in, as the OIDC login finished.

        A device's user only counts once it was confirmed on the other browser."""
        state = self._data.get(state_id)
        return (
            state is not None
            and state["user_details"] is not None
            and not state["awaiting_confirmation"]
            and self._is_valid(state, ip)
        )

    def pop_userinfo_for_state(
        self, state_id: str, ip: str | None
    ) -> UserDetails | None:
        """Retrieve user info based on the state_id, the state can only be used once.

        The state is only removed for its own IP and while it hasn't expired, so
        a request from another IP can't throw away someone else's login. A device
        that waits for confirmation keeps its state.
        """
        state = self._data.get(state_id)
        if (
            state is None
            or not self._is_valid(state, ip)
            or state["awaiting_confirmation"]
        ):
            return None

        del self._data[state_id]
        return state["user_details"]

    def link_device_code(
        self, code: str, ip: str | None, same_network_only: bool = False
    ) -> str | None:
        """Create a state for this browser to sign in the device that shows the code.

        Returns None for a wrong code. The code stays usable until a browser has
        logged in for it, the first one wins. The device gets more time, as the user
        still has to log in. With same_network_only, only a device on the network
        of this browser is found.
        """
        network = client_network(ip) if same_network_only else None
        if same_network_only and network is None:
            return None

        device_id = self._find_waiting_device(code, network)
        if device_id is None:
            return None

        self._make_room(keep=device_id)
        self._extend(self._data[device_id], DEVICE_LINK_TTL)
        return self._add_state(ip, device_state_id=device_id)

    def get_linked_device(self, state_id: str) -> str | None:
        """Return the device this browser state signs in, if it was made for one."""
        state = self._data.get(state_id)
        return state["device_state_id"] if state else None

    def hold_for_confirmation(
        self, device_id: str, state_id: str, user_details: UserDetails
    ) -> bool:
        """Give the device the user who logged in on this browser, until confirmed here.

        Only the first browser that logs in for a device gets it. Both get time for
        the user to read and confirm."""
        device = self._data.get(device_id)
        browser = self._data.get(state_id)
        if (
            device is None
            or browser is None
            or self._is_expired(device)
            or device["user_details"] is not None
        ):
            return False

        device["user_details"] = user_details
        device["awaiting_confirmation"] = True
        device["linked_by"] = state_id

        self._extend(device, DEVICE_CONFIRM_TTL)
        self._extend(browser, DEVICE_CONFIRM_TTL)
        return True

    def start_confirmation(
        self, state_id: str, ip: str | None
    ) -> DeviceConfirmation | None:
        """Return what this browser is asked to confirm, with a new one time token."""
        device = self._awaiting_device(state_id, ip)
        if device is None or device["user_details"] is None:
            return None

        device["confirm_token"] = secrets.token_urlsafe(32)
        return {
            "device_label": device["device_label"],
            "device_ip": device["ip_address"],
            "user_details": device["user_details"],
            "token": device["confirm_token"],
        }

    def confirm_device(self, state_id: str, ip: str | None, token: str) -> bool:
        """Let the device finish its login, with the token shown on this browser."""
        device = self._awaiting_device(state_id, ip)
        if device is None or not self._take_token(device, token):
            return False

        device["awaiting_confirmation"] = False
        self._extend(device, DEVICE_CONFIRM_TTL)
        del self._data[state_id]
        return True

    def cancel_device(self, state_id: str, ip: str | None, token: str) -> bool:
        """Take the user off the device, so its code can be entered again."""
        device = self._awaiting_device(state_id, ip)
        if device is None or not self._take_token(device, token):
            return False

        device["user_details"] = None
        device["awaiting_confirmation"] = False
        device["linked_by"] = None
        del self._data[state_id]
        return True

    def _find_waiting_device(self, code: str, network: str | None) -> str | None:
        """Return the live device that shows this code and has no user yet.

        With a network, only a device on that network is found."""
        matches = [
            state_id
            for state_id, state in self._data.items()
            if state["device_code"] == code
            and state["user_details"] is None
            and not self._is_expired(state)
            and network in (None, client_network(state["ip_address"]))
        ]

        # Codes are unique, so anything but exactly one match is a wrong code
        return matches[0] if len(matches) == 1 else None

    def _awaiting_device(self, state_id: str, ip: str | None) -> OIDCState | None:
        """Return the device that waits for the confirmation of this browser state."""
        state = self._data.get(state_id)
        if state is None or not self._is_valid(state, ip):
            return None

        device = self._data.get(state["device_state_id"] or "")
        if (
            device is None
            or self._is_expired(device)
            or not device["awaiting_confirmation"]
            or device["linked_by"] != state_id
        ):
            return None

        return device

    def _take_token(self, device: OIDCState, token: str) -> bool:
        """Check the confirm token, which can only be used once."""
        expected, device["confirm_token"] = device["confirm_token"], None

        # Bytes, as compare_digest refuses strings with non-ASCII characters
        return expected is not None and secrets.compare_digest(
            expected.encode(), token.encode()
        )

    def _extend(self, state: OIDCState, ttl: timedelta) -> None:
        """Give a device state at least ttl more time, within its lifetime."""
        end_of_life = datetime.fromisoformat(state["created_at"]) + MAX_DEVICE_LIFETIME
        expiration = min(datetime.now(UTC) + ttl, end_of_life)

        if expiration > datetime.fromisoformat(state["expiration"]):
            state["expiration"] = expiration.isoformat()

    def get_data(self) -> dict[str, OIDCState]:
        """Get the internal data for testing purposes."""
        return self._data
