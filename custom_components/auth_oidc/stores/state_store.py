"""State Store, keeps the authentication states (redirect_uri) in memory."""

import secrets
from collections import Counter
from datetime import UTC, datetime, timedelta

from homeassistant.core import HomeAssistant
from homeassistant.helpers.storage import Store

from ..tools.network import client_network
from ..tools.types import OIDCFlow, OIDCState, UserDetails
from .device_signin import DeviceSignIn

# States used to be saved to disk, this file is removed on startup
LEGACY_STORAGE_KEY = "auth_provider.auth_oidc.states"

STATE_TTL = timedelta(minutes=5)
MAX_STATES = 100


class StateStore(DeviceSignIn):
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

    def get_data(self) -> dict[str, OIDCState]:
        """Get the internal data for testing purposes."""
        return self._data
