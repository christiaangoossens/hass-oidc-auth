"""Device sign-in: a browser enters the code of an app, logs in and confirms the app."""

import secrets
import string
from abc import ABC, abstractmethod
from datetime import UTC, datetime, timedelta

from ..tools.network import client_network
from ..tools.types import DeviceConfirmation, DeviceLabel, OIDCState, UserDetails

# A device that is being signed in gets more time, but never more than its lifetime
DEVICE_LINK_TTL = timedelta(minutes=5)
DEVICE_CONFIRM_TTL = timedelta(minutes=2)
MAX_DEVICE_LIFETIME = timedelta(minutes=15)


class DeviceSignIn(ABC):
    """Device sign-in on top of the states of the StateStore."""

    _data: dict[str, OIDCState]

    @abstractmethod
    def _is_expired(self, state: OIDCState) -> bool:
        """Check if a state is expired."""

    @abstractmethod
    def _is_valid(self, state: OIDCState, ip: str | None) -> bool:
        """Check if a state is valid for this IP."""

    @abstractmethod
    def _make_room(self, keep: str | None = None) -> None:
        """Make room for one more state, without evicting the state to keep."""

    @abstractmethod
    def _add_state(
        self,
        ip: str | None,
        redirect_uri: str | None = None,
        device_state_id: str | None = None,
    ) -> str:
        """Add a new state, the caller makes room first."""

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

        Only the first browser that logs in for a device gets it. That browser may log
        in again, for example after going back, and replaces its user. Both get time
        for the user to read and confirm."""
        device = self._data.get(device_id)
        browser = self._data.get(state_id)
        if device is None or browser is None or self._is_expired(device):
            return False

        if device["user_details"] is not None and device["linked_by"] != state_id:
            return False

        device["user_details"] = user_details
        device["awaiting_confirmation"] = True
        device["linked_by"] = state_id

        self._extend(device, DEVICE_CONFIRM_TTL)
        self._extend(browser, DEVICE_CONFIRM_TTL)
        return True

    def is_awaiting_confirmation(self, state_id: str, ip: str | None) -> bool:
        """Check if a browser logged in for this device and has yet to confirm it."""
        device = self._data.get(state_id)
        return (
            device is not None
            and device["awaiting_confirmation"]
            and self._is_valid(device, ip)
        )

    def start_confirmation(
        self, state_id: str, ip: str | None
    ) -> DeviceConfirmation | None:
        """Return what this browser is asked to confirm, with a new one time token."""
        device = self._awaiting_device(state_id, ip)
        if device is None or device["user_details"] is None:
            return None

        device["confirm_token"] = secrets.token_urlsafe(32)
        return {
            "device_code": device["device_code"],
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
