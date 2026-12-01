"""Rate limit for wrong device codes, per client network and for all clients together."""

from collections import deque
from datetime import UTC, datetime, timedelta
from typing import Literal

from ..tools.network import client_network

NETWORK_LIMIT = 10
NETWORK_WINDOW = timedelta(minutes=5)

# Guessing a live code is hopeless anyway, this only slows a flood from many networks
GLOBAL_LIMIT = 30
GLOBAL_WINDOW = timedelta(minutes=1)

# Networks with recent wrong codes that are remembered, so a flood can't fill memory
MAX_NETWORKS = 1000

Limit = Literal["network", "global"]


class WrongCodeRateLimit:
    """Counts wrong device codes in sliding windows, kept in memory."""

    def __init__(self) -> None:
        """Initialize empty windows."""
        self._all: deque[datetime] = deque()
        self._networks: dict[str, deque[datetime]] = {}

    def limit_for(self, ip: str | None) -> Limit | None:
        """Return the limit that applies to a code from this IP right now, if any.

        "network": this network sent too many wrong codes, its codes are not checked.
        "global": all networks together did, or too many networks are remembered to
        count this one. Only apps on this network can be reached.
        """
        self._forget_old()

        network = self._networks.get(_key(ip))
        if network is not None and len(network) >= NETWORK_LIMIT:
            return "network"

        if network is None and len(self._networks) >= MAX_NETWORKS:
            return "global"

        if len(self._all) >= GLOBAL_LIMIT:
            return "global"

        return None

    def record_wrong_code(self, ip: str | None) -> Limit | None:
        """Count a wrong code from this IP.

        Returns the limit that this code reached, so the caller can report it once
        instead of on every typo.
        """
        self._forget_old()

        now = datetime.now(UTC)
        key = _key(ip)
        if key not in self._networks and len(self._networks) < MAX_NETWORKS:
            self._networks[key] = deque()

        # A network that doesn't fit is only counted in the total
        network = self._networks.get(key)
        if network is not None:
            network.append(now)

        # Codes beyond the global limit don't count, it is reached either way
        counted = len(self._all) < GLOBAL_LIMIT
        if counted:
            self._all.append(now)

        if network is not None and len(network) == NETWORK_LIMIT:
            return "network"

        return "global" if counted and len(self._all) == GLOBAL_LIMIT else None

    def _forget_old(self) -> None:
        """Drop attempts that left their window, and networks without attempts."""
        now = datetime.now(UTC)
        _drop_before(self._all, now - GLOBAL_WINDOW)

        for key in list(self._networks):
            network = self._networks[key]
            _drop_before(network, now - NETWORK_WINDOW)
            if not network:
                del self._networks[key]


def _key(ip: str | None) -> str:
    """Return the network an IP belongs to, unknown IPs share one key."""
    return client_network(ip) or ""


def _drop_before(attempts: deque[datetime], cutoff: datetime) -> None:
    """Remove the attempts older than the cutoff, oldest first."""
    while attempts and attempts[0] < cutoff:
        attempts.popleft()
