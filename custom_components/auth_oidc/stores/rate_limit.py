"""Rate limit for wrong device codes, per client network and for all clients together."""

from collections import deque
from datetime import UTC, datetime, timedelta

from .state_store import client_network

NETWORK_LIMIT = 10
NETWORK_WINDOW = timedelta(minutes=5)

# Guessing a live code is hopeless anyway, this only slows a flood from many networks
GLOBAL_LIMIT = 30
GLOBAL_WINDOW = timedelta(minutes=1)


class WrongCodeRateLimit:
    """Counts wrong device codes in sliding windows, kept in memory."""

    def __init__(self) -> None:
        """Initialize empty windows."""
        self._all: deque[datetime] = deque()
        self._networks: dict[str, deque[datetime]] = {}

    def is_limited(self, ip: str | None) -> bool:
        """Return whether a code from this IP may not be checked right now."""
        self._forget_old()

        network = self._networks.get(_key(ip), ())
        return len(self._all) >= GLOBAL_LIMIT or len(network) >= NETWORK_LIMIT

    def record_wrong_code(self, ip: str | None) -> bool:
        """Count a wrong code from this IP.

        Returns True exactly when this code used up the network's last attempt,
        so the caller can report it once instead of on every typo.
        """
        self._forget_old()

        now = datetime.now(UTC)
        network = self._networks.setdefault(_key(ip), deque())
        network.append(now)
        self._all.append(now)

        return len(network) == NETWORK_LIMIT

    def _forget_old(self) -> None:
        """Drop attempts that left their window, and networks without attempts.

        Only checked codes are recorded and the global limit caps those, so this
        stays small even when many networks send codes."""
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
