"""Groups client IP addresses by the network one client controls."""

from ipaddress import IPv4Address, IPv6Network, ip_address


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
