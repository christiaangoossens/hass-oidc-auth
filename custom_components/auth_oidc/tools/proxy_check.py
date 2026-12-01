"""Warns the admin when a reverse proxy changes the address Home Assistant sees."""

import logging
import re
from urllib.parse import ParseResult

from homeassistant.core import HomeAssistant
from homeassistant.helpers import issue_registry as ir

from ..config.const import DOMAIN

ISSUE_ID = "proxy_origin_mismatch"
PROXY_DOCS_URL = "https://www.home-assistant.io/integrations/http/#reverse-proxies"

DEFAULT_PORTS = {"http": 80, "https": 443}

# The browser's address comes from headers anyone can send, so only plain addresses
# are shown in Home Assistant
_PLAIN_ORIGIN = re.compile(r"https?://([a-z0-9.-]+|\[[0-9a-f:.]+\]):\d{1,5}")

_LOGGER = logging.getLogger(__name__)


def origin_with_port(url: ParseResult) -> str | None:
    """Return the address as scheme://host:port, with the default port filled in.

    Returns None when the address has no host or an invalid port."""
    try:
        port = url.port or DEFAULT_PORTS.get(url.scheme)
    except ValueError:
        return None

    if url.hostname is None or port is None:
        return None

    host = f"[{url.hostname}]" if ":" in url.hostname else url.hostname
    return f"{url.scheme}://{host}:{port}"


def report_origin_mismatch(
    hass: HomeAssistant, seen_origin: str, browser_origin: str
) -> None:
    """Show a repair issue that the browser and Home Assistant use other addresses.

    This happens when a reverse proxy changes the Host header, or doesn't tell
    Home Assistant that the browser used HTTPS. The login isn't stopped, the
    links it builds will likely fail."""
    if not (
        _PLAIN_ORIGIN.fullmatch(seen_origin) and _PLAIN_ORIGIN.fullmatch(browser_origin)
    ):
        _LOGGER.warning("Rejected a login that was started from another address")
        return

    if ir.async_get(hass).async_get_issue(DOMAIN, ISSUE_ID) is None:
        _LOGGER.warning(
            "A login was started at %s, but Home Assistant sees %s. "
            "Is your reverse proxy configured correctly?",
            browser_origin,
            seen_origin,
        )

    ir.async_create_issue(
        hass,
        DOMAIN,
        ISSUE_ID,
        is_fixable=False,
        severity=ir.IssueSeverity.WARNING,
        translation_key=ISSUE_ID,
        translation_placeholders={
            "browser_origin": browser_origin,
            "seen_origin": seen_origin,
        },
        learn_more_url=PROXY_DOCS_URL,
    )
