"""Device code entry, where a browser starts signing in the app that shows the code."""

import logging

from aiohttp import web
from homeassistant.components.http import HomeAssistantView
from homeassistant.components.http.ban import process_wrong_login

from ..stores.device_signin import MAX_DEVICE_LIFETIME
from ..stores.rate_limit import Limit, WrongCodeRateLimit
from ..stores.state_store import StateStore
from ..tools.helpers import (
    error_response,
    get_url,
    is_sent_from_here,
    state_cookie_header,
    template_response,
)
from .redirect import PATH as REDIRECT_PATH

PATH = "/auth/oidc/device"

_LOGGER = logging.getLogger(__name__)

MAX_CODE_INPUT = 20


class OIDCDeviceView(HomeAssistantView):
    """OIDC Plugin Device Code Entry View."""

    requires_auth = False
    url = PATH
    name = "auth:oidc:device"

    def __init__(
        self,
        state_store: StateStore,
        rate_limit: WrongCodeRateLimit,
        force_https: bool,
    ) -> None:
        self.state_store = state_store
        self.rate_limit = rate_limit
        self.force_https = force_https

    async def get(self, _request: web.Request) -> web.Response:
        """Show the code entry, which tells nothing about any app before the login."""
        return await self._form()

    async def post(self, request: web.Request) -> web.Response:
        """Check the code, and continue to the identity provider for the right one."""
        if not is_sent_from_here(request, self.force_https):
            return await error_response(
                "untrusted_origin",
                status=403,
                retry_url=PATH,
                reset_cookie=False,
            )

        data = await request.post()
        code = data.get("code")
        ip = request.remote

        # From here on nothing waits, so parallel requests can't all pass the limit
        limit = self.rate_limit.limit_for(ip)
        if limit == "network":
            return await self._form("too_many_codes", status=429)

        state_id = None
        if isinstance(code, str) and len(code) <= MAX_CODE_INPUT:
            # During a flood from many networks, only an app on this network is found
            # Spaces around a pasted code are not a wrong code
            state_id = self.state_store.link_device_code(
                code.strip(), ip, same_network_only=limit == "global"
            )

        if state_id is None:
            reached = self.rate_limit.record_wrong_code(ip)
            await self._report(request, reached)

            if limit == "global":
                return await self._form("busy", status=429)

            return await self._form("wrong_code", status=400)

        raise web.HTTPFound(
            location=get_url(REDIRECT_PATH, self.force_https),
            headers=state_cookie_header(
                state_id,
                secure=self.force_https or request.url.scheme == "https",
                lifetime=MAX_DEVICE_LIFETIME,
            ),
        )

    async def _report(self, request: web.Request, reached: Limit | None) -> None:
        """Log a limit once it is reached, and tell Home Assistant about a network.

        Home Assistant then shows its failed login notification, and bans the IP
        address only if the administrator turned that on."""
        if reached == "global":
            _LOGGER.warning(
                "Many wrong device codes from several networks, for a minute codes "
                "are only accepted from the network of the app that shows them"
            )

        if reached == "network":
            _LOGGER.warning(
                "Too many wrong device codes from %s, code entry is paused for a while",
                request.remote,
            )
            await process_wrong_login(request)

    async def _form(self, error: str | None = None, status: int = 200) -> web.Response:
        """Render the code entry, with an error message if given."""
        response = await template_response(
            "device", {"error": error, "max_length": MAX_CODE_INPUT}
        )
        response.set_status(status)
        return response
