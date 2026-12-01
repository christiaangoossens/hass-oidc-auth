"""Confirmation page, where the user approves signing in the app that showed the code."""

from aiohttp import web
from homeassistant.components.http import HomeAssistantView

from ..stores.state_store import StateStore
from ..tools.device_label import UNIDENTIFIED, device_name, format_device_label
from ..tools.helpers import (
    error_response,
    get_accept_language,
    get_valid_state_id,
    is_sent_from_here,
    reset_state_cookie,
    template_response,
)
from ..tools.network import client_network
from ..tools.types import UserDetails
from ..views.i18n import async_get_translator
from .device import PATH as DEVICE_PATH

PATH = "/auth/oidc/device/confirm"


class OIDCDeviceConfirmView(HomeAssistantView):
    """OIDC Plugin Device Confirmation View."""

    requires_auth = False
    url = PATH
    name = "auth:oidc:device:confirm"

    def __init__(
        self, state_store: StateStore, provider_name: str, force_https: bool
    ) -> None:
        self.state_store = state_store
        self.provider_name = provider_name
        self.force_https = force_https

    async def get(self, request: web.Request) -> web.Response:
        """Show the app, its IP address and the account, with a one time token."""
        state_id = get_valid_state_id(request, self.state_store)
        if not state_id:
            return await self._failed()

        confirmation = self.state_store.start_confirmation(state_id, request.remote)
        if confirmation is None:
            return await self._failed()

        translator = await async_get_translator(get_accept_language())
        label = confirmation["device_label"] or UNIDENTIFIED

        device_ip = confirmation["device_ip"]
        response = await template_response(
            "device_confirm",
            {
                "device_code": confirmation["device_code"],
                "device_name": device_name(label, translator),
                "device_label": format_device_label(label, translator),
                "device_ip": device_ip,
                "other_network": client_network(device_ip)
                != client_network(request.remote),
                "account": account_name(confirmation["user_details"]),
                "provider_name": self.provider_name,
                "token": confirmation["token"],
            },
        )

        # The token is for this page view only
        response.headers["Cache-Control"] = "no-store"
        return response

    async def post(self, request: web.Request) -> web.Response:
        """Confirm or cancel, only with the token of the page shown on this browser."""
        if not is_sent_from_here(request, self.force_https):
            return await error_response(
                "untrusted_origin",
                status=403,
                retry_url=DEVICE_PATH,
                reset_cookie=False,
            )

        state_id = get_valid_state_id(request, self.state_store)
        if not state_id:
            return await self._failed()

        data = await request.post()
        token = data.get("token")
        cancel = data.get("action") == "cancel"

        done = False
        if isinstance(token, str) and cancel:
            done = self.state_store.cancel_device(state_id, request.remote, token)
        elif isinstance(token, str):
            done = self.state_store.confirm_device(state_id, request.remote, token)

        # An old page (Back, a second tab) keeps the login, "Try again" shows the
        # confirmation again, or sends the user to the code page if it ended
        if not done:
            return await error_response(
                "device_confirm_failed", retry_url=PATH, reset_cookie=False
            )

        # The browser's state is used up either way
        response = await template_response("device_success", {"cancelled": cancel})
        response.headers["set-cookie"] = reset_state_cookie()
        return response

    async def _failed(self) -> web.Response:
        """The sign-in can't be confirmed any more, the code has to be entered again."""
        return await error_response("device_confirm_failed", retry_url=DEVICE_PATH)


def account_name(user: UserDetails) -> str | None:
    """Return "Name (username)", or whichever of the two the identity provider sent."""
    name, username = user["display_name"], user["username"]
    if name and username and name != username:
        return f"{name} ({username})"

    return name or username
