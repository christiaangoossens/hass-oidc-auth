"""Finish route, continues the login on a device once its code was confirmed."""

from aiohttp import web
from homeassistant.components.http import HomeAssistantView

from ..stores.state_store import StateStore
from ..tools.helpers import (
    concat_url_query,
    error_response,
    get_valid_state_id,
)

PATH = "/auth/oidc/finish"


class OIDCFinishView(HomeAssistantView):
    """OIDC Plugin Finish View."""

    requires_auth = False
    url = PATH
    name = "auth:oidc:finish"

    def __init__(self, state_store: StateStore) -> None:
        self.state_store = state_store

    async def post(self, request: web.Request) -> web.Response:
        """Continue to Home Assistant, which finishes the login with the state cookie.

        Used by the device page once its code was confirmed."""

        # Get cookie to get the state_id
        state_id = get_valid_state_id(request, self.state_store)
        if not state_id:
            return await error_response("missing_state_cookie")

        # Get redirect_uri from the state
        redirect_uri = self.state_store.get_redirect_uri_for_state(
            state_id, request.remote
        )

        if not redirect_uri:
            return await error_response("invalid_state")

        # Redirect to this new URL for login, make sure to skip OIDC to prevent loops
        redirect_uri = concat_url_query(redirect_uri, "skip_oidc_redirect=true")
        raise web.HTTPFound(location=redirect_uri)
