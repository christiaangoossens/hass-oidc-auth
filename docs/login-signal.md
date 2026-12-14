# Using the login in your own integration

This integration only uses the claims it needs to log a user in. If you need more from your identity provider, such as an email address or the subject it issued, you can write your own custom integration that listens for logins. Everything specific to your setup then lives in your integration: which claims you keep, where you store them and who may read them.

## The login signal
Every time a user logs in through OIDC, the signal `auth_oidc_login` is sent on Home Assistant's [dispatcher](https://developers.home-assistant.io/docs/integration_listen_events/#dispatcher). Listen to it from your own integration:

```python
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.dispatcher import async_dispatcher_connect

SIGNAL_LOGIN = "auth_oidc_login"


async def async_setup(hass: HomeAssistant, config: dict) -> bool:
    @callback
    def handle_login(login: dict) -> None:
        email = login["claims"].get("email")
        ...

    async_dispatcher_connect(hass, SIGNAL_LOGIN, handle_login)
    return True
```

Your listener receives a dict with:

| Key | Description |
|-----|-------------|
| `user_id` | ID of the Home Assistant user that logged in. |
| `sub` | The subject as this integration stores it on the user's credential: `sha256(f"{issuer}.{sub}")`. |
| `issuer` | The issuer of your identity provider. |
| `claims` | All claims of the ID token, completed with the claims of the userinfo endpoint that the ID token lacks. `claims["sub"]` is the subject exactly as your identity provider issued it. |

The signal is sent once the Home Assistant user of the login is known. That is during the login for existing users, and right after Home Assistant created the user for a first login.

> [!IMPORTANT]
> You only receive the claims that your identity provider hands out. You often have to request an extra scope with `additional_scopes` to receive a claim at all, like the `email` scope for the `email` claim.

## Things to keep in mind
- The signal is only sent to integrations that run inside Home Assistant. It is not an event on the event bus on purpose, as Home Assistant records those in its database and shows them to automations, while claims are personal data. Automations and the websocket API therefore can't see it.
- Nothing is stored for you. If you need the claims after the login, store what you need in your own integration (and only what you need), and remove it again when the user is removed.
- You get the claims as they were at the last login. They don't follow along when they change at your identity provider, until the user logs in again. Users that logged in before your integration was installed are unknown to you until their next login.
- Treat the dict as read-only, other integrations receive the same one.
- An error in your listener is logged by Home Assistant and does not affect the login.
