"""Signing in the app with its code, entered and confirmed on another browser."""

import re
from unittest.mock import patch

import aiohttp
import pytest
from homeassistant.core import HomeAssistant

from custom_components.auth_oidc.endpoints.device_confirm import account_name
from custom_components.auth_oidc.stores.rate_limit import (
    NETWORK_LIMIT,
    WrongCodeRateLimit,
)
from custom_components.auth_oidc.tools.helpers import STATE_COOKIE_NAME
from custom_components.auth_oidc.tools.types import UserDetails

from .integration import get_state_store
from .mocks.oidc_server import mock_oidc_responses
from .test_hass_oidc_client_integration import (
    MOBILE_CLIENT_ID,
    clears_state_cookie,
    create_redirect_uri,
    encode_redirect_uri,
    get_code_from_provider,
    get_device_code,
    get_redirect_auth_url,
    get_test_origin,
    get_try_again_url,
    listen_for_sse_events,
)
from .test_login_scenarios import PASSWORD_SCENARIO, setup_scenario, start_first_login

DEVICE_PATH = "/auth/oidc/device"
CONFIRM_PATH = "/auth/oidc/device/confirm"
APP_USER_AGENT = "Mozilla/5.0 Home Assistant/2026.11.1 (Android 15; Pixel 8)"
APP_LABEL = "Pixel 8 (Android 15, HA app 2026.11.1)"


@pytest.fixture(autouse=True)
async def setup(hass: HomeAssistant):
    """Set up OIDC next to Home Assistant's password login."""
    await setup_scenario(hass, PASSWORD_SCENARIO)

    with mock_oidc_responses():
        yield


async def show_code(phone) -> tuple[str, str]:
    """Open the welcome page as the Android app, return its state and code."""
    redirect_uri = create_redirect_uri(MOBILE_CLIENT_ID, get_test_origin(phone))
    resp = await phone.get(
        f"/auth/oidc/welcome?redirect_uri={encode_redirect_uri(redirect_uri)}",
        headers={"User-Agent": APP_USER_AGENT},
        allow_redirects=False,
    )
    assert resp.status == 200

    return resp.cookies[STATE_COOKIE_NAME].value, get_device_code(await resp.text())


async def enter_code(browser, code, **kwargs) -> aiohttp.ClientResponse:
    """Submit the code entry form."""
    return await browser.post(
        DEVICE_PATH, data={"code": code}, allow_redirects=False, **kwargs
    )


async def log_in(hass: HomeAssistant, browser) -> aiohttp.ClientResponse:
    """Log in at the identity provider and return the callback response."""
    code = await get_code_from_provider(hass, await get_redirect_auth_url(browser))
    cookies = browser.session.cookie_jar.filter_cookies(browser.make_url("/auth/"))
    state = cookies[STATE_COOKIE_NAME].value

    return await browser.get(
        f"/auth/oidc/callback?code={code}&state={state}", allow_redirects=False
    )


async def enter_code_and_log_in(hass: HomeAssistant, browser, code: str) -> None:
    """Enter the code, log in, and arrive at the confirmation."""
    entered = await enter_code(browser, code)
    assert entered.status == 302
    assert entered.headers["Location"].endswith("/auth/oidc/redirect")

    callback = await log_in(hass, browser)
    assert callback.status == 302
    assert callback.headers["Location"].endswith(CONFIRM_PATH)


async def open_confirmation(browser) -> tuple[str, str]:
    """Show the confirmation, return its HTML and token."""
    resp = await browser.get(CONFIRM_PATH)
    assert resp.status == 200

    html = await resp.text()
    match = re.search(r'name="token" value="([^"]+)"', html)
    assert match is not None

    return html, match.group(1)


async def answer(browser, token: str, action: str = "confirm", **kwargs):
    """Press Confirm or Cancel on the confirmation."""
    return await browser.post(
        CONFIRM_PATH,
        data={"token": token, "action": action},
        allow_redirects=False,
        **kwargs,
    )


def other_code(code: str) -> str:
    """Return a code that differs from the given one."""
    return "000000" if code != "000000" else "111111"


async def test_app_is_signed_in_after_confirmation(
    hass: HomeAssistant, hass_client_no_auth
):
    """The app logs in only after the user confirmed it on the other browser."""
    phone, browser = await hass_client_no_auth(), await hass_client_no_auth()
    _, code = await show_code(phone)
    stream = await phone.get("/auth/oidc/device-sse")
    await listen_for_sse_events(stream, "waiting")

    entry = await browser.get(DEVICE_PATH)
    assert 'id="device-code-input"' in await entry.text()

    await enter_code_and_log_in(hass, browser, code)
    await listen_for_sse_events(stream, "linked")
    html, token = await open_confirmation(browser)
    assert "Allow the app on Pixel 8 to sign in?" in html
    assert re.search(rf'id="device-confirm-code"[^>]*>{code}<', html)
    assert APP_LABEL in html
    assert "Test Name (testuser)" in html
    assert "127.0.0.1" in html
    assert 'id="device-confirm-other-network"' not in html

    assert await start_first_login(phone) == "form:init"

    confirmed = await answer(browser, token)
    assert confirmed.status == 200
    assert 'id="mobile-success-message"' in await confirmed.text()
    assert clears_state_cookie(confirmed)

    await listen_for_sse_events(stream, "ready")
    assert await start_first_login(phone) == "create_entry"


async def test_code_page_shows_nothing_about_apps(hass_client_no_auth):
    """Before the login, the page reveals no app details and fills in no code."""
    phone, browser = await hass_client_no_auth(), await hass_client_no_auth()
    _, code = await show_code(phone)

    resp = await browser.get(f"{DEVICE_PATH}?code={code}")
    html = await resp.text()

    assert resp.status == 200
    assert code not in html
    assert "Pixel" not in html
    assert "127.0.0.1" not in html


async def test_wrong_code_shows_the_form_again(
    hass: HomeAssistant, hass_client_no_auth
):
    """A wrong code gives an error on the form, and the right code still works."""
    phone, browser = await hass_client_no_auth(), await hass_client_no_auth()
    _, code = await show_code(phone)

    wrong = await enter_code(browser, other_code(code))
    assert wrong.status == 400
    assert 'id="device-code-error"' in await wrong.text()
    assert STATE_COOKIE_NAME not in wrong.cookies

    await enter_code_and_log_in(hass, browser, code)


@pytest.mark.parametrize(
    "form",
    [
        {"code": "12345678901234567890123"},
        {"other": "123456"},
    ],
    ids=["too-long", "missing"],
)
async def test_unusable_code_input_is_a_wrong_code(hass_client_no_auth, form: dict):
    """Input that can't be a code is answered like a wrong code."""
    browser = await hass_client_no_auth()

    resp = await browser.post(DEVICE_PATH, data=form)

    assert resp.status == 400
    assert 'id="device-code-error"' in await resp.text()


async def test_a_file_is_a_wrong_code(hass_client_no_auth):
    """An uploaded file instead of a code is refused like a wrong code."""
    browser = await hass_client_no_auth()
    form = aiohttp.FormData()
    form.add_field("code", b"123456", filename="code.txt")

    resp = await browser.post(DEVICE_PATH, data=form)

    assert resp.status == 400
    assert 'id="device-code-error"' in await resp.text()


async def test_expired_code_is_a_wrong_code(hass: HomeAssistant, hass_client_no_auth):
    """The code of an app that waited too long is refused."""
    phone, browser = await hass_client_no_auth(), await hass_client_no_auth()
    phone_state, code = await show_code(phone)
    get_state_store(hass).get_data()[phone_state]["expiration"] = (
        "2000-01-01T00:00:00+00:00"
    )

    resp = await enter_code(browser, code)

    assert resp.status == 400


async def test_used_code_is_a_wrong_code(hass: HomeAssistant, hass_client_no_auth):
    """Once someone logged in for a code, nobody else can enter it."""
    phone = await hass_client_no_auth()
    _, code = await show_code(phone)
    await enter_code_and_log_in(hass, await hass_client_no_auth(), code)

    resp = await enter_code(await hass_client_no_auth(), code)

    assert resp.status == 400


async def test_second_browser_cannot_take_a_code_awaiting_confirmation(
    hass: HomeAssistant, hass_client_no_auth
):
    """Two browsers enter the same code, the first login wins and the other is told."""
    phone = await hass_client_no_auth()
    first, second = await hass_client_no_auth(), await hass_client_no_auth()
    _, code = await show_code(phone)
    assert (await enter_code(first, code)).status == 302
    assert (await enter_code(second, code)).status == 302

    assert (await log_in(hass, first)).headers["Location"].endswith(CONFIRM_PATH)
    late = await log_in(hass, second)

    assert late.status == 400
    assert "someone else already used it" in await late.text()
    assert get_try_again_url(await late.text()) == DEVICE_PATH
    assert clears_state_cookie(late)

    rejected = await second.get(CONFIRM_PATH)
    assert rejected.status == 400

    _, token = await open_confirmation(first)
    assert (await answer(first, token)).status == 200


async def test_app_that_expires_during_the_login_is_not_signed_in(
    hass: HomeAssistant, hass_client_no_auth
):
    """If the app's code expires while the user logs in, the user is told to start over."""
    phone, browser = await hass_client_no_auth(), await hass_client_no_auth()
    phone_state, code = await show_code(phone)
    assert (await enter_code(browser, code)).status == 302
    get_state_store(hass).get_data()[phone_state]["expiration"] = (
        "2000-01-01T00:00:00+00:00"
    )

    resp = await log_in(hass, browser)

    assert resp.status == 400
    assert get_try_again_url(await resp.text()) == DEVICE_PATH


@pytest.mark.parametrize(
    "form",
    [{"action": "confirm"}, {"token": "wrong", "action": "confirm"}],
    ids=["missing", "wrong"],
)
async def test_confirm_needs_the_token_of_the_page(
    hass: HomeAssistant, hass_client_no_auth, form: dict
):
    """Without the token shown on the confirmation, nothing is confirmed, and
    "Try again" shows the confirmation again."""
    phone, browser = await hass_client_no_auth(), await hass_client_no_auth()
    _, code = await show_code(phone)
    await enter_code_and_log_in(hass, browser, code)
    await open_confirmation(browser)

    resp = await browser.post(CONFIRM_PATH, data=form)

    assert resp.status == 400
    assert not clears_state_cookie(resp)
    assert get_try_again_url(await resp.text()) == CONFIRM_PATH
    assert await start_first_login(phone) == "form:init"

    _, token = await open_confirmation(browser)
    assert (await answer(browser, token)).status == 200


async def test_nothing_to_confirm_before_the_login(hass_client_no_auth):
    """A browser that didn't log in yet, or has no login at all, can't confirm,
    and "Try again" ends at the code page."""
    phone, browser = await hass_client_no_auth(), await hass_client_no_auth()
    _, code = await show_code(phone)
    assert (await enter_code(browser, code)).status == 302

    refused = await answer(browser, "token")
    assert refused.status == 400

    retry = await browser.get(get_try_again_url(await refused.text()))
    assert retry.status == 400
    assert get_try_again_url(await retry.text()) == DEVICE_PATH

    without_login = await answer(await hass_client_no_auth(), "token")
    assert without_login.status == 400
    assert get_try_again_url(await without_login.text()) == DEVICE_PATH


async def test_confirm_token_works_once(hass: HomeAssistant, hass_client_no_auth):
    """The token of an older page view, like a second tab, is refused."""
    phone, browser = await hass_client_no_auth(), await hass_client_no_auth()
    _, code = await show_code(phone)
    await enter_code_and_log_in(hass, browser, code)
    _, old_token = await open_confirmation(browser)
    _, token = await open_confirmation(browser)

    assert (await answer(browser, old_token)).status == 400
    assert (await answer(browser, token)).status == 400
    assert await start_first_login(phone) == "form:init"


async def test_app_shows_where_to_enter_its_code(hass_client_no_auth):
    """The app shows the full address of the code page as text, and its code."""
    phone = await hass_client_no_auth()
    redirect_uri = create_redirect_uri(MOBILE_CLIENT_ID, get_test_origin(phone))

    resp = await phone.get(
        f"/auth/oidc/welcome?redirect_uri={encode_redirect_uri(redirect_uri)}"
    )
    html = await resp.text()

    address = f"{get_test_origin(phone)}{DEVICE_PATH}"
    assert 'id="device-url"' in html
    assert address in html
    assert f'href="{address}"' not in html
    assert re.search(r'id="device-code"[^>]*>\s*\d{6}\s*<', html)


async def test_login_page_links_to_the_code_page(hass_client_no_auth):
    """On a computer, the login page offers a way to enter a code from the app."""
    browser = await hass_client_no_auth()
    origin = get_test_origin(browser)
    redirect_uri = create_redirect_uri(f"{origin}/", origin)

    resp = await browser.get(
        f"/auth/oidc/welcome?redirect_uri={encode_redirect_uri(redirect_uri)}"
    )

    assert resp.status == 200
    assert re.search(
        rf'id="device-page-link" href="{re.escape(origin + DEVICE_PATH)}"',
        await resp.text(),
    )


@pytest.mark.parametrize(
    ("user_agent", "label"),
    [(APP_USER_AGENT, APP_LABEL), ("Mozilla/5.0", "Unidentified device")],
)
async def test_app_shows_what_the_confirmation_shows(
    hass_client_no_auth, user_agent: str, label: str
):
    """While waiting, the app shows its code, label and IP address as the confirmation
    does."""
    phone = await hass_client_no_auth()
    redirect_uri = create_redirect_uri(MOBILE_CLIENT_ID, get_test_origin(phone))

    resp = await phone.get(
        f"/auth/oidc/welcome?redirect_uri={encode_redirect_uri(redirect_uri)}",
        headers={"User-Agent": user_agent},
    )
    html = await resp.text()

    code = get_device_code(html)
    assert re.search(rf'id="device-linked-code"[^>]*>{code}<', html)
    assert re.search(rf'id="device-linked-device"[^>]*>\s*{re.escape(label)}\s*<', html)
    assert re.search(r'id="device-linked-ip"[^>]*>127\.0\.0\.1<', html)


async def test_during_a_flood_only_the_own_network_gets_through(
    hass: HomeAssistant, hass_client_no_auth
):
    """While many networks send wrong codes, a browser on the app's network still
    signs it in, and others are asked to wait."""
    phone, browser = await hass_client_no_auth(), await hass_client_no_auth()
    phone_state, code = await show_code(phone)

    with patch.object(WrongCodeRateLimit, "limit_for", return_value="global"):
        wrong = await enter_code(browser, other_code(code))
        assert wrong.status == 429
        assert "use a device on the same network" in await wrong.text()

        get_state_store(hass).get_data()[phone_state]["ip_address"] = "10.0.0.1"
        assert (await enter_code(browser, code)).status == 429

        get_state_store(hass).get_data()[phone_state]["ip_address"] = "127.0.0.1"
        assert (await enter_code(browser, code)).status == 302


async def test_logging_in_again_on_the_same_browser_still_confirms(
    hass: HomeAssistant, hass_client_no_auth
):
    """Going back and logging in again doesn't leave the app stuck."""
    phone, browser = await hass_client_no_auth(), await hass_client_no_auth()
    _, code = await show_code(phone)
    await enter_code_and_log_in(hass, browser, code)

    again = await log_in(hass, browser)
    assert again.headers["Location"].endswith(CONFIRM_PATH)

    _, token = await open_confirmation(browser)
    assert (await answer(browser, token)).status == 200
    assert await start_first_login(phone) == "create_entry"


async def test_code_with_spaces_around_it_is_accepted(hass_client_no_auth):
    """A pasted code with spaces or a newline around it is the right code."""
    phone, browser = await hass_client_no_auth(), await hass_client_no_auth()
    _, code = await show_code(phone)

    assert (await enter_code(browser, f" {code}\n")).status == 302


async def test_cancel_leaves_the_app_waiting(hass: HomeAssistant, hass_client_no_auth):
    """After Cancel, the app isn't signed in and its code can be entered again."""
    phone, browser = await hass_client_no_auth(), await hass_client_no_auth()
    _, code = await show_code(phone)
    await enter_code_and_log_in(hass, browser, code)
    _, token = await open_confirmation(browser)
    stream = await phone.get("/auth/oidc/device-sse")
    await listen_for_sse_events(stream, "linked")

    cancelled = await answer(browser, token, action="cancel")

    assert cancelled.status == 200
    assert 'id="mobile-cancelled-message"' in await cancelled.text()
    assert clears_state_cookie(cancelled)
    await listen_for_sse_events(stream, "waiting")
    assert await start_first_login(phone) == "form:init"
    assert (await enter_code(await hass_client_no_auth(), code)).status == 302


async def test_confirmation_warns_about_an_app_on_another_network(
    hass: HomeAssistant, hass_client_no_auth
):
    """An app on another network than this browser gets a warning."""
    phone, browser = await hass_client_no_auth(), await hass_client_no_auth()
    phone_state, code = await show_code(phone)
    get_state_store(hass).get_data()[phone_state]["ip_address"] = "10.0.0.1"
    await enter_code_and_log_in(hass, browser, code)

    html, _ = await open_confirmation(browser)

    assert 'id="device-confirm-other-network"' in html
    assert "10.0.0.1" in html


@pytest.mark.parametrize(
    ("display_name", "username", "shown"),
    [
        ("Test Name", "testuser", "Test Name (testuser)"),
        ("testuser", "testuser", "testuser"),
        (None, "testuser", "testuser"),
        ("Test Name", None, "Test Name"),
        (None, None, None),
    ],
)
async def test_account_name(display_name: str | None, username: str | None, shown):
    """The account shows the claims the identity provider sent, without repeats."""
    user: UserDetails = {
        "sub": "subject",
        "display_name": display_name,
        "username": username,
        "role": "system-users",
    }

    assert account_name(user) == shown


async def test_confirmation_is_not_cached(hass: HomeAssistant, hass_client_no_auth):
    """The confirmation and its one time token are never kept by a browser cache."""
    phone, browser = await hass_client_no_auth(), await hass_client_no_auth()
    _, code = await show_code(phone)
    await enter_code_and_log_in(hass, browser, code)

    resp = await browser.get(CONFIRM_PATH)

    assert resp.headers["Cache-Control"] == "no-store"


async def test_forms_from_other_websites_are_refused(
    hass: HomeAssistant, hass_client_no_auth
):
    """Code entry and confirmation only accept forms sent from this Home Assistant."""
    phone, browser = await hass_client_no_auth(), await hass_client_no_auth()
    _, code = await show_code(phone)
    other_site = {"Origin": "https://attacker.example"}

    refused = await enter_code(browser, code, headers=other_site)
    assert refused.status == 403
    assert get_try_again_url(await refused.text()) == DEVICE_PATH

    own_site = {"Origin": get_test_origin(browser)}
    assert (await enter_code(browser, code, headers=own_site)).status == 302
    callback = await log_in(hass, browser)
    assert callback.headers["Location"].endswith(CONFIRM_PATH)
    _, token = await open_confirmation(browser)

    assert (await answer(browser, token, headers=other_site)).status == 403
    assert await start_first_login(phone) == "form:init"


async def test_forms_tell_the_browser_to_send_their_origin(hass_client_no_auth):
    """Home Assistant's no-referrer policy makes browsers send "Origin: null" with forms,
    which would be refused. The pages allow the origin on this address only."""
    browser = await hass_client_no_auth()

    resp = await browser.get(DEVICE_PATH)

    assert resp.headers["Referrer-Policy"] == "no-referrer"
    assert '<meta name="referrer" content="same-origin">' in await resp.text()


async def test_wrong_codes_are_rate_limited(hass_client_no_auth, caplog):
    """After too many wrong codes, even the right one waits, and Home Assistant is told."""
    phone, browser = await hass_client_no_auth(), await hass_client_no_auth()
    _, code = await show_code(phone)

    for _ in range(NETWORK_LIMIT):
        assert (await enter_code(browser, other_code(code))).status == 400

    limited = await enter_code(browser, code)

    assert limited.status == 429
    assert "Too many wrong codes" in await limited.text()
    assert "Too many wrong device codes from 127.0.0.1" in caplog.text
    assert "Login attempt or request with invalid authentication" in caplog.text
