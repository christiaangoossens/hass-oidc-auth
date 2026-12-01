"""Tests for the OIDC client"""

import asyncio
import base64
import re
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch
from urllib.parse import parse_qs, unquote, urlencode, urlparse

import aiohttp
import pytest
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.setup import async_setup_component

from custom_components.auth_oidc import DOMAIN
from custom_components.auth_oidc.config.const import (
    CLIENT_ID,
    DISCOVERY_URL,
)
from custom_components.auth_oidc.tools.helpers import STATE_COOKIE_NAME
from custom_components.auth_oidc.tools.oidc_client import (
    OIDCDiscoveryClient,
    OIDCDiscoveryInvalid,
)

from .integration import get_state_store
from .mocks.oidc_server import MockOIDCServer, mock_oidc_responses

EXAMPLE_CLIENT_ID = "http://example.com/"
WEB_CLIENT_ID = "https://example.com"
MOBILE_CLIENT_ID = "https://home-assistant.io/Android"

# Helper functions


def encode_redirect_uri(redirect_uri: str) -> str:
    """Helper to encode redirect URI for welcome page."""
    return base64.b64encode(redirect_uri.encode("utf-8")).decode("utf-8")


def get_test_origin(client) -> str:
    """Return the actual origin of the current HA test client."""
    return str(client.make_url("/")).rstrip("/")


def create_redirect_uri(client_id: str, origin: str | None = None) -> str:
    """Create a redirect URI for the current HA test client origin."""
    params = {
        "response_type": "code",
        "redirect_uri": client_id,
        "client_id": client_id,
        "state": "example",
    }
    origin = origin or "http://example.com"
    return f"{origin.rstrip('/')}/auth/authorize?{urlencode(params)}"


async def get_welcome_for_client(client, redirect_uri: str) -> tuple[str, str, int]:
    """Go to welcome page and return state cookie, HTML content, and status.

    Returns:
        Tuple of (state_id, html_content, status_code)
    """
    encoded_uri = encode_redirect_uri(redirect_uri)
    resp = await client.get(
        f"/auth/oidc/welcome?redirect_uri={encoded_uri}",
        allow_redirects=False,
    )

    state = resp.cookies["auth_oidc_state"].value
    html = await resp.text() if resp.status == 200 else ""
    return state, html, resp.status


async def get_redirect_auth_url(client) -> str:
    """Go to redirect page and extract the authorization URL.

    Returns:
        The full authorization URL to send to the OIDC provider
    """
    resp = await client.get("/auth/oidc/redirect", allow_redirects=False)
    assert resp.status == 200
    html = await resp.text()

    match = re.search(r'decodeURIComponent\("([^"]+)"\)', html)
    assert match is not None, "Authorization URL not found in redirect page"
    return unquote(match.group(1))


async def get_code_from_provider(hass: HomeAssistant, authorization_url: str) -> str:
    """Visit the mocked identity provider, which answers with an authorization code."""
    async with async_get_clientsession(hass).get(authorization_url) as resp:
        assert resp.status == 200
        return (await resp.json())["code"]


def get_try_again_url(html: str) -> str:
    """Return where the "Try again" button on an error page leads."""
    match = re.search(r"href='([^']+)'[^>]*>\s*Try again", html)
    assert match is not None, "Error page should have a Try again button"

    return match.group(1)


def clears_state_cookie(resp) -> bool:
    """Return whether the response clears the state cookie."""
    return f"{STATE_COOKIE_NAME}=;" in resp.headers.get("Set-Cookie", "")


def get_device_code(html: str) -> str:
    """Return the device code shown on the welcome page of a mobile client."""
    match = re.search(r'id=["\']device-code["\'][^>]*>\s*([^<\s]+)\s*<', html)
    assert match is not None, "Device code should be generated for mobile client"

    return match.group(1)


async def login_with_oidc(hass: HomeAssistant, client) -> None:
    """Complete an OIDC login, which leaves a ready state cookie in the client."""
    redirect_uri = create_redirect_uri(WEB_CLIENT_ID, get_test_origin(client))
    state, _, _ = await get_welcome_for_client(client, redirect_uri)

    authorization_url = await get_redirect_auth_url(client)
    code = await get_code_from_provider(hass, authorization_url)

    await complete_callback_and_finish(client, code, state)


async def complete_callback_and_finish(client, code: str, state: str):
    """Complete the callback, which sends the browser straight back to Home Assistant."""
    resp = await client.get(
        f"/auth/oidc/callback?code={code}&state={state}",
        allow_redirects=False,
    )
    assert resp.status == 302
    assert resp.headers["Location"].endswith("skip_oidc_redirect=true")


async def verify_back_redirect(client, expected_redirect_uri: str):
    """Verify that POST to finish without body redirects back to the original redirect_uri."""
    resp_finish_post = await client.post("/auth/oidc/finish", allow_redirects=False)
    assert resp_finish_post.status == 302

    location = resp_finish_post.headers["Location"]
    assert location.startswith(unquote(expected_redirect_uri))
    assert "skip_oidc_redirect=true" in location


async def listen_for_sse_events(
    resp_sse,
    expected_event: str,
    timeout_seconds: int = 5,
) -> list[str]:
    """Listen for SSE events and return once the expected event is received.

    Args:
        resp_sse: The SSE response stream
        expected_event: The event type to listen for (e.g., "waiting" or "ready")
        timeout_seconds: Maximum time to wait for the event

    Returns:
        List of received event lines
    """

    if resp_sse is None:
        raise ValueError("resp_sse cannot be None")

    received_events = []

    async def stream_reader():
        try:
            async for line in resp_sse.content:
                decoded_line = line.decode("utf-8").strip()
                if not decoded_line:
                    continue

                received_events.append(decoded_line)

                # Check if this is an event line
                if decoded_line.startswith("event:"):
                    event_type = decoded_line.split(":", 1)[1].strip()
                    if event_type == expected_event:
                        # Found the expected event, return successfully.
                        return True

                    # Device SSE may emit multiple waiting events before ready.
                    if expected_event == "ready" and event_type == "waiting":
                        continue

                    raise AssertionError(
                        f"Unexpected event type '{event_type}'. Expected: {expected_event}"
                    )
        except asyncio.CancelledError:
            pass
        return False

    try:
        result = await asyncio.wait_for(stream_reader(), timeout=timeout_seconds)
        if result:
            return received_events
    except TimeoutError as exc:
        raise AssertionError(
            f"Timeout after {timeout_seconds}s waiting for '{expected_event}' event"
        ) from exc

    raise AssertionError(f"Failed to receive '{expected_event}' event")


async def setup(hass: HomeAssistant):
    """Set up the integration within Home Assistant"""
    mock_config = {
        DOMAIN: {
            CLIENT_ID: EXAMPLE_CLIENT_ID,
            DISCOVERY_URL: MockOIDCServer.get_discovery_url(),
        }
    }

    result = await async_setup_component(hass, DOMAIN, mock_config)
    assert result


# Actual tests


@pytest.mark.asyncio
async def test_full_oidc_flow(hass: HomeAssistant, hass_client):
    """Test that one full OIDC flow works if OIDC is mocked."""

    await setup(hass)

    with mock_oidc_responses():
        client = await hass_client()
        redirect_uri = create_redirect_uri(WEB_CLIENT_ID, get_test_origin(client))

        # Go to welcome and get state cookie
        state, _, status = await get_welcome_for_client(client, redirect_uri)
        assert status == 200
        assert state is not None

        # Get authorization URL from redirect page
        authorization_url = await get_redirect_auth_url(client)
        assert authorization_url.startswith(MockOIDCServer.get_authorize_url())

        # Parse the rendered redirect URL and test the query params for correctness
        parsed_url = urlparse(authorization_url)
        query_params = parse_qs(parsed_url.query)

        assert "response_type" in query_params and query_params.get(
            "response_type"
        ) == ["code"]
        assert "client_id" in query_params and query_params.get("client_id") == [
            EXAMPLE_CLIENT_ID
        ]
        assert "scope" in query_params and query_params.get("scope") == [
            "openid profile groups"
        ]
        assert query_params.get("state")
        assert query_params["state"][0] == state
        assert len(query_params["state"][0]) >= 16  # Ensure state is sufficiently long
        assert (
            "redirect_uri" in query_params
            and query_params["redirect_uri"]
            and query_params["redirect_uri"][0].endswith("/auth/oidc/callback")
        )
        assert query_params.get("nonce")
        assert "code_challenge_method" in query_params and query_params.get(
            "code_challenge_method"
        ) == ["S256"]
        assert query_params.get("code_challenge")

        # JSON response from mock server, normally would be interactive
        code = await get_code_from_provider(hass, authorization_url)

        # Now go back to the callback with a sample code
        await complete_callback_and_finish(client, code, state)

        # POST to finish without any POST body should result in 302 back to the original redirect_uri
        await verify_back_redirect(client, redirect_uri)


@pytest.mark.asyncio
async def test_login_flow_init_completes_with_state_cookie(
    hass: HomeAssistant, hass_client
):
    """The provider login flow init step should finalize when the auth cookie is present."""
    await setup(hass)

    with mock_oidc_responses():
        client = await hass_client()
        redirect_uri = create_redirect_uri(WEB_CLIENT_ID, get_test_origin(client))

        state, _, status = await get_welcome_for_client(client, redirect_uri)
        assert status == 200

        authorization_url = await get_redirect_auth_url(client)
        code = await get_code_from_provider(hass, authorization_url)

        resp = await client.get(
            f"/auth/oidc/callback?code={code}&state={state}",
            allow_redirects=False,
        )
        assert resp.status == 302

        provider = hass.auth.get_auth_providers(DOMAIN)[0]
        flow = await provider.async_login_flow({})

        fake_request = SimpleNamespace(
            cookies={STATE_COOKIE_NAME: state},
            remote="127.0.0.1",
        )
        with patch(
            "custom_components.auth_oidc.provider.http.current_request"
        ) as current_request:
            current_request.get.return_value = fake_request
            result = await flow.async_step_init({})

        assert result.get("type") == FlowResultType.CREATE_ENTRY


async def discovery_test_through_redirect(
    hass_client, caplog, scenario: str, match_log_line: str
):
    """Test that discovery document retrieval fails gracefully through redirect endpoint."""
    with mock_oidc_responses(scenario):
        client = await hass_client()
        redirect_uri = create_redirect_uri(WEB_CLIENT_ID, get_test_origin(client))

        await client.get(
            f"/auth/oidc/welcome?redirect_uri={encode_redirect_uri(redirect_uri)}",
            allow_redirects=False,
        )
        resp = await client.get("/auth/oidc/redirect", allow_redirects=False)

        # Find matching log line
        assert match_log_line in caplog.text

        # Assert that we get an error response with an error message
        assert resp.status == 500
        text = await resp.text()
        assert "Integration is misconfigured, discovery could not be obtained." in text


async def direct_discovery_test(
    hass: HomeAssistant,
    scenario: str,
    match_type: str,
    match_log_line: str | None = None,
):
    """Test that discovery document retrieval fails with nice error directly."""
    with mock_oidc_responses(scenario):
        session = async_get_clientsession(hass)
        client = OIDCDiscoveryClient(
            MockOIDCServer.get_discovery_url(),
            session,
            {
                "id_token_signing_alg": "RS256",
            },
        )

        with pytest.raises(OIDCDiscoveryInvalid) as exc_info:
            await client.fetch_discovery_document()

        assert exc_info.value.type == match_type
        assert exc_info.value.get_detail_string().startswith("type: " + match_type)

        if match_log_line:
            assert match_log_line in exc_info.value.get_detail_string()


@pytest.mark.asyncio
async def test_discovery_failures(hass: HomeAssistant, hass_client, caplog):
    """Test that discovery document retrieval fails gracefully."""

    await setup(hass)

    # Empty scenario
    await discovery_test_through_redirect(
        hass_client, caplog, "empty", "is missing required endpoint: issuer"
    )
    await direct_discovery_test(hass, "empty", "missing_endpoint", "endpoint: issuer")

    # Missing authorization_endpoint
    await discovery_test_through_redirect(
        hass_client,
        caplog,
        "only_issuer",
        "is missing required endpoint: authorization_endpoint",
    )
    await direct_discovery_test(
        hass, "only_issuer", "missing_endpoint", "endpoint: authorization_endpoint"
    )

    # Missing token_endpoint
    await discovery_test_through_redirect(
        hass_client,
        caplog,
        "missing_token",
        "is missing required endpoint: token_endpoint",
    )
    await direct_discovery_test(
        hass, "missing_token", "missing_endpoint", "endpoint: token_endpoint"
    )

    # Missing jwks_uri
    await discovery_test_through_redirect(
        hass_client,
        caplog,
        "missing_jwks",
        "is missing required endpoint: jwks_uri",
    )
    await direct_discovery_test(
        hass, "missing_jwks", "missing_endpoint", "endpoint: jwks_uri"
    )

    # Invalid response_modes_supported
    await discovery_test_through_redirect(
        hass_client,
        caplog,
        "invalid_response_modes",
        "does not support required 'query' response mode, only supports: ['post']",
    )
    await direct_discovery_test(
        hass, "invalid_response_modes", "does_not_support_response_mode", "post"
    )

    # Invalid grant_types supported
    await discovery_test_through_redirect(
        hass_client,
        caplog,
        "invalid_grant_types",
        "does not support required 'authorization_code' grant type, only supports: ['refresh_token']",
    )
    await direct_discovery_test(
        hass, "invalid_grant_types", "does_not_support_grant_type", "refresh_token"
    )

    # Invalid response types
    await discovery_test_through_redirect(
        hass_client,
        caplog,
        "invalid_response_types",
        "does not support required 'code' response type, only supports: ['token']",
    )
    await direct_discovery_test(
        hass, "invalid_response_types", "does_not_support_response_type", "token"
    )

    # Invalid code_challenge types
    await discovery_test_through_redirect(
        hass_client,
        caplog,
        "invalid_code_challenge_types",
        "does not support required 'S256' code challenge method, only supports: ['plain']",
    )
    await direct_discovery_test(
        hass,
        "invalid_code_challenge_types",
        "does_not_support_required_code_challenge_method",
        "plain",
    )

    # Invalid id_token_signing alg
    await discovery_test_through_redirect(
        hass_client,
        caplog,
        "invalid_id_token_signing_alg",
        "does not have 'id_token_signing_alg_values_supported' field",
    )
    await direct_discovery_test(
        hass, "invalid_id_token_signing_alg", "missing_id_token_signing_alg_values"
    )

    # Not matching id_token_signing alg
    await discovery_test_through_redirect(
        hass_client,
        caplog,
        "wrong_id_token_signing_alg",
        "does not support requested id_token_signing_alg 'RS256', only supports: ['HS256']",
    )
    await direct_discovery_test(
        hass,
        "wrong_id_token_signing_alg",
        "does_not_support_id_token_signing_alg",
        "requested: RS256, supported: ['HS256']",
    )

    # Invalid URL
    await discovery_test_through_redirect(
        hass_client,
        caplog,
        "invalid_url",
        "has invalid URL in endpoint: jwks_uri (/jwks)",
    )
    await direct_discovery_test(
        hass,
        "invalid_url",
        "invalid_endpoint",
        "endpoint: jwks_uri, url: /jwks",
    )


@pytest.mark.asyncio
async def test_direct_jwks_fetch(hass: HomeAssistant):
    """Test direct fetch of JWKS."""
    with mock_oidc_responses():
        session = async_get_clientsession(hass)
        client = OIDCDiscoveryClient(
            MockOIDCServer.get_discovery_url(),
            session,
            {
                "id_token_signing_alg": "RS256",
            },
        )

        await client.fetch_discovery_document()
        jwks = await client.fetch_jwks()
        assert "keys" in jwks


async def test_device_waits_on_the_welcome_page(hass: HomeAssistant, hass_client):
    """The app shows its code with everything the device script needs."""
    await setup(hass)

    with mock_oidc_responses():
        mobile_client = await hass_client()
        mobile_redirect_uri = create_redirect_uri(
            MOBILE_CLIENT_ID, get_test_origin(mobile_client)
        )

        _, mobile_html, status = await get_welcome_for_client(
            mobile_client, mobile_redirect_uri
        )
        assert status == 200
        assert 'id="device-instructions"' in mobile_html
        assert 'id="device-code"' in mobile_html
        for element_id in (
            "device-waiting",
            "device-linked",
            "device-expired",
            "device-check-again",
        ):
            assert f'id="{element_id}"' in mobile_html
        assert "/static/auth_oidc/device.js?v=" in mobile_html

        # Leaving the page in the app would stop it from signing in
        assert 'id="device-page-link"' not in mobile_html


async def test_try_again_after_identity_provider_error_keeps_redirect_uri(
    hass: HomeAssistant, hass_client
):
    """After an identity provider error, "Try again" finishes for the app that
    started the login, not for the web frontend."""
    await setup(hass)

    with mock_oidc_responses():
        client = await hass_client()
        redirect_uri = create_redirect_uri(MOBILE_CLIENT_ID, get_test_origin(client))
        state, _, _ = await get_welcome_for_client(client, redirect_uri)
        await get_redirect_auth_url(client)

        denied = await client.get(
            f"/auth/oidc/callback?error=access_denied&state={state}",
            allow_redirects=False,
        )
        assert denied.status == 400
        assert not clears_state_cookie(denied)

        retry_url = get_try_again_url(await denied.text())
        assert retry_url == "/auth/oidc/redirect"

        authorization_url = await get_redirect_auth_url(client)
        code = await get_code_from_provider(hass, authorization_url)
        await complete_callback_and_finish(client, code, state)

        await verify_back_redirect(client, redirect_uri)


async def test_failed_new_login_forgets_the_previous_user(
    hass: HomeAssistant, hass_client
):
    """Logging in again on a ready login and failing leaves no user to finish with."""
    await setup(hass)

    with mock_oidc_responses() as server:
        browser = await hass_client()
        redirect_uri = create_redirect_uri(WEB_CLIENT_ID, get_test_origin(browser))
        state, _, _ = await get_welcome_for_client(browser, redirect_uri)
        code = await get_code_from_provider(hass, await get_redirect_auth_url(browser))
        await complete_callback_and_finish(browser, code, state)

        # Start over at the identity provider, and fail this time
        code = await get_code_from_provider(hass, await get_redirect_auth_url(browser))
        server.failing_paths["/token"] = aiohttp.ClientConnectionError()
        failed = await browser.get(
            f"/auth/oidc/callback?code={code}&state={state}",
            allow_redirects=False,
        )
        assert failed.status == 500

        assert not get_state_store(hass).is_state_ready(state, "127.0.0.1")


@pytest.mark.asyncio
async def test_callback_shows_error_if_userinfo_save_fails(
    hass: HomeAssistant, hass_client
):
    """Callback should return error page when state save fails after successful token flow."""
    await setup(hass)

    with (
        mock_oidc_responses(),
        patch(
            "custom_components.auth_oidc.stores.state_store.StateStore.set_userinfo_for_state",
            new=MagicMock(return_value=False),
        ),
    ):
        client = await hass_client()
        redirect_uri = create_redirect_uri(WEB_CLIENT_ID, get_test_origin(client))
        state, _, status = await get_welcome_for_client(client, redirect_uri)
        assert status == 200

        authorization_url = await get_redirect_auth_url(client)
        code = await get_code_from_provider(hass, authorization_url)

        resp = await client.get(
            f"/auth/oidc/callback?code={code}&state={state}",
            allow_redirects=False,
        )
        assert resp.status == 500
        text = await resp.text()
        assert "Failed to save user information, session probably expired." in text
        assert clears_state_cookie(resp)


@pytest.mark.asyncio
async def test_callback_rejects_nonce_mismatch(hass: HomeAssistant, hass_client):
    """Callback should fail closed when the returned nonce does not match the stored flow nonce."""
    await setup(hass)

    with (
        mock_oidc_responses(),
        patch(
            "custom_components.auth_oidc.tools.oidc_client.OIDCClient._parse_id_token",
            new=AsyncMock(
                return_value={
                    "sub": "test-user",
                    "nonce": "mismatched-nonce",
                    "name": "Test Name",
                    "preferred_username": "testuser",
                    "groups": [],
                }
            ),
        ),
    ):
        client = await hass_client()
        redirect_uri = create_redirect_uri(WEB_CLIENT_ID, get_test_origin(client))

        state, _, status = await get_welcome_for_client(client, redirect_uri)
        assert status == 200

        authorization_url = await get_redirect_auth_url(client)
        code = await get_code_from_provider(hass, authorization_url)

        resp = await client.get(
            f"/auth/oidc/callback?code={code}&state={state}",
            allow_redirects=False,
        )
        assert resp.status == 500
        text = await resp.text()
        assert "Failed to get user details" in text


@pytest.mark.asyncio
async def test_callback_replay_is_rejected(hass: HomeAssistant, hass_client):
    """A callback replay with the same state should be rejected after first successful use."""
    await setup(hass)

    with mock_oidc_responses():
        client = await hass_client()
        redirect_uri = create_redirect_uri(WEB_CLIENT_ID, get_test_origin(client))

        state, _, status = await get_welcome_for_client(client, redirect_uri)
        assert status == 200

        authorization_url = await get_redirect_auth_url(client)
        code = await get_code_from_provider(hass, authorization_url)

        # First callback should succeed.
        first = await client.get(
            f"/auth/oidc/callback?code={code}&state={state}",
            allow_redirects=False,
        )
        assert first.status == 302

        # Replay should fail because the state flow has already been consumed.
        replay = await client.get(
            f"/auth/oidc/callback?code={code}&state={state}",
            allow_redirects=False,
        )
        assert replay.status == 400
        assert "Invalid state, please restart login." in await replay.text()

        # Going back to the callback doesn't throw away the finished login
        assert not clears_state_cookie(replay)
        await verify_back_redirect(client, redirect_uri)


@pytest.mark.parametrize(
    ("path", "error"),
    [
        ("/token", aiohttp.ClientConnectionError("Connection refused")),
        ("/jwks", TimeoutError()),
        ("/userinfo", aiohttp.ContentTypeError(MagicMock(), ())),
        ("/userinfo", ValueError("Expecting value")),
    ],
    ids=["token-connection", "jwks-timeout", "userinfo-not-json", "userinfo-bad-json"],
)
async def test_callback_shows_error_when_identity_provider_fails(
    hass: HomeAssistant, hass_client, path: str, error: Exception
):
    """Network errors and bad responses from the identity provider give a login error."""
    await setup(hass)

    with mock_oidc_responses() as server:
        client = await hass_client()
        redirect_uri = create_redirect_uri(WEB_CLIENT_ID, get_test_origin(client))
        state, _, _ = await get_welcome_for_client(client, redirect_uri)

        authorization_url = await get_redirect_auth_url(client)
        code = await get_code_from_provider(hass, authorization_url)

        server.failing_paths[path] = error
        resp = await client.get(
            f"/auth/oidc/callback?code={code}&state={state}",
            allow_redirects=False,
        )

        assert resp.status == 500
        assert "Failed to get user details" in await resp.text()


@pytest.mark.parametrize(
    "scenario",
    [
        "userinfo_other_subject",
        "userinfo_not_object",
        "id_token_without_exp",
        "id_token_without_iat",
        "jwks_not_object",
        "jwks_keys_not_objects",
        "jwks_key_not_base64",
    ],
)
async def test_callback_rejects_invalid_identity_provider_data(
    hass: HomeAssistant, hass_client, scenario: str
):
    """Userinfo about another user, an ID token without exp or iat, or a
    malformed JWKS gives a login error instead of a login or a crash."""
    await setup(hass)

    with mock_oidc_responses(scenario):
        client = await hass_client()
        redirect_uri = create_redirect_uri(WEB_CLIENT_ID, get_test_origin(client))
        state, _, _ = await get_welcome_for_client(client, redirect_uri)
        code = await get_code_from_provider(hass, await get_redirect_auth_url(client))

        resp = await client.get(
            f"/auth/oidc/callback?code={code}&state={state}",
            allow_redirects=False,
        )

        assert resp.status == 500
        assert "Failed to get user details" in await resp.text()


@pytest.mark.parametrize(
    ("path", "status", "logged"),
    [
        ("/jwks", 500, "Error fetching JWKS"),
        ("/token", 400, "did you forget the client_secret?"),
        ("/token", 500, "Unexpected error exchanging token"),
    ],
    ids=["jwks-500", "token-400", "token-500"],
)
async def test_callback_shows_error_on_identity_provider_http_error(
    hass: HomeAssistant, hass_client, caplog, path: str, status: int, logged: str
):
    """An HTTP error from the identity provider gives a login error, and the
    log says which request failed."""
    await setup(hass)

    with mock_oidc_responses() as server:
        client = await hass_client()
        redirect_uri = create_redirect_uri(WEB_CLIENT_ID, get_test_origin(client))
        state, _, _ = await get_welcome_for_client(client, redirect_uri)
        code = await get_code_from_provider(hass, await get_redirect_auth_url(client))

        server.response_overrides[path] = ({"error": "server_error"}, status)
        resp = await client.get(
            f"/auth/oidc/callback?code={code}&state={state}",
            allow_redirects=False,
        )

        assert resp.status == 500
        assert "Failed to get user details" in await resp.text()
        assert logged in caplog.text


@pytest.mark.parametrize(
    ("status", "logged"),
    [(404, "Discovery document not found"), (500, "Error fetching discovery")],
    ids=["not-found", "server-error"],
)
async def test_redirect_shows_error_on_discovery_http_error(
    hass: HomeAssistant, hass_client, caplog, status: int, logged: str
):
    """An HTTP error for the discovery document gives the misconfigured page."""
    await setup(hass)

    with mock_oidc_responses() as server:
        client = await hass_client()
        redirect_uri = create_redirect_uri(WEB_CLIENT_ID, get_test_origin(client))
        await get_welcome_for_client(client, redirect_uri)

        server.response_overrides["/.well-known/openid-configuration"] = ({}, status)
        resp = await client.get("/auth/oidc/redirect", allow_redirects=False)

        assert resp.status == 500
        assert "Integration is misconfigured" in await resp.text()
        assert logged in caplog.text


async def test_redirect_shows_error_when_discovery_times_out(
    hass: HomeAssistant, hass_client
):
    """A discovery timeout gives the misconfigured page instead of a bare 500."""
    await setup(hass)

    with mock_oidc_responses() as server:
        client = await hass_client()
        redirect_uri = create_redirect_uri(WEB_CLIENT_ID, get_test_origin(client))
        await get_welcome_for_client(client, redirect_uri)

        server.failing_paths["/.well-known/openid-configuration"] = TimeoutError()
        resp = await client.get("/auth/oidc/redirect", allow_redirects=False)

        assert resp.status == 500
        assert "Integration is misconfigured" in await resp.text()
