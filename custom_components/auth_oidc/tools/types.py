"""Generic data types"""

# Dict types, to give a type to the stored and passed around data
from typing import Any, Literal, TypedDict

type UserRole = Literal["system-admin", "system-users", "system-read-only", "invalid"]


class UserDetails(TypedDict):
    """User details representation"""

    # User subject, persistent identifier
    sub: str

    # Full name of the user for display purposes, None if the claim is missing
    display_name: str | None

    # Preferred username for the user, will be used when first generating the account
    # or to link the account on first login, None if the claim is missing
    username: str | None

    # Home Assistant role to assign to this user
    role: UserRole

    # Issuer of the identity provider, from its discovery document
    issuer: str

    # Claims of the ID token, completed with the userinfo claims it lacks
    claims: dict[str, Any]


class OIDCLogin(TypedDict):
    """What other integrations receive when a user logged in, see SIGNAL_LOGIN"""

    # ID of the Home Assistant user that logged in
    user_id: str

    # User subject as stored on the credential: sha256(f"{issuer}.{sub}")
    sub: str

    # Issuer of the identity provider
    issuer: str

    # Claims of the ID token, completed with the userinfo claims it lacks.
    # Holds the subject as issued by the identity provider in 'sub'.
    claims: dict[str, Any]


class OIDCFlow(TypedDict):
    """Secrets of a pending authorization request, needed to complete the token flow"""

    # PKCE (RFC 7636) code verifier
    code_verifier: str

    # Nonce sent in the authorization request
    nonce: str


class DeviceLabel(TypedDict):
    """What an app tells about itself in its user agent, each part if readable"""

    # Device model, like "Pixel 8" (Android only)
    model: str | None

    # Platform, like "Android" or "iOS"
    platform: str | None

    # Operating system with version, like "Android 15"
    system: str | None

    # Version of the Home Assistant app
    app_version: str | None


class OIDCState(TypedDict):
    """OIDC State representation"""

    # ID of this state
    id: str

    # The redirect_uri associated with this state,
    # to be able to redirect the user back after authentication.
    # None for a browser that signs in a device instead.
    redirect_uri: str | None

    # Browser that entered a device code: the device state it signs in
    device_state_id: str | None

    # User friendly device code
    device_code: str | None

    # What the app that shows the device code tells about itself
    device_label: DeviceLabel | None

    # Device: the browser state whose user it got, while that user waits for confirmation
    linked_by: str | None

    # Device: the user is held until it is confirmed on the browser
    awaiting_confirmation: bool

    # Device: one time token of the confirmation page that was shown last
    confirm_token: str | None

    # User details, if available
    user_details: UserDetails | None

    # Pending authorization request, set once the user is sent to the identity provider
    flow: OIDCFlow | None

    # Creation time of this state, in ISO format
    created_at: str

    # Expiration time of this state, in ISO format
    expiration: str

    # IP address
    ip_address: str | None


class DeviceConfirmation(TypedDict):
    """What the user confirms before a device may finish its login"""

    # The code the app showed, so the user can compare it with the app
    device_code: str | None

    # What the app tells about itself
    device_label: DeviceLabel | None

    # IP address of the device
    device_ip: str | None

    # The user who logged in on the browser
    user_details: UserDetails

    # One time token for the confirm form
    token: str


class OIDCWelcomeOptions(TypedDict):
    """Options for the welcome screen"""

    # Does the user force HTTPS on all generated URLs?
    force_https: bool

    # Does the user prefer to skip the welcome screen?
    prefers_skipping: bool
