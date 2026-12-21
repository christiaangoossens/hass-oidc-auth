"""Config schema"""

import voluptuous as vol
from homeassistant.helpers import config_validation as cv

from ..tools.validation import validate_icon_url
from .const import (
    ADDITIONAL_SCOPES,
    CLAIMS,
    CLAIMS_DISPLAY_NAME,
    CLAIMS_GROUPS,
    CLAIMS_USERNAME,
    CLIENT_ID,
    CLIENT_SECRET,
    DEFAULT_GROUPS_SCOPE,
    DISCOVERY_URL,
    DISPLAY_NAME,
    ICON_URL,
    DOMAIN,
    FEATURES,
    FEATURES_AUTOMATIC_PERSON_CREATION,
    FEATURES_AUTOMATIC_USER_LINKING,
    FEATURES_DEFAULT_REDIRECT,
    FEATURES_DISABLE_PKCE,
    FEATURES_FORCE_HTTPS,
    FEATURES_INCLUDE_GROUPS_SCOPE,
    FEATURES_REQUIRE_EXISTING_USER,
    GROUPS_SCOPE,
    ID_TOKEN_SIGNING_ALGORITHM,
    NETWORK,
    NETWORK_TLS_CA_PATH,
    NETWORK_TLS_VERIFY,
    ROLE_ADMINS,
    ROLE_READ_ONLY,
    ROLE_USERS,
    ROLES,
)


def icon_url(value: str) -> str:
    """Validate the configured icon URL."""
    url = str(value).strip()
    if not validate_icon_url(url):
        raise vol.Invalid(
            "icon_url must be an http(s) URL or a path on this Home Assistant "
            "instance, such as /local/icon.png"
        )
    return url


CONFIG_SCHEMA = vol.Schema(
    {
        DOMAIN: vol.Schema(
            {
                # Required client ID as registered with the OIDC provider
                vol.Required(CLIENT_ID): vol.Coerce(str),
                # Optional Client Secret to enable confidential client mode
                vol.Optional(CLIENT_SECRET): vol.Coerce(str),
                # Which OIDC well-known URL should we use?
                vol.Required(DISCOVERY_URL): vol.Coerce(str),
                # Which name should be shown on the login screens?
                vol.Optional(DISPLAY_NAME): vol.Coerce(str),
                # Which icon should be shown on the pages of this integration?
                # Defaults to the icon bundled with this integration.
                vol.Optional(ICON_URL): icon_url,
                # Should we enforce a specific signing algorithm on the id tokens?
                # Defaults to RS256/RSA-pubkey
                vol.Optional(ID_TOKEN_SIGNING_ALGORITHM): vol.Coerce(str),
                # String value to allow changing the groups scope
                # Defaults to 'groups' which is used by Authelia and Authentik
                vol.Optional(GROUPS_SCOPE, default=DEFAULT_GROUPS_SCOPE): vol.Coerce(
                    str
                ),
                # Additional scopes to request from the OIDC provider
                # Optional, this field is unnecessary if you only use the openid and profile scopes.
                # A single scope may be given as a string instead of a list
                vol.Optional(ADDITIONAL_SCOPES, default=[]): vol.All(
                    cv.ensure_list, [cv.string]
                ),
                # Which features should be enabled/disabled?
                # Optional, defaults to sane/secure defaults
                vol.Optional(FEATURES): vol.Schema(
                    {
                        # Automatically links users to the HA user based on OIDC username claim
                        # See provider.py for explanation
                        vol.Optional(FEATURES_AUTOMATIC_USER_LINKING): vol.Coerce(bool),
                        # Reject new OIDC identities unless they can be linked to an
                        # existing Home Assistant user. Existing OIDC credentials are
                        # unaffected.
                        vol.Optional(FEATURES_REQUIRE_EXISTING_USER): vol.Coerce(bool),
                        # Automatically creates a person entry for your new OIDC user
                        # See provider.py for explanation
                        vol.Optional(FEATURES_AUTOMATIC_PERSON_CREATION): vol.Coerce(
                            bool
                        ),
                        # Feature flag to disable PKCE to support OIDC servers that do not
                        # allow additional parameters and don't support RFC 7636
                        vol.Optional(FEATURES_DISABLE_PKCE): vol.Coerce(bool),
                        # Boolean which activates and deactivates scope 'groups'
                        vol.Optional(
                            FEATURES_INCLUDE_GROUPS_SCOPE, default=True
                        ): vol.Coerce(bool),
                        # Force HTTPS on all generated URLs (like redirect_uri)
                        vol.Optional(FEATURES_FORCE_HTTPS, default=False): vol.Coerce(
                            bool
                        ),
                        # Welcome page will be skipped automatically if there are no
                        # other auth providers.
                        # This flag enables this behavior regardless of the amount
                        # of other auth providers.
                        vol.Optional(
                            FEATURES_DEFAULT_REDIRECT, default=False
                        ): vol.Coerce(bool),
                    }
                ),
                # Determine which specific claims will be used from the id_token
                # Optional, defaults to most common claims
                vol.Optional(CLAIMS): vol.Schema(
                    {
                        # Which claim should we use to obtain the display name from OIDC?
                        vol.Optional(CLAIMS_DISPLAY_NAME): vol.Coerce(str),
                        # Which claim should we use to obtain the username from OIDC?
                        vol.Optional(CLAIMS_USERNAME): vol.Coerce(str),
                        # Which claim should we use to obtain the group(s) from OIDC?
                        vol.Optional(CLAIMS_GROUPS): vol.Coerce(str),
                    }
                ),
                # Determine which specific group values will be mapped to which roles
                # Optional, defaults user = null, admin = 'admins'
                # If user role is set, users that do not have either will be rejected!
                vol.Optional(ROLES): vol.Schema(
                    {
                        # Which group name should we use to assign the user role?
                        vol.Optional(ROLE_USERS): vol.Coerce(str),
                        # Which group name should we use to assign the read-only role?
                        vol.Optional(ROLE_READ_ONLY): vol.Coerce(str),
                        # What group name should we use to assign the admin role?
                        # Defaults to admins
                        vol.Optional(ROLE_ADMINS): vol.Coerce(str),
                    }
                ),
                # Network options
                vol.Optional(NETWORK): vol.Schema(
                    {
                        # Verify x509 certificates provided when starting TLS connections
                        vol.Optional(NETWORK_TLS_VERIFY, default=True): vol.Coerce(
                            bool
                        ),
                        # Load custom certificate chain for private CAs
                        vol.Optional(NETWORK_TLS_CA_PATH): vol.Coerce(str),
                    }
                ),
            }
        )
    },
    # Any extra fields should not go into our config right now
    # You may set them for upgrading etc
    extra=vol.REMOVE_EXTRA,
)
