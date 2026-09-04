"""OIDC Client class"""

import base64
import hashlib
import logging
import os
import ssl
import urllib.parse
from functools import partial
from typing import Any

import aiohttp
from homeassistant.core import Event, HomeAssistant
from joserfc import errors as joserfc_errors
from joserfc import jwk, jws, jwt

from ..config.const import (
    CLAIMS_DISPLAY_NAME,
    CLAIMS_EXTRA,
    CLAIMS_GROUPS,
    CLAIMS_USERNAME,
    DEFAULT_ID_TOKEN_SIGNING_ALGORITHM,
    FEATURES_DISABLE_PKCE,
    NETWORK_TLS_CA_PATH,
    NETWORK_TLS_VERIFY,
    ROLE_ADMINS,
    ROLE_READ_ONLY,
    ROLE_USERS,
)
from .types import OIDCFlow, UserDetails, UserRole
from .validation import validate_url

_LOGGER = logging.getLogger(__name__)

# Seconds before any request to the identity provider is given up
HTTP_TIMEOUT = 15

# Connection, DNS and timeout errors, and responses that aren't valid JSON
TRANSPORT_ERRORS = (aiohttp.ClientError, TimeoutError, ValueError)


class OIDCClientException(Exception):
    "Raised when the OIDC Client encounters an error"


class OIDCDiscoveryInvalid(OIDCClientException):
    "Raised when the discovery document is not found, invalid or otherwise malformed."

    type: str | None
    details: dict | None

    def __init__(self, **kwargs):
        self.message = "OIDC Discovery document is invalid"
        self.type = kwargs.pop("type", None)
        self.details = kwargs.pop("details", None)
        super().__init__(self.message)

    def get_detail_string(self) -> str:
        """Returns a detailed string for logging purposes."""
        string = []

        if self.type:
            string.append(f"type: {self.type}")

        if self.details:
            for key, value in self.details.items():
                string.append(f"{key}: {value}")

        return ", ".join(string)


class OIDCTokenResponseInvalid(OIDCClientException):
    "Raised when the token request returns invalid."


class OIDCJWKSInvalid(OIDCClientException):
    "Raised when the JWKS is invalid or cannot be obtained."


class OIDCUserinfoInvalid(OIDCClientException):
    "Raised when the user info is invalid or cannot be obtained."


class OIDCIdTokenSigningAlgorithmInvalid(OIDCTokenResponseInvalid):
    "Raised when the id_token is signed with the wrong algorithm, adjust your config accordingly."


class HTTPClientError(aiohttp.ClientResponseError):
    "Raised when the HTTP client encounters not OK (200) status code."

    body: str

    def __init__(self, *args, **kwargs):
        self.body = kwargs.pop("body")
        super().__init__(*args, **kwargs)

    def __str__(self):
        return f"{self.status} ({self.message}) with response body: {self.body}"


async def http_raise_for_status(response: aiohttp.ClientResponse) -> None:
    """Raises an exception if the response is not OK."""
    if not response.ok:
        # reason should always be not None for a started response
        assert response.reason is not None
        body = await response.text()

        raise HTTPClientError(
            response.request_info,
            response.history,
            status=response.status,
            message=response.reason,
            headers=response.headers,
            body=body,
        )


class OIDCDiscoveryClient:
    """OIDC Discovery Client implementation for Python"""

    def __init__(
        self,
        discovery_url: str,
        http_session: aiohttp.ClientSession,
        verification_context: dict,
    ):
        self.discovery_url = discovery_url
        self.http_session = http_session
        self.verification_context = verification_context

    async def _fetch_discovery_document(self):
        """Fetches discovery document from the given URL."""
        try:
            async with self.http_session.get(self.discovery_url) as response:
                await http_raise_for_status(response)
                return await response.json()
        except HTTPClientError as e:
            if e.status == 404:
                _LOGGER.warning(
                    "Error: Discovery document not found at %s", self.discovery_url
                )
            else:
                _LOGGER.warning("Error fetching discovery: %s", e)
            raise OIDCDiscoveryInvalid(type="fetch_error") from e

    async def _fetch_jwks(self, jwks_uri):
        """Fetches JWKS from the given URL."""
        try:
            async with self.http_session.get(jwks_uri) as response:
                await http_raise_for_status(response)
                return await response.json()
        except HTTPClientError as e:
            _LOGGER.warning("Error fetching JWKS: %s", e)
            raise OIDCJWKSInvalid from e

    async def _validate_discovery_document(self, document):
        """Validates the discovery document."""

        # Verify that required endpoints are present
        required_endpoints = [
            "issuer",
            "authorization_endpoint",
            "token_endpoint",
            "jwks_uri",
        ]

        for endpoint in required_endpoints:
            if endpoint not in document:
                _LOGGER.warning(
                    "Error: Discovery document %s is missing required endpoint: %s",
                    self.discovery_url,
                    endpoint,
                )
                raise OIDCDiscoveryInvalid(
                    type="missing_endpoint", details={"endpoint": endpoint}
                )
            if validate_url(document[endpoint]) is False:
                _LOGGER.warning(
                    "Error: Discovery document %s has invalid URL in endpoint: %s (%s)",
                    self.discovery_url,
                    endpoint,
                    document[endpoint],
                )
                raise OIDCDiscoveryInvalid(
                    type="invalid_endpoint",
                    details={"endpoint": endpoint, "url": document[endpoint]},
                )

        # Verify optional response_modes_supported
        if (
            "response_modes_supported" in document
            and "query" not in document["response_modes_supported"]
        ):
            _LOGGER.warning(
                "Error: Discovery document %s does not support required 'query' "
                "response mode, only supports: %s",
                self.discovery_url,
                document["response_modes_supported"],
            )
            raise OIDCDiscoveryInvalid(
                type="does_not_support_response_mode",
                details={"modes": document["response_modes_supported"]},
            )

        # If grant_types_supported is set, should support 'authorization_code'
        if (
            "grant_types_supported" in document
            and "authorization_code" not in document["grant_types_supported"]
        ):
            _LOGGER.warning(
                "Error: Discovery document %s does not support required "
                "'authorization_code' grant type, only supports: %s",
                self.discovery_url,
                document["grant_types_supported"],
            )
            raise OIDCDiscoveryInvalid(
                type="does_not_support_grant_type",
                details={
                    "required": "authorization_code",
                    "supported": document["grant_types_supported"],
                },
            )

        # If response_types_supported is set, should support 'code'
        if (
            "response_types_supported" in document
            and "code" not in document["response_types_supported"]
        ):
            _LOGGER.warning(
                "Error: Discovery document %s does not support required "
                "'code' response type, only supports: %s",
                self.discovery_url,
                document["response_types_supported"],
            )
            raise OIDCDiscoveryInvalid(
                type="does_not_support_response_type",
                details={
                    "required": "code",
                    "supported": document["response_types_supported"],
                },
            )

        # If code_challenge_methods_supported is present, check that it contains S256
        if (
            "code_challenge_methods_supported" in document
            and "S256" not in document["code_challenge_methods_supported"]
        ):
            _LOGGER.warning(
                "Error: Discovery document %s does not support required "
                "'S256' code challenge method, only supports: %s",
                self.discovery_url,
                document["code_challenge_methods_supported"],
            )
            raise OIDCDiscoveryInvalid(
                type="does_not_support_required_code_challenge_method",
                details={
                    "required": "S256",
                    "supported": document["code_challenge_methods_supported"],
                },
            )

        # Verify the id_token_signing_alg_values_supported field is present and filled
        signing_values = document.get("id_token_signing_alg_values_supported", None)
        if signing_values is None:
            _LOGGER.warning(
                "Error: Discovery document %s does not have "
                "'id_token_signing_alg_values_supported' field",
                self.discovery_url,
            )
            raise OIDCDiscoveryInvalid(type="missing_id_token_signing_alg_values")

        # Verify that the requested id_token_signing_alg is supported
        requested_alg = self.verification_context.get("id_token_signing_alg", None)
        if requested_alg is not None and requested_alg not in signing_values:
            _LOGGER.warning(
                "Error: Discovery document %s does not support requested "
                "id_token_signing_alg '%s', only supports: %s",
                self.discovery_url,
                requested_alg,
                signing_values,
            )
            raise OIDCDiscoveryInvalid(
                type="does_not_support_id_token_signing_alg",
                details={"requested": requested_alg, "supported": signing_values},
            )

    async def fetch_discovery_document(self):
        """Fetches discovery document."""
        document = await self._fetch_discovery_document()
        await self._validate_discovery_document(document)
        return document

    async def fetch_jwks(self, jwks_uri: str | None = None):
        """Fetches JWKS."""
        if jwks_uri is None:
            discovery_document = await self._fetch_discovery_document()
            jwks_uri = discovery_document["jwks_uri"]
        return await self._fetch_jwks(jwks_uri)


class OIDCClient:  # pylint: disable=too-many-instance-attributes
    """OIDC Client implementation for Python, including PKCE."""

    # HTTP session to be used
    http_session: aiohttp.ClientSession | None = None

    # OIDC Discovery tool to be used
    discovery_class: OIDCDiscoveryClient | None = None

    def __init__(
        self,
        hass: HomeAssistant,
        discovery_url: str,
        client_id: str,
        scope: str,
        map_groups_to_roles: bool = True,
        **kwargs: Any,
    ):
        self.hass = hass
        self.discovery_url = discovery_url
        self.discovery_document = None
        self.client_id = client_id
        self.scope = scope
        self.map_groups_to_roles = map_groups_to_roles

        # Optional parameters
        self.client_secret = kwargs.get("client_secret")

        # Default id_token_signing_alg to RS256 if not specified
        requested_alg = kwargs.get("id_token_signing_alg")
        self.id_token_signing_alg: str = (
            DEFAULT_ID_TOKEN_SIGNING_ALGORITHM
            if requested_alg is None
            else requested_alg
        )

        features = kwargs.get("features") or {}
        claims = kwargs.get("claims") or {}
        roles = kwargs.get("roles") or {}
        network = kwargs.get("network") or {}

        self.disable_pkce = features.get(FEATURES_DISABLE_PKCE, False)
        self.display_name_claim = claims.get(CLAIMS_DISPLAY_NAME, "name")
        self.username_claim = claims.get(CLAIMS_USERNAME, "preferred_username")
        self.groups_claim = claims.get(CLAIMS_GROUPS, "groups")
        self.extra_claims = claims.get(CLAIMS_EXTRA, [])
        self.user_role = roles.get(ROLE_USERS, None)
        self.admin_role = roles.get(ROLE_ADMINS, "admins")
        self.read_only_role = roles.get(ROLE_READ_ONLY, None)
        self.tls_verify = network.get(NETWORK_TLS_VERIFY, True)
        self.tls_ca_path = network.get(NETWORK_TLS_CA_PATH)

    def _base64url_encode(self, value: bytes) -> str:
        """Uses base64url encoding on a given string"""
        return base64.urlsafe_b64encode(value).rstrip(b"=").decode("utf-8")

    def _generate_random_url_string(self, length: int = 16) -> str:
        """Generates a random URL safe string (base64_url encoded)"""
        return self._base64url_encode(os.urandom(length))

    async def _get_http_session(self) -> aiohttp.ClientSession:
        """Create or get the existing client session with custom networking/TLS options"""
        if self.http_session is not None:
            return self.http_session

        _LOGGER.debug(
            "Creating HTTP session provider with options: "
            + "verify certificates: %r, custom CA file: %s",
            self.tls_verify,
            self.tls_ca_path,
        )

        # True or False to turn verification on or off, or a context with the custom CA
        ssl_option: ssl.SSLContext | bool = self.tls_verify

        if self.tls_ca_path and not self.tls_verify:
            _LOGGER.warning(
                "Certificate verification is off, so the custom CA file %s is not used",
                self.tls_ca_path,
            )
        elif self.tls_ca_path:
            # Move to hass' executor to prevent blocking code inside non-blocking method
            ssl_option = await self.hass.loop.run_in_executor(
                None, partial(ssl.create_default_context, cafile=self.tls_ca_path)
            )

        self.http_session = aiohttp.ClientSession(
            trust_env=True,
            connector=aiohttp.TCPConnector(ssl=ssl_option),
            timeout=aiohttp.ClientTimeout(total=HTTP_TIMEOUT),
        )
        return self.http_session

    async def async_close(self, _event: Event | None = None) -> None:
        """Close the HTTP session, called when Home Assistant stops."""
        if self.http_session is None:
            return

        await self.http_session.close()
        self.http_session = None

    async def _make_token_request(self, token_endpoint, query_params) -> dict:
        """Performs the token POST call and returns the validated token response."""
        try:
            session = await self._get_http_session()

            async with session.post(token_endpoint, data=query_params) as response:
                await http_raise_for_status(response)
                token_response = await response.json()
        except HTTPClientError as e:
            if e.status == 400:
                _LOGGER.warning(
                    "Error: Token could not be obtained (%s, %s), "
                    + "did you forget the client_secret? Server returned: %s",
                    e.status,
                    e.message,
                    e.body,
                )
            else:
                _LOGGER.warning("Unexpected error exchanging token: %s", e)

            raise OIDCTokenResponseInvalid from e
        except TRANSPORT_ERRORS as e:
            _LOGGER.warning("Token request failed: %r", e)
            raise OIDCTokenResponseInvalid from e

        # OpenID Connect Core 1.0 Section 3.1.3.3
        # A successful token response contains both an ID token and an access token
        if not isinstance(token_response, dict):
            _LOGGER.warning("Token response is not a JSON object")
            raise OIDCTokenResponseInvalid()

        for field in ("id_token", "access_token"):
            if not isinstance(token_response.get(field), str):
                _LOGGER.warning("Token response does not contain an %s", field)
                raise OIDCTokenResponseInvalid()

        return token_response

    async def _get_userinfo(self, userinfo_uri, access_token):
        """Fetches userinfo from the given URL."""
        try:
            session = await self._get_http_session()
            headers = {"Authorization": "Bearer " + access_token}

            async with session.get(userinfo_uri, headers=headers) as response:
                await http_raise_for_status(response)
                return await response.json()
        except HTTPClientError as e:
            _LOGGER.warning("Error fetching userinfo: %s", e)
            raise OIDCUserinfoInvalid from e
        except TRANSPORT_ERRORS as e:
            _LOGGER.warning("Userinfo request failed: %r", e)
            raise OIDCUserinfoInvalid from e

    async def _fetch_discovery_document(self):
        """Fetches discovery document."""
        if self.discovery_document is not None:
            return self.discovery_document

        if self.discovery_class is None:
            session = await self._get_http_session()
            self.discovery_class = OIDCDiscoveryClient(
                discovery_url=self.discovery_url,
                http_session=session,
                verification_context={
                    "id_token_signing_alg": self.id_token_signing_alg,
                },
            )

        try:
            document = await self.discovery_class.fetch_discovery_document()
        except TRANSPORT_ERRORS as e:
            _LOGGER.warning("Discovery request failed: %r", e)
            raise OIDCDiscoveryInvalid(type="fetch_error") from e

        self.discovery_document = document
        return self.discovery_document

    async def _fetch_jwks(self, jwks_uri: str):
        """Fetches JWKS."""
        if self.discovery_class is None:
            await self._fetch_discovery_document()

        assert self.discovery_class is not None
        try:
            return await self.discovery_class.fetch_jwks(jwks_uri)
        except TRANSPORT_ERRORS as e:
            _LOGGER.warning("JWKS request failed: %r", e)
            raise OIDCJWKSInvalid from e

    @staticmethod
    def _find_signing_key(jwks_data: Any, kid: str) -> dict | None:
        """Return the key with the given key ID from the JWKS, if it has one."""
        keys = jwks_data.get("keys") if isinstance(jwks_data, dict) else None
        if not isinstance(keys, list):
            _LOGGER.warning("JWKS does not contain a list of keys")
            return None

        for key in keys:
            if isinstance(key, dict) and key.get("kid") == kid:
                return key

        return None

    async def _parse_id_token(self, id_token: str) -> dict | None:
        """Parses the ID token into a dict containing token contents."""
        discovery_document = await self._fetch_discovery_document()
        jwks_data = await self._fetch_jwks(discovery_document["jwks_uri"])

        try:
            # Obtain the id_token header, joserfc rejects a header without alg
            token_obj = jws.extract_compact(id_token.encode())
            unverified_header = token_obj.protected

            # Obtain the signing algorithm from the header of the id_token
            alg = unverified_header.get("alg")
            if not isinstance(alg, str) or alg != self.id_token_signing_alg:
                # Verify that it matches our requested algorithm
                _LOGGER.warning(
                    "ID Token received signed with the wrong algorithm: %s, expected %s",
                    alg,
                    self.id_token_signing_alg,
                )
                raise OIDCIdTokenSigningAlgorithmInvalid()

            # OpenID Connect Core 1.0 Section 3.1.3.7.8
            # If the JWT alg Header Parameter uses a MAC based algorithm
            # such as HS256, HS384, or HS512, the octets of the UTF-8 [RFC3629]
            # representation of the client_secret corresponding to the client_id
            # contained in the aud (audience) Claim are used as the key to
            # validate the signature.
            if alg.startswith("HS"):
                if not self.client_secret:
                    _LOGGER.warning(
                        "ID Token signed with HMAC algorithm, but no client_secret provided."
                    )
                    raise OIDCIdTokenSigningAlgorithmInvalid()

                jwk_obj = jwk.import_key(
                    {
                        "kty": "oct",
                        "k": base64.urlsafe_b64encode(self.client_secret.encode())
                        .decode()
                        .rstrip("="),
                        "alg": alg,
                    }
                )
            else:
                # TODO: Deal with cases where kid is not specified (just take the first key?)
                # Obtain the kid (Key ID) from the header of the id_token
                kid = unverified_header.get("kid")
                if not kid:
                    _LOGGER.warning("JWT does not have kid (Key ID)")
                    return None

                signing_key = self._find_signing_key(jwks_data, kid)
                if not signing_key:
                    _LOGGER.warning("Could not find matching key with kid: %s", kid)
                    return None

                # If signing_key does not have alg, set it to the one passed in the token
                if "alg" not in signing_key:
                    signing_key["alg"] = alg

                # Construct the JWK from the RSA key
                jwk_obj = jwk.import_key(signing_key)

            # Decode the token, decode does not verify it
            decoded_token = jwt.decode(
                id_token,
                jwk_obj,
                # OpenID Connect Core 1.0 Section 3.1.3.7.6
                # The Client MUST validate the signature of all other ID Tokens
                # according to JWS [JWS] using the algorithm specified in the JWT
                # alg Header Parameter.
                algorithms=[self.id_token_signing_alg],
            )

            # Create Claims Registry for validation
            id_token_validator = jwt.JWTClaimsRegistry(
                leeway=5,
                # OpenID Connect Core 1.0 Section 3.1.3.7.3
                # The Client MUST validate that the aud (audience) Claim contains
                # its client_id value registered at the Issuer identified by the
                # iss (issuer) Claim as an audience.
                aud={"essential": True, "value": self.client_id},
                # OpenID Connect Core 1.0 Section 3.1.3.7.2
                # The Issuer Identifier for the OpenID Provider MUST exactly
                # match the value of the iss (issuer) Claim.
                iss={"essential": True, "value": discovery_document["issuer"]},
                # OpenID Connect Core 1.0 Section 3.1.3.7.9 and 3.1.3.7.10
                # exp and iat are required in an ID token (Section 2), so they
                # must be present. Their values, and nbf, are always checked.
                exp={"essential": True},
                iat={"essential": True},
                sub={"essential": True},
            )

            id_token_validator.validate(decoded_token.claims)
            return decoded_token.claims

        # A malformed key or token can also raise ValueError or TypeError
        except (joserfc_errors.JoseError, ValueError, TypeError) as e:
            _LOGGER.warning("JWT verification failed: %r", e)
            return None

    async def async_get_authorization_url(
        self, redirect_uri: str, state: str
    ) -> tuple[str, OIDCFlow] | None:
        """Generates the authorization URL for the OIDC flow.

        The returned flow has to be passed to async_complete_token_flow.
        """
        try:
            discovery_document = await self._fetch_discovery_document()
            auth_endpoint = discovery_document["authorization_endpoint"]

            # Generate random nonce & state
            nonce = self._generate_random_url_string()

            # Generate PKCE (RFC 7636) parameters
            code_verifier = self._generate_random_url_string(32)
            code_challenge = self._base64url_encode(
                hashlib.sha256(code_verifier.encode("utf-8")).digest()
            )

            # Construct the params
            query_params = {
                "response_type": "code",
                "client_id": self.client_id,
                "redirect_uri": redirect_uri,
                "scope": self.scope,
                "state": state,
                # Nonce is always set in accordance with OpenID Connect Core 1.0
                "nonce": nonce,
            }

            # We always want to use PKCE (RFC 7636), unless it's disabled for compatibility.
            # PKCE is the recommended method of securing the authorization code grant
            # for public clients as much as possible.
            # (see https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-11#section-7.5.1)
            if not self.disable_pkce:
                query_params["code_challenge"] = code_challenge
                query_params["code_challenge_method"] = "S256"

            url = f"{auth_endpoint}?{urllib.parse.urlencode(query_params)}"
            return url, {"code_verifier": code_verifier, "nonce": nonce}
        except OIDCClientException as e:
            _LOGGER.warning("Error generating authorization URL: %s", e)
            return None

    def _check_userinfo_subject(self, userinfo: Any, id_token: dict) -> None:
        """Check that the userinfo is about the user of the ID token.

        OpenID Connect Core 1.0 Section 5.3.2: the sub Claim in the UserInfo
        Response MUST be verified to exactly match the sub Claim in the ID Token.
        """
        if not isinstance(userinfo, dict):
            _LOGGER.warning("Userinfo response is not a JSON object")
            raise OIDCUserinfoInvalid()

        if userinfo.get("sub") != id_token.get("sub"):
            _LOGGER.warning(
                "Userinfo subject %r does not match the ID token subject %r",
                userinfo.get("sub"),
                id_token.get("sub"),
            )
            raise OIDCUserinfoInvalid()

    @staticmethod
    def _get_string_claim(id_token: dict, claim: str) -> str | None:
        """Return the claim if it is a string, otherwise leave it out."""
        value = id_token.get(claim)
        if value is None or isinstance(value, str):
            return value

        _LOGGER.warning("Claim '%s' is not a string, ignoring it", claim)
        return None

    def _get_role_from_groups(self, id_token: dict) -> UserRole:
        """Return the role for the groups in the groups claim.

        Precedence, from lowest to highest: user -> read-only -> admin.
        The read-only group is checked after the user group so that an
        explicit read-only group also applies to users that match the
        (possibly unset, thus catch-all) user role.
        """
        groups = id_token.get(self.groups_claim, [])
        if not isinstance(groups, list):
            _LOGGER.warning("Groups claim is not a list, using empty list instead.")
            groups = []

        role: UserRole = "invalid"
        if self.user_role in groups or self.user_role is None:
            role = "system-users"

        if self.read_only_role is not None and self.read_only_role in groups:
            role = "system-read-only"

        if self.admin_role in groups:
            role = "system-admin"

        return role

    async def parse_user_details(
        self, id_token: dict, access_token: str
    ) -> UserDetails:
        """Parses the ID token and/or userinfo into user details."""

        # Fetch userinfo if there is an userinfo_endpoint available
        # and use the data to supply the missing values in id_token
        discovery_document = await self._fetch_discovery_document()
        if "userinfo_endpoint" in discovery_document:
            userinfo_endpoint = discovery_document["userinfo_endpoint"]
            userinfo = await self._get_userinfo(userinfo_endpoint, access_token)
            self._check_userinfo_subject(userinfo, id_token)

            # Replace missing claims in the id_token with their userinfo version
            for claim in (
                self.groups_claim,
                self.display_name_claim,
                self.username_claim,
                # Captured claims are often only available on the userinfo
                # endpoint, like the 'email' claim on several providers
                *self.extra_claims,
            ):
                if claim not in id_token and claim in userinfo:
                    id_token[claim] = userinfo[claim]

        role: UserRole = "system-users"
        if self.map_groups_to_roles:
            role = self._get_role_from_groups(id_token)

        # Capture the additional claims that were configured, if we received them.
        # The values themselves are never logged, as they may contain personal
        # information about the user.
        captured_claims = {
            claim: id_token[claim] for claim in self.extra_claims if claim in id_token
        }

        missing_claims = set(self.extra_claims) - set(captured_claims)
        if missing_claims:
            _LOGGER.warning(
                "Configured claims were not provided by your OIDC provider: %s. "
                + "You may need to request an additional scope to receive them.",
                ", ".join(sorted(missing_claims)),
            )

        # Create a user details dict based on the contents of the id_token & userinfo
        return {
            # Subject Identifier. A locally unique and never reassigned identifier within the
            # Issuer for the End-User, which is intended to be consumed by the Client
            # Only unique per issuer, so we combine it with the issuer and hash it.
            # This might allow multiple OIDC providers to be used with this integration.
            "sub": hashlib.sha256(
                f"{discovery_document['issuer']}.{id_token.get('sub')}".encode()
            ).hexdigest(),
            # Display name, configurable
            "display_name": self._get_string_claim(id_token, self.display_name_claim),
            # Username, configurable
            "username": self._get_string_claim(id_token, self.username_claim),
            # Role
            "role": role,
            # Additional claims to store on the user's credential, configurable.
            # Note that 'sub' is the unmodified subject as issued by the provider
            # here, not the hashed variant used above.
            "claims": captured_claims,
        }

    async def async_complete_token_flow(
        self, redirect_uri: str, code: str, flow: OIDCFlow
    ) -> UserDetails | None:
        """Completes the OIDC token flow to obtain a user's details."""

        try:
            discovery_document = await self._fetch_discovery_document()
            token_endpoint = discovery_document["token_endpoint"]

            # Construct the params
            query_params = {
                "grant_type": "authorization_code",
                "client_id": self.client_id,
                "code": code,
                "redirect_uri": redirect_uri,
            }

            # Send the client secret if we have one
            if self.client_secret is not None:
                query_params["client_secret"] = self.client_secret

            # If we disable PKCE, don't send the code verifier
            if not self.disable_pkce:
                query_params["code_verifier"] = flow["code_verifier"]

            # Exchange the code for a token
            token_response = await self._make_token_request(
                token_endpoint, query_params
            )

            # Parse the id token to obtain the relevant details
            id_token = await self._parse_id_token(token_response["id_token"])

            if id_token is None:
                _LOGGER.warning("ID token could not be parsed!")
                return None

            # OpenID Connect Core 1.0 Section 3.1.3.7.11
            # If a nonce value was sent in the Authentication Request,
            # a nonce Claim MUST be present and its value checked to verify
            # that it is the same value as the one that was sent in the Authentication Request.
            if id_token.get("nonce") != flow["nonce"]:
                _LOGGER.warning("Nonce mismatch!")
                return None

            data = await self.parse_user_details(
                id_token, token_response["access_token"]
            )

            # Log which details were obtained for debugging
            # Also log the original subject identifier such that you can look it up in your provider
            _LOGGER.debug(
                "Obtained user details from OIDC provider: %s (issuer subject: %s)",
                data,
                id_token.get("sub"),
            )
            return data
        except OIDCClientException as e:
            _LOGGER.warning("Failed to complete token flow, returning None. (%s)", e)
            return None
