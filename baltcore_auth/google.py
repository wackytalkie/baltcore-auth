"""Google OIDC via Authlib: client registration, claim exchange and claim checks (SPEC §6)."""
from __future__ import annotations

from typing import Any

from authlib.integrations.starlette_client import OAuth

from .config import AuthConfig

GOOGLE_METADATA_URL = "https://accounts.google.com/.well-known/openid-configuration"

# Denial reasons (rendered as i18n key "auth.denied.<reason>").
DOMAIN = "domain"
UNVERIFIED = "unverified"
BLOCKED = "blocked"
GOOGLE_DISABLED = "google_disabled"
OAUTH_ERROR = "oauth_error"
NO_ACCOUNT = "no_account"
REASONS = (DOMAIN, UNVERIFIED, BLOCKED, GOOGLE_DISABLED, OAUTH_ERROR, NO_ACCOUNT)


def make_oauth(config: AuthConfig) -> OAuth:
    oauth = OAuth()
    oauth.register(
        "google",
        client_id=config.google_client_id,
        client_secret=config.google_client_secret,
        server_metadata_url=GOOGLE_METADATA_URL,
        client_kwargs={"scope": "openid email profile"},
    )
    return oauth


async def fetch_claims(request, oauth: OAuth) -> dict:
    """Exchange the authorization code and return the verified ID-token claims.

    Authlib checks ``state`` (kept in the session) and the ID token's ``nonce``, signature, issuer,
    audience and expiry. Tests monkeypatch this module-level function.
    """
    token = await oauth.google.authorize_access_token(request)
    userinfo = token.get("userinfo")
    if not userinfo:
        raise ValueError("no ID token in response")
    return dict(userinfo)


def truthy(value: Any) -> bool:
    return value is True or (isinstance(value, str) and value.strip().lower() == "true")


def verified_identity(claims: dict) -> tuple[str | None, str | None]:
    """Return Google's verified e-mail after the identity-only claim checks."""
    email = str(claims.get("email") or "").strip().lower()
    sub = str(claims.get("sub") or "").strip()
    if not email or "@" not in email or not sub:
        return None, OAUTH_ERROR
    if not truthy(claims.get("email_verified")):
        return None, UNVERIFIED
    return email, None


def check_claims(claims: dict, config: AuthConfig, *, allow_domain: bool = False
                 ) -> tuple[str | None, str | None]:
    """Apply the e-mail / domain / toggle rules. ``allow_domain`` delegates
    both package domain gates to a request-scoped host policy; Google signature,
    verified-e-mail and toggle checks still apply."""
    email, reason = verified_identity(claims)
    if reason:
        return None, reason
    if config.google_always_allowed(email):
        return email, None
    if not config.google_enabled():
        return None, GOOGLE_DISABLED
    if allow_domain:
        return email, None
    if not config.domain_allowed(email):
        return None, DOMAIN
    if config.google_hosted_domain:
        hd = str(claims.get("hd") or "").strip().lower()
        if hd != config.google_hosted_domain:
            return None, DOMAIN
    return email, None
