"""AuthConfig: everything a site configures (SPEC §3)."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from email.message import EmailMessage
from typing import TYPE_CHECKING, Any, Callable

if TYPE_CHECKING:  # pragma: no cover
    from sqlalchemy.orm import Session
    from starlette.requests import Request
    from starlette.responses import Response

    from .models import Account


def _never(_email: str) -> bool:
    return False


def _always() -> bool:
    return True


@dataclass(frozen=True)
class AuthConfig:
    site_name: str
    base_url: str
    secret_key: str
    send_mail: Callable[[EmailMessage], None]
    render: Callable[["Request", str, dict, int], "Response"]
    mail_from: str = ""
    allowed_domains: tuple[str, ...] = ()
    privileged_emails: Callable[[str], bool] = _never
    # v0.2.0: e-mails for which Google sign-in is ALWAYS allowed (toggle off, outside the domains, other hosted
    # domain, exempt account) while password sign-in stays allowed — unlike ``privileged_emails`` (Google only).
    google_always: Callable[[str], bool] = _never
    google_enabled: Callable[[], bool] = _always
    google_client_id: str = ""
    google_client_secret: str = ""
    google_hosted_domain: str = ""
    google_creates_accounts: bool = False
    signup_enabled: bool = False
    invite_ttl: timedelta = timedelta(days=7)
    reset_ttl: timedelta = timedelta(hours=1)
    verify_ttl: timedelta = timedelta(hours=24)
    unverified_purge_after: timedelta = timedelta(days=7)
    lockout_failures: int = 5
    lockout_window: timedelta = timedelta(minutes=15)
    lockout_duration: timedelta = timedelta(minutes=15)
    ip_limit: int = 20
    ip_window: timedelta = timedelta(minutes=15)
    min_password: int = 10
    max_password: int = 128
    languages: tuple[str, ...] = ("fr", "lt", "en")
    default_lang: str = "fr"
    lang_of: Callable[["Request"], str] | None = None
    after_login_url: str = "/"
    after_logout_url: str = "/"
    google_callback_path: str = "/auth/google/callback"
    base_template: str = "base.html"
    login_path: str = "/"
    prefix: str = "/auth"
    on_login: Callable[["Session", "Account"], Any] | None = None
    # Mail overrides (SPEC §12): site template dirs searched before the package's, the site's translator
    # (lang -> t) and extra variables merged into every mail context.
    mail_template_dirs: tuple[str, ...] = ()
    mail_translator: Callable[[str], Callable[..., str]] | None = None
    mail_context: Callable[[], dict] | None = None
    # Per-account mail override (v0.1.1): (kind, account) -> None or {"template": "auth/mail/invite_reader",
    # "context": {...}, "subject_key": "..."}; used for every mail sent to an existing account unless the
    # service call passes its own override (import_invites / resend_invite ``mail_template=...``).
    mail_override: Callable[[str, "Account"], dict | None] | None = None
    # Appended in v0.3.0 to preserve positional compatibility with every v0.2.0 field. Sites with their own
    # account/domain policy can disable the package gate; ``google_hosted_domain`` remains independent.
    enforce_domains: bool = True
    # v0.4.0: request-scoped host opt-in for Google account creation.  The
    # callback is evaluated only after Google supplied a verified e-mail.
    google_signup_allowed: Callable[["Request", str], bool | None] | None = None
    # Called inside the transaction that activates a confirmed sign-up.
    on_verified: Callable[["Session", "Account"], Any] | None = None

    def __post_init__(self) -> None:
        if not self.secret_key:
            raise ValueError("AuthConfig.secret_key must not be empty")
        if self.default_lang not in self.languages:
            raise ValueError("AuthConfig.default_lang must be one of languages")
        object.__setattr__(self, "allowed_domains",
                           tuple(d.strip().lower().lstrip("@") for d in self.allowed_domains if d.strip()))
        object.__setattr__(self, "google_hosted_domain", self.google_hosted_domain.strip().lower())
        object.__setattr__(self, "base_url", self.base_url.rstrip("/"))
        prefix = "/" + self.prefix.strip("/")
        object.__setattr__(self, "prefix", prefix)

    # ---- derived helpers
    @property
    def google_configured(self) -> bool:
        return bool(self.google_client_id and self.google_client_secret)

    def google_available(self) -> bool:
        """Client configured AND the per-request toggle is on (button shown)."""
        return self.google_configured and bool(self.google_enabled())

    def is_privileged(self, email: str) -> bool:
        return bool(email) and bool(self.privileged_emails(email.lower()))

    def google_always_allowed(self, email: str) -> bool:
        """Privileged (Google only) or ``google_always`` (Google always allowed, password too)."""
        if not email:
            return False
        e = email.lower()
        return self.is_privileged(e) or bool(self.google_always(e))

    def domain_allowed(self, email: str) -> bool:
        if not self.enforce_domains:
            return True
        if not self.allowed_domains:
            return True
        return email.rsplit("@", 1)[-1].lower() in self.allowed_domains

    def email_in_allowed_domains(self, email: str) -> bool:
        """Whether *email* is in the configured global allow-list.

        Unlike :meth:`domain_allowed`, this deliberately ignores
        ``enforce_domains``.  Hosts with request-scoped policy use it to mark a
        newly admitted account exempt from later global-domain session checks.
        """
        if not self.allowed_domains:
            return True
        return email.rsplit("@", 1)[-1].lower() in self.allowed_domains

    def lang_for(self, request: "Request") -> str:
        lang = self.lang_of(request) if self.lang_of else None
        return lang if lang in self.languages else self.default_lang

    def url(self, path: str) -> str:
        """Absolute URL for links in mails."""
        return self.base_url + path
