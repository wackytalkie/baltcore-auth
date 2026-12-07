"""Auth facade: business operations without HTTP (SPEC §5, §10, §11)."""
from __future__ import annotations

import enum
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Callable

from sqlalchemy import delete, inspect, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import altcha, mail, models, passwords, ratelimit, tokens
from .config import AuthConfig
from .models import (KIND_IP, PURPOSE_INVITE, PURPOSE_RESET, PURPOSE_VERIFY, STATUS_ACTIVE, STATUS_INVITED,
                     STATUS_PENDING, Account, AuthBase, Token)

if TYPE_CHECKING:  # pragma: no cover
    from fastapi import APIRouter
    from starlette.requests import Request
    from starlette.responses import Response

log = logging.getLogger("baltcore_auth")

SESSION_UID = "auth_uid"
SESSION_VER = "auth_ver"

EMAIL_RE = re.compile(r"^[^@\s,;<>()\[\]\"']+@[^@\s,;<>()\[\]\"']+\.[^@\s,;<>()\[\]\"'.]{2,}$")
EMAIL_MAX = 254
NAME_MAX = 200

# Reason keys for ImportResult.rejected
REJECT_INVALID_EMAIL = "invalid_email"
REJECT_DOMAIN = "domain"
REJECT_PRIVILEGED = "privileged"


# --------------------------------------------------------------------------- errors

class AuthError(Exception):
    """Base class of the package's errors."""


class AccountNotFound(AuthError):
    pass


class NotEligible(AuthError):
    """The operation does not apply to this account (e.g. new_link for a privileged / blocked account)."""


# --------------------------------------------------------------------------- value objects

class AccountStatus(str, enum.Enum):
    ACTIVE = "active"
    INVITED = "invited"
    INVITE_EXPIRED = "invite_expired"
    PENDING = "pending"
    BLOCKED = "blocked"

    def __str__(self) -> str:
        return self.value


@dataclass(frozen=True)
class AccountState:
    status: AccountStatus
    methods: frozenset[str]
    invite_expires_at: datetime | None = None


@dataclass
class ImportResult:
    sent: list[Account] = field(default_factory=list)
    existing: list[str] = field(default_factory=list)
    rejected: list[tuple[int, str, str]] = field(default_factory=list)
    mail_failed: list[Account] = field(default_factory=list)


@dataclass
class LoginOutcome:
    account: Account | None = None
    error: str | None = None   # i18n key
    locked: bool = False


# --------------------------------------------------------------------------- helpers

def normalize_email(email: object) -> str:
    return str(email or "").strip().lower()


def valid_email(email: str) -> bool:
    return 0 < len(email) <= EMAIL_MAX and bool(EMAIL_RE.match(email))


def clean_name(name: object) -> str:
    return " ".join(str(name or "").split())[:NAME_MAX]


def initials(name: str, email: str) -> str:
    words = [w for w in re.split(r"[\s\-]+", name or "") if w]
    if len(words) >= 2:
        return (words[0][0] + words[1][0]).upper()
    if words:
        return words[0][:2].upper()
    local = re.sub(r"[^0-9A-Za-z]", " ", (email or "").split("@", 1)[0]).split()
    if len(local) >= 2:
        return (local[0][0] + local[1][0]).upper()
    return (local[0][:2] if local else "?").upper()


_SPLIT_RE = re.compile(r"[;,\t]")


def methods_of(account: Account) -> frozenset[str]:
    out = set()
    if account.password_hash:
        out.add("password")
    if account.google_sub:
        out.add("google")
    return frozenset(out)


# --------------------------------------------------------------------------- facade

class Auth:
    """One instance per site. ``session_factory()`` must return a new SQLAlchemy ``Session``."""

    template_dir: Path = mail.TEMPLATE_DIR
    static_dir: Path = mail.STATIC_DIR
    i18n_dir: Path = mail.I18N_DIR

    def __init__(self, config: AuthConfig, session_factory: Callable[[], Session]):
        self.config = config
        self.session_factory = session_factory
        self._oauth = None
        self._router = None
        self._last_purge: datetime | None = None

    # ---- wiring helpers
    @staticmethod
    def create_tables(engine: Engine) -> None:
        """Create the auth_* tables; also adds nullable columns introduced after a database was created."""
        AuthBase.metadata.create_all(engine)
        existing = {c["name"] for c in inspect(engine).get_columns("auth_tokens")}
        acc_cols = {c["name"] for c in inspect(engine).get_columns("auth_accounts")}
        with engine.begin() as conn:
            for name, ddl in (("password_hash", "VARCHAR(255)"), ("name", "VARCHAR(200)"), ("lang", "VARCHAR(8)")):
                if name not in existing:
                    conn.execute(text(f"ALTER TABLE auth_tokens ADD COLUMN {name} {ddl}"))
            if "domain_exempt" not in acc_cols:  # v0.2.0
                conn.execute(text("ALTER TABLE auth_accounts ADD COLUMN domain_exempt BOOLEAN NOT NULL DEFAULT 0"))

    @staticmethod
    def i18n_catalogs(languages: tuple[str, ...] = ("fr", "lt", "en")) -> dict[str, dict[str, str]]:
        """Package catalogs (lang -> {key: text}); merge them under the site's (site keys win)."""
        return mail.load_catalogs(languages)

    @property
    def oauth(self):
        if self._oauth is None:
            from .google import make_oauth
            self._oauth = make_oauth(self.config)
        return self._oauth

    @property
    def router(self) -> "APIRouter":
        if self._router is None:
            self._router = self.make_router()
        return self._router

    def make_router(self, login_page: bool = True) -> "APIRouter":
        """All package routes. ``login_page=False`` when the site serves ``login_path`` itself
        (it then calls :meth:`login_page` for anonymous visitors)."""
        from .routes import build_router
        return build_router(self, login_page=login_page)

    def login_page(self, request: "Request") -> "Response":
        """The login page response (for a site route that renders it, e.g. the index for anonymous users)."""
        from .routes import render_login
        return render_login(self, request)

    @staticmethod
    def now() -> datetime:
        return models.utcnow()

    # ---- sessions (SPEC §10)
    def current_account(self, request: "Request", db: Session) -> Account | None:
        session = request.session
        uid = session.get(SESSION_UID)
        if uid is None:
            return None
        account = db.get(Account, uid) if isinstance(uid, int) and not isinstance(uid, bool) else None
        if (account is None or account.blocked or account.status != STATUS_ACTIVE
                or session.get(SESSION_VER) != account.session_version
                or not self.account_domain_ok(account)):
            session.pop(SESSION_UID, None)
            session.pop(SESSION_VER, None)
            return None
        return account

    def account_domain_ok(self, account: Account) -> bool:
        """Domain gate for sessions: disabled, privileged/always-Google, allowed, or explicitly exempt."""
        return (self.config.google_always_allowed(account.email) or self.config.domain_allowed(account.email)
                or bool(account.domain_exempt))

    @staticmethod
    def has_password(db: Session, account: Account) -> bool:
        """Return whether the persisted account currently has a password.

        Reading through ``db`` avoids answering from a detached or stale account object. Sites can use this when
        an owner or other dual-method account must retain password access.
        """
        return bool(db.scalar(select(Account.password_hash).where(Account.id == account.id)))

    def set_domain_exempt(self, db: Session, account_id: int, exempt: bool) -> None:
        """v0.2.0 admin API: allow (or stop allowing) an account outside ``allowed_domains``. Turning it off for an
        account outside the domains ends its sessions on the next request (per-request re-check)."""
        account = self._get(db, account_id)
        account.domain_exempt = bool(exempt)
        db.commit()

    def start_session(self, request: "Request", db: Session, account: Account) -> None:
        """Fixation-safe login: wipe the whole session, then bind it to the account."""
        request.session.clear()
        request.session[SESSION_UID] = account.id
        request.session[SESSION_VER] = account.session_version
        if self.config.on_login is not None:
            self.config.on_login(db, account)

    def logout(self, request: "Request", db: Session) -> None:
        account = self.current_account(request, db)
        if account is not None:
            account.session_version += 1
            db.commit()
        request.session.clear()

    # ---- statuses (SPEC §5)
    def status(self, account: Account, now: datetime | None = None) -> AccountState:
        now = now or self.now()
        methods = methods_of(account)
        if account.blocked:
            return AccountState(AccountStatus.BLOCKED, methods)
        if account.status == STATUS_PENDING:
            return AccountState(AccountStatus.PENDING, methods)
        if account.status == STATUS_INVITED:
            valid = [t for t in account.tokens
                     if t.purpose == PURPOSE_INVITE and t.used_at is None and t.expires_at > now]
            if valid:
                return AccountState(AccountStatus.INVITED, methods, max(t.expires_at for t in valid))
            return AccountState(AccountStatus.INVITE_EXPIRED, methods)
        return AccountState(AccountStatus.ACTIVE, methods)

    def list_accounts(self, db: Session) -> list[Account]:
        return list(db.scalars(select(Account).order_by(Account.email)).all())

    def get_by_email(self, db: Session, email: str) -> Account | None:
        email = normalize_email(email)
        if not email:
            return None
        return db.scalar(select(Account).where(Account.email == email))

    def _get(self, db: Session, account_id: int) -> Account:
        account = db.get(Account, account_id)
        if account is None:
            raise AccountNotFound(account_id)
        return account

    # ---- mails
    def _deliver(self, kind: str, email: str, name: str, lang: str, link: str = "",
                 ttl: timedelta | None = None, override: dict | None = None) -> bool:
        """Build and send one mail; never raises (failure is logged and reported as False)."""
        ov = override or {}
        try:
            msg = mail.build(self.config, kind, email, name, lang, link, ttl, template=ov.get("template"),
                             context=ov.get("context"), subject_key=ov.get("subject_key"))
            self.config.send_mail(msg)
        except Exception:
            log.warning("auth mail %s to %s failed", kind, email, exc_info=True)
            return False
        return True

    def _mail_override(self, kind: str, account: Account, explicit: dict | None) -> dict | None:
        """The call's own override, else ``config.mail_override(kind, account)`` (v0.1.1)."""
        if explicit:
            return explicit
        hook = self.config.mail_override
        if hook is None:
            return None
        try:
            return hook(kind, account) or None
        except Exception:
            log.warning("mail_override hook failed for %s mail to %s", kind, account.email, exc_info=True)
            return None

    @staticmethod
    def _explicit(mail_template: str | None, mail_context: dict | None, mail_subject_key: str | None
                  ) -> dict | None:
        if not (mail_template or mail_context or mail_subject_key):
            return None
        if mail_template:
            mail._template_stem(mail_template, "invite")  # validate early (ValueError for a bad name)
        return {"template": mail_template, "context": dict(mail_context or {}), "subject_key": mail_subject_key}

    def _send(self, kind: str, account: Account, link: str = "", ttl: timedelta | None = None,
              defer: "list[Callable[[], bool]] | None" = None, name: str | None = None,
              lang: str | None = None, override: dict | None = None) -> bool:
        """Send now, or (``defer`` given) queue the send for after the HTTP response.
        ``name`` / ``lang`` override the account's (verify mails use those of THAT sign-up); ``override`` =
        {template, context, subject_key} of the service call (else the config hook decides)."""
        args = (kind, account.email, account.name if name is None else name,
                account.lang if lang is None else lang, link, ttl,
                self._mail_override(kind, account, override))
        if defer is not None:
            defer.append(lambda: self._deliver(*args))
            return True
        return self._deliver(*args)

    @staticmethod
    def run_deferred(jobs: "list[Callable[[], bool]]") -> None:
        """Background task: send queued mails (each one already logs its own failure)."""
        for job in jobs:
            job()

    def _link(self, purpose: str, raw: str) -> str:
        return self.config.url(f"{self.config.prefix}/{purpose}/{raw}")

    def _invite(self, db: Session, account: Account, ttl: timedelta, invalidate_previous: bool = True,
                defer=None, override: dict | None = None) -> bool:
        raw = tokens.create(db, account, PURPOSE_INVITE, ttl, self.now(), invalidate_previous)
        db.commit()
        return self._send("invite", account, self._link(PURPOSE_INVITE, raw), ttl, defer, override=override)

    def _lang(self, lang: str | None) -> str:
        return lang if lang in self.config.languages else self.config.default_lang

    # ---- admin service API (SPEC §11) — synchronous, called by the site (in a threadpool)
    def import_invites(self, db: Session, text: str, lang: str, *, mail_template: str | None = None,
                       mail_context: dict | None = None, mail_subject_key: str | None = None,
                       allow_any_domain: bool = False) -> ImportResult:
        """Create invited accounts from "email; name" lines and send each an invitation.
        ``mail_template`` / ``mail_context`` / ``mail_subject_key`` (v0.1.1): wording of THESE invitation mails
        (e.g. a site role chosen in the invite form), see :func:`baltcore_auth.mail.build`.
        ``allow_any_domain`` (v0.2.0): addresses outside ``allowed_domains`` are accepted; those accounts are
        created with ``domain_exempt`` (password only, Google refused). Addresses inside the domains are created
        normally (not exempt)."""
        override = self._explicit(mail_template, mail_context, mail_subject_key)
        result = ImportResult()
        lang = self._lang(lang)
        seen: set[str] = set()
        created: list[Account] = []
        for line_no, raw in enumerate((text or "").splitlines(), start=1):
            line = raw.strip()
            if not line:
                continue
            parts = _SPLIT_RE.split(line, maxsplit=1)
            email = normalize_email(parts[0])
            name = clean_name(parts[1]) if len(parts) > 1 else ""
            if not valid_email(email):
                result.rejected.append((line_no, raw, REJECT_INVALID_EMAIL))
                continue
            if email in seen:
                continue
            seen.add(email)
            if self.config.is_privileged(email):
                result.rejected.append((line_no, raw, REJECT_PRIVILEGED))
                continue
            in_domain = self.config.domain_allowed(email)
            if not in_domain and not allow_any_domain:
                result.rejected.append((line_no, raw, REJECT_DOMAIN))
                continue
            if self.get_by_email(db, email) is not None:
                result.existing.append(email)
                continue
            account = Account(email=email, name=name, lang=lang, status=STATUS_INVITED, created_at=self.now(),
                              domain_exempt=not in_domain)
            db.add(account)
            db.flush()
            created.append(account)
        db.commit()
        for account in created:
            if self._invite(db, account, self.config.invite_ttl, override=override):
                result.sent.append(account)
            else:
                result.mail_failed.append(account)
        return result

    def resend_invite(self, db: Session, account_id: int, *, mail_template: str | None = None,
                      mail_context: dict | None = None, mail_subject_key: str | None = None) -> bool:
        """New invitation (old links stop working) + mail. False if not an invited account or mail failed.
        Mail overrides as in :meth:`import_invites` (v0.1.1)."""
        override = self._explicit(mail_template, mail_context, mail_subject_key)
        account = self._get(db, account_id)
        if account.status != STATUS_INVITED or account.blocked or self.config.is_privileged(account.email):
            return False
        return self._invite(db, account, self.config.invite_ttl, override=override)

    def new_link(self, db: Session, account_id: int) -> str:
        """Absolute one-time URL for the admin to hand over: invite link (invited) or reset link (active),
        both valid ``invite_ttl``; previous links of that kind stop working."""
        account = self._get(db, account_id)
        if account.blocked or self.config.is_privileged(account.email):
            raise NotEligible("privileged or blocked account")
        if account.status == STATUS_INVITED:
            purpose = PURPOSE_INVITE
        elif account.status == STATUS_ACTIVE:
            purpose = PURPOSE_RESET
        else:
            raise NotEligible("pending account")
        raw = tokens.create(db, account, purpose, self.config.invite_ttl, self.now())
        db.commit()
        return self._link(purpose, raw)

    def block(self, db: Session, account_id: int) -> None:
        """Block: sessions end and every outstanding link stops working."""
        account = self._get(db, account_id)
        account.blocked = True
        account.session_version += 1
        tokens.invalidate(db, account.id, None, self.now())
        db.commit()

    def unblock(self, db: Session, account_id: int) -> None:
        account = self._get(db, account_id)
        account.blocked = False
        db.commit()

    def purge(self, db: Session, now: datetime | None = None) -> None:
        """Delete stale pending sign-ups, old attempts and expired ALTCHA salts."""
        now = now or self.now()
        cfg = self.config
        stale = select(Account.id).where(Account.status == STATUS_PENDING,
                                         Account.created_at < now - cfg.unverified_purge_after)
        db.execute(delete(Token).where(Token.account_id.in_(stale)))
        db.execute(delete(Account).where(Account.id.in_(stale)))
        keep = max(cfg.lockout_window + cfg.lockout_duration, cfg.ip_window)
        ratelimit.purge(db, now, keep)
        altcha.purge(db, now)
        db.commit()
        self._last_purge = now

    def maybe_purge(self, db: Session) -> None:
        """Opportunistic purge on package POSTs: at most once per minute per process."""
        now = self.now()
        last = getattr(self, "_last_purge", None)
        if last is None or now - last >= PURGE_INTERVAL or now < last:
            self.purge(db, now)

    # ---- flows used by the routes
    def ip_blocked(self, db: Session, ip: str) -> bool:
        """True when the IP already reached the limit (counted: failed logins, forgot and sign-up POSTs)."""
        cfg = self.config
        return ratelimit.count_since(db, KIND_IP, ip or "unknown", self.now() - cfg.ip_window) >= cfg.ip_limit

    def ip_record(self, db: Session, ip: str) -> None:
        ratelimit.record(db, KIND_IP, ip or "unknown", self.now())
        db.commit()

    def check_captcha(self, db: Session, payload: object) -> bool:
        return altcha.verify(db, self.config.secret_key, payload, self.now())

    def new_challenge(self) -> dict:
        return altcha.create_challenge(self.config.secret_key, self.now())

    def is_locked(self, db: Session, account: Account) -> bool:
        cfg = self.config
        return ratelimit.locked_until(db, account.id, self.now(), cfg.lockout_failures, cfg.lockout_window,
                                      cfg.lockout_duration) is not None

    def _may_use_password(self, account: Account) -> bool:
        return (account.status == STATUS_ACTIVE and not account.blocked
                and not self.config.is_privileged(account.email)
                and (self.config.domain_allowed(account.email) or bool(account.domain_exempt)))

    def authenticate(self, db: Session, email: str, password: str) -> LoginOutcome:
        """Password login after the captcha passed. Generic error for every failure; lock message while locked.
        argon2 runs on every non-locked path (dummy hash when there is nothing to check) to keep timing flat."""
        now = self.now()
        email = normalize_email(email)
        account = self.get_by_email(db, email) if valid_email(email) else None
        if account is None:
            passwords.verify_password(_dummy_hash(), password or "")
            return LoginOutcome(error=ERR_BAD_CREDENTIALS)
        if self.is_locked(db, account):
            return LoginOutcome(locked=True)
        ok = passwords.verify_password(account.password_hash or _dummy_hash(), password or "")
        ok = ok and bool(account.password_hash) and self._may_use_password(account)
        if not ok:
            ratelimit.record_failure(db, account.id, now)
            db.commit()
            return LoginOutcome(error=ERR_BAD_CREDENTIALS)
        if passwords.needs_rehash(account.password_hash):
            account.password_hash = passwords.hash_password(password)
        ratelimit.clear_failures(db, account.id)
        account.last_login_at = now
        db.commit()
        return LoginOutcome(account=account)

    def check_current_password(self, db: Session, account: Account, password: str) -> LoginOutcome:
        """'Mon compte' current-password check: same lockout as the login form."""
        if self.is_locked(db, account):
            return LoginOutcome(locked=True)
        if passwords.verify_password(account.password_hash or _dummy_hash(), password or "") \
                and account.password_hash:
            return LoginOutcome(account=account)
        ratelimit.record_failure(db, account.id, self.now())
        db.commit()
        return LoginOutcome(error=ERR_CURRENT_PASSWORD)

    def request_reset(self, db: Session, email: str, defer=None) -> None:
        """Forgot-password: send whatever applies; the caller always shows the same page.
        Adds a new short link; links handed out earlier (admin invite / new link) stay valid."""
        account = self.get_by_email(db, email)
        if account is None or account.blocked or self.config.is_privileged(account.email):
            return
        ttl = self.config.reset_ttl
        if account.status in (STATUS_ACTIVE, STATUS_PENDING):
            # pending: a reset link lets the address owner choose the password (and confirms the address)
            raw = tokens.create(db, account, PURPOSE_RESET, ttl, self.now(), invalidate_previous=False)
            db.commit()
            self._send("reset", account, self._link(PURPOSE_RESET, raw), ttl, defer)
        elif account.status == STATUS_INVITED:
            self._invite(db, account, ttl, invalidate_previous=False, defer=defer)

    def signup(self, db: Session, name: str, email: str, password: str, lang: str, defer=None,
               *, domain_exempt: bool = False) -> None:
        """Open sign-up (validated input). Same outcome for the caller whatever the email's state.
        The password (and name) are bound to the verify token and applied only when that link is used."""
        password_hash = passwords.hash_password(password)  # always: no timing difference between branches
        account = self.get_by_email(db, email)
        if account is None:
            if self.config.is_privileged(email):
                return
            # no unconfirmed name / password / language on the account: they live on the verify token
            account = Account(email=email, name="", lang=self.config.default_lang, status=STATUS_PENDING,
                              created_at=self.now(), domain_exempt=bool(domain_exempt))
            db.add(account)
            db.flush()
        elif account.blocked or self.config.is_privileged(account.email):
            return
        elif account.status != STATUS_PENDING:
            self._send("already_registered", account, defer=defer)
            return
        raw = tokens.create(db, account, PURPOSE_VERIFY, self.config.verify_ttl, self.now(),
                            invalidate_previous=False, password_hash=password_hash, name=name,
                            lang=self._lang(lang))
        db.commit()
        self._send("verify", account, self._link(PURPOSE_VERIFY, raw), self.config.verify_ttl, defer,
                   name=name, lang=self._lang(lang))

    def token_account(self, db: Session, raw: str, purpose: str) -> tuple[Token, Account] | None:
        """Valid token whose account may still use it, else None."""
        tok = tokens.lookup(db, raw, purpose, self.now())
        if tok is None:
            return None
        account = db.get(Account, tok.account_id)
        if account is None or account.blocked or self.config.is_privileged(account.email):
            return None
        wanted = {PURPOSE_INVITE: (STATUS_INVITED,), PURPOSE_RESET: (STATUS_ACTIVE, STATUS_PENDING),
                  PURPOSE_VERIFY: (STATUS_PENDING,)}[purpose]
        if account.status not in wanted:
            return None
        return tok, account

    def set_password(self, db: Session, account: Account, password: str, now: datetime | None = None) -> None:
        now = now or self.now()
        account.password_hash = passwords.hash_password(password)
        account.password_changed_at = now

    def complete_invite(self, db: Session, tok: Token, account: Account, password: str) -> None:
        now = self.now()
        self.set_password(db, account, password, now)
        account.status = STATUS_ACTIVE
        if account.email_verified_at is None:
            account.email_verified_at = now  # the link arrived by e-mail
        account.last_login_at = now
        tokens.consume(db, tok, now)
        ratelimit.clear_failures(db, account.id)
        db.commit()

    def complete_reset(self, db: Session, tok: Token, account: Account, password: str) -> None:
        now = self.now()
        self.set_password(db, account, password, now)
        if account.status == STATUS_PENDING:
            # No sign-up was confirmed: any stored name is unconfirmed; use the address's local part.
            account.status = STATUS_ACTIVE
            account.name = account.email.split("@", 1)[0][:200]
        if account.email_verified_at is None:
            account.email_verified_at = now
        account.session_version += 1
        account.last_login_at = now
        tokens.consume(db, tok, now)
        ratelimit.clear_failures(db, account.id)
        db.commit()

    def confirm_verify(self, db: Session, tok: Token, account: Account, password: str) -> LoginOutcome:
        """Confirmation page: the link works only with the password chosen in the sign-up that sent it
        (so a link triggered by someone else's sign-up cannot be confirmed by the address owner by mistake,
        and mail scanners following the link confirm nothing). Same per-account lockout as login."""
        if self.is_locked(db, account):
            return LoginOutcome(locked=True)
        ok = passwords.verify_password(tok.password_hash or _dummy_hash(), password or "")
        if not (ok and tok.password_hash):
            ratelimit.record_failure(db, account.id, self.now())
            db.commit()
            return LoginOutcome(error=ERR_PASSWORD_INCORRECT)
        self.complete_verify(db, tok, account)
        return LoginOutcome(account=account)

    def complete_verify(self, db: Session, tok: Token, account: Account) -> None:
        """Activate with the password/name chosen in the sign-up that sent THIS link."""
        now = self.now()
        ratelimit.clear_failures(db, account.id)
        account.status = STATUS_ACTIVE
        account.email_verified_at = now
        account.password_hash = tok.password_hash
        account.password_changed_at = now if tok.password_hash else None
        if tok.name:
            account.name = tok.name
        if tok.lang in self.config.languages:
            account.lang = tok.lang
        tokens.consume(db, tok, now)
        if self.config.on_verified is not None:
            self.config.on_verified(db, account)
        db.commit()

    def change_password(self, db: Session, account: Account, password: str) -> None:
        now = self.now()
        self.set_password(db, account, password, now)
        account.session_version += 1
        for purpose in (PURPOSE_RESET, PURPOSE_INVITE):
            tokens.invalidate(db, account.id, purpose, now)
        ratelimit.clear_failures(db, account.id)
        db.commit()

    def password_errors(self, password: str, confirm: str, email: str) -> tuple[list[str], str | None]:
        return passwords.check_new_password(password, confirm, email, self.config.min_password,
                                            self.config.max_password)

    def google_login(self, db: Session, claims: dict, lang: str, request=None) -> tuple[Account | None, str | None]:
        """Apply SPEC §6 Google rules. Returns ``(account, None)`` or ``(None, reason)``."""
        from . import google

        request_allowed = False
        email, identity_reason = google.verified_identity(claims)
        if identity_reason:
            return None, identity_reason
        sub = str(claims.get("sub") or "").strip()
        linked = db.scalar(select(Account).where(Account.google_sub == sub))
        if linked is None:
            linked = self.get_by_email(db, email)
        linked_exempt = bool(self.config.google_signup_allowed is not None and linked
                             and linked.domain_exempt and linked.google_sub == sub)
        if self.config.google_signup_allowed is not None and request is not None:
            host_decision = self.config.google_signup_allowed(request, email)
            if host_decision is False:
                return None, google.DOMAIN
            request_allowed = host_decision is True
        email, reason = google.check_claims(
            claims, self.config, allow_domain=request_allowed or linked_exempt)
        if reason:
            return None, reason
        for attempt in range(2):
            try:
                return self._google_link(db, claims, email, lang,
                                         request_allowed=request_allowed or linked_exempt)
            except IntegrityError:  # concurrent first login created the same account / linked the sub
                db.rollback()
                if attempt:
                    raise
        raise AssertionError("unreachable")  # pragma: no cover

    def _google_link(self, db: Session, claims: dict, email: str, lang: str, *,
                     request_allowed: bool = False) -> tuple[Account | None, str | None]:
        from . import google

        sub = str(claims["sub"]).strip()
        name = clean_name(claims.get("name"))
        now = self.now()
        account = db.scalar(select(Account).where(Account.google_sub == sub))
        if account is None:
            account = self.get_by_email(db, email)
            if account is not None and account.google_sub and account.google_sub != sub:
                return None, google.OAUTH_ERROR
        if account is None:
            if not (self.config.google_creates_accounts or self.config.signup_enabled or request_allowed):
                return None, google.NO_ACCOUNT
            account = Account(email=email, name=name, lang=self._lang(lang), status=STATUS_ACTIVE,
                              google_sub=sub, created_at=now, email_verified_at=now,
                              domain_exempt=(request_allowed and
                                             not self.config.email_in_allowed_domains(email)))
            db.add(account)
            db.flush()
        if account.blocked:
            db.rollback()
            return None, google.BLOCKED
        if (self.config.enforce_domains and account.domain_exempt and not account.google_sub
                and not self.config.google_always_allowed(account.email)):
            db.rollback()  # v0.2.0: exempt (any-domain) accounts sign in with a password only
            return None, google.DOMAIN
        account.google_sub = sub
        if account.status != STATUS_ACTIVE:
            if account.status == STATUS_PENDING:
                account.password_hash = None  # never keep a password set by an unconfirmed sign-up
                account.name = name           # nor an unconfirmed name / language
                account.lang = self._lang(lang)
            account.status = STATUS_ACTIVE
            for purpose in (PURPOSE_INVITE, PURPOSE_VERIFY):
                tokens.invalidate(db, account.id, purpose, now)
        if account.email_verified_at is None:
            account.email_verified_at = now
        if not account.name and name:
            account.name = name
        account.last_login_at = now
        db.commit()
        return account, None


ERR_BAD_CREDENTIALS = "auth.err.bad_credentials"
ERR_CURRENT_PASSWORD = "auth.err.current_password"
ERR_PASSWORD_INCORRECT = "auth.err.password_incorrect"
PURGE_INTERVAL = timedelta(minutes=1)


@lru_cache(maxsize=1)
def _dummy_hash() -> str:
    return passwords.hash_password("baltcore-auth-dummy-password")
