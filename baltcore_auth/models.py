"""Own SQLAlchemy metadata; every table is prefixed ``auth_`` and never touches site tables (SPEC §4).

All timestamps are naive UTC.
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, MetaData, String
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

STATUS_INVITED = "invited"
STATUS_PENDING = "pending"
STATUS_ACTIVE = "active"

PURPOSE_INVITE = "invite"
PURPOSE_RESET = "reset"
PURPOSE_VERIFY = "verify"
PURPOSES = (PURPOSE_INVITE, PURPOSE_RESET, PURPOSE_VERIFY)

KIND_LOGIN_FAIL = "login_fail"
KIND_IP = "ip"


def utcnow() -> datetime:
    """Current time as a naive UTC datetime."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class AuthBase(DeclarativeBase):
    metadata = MetaData()


class Account(AuthBase):
    __tablename__ = "auth_accounts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(320), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    lang: Mapped[str] = mapped_column(String(8), nullable=False, default="fr")
    password_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    google_sub: Mapped[str | None] = mapped_column(String(255), nullable=True, unique=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default=STATUS_INVITED)
    blocked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    session_version: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    password_changed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    email_verified_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # v0.2.0: the account may live outside ``allowed_domains`` (invited with ``allow_any_domain``); password only,
    # Google sign-in refused.
    domain_exempt: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    tokens: Mapped[list["Token"]] = relationship(back_populates="account", cascade="all, delete-orphan",
                                                 passive_deletes=True)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<Account {self.id} {self.email} {self.status}>"


class Token(AuthBase):
    __tablename__ = "auth_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    account_id: Mapped[int] = mapped_column(ForeignKey("auth_accounts.id", ondelete="CASCADE"),
                                            nullable=False, index=True)
    purpose: Mapped[str] = mapped_column(String(16), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # Sign-up data bound to a verify token: applied to the account only when THIS token is consumed.
    password_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    name: Mapped[str | None] = mapped_column(String(200), nullable=True)
    lang: Mapped[str | None] = mapped_column(String(8), nullable=True)

    account: Mapped[Account] = relationship(back_populates="tokens")


class Attempt(AuthBase):
    __tablename__ = "auth_attempts"
    __table_args__ = (Index("ix_auth_attempts_kind_key_at", "kind", "key", "at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    key: Mapped[str] = mapped_column(String(64), nullable=False)
    at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class AltchaUsed(AuthBase):
    __tablename__ = "auth_altcha_used"

    salt: Mapped[str] = mapped_column(String(128), primary_key=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
