"""One-time tokens (invite / reset / verify). Only the sha256 of a token is stored (SPEC §4)."""
from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from .models import PURPOSES, Account, Token


def hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def invalidate(db: Session, account_id: int, purpose: str | None, now: datetime,
               except_id: int | None = None) -> None:
    """Mark unused tokens of the account as used (no longer valid): one ``purpose`` or all (None)."""
    stmt = update(Token).where(Token.account_id == account_id, Token.used_at.is_(None))
    if purpose is not None:
        stmt = stmt.where(Token.purpose == purpose)
    if except_id is not None:
        stmt = stmt.where(Token.id != except_id)
    db.execute(stmt.values(used_at=now))


def create(db: Session, account: Account, purpose: str, ttl: timedelta, now: datetime,
           invalidate_previous: bool = True, password_hash: str | None = None, name: str | None = None,
           lang: str | None = None) -> str:
    """New token; by default older unused tokens of the same purpose for the account stop working.
    Returns the raw token (only its sha256 is stored)."""
    if purpose not in PURPOSES:
        raise ValueError(f"unknown token purpose {purpose!r}")
    if account.id is None:
        db.flush()
    if invalidate_previous:
        invalidate(db, account.id, purpose, now)
    raw = secrets.token_urlsafe(32)
    db.add(Token(account_id=account.id, purpose=purpose, token_hash=hash_token(raw),
                 created_at=now, expires_at=now + ttl, password_hash=password_hash, name=name, lang=lang))
    db.flush()
    return raw


def lookup(db: Session, raw: str, purpose: str, now: datetime) -> Token | None:
    """The valid (unused, unexpired, right purpose) token for ``raw``, else None."""
    if not raw or len(raw) > 200:
        return None
    tok = db.scalar(select(Token).where(Token.token_hash == hash_token(raw)))
    if tok is None or tok.purpose != purpose or tok.used_at is not None or tok.expires_at <= now:
        return None
    return tok


def consume(db: Session, tok: Token, now: datetime) -> None:
    """Use ``tok``; every other unused token of the account stops working too."""
    tok.used_at = now
    db.flush()
    invalidate(db, tok.account_id, None, now, except_id=tok.id)


def latest_valid(db: Session, account_id: int, purpose: str, now: datetime) -> Token | None:
    return db.scalar(select(Token)
                     .where(Token.account_id == account_id, Token.purpose == purpose,
                            Token.used_at.is_(None), Token.expires_at > now)
                     .order_by(Token.expires_at.desc()).limit(1))


def latest(db: Session, account_id: int, purpose: str) -> Token | None:
    return db.scalar(select(Token)
                     .where(Token.account_id == account_id, Token.purpose == purpose)
                     .order_by(Token.created_at.desc(), Token.id.desc()).limit(1))
