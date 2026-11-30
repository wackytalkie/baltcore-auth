"""DB-backed attempt counters: per-account lockout and per-IP limit (SPEC §9)."""
from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from .models import KIND_LOGIN_FAIL, Attempt


def record(db: Session, kind: str, key: str, now: datetime) -> None:
    db.add(Attempt(kind=kind, key=str(key)[:64], at=now))
    db.flush()


def count_since(db: Session, kind: str, key: str, since: datetime) -> int:
    return db.scalar(select(func.count(Attempt.id))
                     .where(Attempt.kind == kind, Attempt.key == str(key)[:64], Attempt.at > since)) or 0


def locked_until(db: Session, account_id: int, now: datetime, failures: int, window: timedelta,
                 duration: timedelta) -> datetime | None:
    """If the account is locked at ``now``, the moment the lock ends; else None.

    Locked when the last ``failures`` failed logins all fall within ``window`` of each other;
    the lock lasts ``duration`` after the last of them.
    """
    rows = db.scalars(select(Attempt.at)
                      .where(Attempt.kind == KIND_LOGIN_FAIL, Attempt.key == str(account_id))
                      .order_by(Attempt.at.desc()).limit(failures)).all()
    if len(rows) < failures:
        return None
    last, first = rows[0], rows[-1]
    if last - first > window:
        return None
    until = last + duration
    return until if now < until else None


def record_failure(db: Session, account_id: int, now: datetime) -> None:
    record(db, KIND_LOGIN_FAIL, str(account_id), now)


def clear_failures(db: Session, account_id: int) -> None:
    db.execute(delete(Attempt).where(Attempt.kind == KIND_LOGIN_FAIL, Attempt.key == str(account_id)))


def purge(db: Session, now: datetime, keep: timedelta) -> None:
    db.execute(delete(Attempt).where(Attempt.at < now - keep))
