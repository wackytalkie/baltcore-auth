"""Self-hosted ALTCHA-protocol proof of work: challenge creation and server verification (SPEC §8)."""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .models import AltchaUsed

ALGORITHM = "SHA-256"
MAX_NUMBER = 100_000
CHALLENGE_TTL = timedelta(minutes=5)
FIELD = "altcha"
MAX_PAYLOAD = 1024
CLOCK_SKEW = timedelta(seconds=30)
# Exactly what create_challenge produces: 12 random bytes hex + "?expires=<unix>".
SALT_RE = re.compile(r"^[0-9a-f]{24}\?expires=(\d{1,11})$")


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _sign(secret: str, challenge: str) -> str:
    return hmac.new(secret.encode("utf-8"), challenge.encode("utf-8"), hashlib.sha256).hexdigest()


def _to_unix(dt: datetime) -> int:
    return int(dt.replace(tzinfo=timezone.utc).timestamp())


def _from_unix(ts: int) -> datetime:
    return datetime.fromtimestamp(ts, timezone.utc).replace(tzinfo=None)


def create_challenge(secret: str, now: datetime, max_number: int = MAX_NUMBER,
                     ttl: timedelta = CHALLENGE_TTL, number: int | None = None) -> dict:
    """ALTCHA challenge JSON. ``number`` is only for tests (default: random below ``max_number``)."""
    salt = f"{secrets.token_hex(12)}?expires={_to_unix(now + ttl)}"
    if number is None:
        number = secrets.randbelow(max_number)
    challenge = _sha256_hex(salt + str(number))
    return {"algorithm": ALGORITHM, "challenge": challenge, "salt": salt,
            "signature": _sign(secret, challenge), "maxnumber": max_number}


def solve(challenge: dict) -> int | None:
    """Brute-force solver (what the widget does in JS). Used by tests and tooling."""
    target = challenge["challenge"]
    salt = challenge["salt"]
    for n in range(int(challenge.get("maxnumber", MAX_NUMBER)) + 1):
        if _sha256_hex(salt + str(n)) == target:
            return n
    return None


def encode_payload(challenge: dict, number: int) -> str:
    data = {"algorithm": challenge["algorithm"], "challenge": challenge["challenge"], "number": number,
            "salt": challenge["salt"], "signature": challenge["signature"]}
    return base64.b64encode(json.dumps(data).encode("utf-8")).decode("ascii")


def _salt_expiry(salt: str) -> datetime | None:
    """Expiry of a well-formed salt, else None. The strict format stops "salt splicing" (moving digits of
    the number into the salt to forge a later expiry: sha256(salt + number) would still match)."""
    m = SALT_RE.match(salt)
    if not m:
        return None
    try:
        return _from_unix(int(m.group(1)))
    except (ValueError, OverflowError, OSError):
        return None


def verify(db: Session, secret: str, payload: object, now: datetime) -> bool:
    """Check a submitted payload; on success the salt is recorded (and committed) so it cannot be replayed."""
    if not isinstance(payload, str) or not payload or len(payload) > MAX_PAYLOAD:
        return False
    try:
        data = json.loads(base64.b64decode(payload, validate=True).decode("utf-8"))
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return False
    if not isinstance(data, dict):
        return False
    algorithm, challenge, number = data.get("algorithm"), data.get("challenge"), data.get("number")
    salt, signature = data.get("salt"), data.get("signature")
    if algorithm != ALGORITHM:
        return False
    if not all(isinstance(v, str) and v for v in (challenge, salt, signature)):
        return False
    if isinstance(number, bool) or not isinstance(number, int) or not 0 <= number <= MAX_NUMBER:
        return False
    expires = _salt_expiry(salt)
    if expires is None or expires <= now or expires > now + CHALLENGE_TTL + CLOCK_SKEW:
        return False
    if not hmac.compare_digest(_sha256_hex(salt + str(number)), challenge):
        return False
    if not hmac.compare_digest(_sign(secret, challenge), signature):
        return False
    if db.scalar(select(AltchaUsed.salt).where(AltchaUsed.salt == salt)) is not None:
        return False
    db.add(AltchaUsed(salt=salt, expires_at=expires))
    try:
        db.commit()
    except IntegrityError:  # concurrent replay of the same payload
        db.rollback()
        return False
    return True


def purge(db: Session, now: datetime) -> None:
    db.execute(delete(AltchaUsed).where(AltchaUsed.expires_at <= now))
