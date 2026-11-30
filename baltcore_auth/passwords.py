"""argon2id hashing and the password policy (SPEC §7)."""
from __future__ import annotations

from functools import lru_cache
from importlib import resources

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

ERR_TOO_SHORT = "auth.err.pw_too_short"
ERR_TOO_LONG = "auth.err.pw_too_long"
ERR_IS_EMAIL = "auth.err.pw_is_email"
ERR_COMMON = "auth.err.pw_common"
ERR_MISMATCH = "auth.err.pw_mismatch"

_hasher = PasswordHasher()  # argon2-cffi defaults: Argon2id


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    if not password_hash:
        return False
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    try:
        return _hasher.check_needs_rehash(password_hash)
    except InvalidHashError:  # pragma: no cover - only for corrupted rows
        return True


@lru_cache(maxsize=1)
def common_passwords() -> frozenset[str]:
    text = resources.files(__package__).joinpath("common_passwords.txt").read_text(encoding="utf-8")
    return frozenset(line.strip().lower() for line in text.splitlines() if line.strip())


def is_common(password: str) -> bool:
    return password.lower() in common_passwords()


def check_policy(password: str, email: str, min_len: int = 10, max_len: int = 128) -> list[str]:
    """Return the list of violated rule keys (empty = acceptable). Length counts code points."""
    errors: list[str] = []
    n = len(password)
    if n < min_len:
        errors.append(ERR_TOO_SHORT)
    elif n > max_len:
        errors.append(ERR_TOO_LONG)
    low = password.lower()
    email = (email or "").strip().lower()
    local = email.split("@", 1)[0]
    if email and (low == email or (local and low == local)):
        errors.append(ERR_IS_EMAIL)
    if low in common_passwords():
        errors.append(ERR_COMMON)
    return errors


def check_new_password(password: str, confirm: str, email: str, min_len: int, max_len: int
                       ) -> tuple[list[str], str | None]:
    """(password error keys, confirm error key|None)."""
    errors = check_policy(password, email, min_len, max_len)
    confirm_err = ERR_MISMATCH if confirm != password else None
    return errors, confirm_err
