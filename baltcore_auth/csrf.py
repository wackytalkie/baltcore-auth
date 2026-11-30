"""Session CSRF token for every package form, anonymous forms included (SPEC §6, §10)."""
from __future__ import annotations

import hmac
import secrets

SESSION_KEY = "auth_csrf"
FIELD = "csrf_token"


def get_token(session: dict) -> str:
    token = session.get(SESSION_KEY)
    if not isinstance(token, str) or not token:
        token = secrets.token_urlsafe(32)
        session[SESSION_KEY] = token
    return token


def is_valid(session: dict, submitted: object) -> bool:
    expected = session.get(SESSION_KEY)
    if not isinstance(expected, str) or not expected or not isinstance(submitted, str) or not submitted:
        return False
    return hmac.compare_digest(expected.encode(), submitted.encode())
