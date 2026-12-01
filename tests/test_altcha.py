"""ALTCHA challenge/verification (SPEC §8)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
from datetime import timedelta

from baltcore_auth import altcha

from .conftest import SECRET, GOOD_PW, add_account, fr, post_form

T = "alex.martin@school.example"


def test_challenge_endpoint(site_a):
    r = site_a.client().get("/auth/altcha/challenge")
    assert r.status_code == 200
    assert r.headers["cache-control"] == "no-store"
    ch = r.json()
    assert set(ch) == {"algorithm", "challenge", "salt", "signature", "maxnumber"}
    assert ch["algorithm"] == "SHA-256" and ch["maxnumber"] == 100_000
    assert "?expires=" in ch["salt"] and len(ch["salt"].split("?")[0]) == 24
    assert ch["signature"] == hmac.new(SECRET.encode(), ch["challenge"].encode(), hashlib.sha256).hexdigest()
    n = altcha.solve(ch)
    assert hashlib.sha256((ch["salt"] + str(n)).encode()).hexdigest() == ch["challenge"]


def _payload(ch, number=None, **override):
    data = {"algorithm": ch["algorithm"], "challenge": ch["challenge"],
            "number": altcha.solve(ch) if number is None else number,
            "salt": ch["salt"], "signature": ch["signature"]}
    data.update(override)
    return base64.b64encode(json.dumps(data).encode()).decode()


def test_verify_cases(site_a, clock):
    now = site_a.auth.now()
    with site_a.db() as db:
        ch = altcha.create_challenge(SECRET, now, number=1234)
        assert altcha.verify(db, SECRET, _payload(ch), now) is True
        assert altcha.verify(db, SECRET, _payload(ch), now) is False  # replay
        ch = altcha.create_challenge(SECRET, now, number=10)
        assert altcha.verify(db, SECRET, _payload(ch, number=11), now) is False  # wrong number
        assert altcha.verify(db, SECRET, _payload(ch, signature="0" * 64), now) is False  # bad signature
        assert altcha.verify(db, "other-secret", _payload(ch), now) is False
        assert altcha.verify(db, SECRET, _payload(ch, algorithm="SHA-1"), now) is False
        assert altcha.verify(db, SECRET, _payload(ch, number="10"), now) is False
        assert altcha.verify(db, SECRET, _payload(ch, number=True), now) is False
        assert altcha.verify(db, SECRET, _payload(ch, number=-1), now) is False
        # tampered expiry: challenge no longer matches the salt
        salt = ch["salt"].split("?")[0] + "?expires=9999999999"
        assert altcha.verify(db, SECRET, _payload(ch, salt=salt), now) is False
        # expired
        assert altcha.verify(db, SECRET, _payload(ch), now + timedelta(minutes=5, seconds=1)) is False
        assert altcha.verify(db, SECRET, _payload(ch), now) is True
        for junk in (None, "", "%%%", base64.b64encode(b"[1,2]").decode(), base64.b64encode(b"nope").decode(),
                     "A" * 5000):
            assert altcha.verify(db, SECRET, junk, now) is False
        ch = altcha.create_challenge(SECRET, now, number=5)
        ch2 = dict(ch, salt="nosalt")
        ch2["challenge"] = hashlib.sha256(b"nosalt5").hexdigest()
        ch2["signature"] = hmac.new(SECRET.encode(), ch2["challenge"].encode(), hashlib.sha256).hexdigest()
        assert altcha.verify(db, SECRET, _payload(ch2, number=5), now) is False  # no expiry in salt


def test_expired_challenge_rejected_over_http(site_a, clock):
    add_account(site_a, T)
    c = site_a.client()
    ch = c.get("/auth/altcha/challenge").json()
    payload = altcha.encode_payload(ch, altcha.solve(ch))
    clock.advance(minutes=6)
    r = post_form(c, "/auth/login", {"email": T, "password": GOOD_PW, "altcha": payload})
    assert r.status_code == 400 and fr("auth.err.captcha") in r.text


def test_replay_over_http(site_a):
    add_account(site_a, T)
    c = site_a.client()
    ch = c.get("/auth/altcha/challenge").json()
    payload = altcha.encode_payload(ch, altcha.solve(ch))
    r = post_form(c, "/auth/login", {"email": T, "password": "wrong-password-x", "altcha": payload})
    assert r.status_code == 401
    r = post_form(c, "/auth/login", {"email": T, "password": GOOD_PW, "altcha": payload})
    assert r.status_code == 400 and fr("auth.err.captcha") in r.text


def test_challenges_are_unique(site_a):
    c = site_a.client()
    salts = {c.get("/auth/altcha/challenge").json()["salt"] for _ in range(5)}
    assert len(salts) == 5
