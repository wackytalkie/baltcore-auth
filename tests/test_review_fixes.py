"""Regression tests for the independent review findings (pre-account takeover, ALTCHA splicing, blocking work,
timing, account-page lockout, link invalidation, IP counting, purge throttle, link headers, Google race)."""
from __future__ import annotations

import asyncio
import base64
import json
from datetime import timedelta

from fastapi.routing import APIRoute

from baltcore_auth import altcha, passwords
from baltcore_auth import models as models_mod
from baltcore_auth import service as service_mod

from .conftest import (ADMIN, BASE_URL, GOOD_PW, confirm_signup, OTHER_PW, SECRET, add_account, esc, form_path, fr, mail_link,
                       open_link, password_login, post_form, session_data)

ATTACKER_PW = "Attacker-Pass-991"
VICTIM_PW = "Victim-Own-Pass-55"
V = "victim@example.org"


def signup(client, name, password, email=V):
    return post_form(client, "/auth/signup", {"name": name, "email": email, "password": password,
                                              "confirm": password}, captcha=True)


def set_pw(client, link, password):
    open_link(client, link)
    return post_form(client, form_path(link), {"password": password, "confirm": password})


# --------------------------------------------------------------------------- 1. pre-account takeover

def test_google_activation_of_pending_drops_attacker_password(make_site, google_login):
    site = make_site("B", google_client_id="x", google_client_secret="y")
    assert signup(site.client(), "Evil", ATTACKER_PW).status_code == 200
    assert site.account(V).status == "pending" and site.account(V).password_hash is None
    assert google_login(site.client(), V, "/auth/google/callback").status_code == 303
    acc = site.account(V)
    assert acc.status == "active" and acc.password_hash is None
    assert password_login(site.client(), V, ATTACKER_PW).status_code == 401
    # the attacker-triggered confirmation link (in the victim's mailbox) is dead too
    assert site.client().get(mail_link(site.outbox.messages[0], "verify")).status_code == 410


def test_google_activation_clears_legacy_pending_password(make_site, google_login):
    site = make_site("B", google_client_id="x", google_client_secret="y")
    add_account(site, V, password=ATTACKER_PW, status="pending")  # row from before the fix
    google_login(site.client(), V, "/auth/google/callback")
    assert site.account(V).password_hash is None
    assert password_login(site.client(), V, ATTACKER_PW).status_code == 401


def test_victim_signup_after_attacker_wins(site_b):
    signup(site_b.client(), "Evil", ATTACKER_PW)
    attacker_link = mail_link(site_b.outbox.last(V), "verify")
    signup(site_b.client(), "Victim", VICTIM_PW)
    victim_link = mail_link(site_b.outbox.last(V), "verify")
    assert confirm_signup(site_b.client(), victim_link, VICTIM_PW).status_code == 200
    acc = site_b.account(V)
    assert acc.status == "active" and acc.name == "Victim"
    assert password_login(site_b.client(), V, VICTIM_PW).status_code == 303
    assert password_login(site_b.client(), V, ATTACKER_PW).status_code == 401
    assert site_b.client().get(attacker_link).status_code == 410


def test_victim_link_still_wins_when_attacker_signs_up_later(site_b):
    signup(site_b.client(), "Victim", VICTIM_PW)
    victim_link = mail_link(site_b.outbox.last(V), "verify")
    signup(site_b.client(), "Evil", ATTACKER_PW)
    assert confirm_signup(site_b.client(), victim_link, VICTIM_PW).status_code == 200  # own password per link
    assert password_login(site_b.client(), V, VICTIM_PW).status_code == 303
    assert password_login(site_b.client(), V, ATTACKER_PW).status_code == 401


def test_pending_account_stores_no_password(site_b):
    signup(site_b.client(), "Jo", VICTIM_PW)
    assert site_b.account(V).password_hash is None
    assert password_login(site_b.client(), V, VICTIM_PW).status_code == 401


# --------------------------------------------------------------------------- 2. ALTCHA salt splicing

def test_altcha_salt_splice_rejected(site_a):
    c = site_a.client()
    for _ in range(3):
        ch = c.get("/auth/altcha/challenge").json()
        n = altcha.solve(ch)
        s = str(n)
        now = models_mod.utcnow()
        with site_a.db() as db:
            for k in range(1, len(s)):
                num2 = s[k:]
                if str(int(num2)) != num2:
                    continue
                spliced = dict(ch, salt=ch["salt"] + s[:k])
                payload = altcha.encode_payload(spliced, int(num2))
                assert altcha.verify(db, SECRET, payload, now) is False
                assert altcha.verify(db, SECRET, payload, now + timedelta(days=3650)) is False
            assert altcha.verify(db, SECRET, altcha.encode_payload(ch, n), now) is True


def test_altcha_rejects_far_expiry_and_odd_salts(site_a):
    now = models_mod.utcnow()
    with site_a.db() as db:
        long_lived = altcha.create_challenge(SECRET, now, ttl=timedelta(hours=1), number=3)
        assert altcha.verify(db, SECRET, altcha.encode_payload(long_lived, 3), now) is False
        ok = altcha.create_challenge(SECRET, now, number=3)
        for salt in (ok["salt"].upper(), ok["salt"] + "&x=1", "zz" + ok["salt"][2:], ok["salt"][:-1] + "x"):
            forged = dict(ok, salt=salt)
            forged["challenge"] = altcha._sha256_hex(salt + "3")
            forged["signature"] = altcha._sign(SECRET, forged["challenge"])
            assert altcha.verify(db, SECRET, altcha.encode_payload(forged, 3), now) is False, salt
        data = json.loads(base64.b64decode(altcha.encode_payload(ok, 3)))
        data["number"] = 100_001
        assert altcha.verify(db, SECRET, base64.b64encode(json.dumps(data).encode()).decode(), now) is False
        assert altcha.verify(db, SECRET, "A" * (altcha.MAX_PAYLOAD + 1), now) is False
        assert altcha.verify(db, SECRET, altcha.encode_payload(ok, 3), now) is True


# --------------------------------------------------------------------------- 3. no blocking work on the event loop

ASYNC_ALLOWED = {"google_start", "google_callback"}


def test_route_handlers_do_not_block_the_loop(site_a):
    for route in site_a.app.routes:
        if isinstance(route, APIRoute) and route.path.startswith("/auth"):
            if asyncio.iscoroutinefunction(route.endpoint):
                # POST endpoints only await the form, then hand over to the threadpool
                assert route.methods == {"POST"} or route.name in ASYNC_ALLOWED, route.path


def _on_loop() -> bool:
    try:
        asyncio.get_running_loop()
        return True
    except RuntimeError:
        return False


def test_argon2_db_and_mail_run_off_the_loop(make_site, monkeypatch):
    hits: list[str] = []
    for name in ("hash_password", "verify_password"):
        original = getattr(passwords, name)

        def wrapper(*a, _o=original, _n=name, **kw):
            if _on_loop():
                hits.append(_n)
            return _o(*a, **kw)
        monkeypatch.setattr(passwords, name, wrapper)
    site = make_site("B")
    send = site.outbox.send

    def checked_send(msg):
        if _on_loop():
            hits.append("send_mail")
        send(msg)
    object.__setattr__(site.config, "send_mail", checked_send)
    original_factory = site.auth.session_factory

    def checked_factory():
        if _on_loop():
            hits.append("db")
        return original_factory()
    site.auth.session_factory = checked_factory

    add_account(site, "a@example.org")
    c = site.client()
    signup(c, "Jo", VICTIM_PW, email="jo@example.org")
    post_form(c, "/auth/forgot", {"email": "a@example.org"}, captcha=True)
    assert password_login(c, "a@example.org", GOOD_PW).status_code == 303
    c.get("/auth/account")
    post_form(c, "/auth/account", {"current": GOOD_PW, "password": OTHER_PW, "confirm": OTHER_PW})
    assert len(site.outbox.messages) == 2
    assert hits == []


def test_forgot_and_signup_mails_are_deferred(site_b):
    add_account(site_b, "a@example.org")
    jobs: list = []
    with site_b.db() as db:
        site_b.auth.request_reset(db, "a@example.org", defer=jobs)
        site_b.auth.signup(db, "Jo", "jo@example.org", VICTIM_PW, "fr", defer=jobs)
        site_b.auth.signup(db, "Jo", "a@example.org", VICTIM_PW, "fr", defer=jobs)
    assert site_b.outbox.messages == [] and len(jobs) == 3
    site_b.auth.run_deferred(jobs)
    assert [m["To"] for m in site_b.outbox.messages] == ["a@example.org", "jo@example.org", "a@example.org"]


def test_deferred_mail_failure_is_logged_not_raised(site_b, caplog):
    add_account(site_b, "a@example.org")
    site_b.outbox.fail = True
    r = post_form(site_b.client(), "/auth/forgot", {"email": "a@example.org"}, captcha=True)
    assert r.status_code == 200
    assert "auth mail reset to a@example.org failed" in caplog.text


# --------------------------------------------------------------------------- 4. login timing

def test_argon2_runs_for_every_refused_account(site_a, monkeypatch):
    calls: list = []
    original = passwords.verify_password

    def counting(h, p):
        calls.append(h)
        return original(h, p)
    monkeypatch.setattr(passwords, "verify_password", counting)
    add_account(site_a, "nopw@school.example", password=None)
    add_account(site_a, "blocked@school.example", blocked=True)
    add_account(site_a, "pending@school.example", status="pending")
    add_account(site_a, "outside@example.org")
    add_account(site_a, ADMIN)
    with site_a.db() as db:
        for email in ("unknown@school.example", "nopw@school.example", "blocked@school.example", "pending@school.example", "outside@example.org",
                      ADMIN):
            calls.clear()
            out = site_a.auth.authenticate(db, email, GOOD_PW)
            assert out.account is None and out.error == "auth.err.bad_credentials"
            assert len(calls) == 1 and calls[0], email  # one real argon2 verification (dummy or real hash)


# --------------------------------------------------------------------------- 5. account page lockout

def test_account_page_current_password_lockout(site_a, clock):
    add_account(site_a, "t@school.example")
    c = site_a.client()
    assert password_login(c, "t@school.example", GOOD_PW).status_code == 303
    for i in range(5):
        r = post_form(c, "/auth/account", {"current": f"wrong-{i}", "password": OTHER_PW, "confirm": OTHER_PW})
        assert r.status_code == 400
    r = post_form(c, "/auth/account", {"current": GOOD_PW, "password": OTHER_PW, "confirm": OTHER_PW})
    assert r.status_code == 429 and fr("auth.err.too_many", minutes=15) in r.text
    assert password_login(site_a.client(), "t@school.example", GOOD_PW).status_code == 429  # same lockout
    clock.advance(minutes=15, seconds=1)
    r = post_form(c, "/auth/account", {"current": GOOD_PW, "password": OTHER_PW, "confirm": OTHER_PW})
    assert r.status_code == 303


# --------------------------------------------------------------------------- 6. link invalidation

def test_password_change_kills_reset_and_invite_links(site_a):
    aid = add_account(site_a, "t@school.example")
    with site_a.db() as db:
        url = site_a.auth.new_link(db, aid).replace(BASE_URL, "")
    c = site_a.client()
    password_login(c, "t@school.example", GOOD_PW)
    assert post_form(c, "/auth/account", {"current": GOOD_PW, "password": OTHER_PW,
                                          "confirm": OTHER_PW}).status_code == 303
    assert site_a.client().get(url).status_code == 410


def test_block_kills_links_even_after_unblock(site_a):
    aid = add_account(site_a, "t@school.example")
    with site_a.db() as db:
        url = site_a.auth.new_link(db, aid).replace(BASE_URL, "")
        site_a.auth.block(db, aid)
        site_a.auth.unblock(db, aid)
    assert site_a.client().get(url).status_code == 410


def test_invite_use_kills_other_links(site_a):
    with site_a.db() as db:
        site_a.auth.import_invites(db, "t@school.example", "fr")
    admin_invite = mail_link(site_a.outbox.last("t@school.example"), "invite")
    post_form(site_a.client(), "/auth/forgot", {"email": "t@school.example"}, captcha=True)
    short_invite = mail_link(site_a.outbox.last("t@school.example"), "invite")
    assert set_pw(site_a.client(), short_invite, GOOD_PW).status_code == 303
    assert site_a.client().get(admin_invite).status_code == 410


# --------------------------------------------------------------------------- 8. IP limit ignores successes

def test_successful_logins_do_not_count_toward_ip_limit(make_site):
    site = make_site("A", ip_limit=3)
    add_account(site, "t@school.example")
    for _ in range(6):
        assert password_login(site.client(), "t@school.example", GOOD_PW).status_code == 303
    c = site.client()
    for _ in range(3):
        assert password_login(c, "t@school.example", OTHER_PW).status_code == 401
    assert password_login(c, "t@school.example", GOOD_PW).status_code == 429


def test_captcha_failures_count_toward_ip_limit(make_site):
    site = make_site("A", ip_limit=2)
    c = site.client()
    for _ in range(2):
        assert post_form(c, "/auth/login", {"email": "x@school.example", "password": "y"}).status_code == 400
    assert post_form(c, "/auth/login", {"email": "x@school.example", "password": "y"}).status_code == 429


# --------------------------------------------------------------------------- 9. purge throttle, link pages, race

def test_purge_only_after_csrf_and_once_per_minute(site_b, clock, monkeypatch):
    calls: list = []
    original = site_b.auth.purge
    monkeypatch.setattr(site_b.auth, "purge", lambda db, now=None: (calls.append(1), original(db, now)))
    c = site_b.client()
    c.get("/login")
    clock.advance(minutes=2)
    c.post("/auth/forgot", data={"email": "a@example.org", "csrf_token": "bad"})
    assert calls == []  # CSRF failure: no purge
    post_form(c, "/auth/forgot", {"email": "bad"})
    post_form(c, "/auth/forgot", {"email": "bad"})
    assert calls == [1]
    clock.advance(seconds=61)
    post_form(c, "/auth/forgot", {"email": "bad"})
    assert calls == [1, 1]


def test_link_pages_redirect_to_tokenless_url_with_no_store(site_a):
    with site_a.db() as db:
        site_a.auth.import_invites(db, "t@school.example; Tom Tester", "fr")
    link = mail_link(site_a.outbox.last("t@school.example"), "invite")
    token = link.rsplit("/", 1)[1]
    c = site_a.client()
    r = c.get(link, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/auth/invite"
    assert r.headers["cache-control"] == "no-store" and r.headers["referrer-policy"] == "no-referrer"
    r = c.get("/auth/invite")
    assert r.status_code == 200 and "Tom Tester" in r.text and token not in r.text
    assert r.headers["cache-control"] == "no-store" and r.headers["referrer-policy"] == "no-referrer"
    assert 'action="/auth/invite"' in r.text
    for path in ("/auth/invite/bogus", "/auth/reset", "/auth/verify/bogus"):
        r = site_a.client().get(path)
        assert r.status_code == 410 and r.headers["cache-control"] == "no-store"
        assert r.headers["referrer-policy"] == "no-referrer"
    # the form page without a link in the session, or for the other purpose, is the "expired" page
    assert c.get("/auth/reset").status_code == 410
    assert post_form(site_a.client(), "/auth/invite", {"password": GOOD_PW, "confirm": GOOD_PW}).status_code == 410
    # after success the link is gone from the session
    post_form(c, "/auth/invite", {"password": GOOD_PW, "confirm": GOOD_PW})
    assert "auth_link" not in session_data(c)


def test_verify_page_headers(site_b):
    signup(site_b.client(), "Jo", VICTIM_PW)
    link = mail_link(site_b.outbox.last(V), "verify")
    c = site_b.client()
    r = c.get(link, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/auth/verify"
    assert r.headers["cache-control"] == "no-store" and r.headers["referrer-policy"] == "no-referrer"
    r = c.get("/auth/verify")
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    r = post_form(c, "/auth/verify", {"password": VICTIM_PW})
    assert r.status_code == 200 and esc("Adresse confirmée") in r.text
    assert r.headers["cache-control"] == "no-store" and r.headers["referrer-policy"] == "no-referrer"


def test_google_concurrent_first_login_race(site_a, google_login, monkeypatch):
    """Another request created the account between our lookup and insert: IntegrityError -> retry -> link."""
    add_account(site_a, "race@school.example", password=None, status="invited")
    original = service_mod.Auth.get_by_email
    state = {"first": True}

    def stale_lookup(self, db, email):
        if state["first"]:
            state["first"] = False
            return None  # stale read: the row exists but we did not see it
        return original(self, db, email)
    monkeypatch.setattr(service_mod.Auth, "get_by_email", stale_lookup)
    r = google_login(site_a.client(), "race@school.example")
    assert r.status_code == 303
    acc = site_a.account("race@school.example")
    assert acc.status == "active" and acc.google_sub == "sub-race@school.example"


def test_create_tables_adds_new_token_columns(tmp_path):
    from sqlalchemy import create_engine, inspect, text

    from baltcore_auth import Auth

    engine = create_engine(f"sqlite:///{tmp_path}/old.db")
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE auth_tokens (id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL, "
                          "purpose VARCHAR(16) NOT NULL, token_hash VARCHAR(64) NOT NULL UNIQUE, "
                          "created_at DATETIME NOT NULL, expires_at DATETIME NOT NULL, used_at DATETIME)"))
    Auth.create_tables(engine)
    Auth.create_tables(engine)  # idempotent
    cols = {c["name"] for c in inspect(engine).get_columns("auth_tokens")}
    assert {"password_hash", "name", "lang"} <= cols
    engine.dispose()
