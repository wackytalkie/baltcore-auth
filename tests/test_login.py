"""Password login, lockout, IP limit, sessions, logout (SPEC §6, §9, §10)."""
from __future__ import annotations

from .conftest import (ADMIN, fr, GOOD_PW, OTHER_PW, add_account, password_login, post_form, session_data,
                       solve_captcha)

T = "alex.martin@school.example"


def test_login_page_site_a_index(site_a):
    c = site_a.client()
    r = c.get("/")
    assert r.status_code == 200
    assert fr("auth.login.heading") in r.text
    assert 'name="csrf_token"' in r.text and 'name="altcha"' in r.text
    assert 'href="/auth/google"' in r.text  # Google available and enabled
    assert "/auth/signup" not in r.text  # sign-up disabled on A
    assert session_data(c).get("auth_csrf")


def test_login_page_hides_google_when_toggle_off(site_a):
    site_a.toggles["google"] = False
    r = site_a.client().get("/")
    assert 'href="/auth/google"' not in r.text


def test_login_page_site_b(site_b):
    c = site_b.client()
    r = c.get("/login")
    assert r.status_code == 200
    assert "/auth/google" not in r.text  # Google not configured
    assert 'href="/auth/signup"' in r.text
    assert c.get("/auth/login", follow_redirects=False).headers["location"] == "/login"


def test_login_success_and_session_fixation(site_a):
    add_account(site_a, T)
    c = site_a.client()
    c.get("/")
    before = session_data(c)
    before_csrf = before["auth_csrf"]
    r = password_login(c, T, GOOD_PW)
    assert r.status_code == 303 and r.headers["location"] == "/"
    data = session_data(c)
    assert data["auth_uid"] and data["auth_ver"] == 0
    assert data.get("auth_csrf") != before_csrf  # whole session was cleared
    assert "HOME " + T in c.get("/").text
    assert site_a.logins == [T]
    acc = site_a.account(T)
    assert acc.last_login_at is not None


def test_login_email_case_insensitive(site_b):
    add_account(site_b, "sam.lee@example.org")
    r = password_login(site_b.client(), "  SAM.LEE@EXAMPLE.ORG ", GOOD_PW)
    assert r.status_code == 303


def test_logged_in_user_redirected_from_login_page(site_b):
    add_account(site_b, "sam.lee@example.org")
    c = site_b.client()
    password_login(c, "sam.lee@example.org", GOOD_PW)
    r = c.get("/login", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/"


def _bad(r):
    assert r.status_code == 401
    assert fr("auth.err.bad_credentials") in r.text


def test_generic_error_for_every_failure(site_a):
    add_account(site_a, T)
    add_account(site_a, "invited@school.example", password=None, status="invited")
    add_account(site_a, "pending@school.example", status="pending")
    add_account(site_a, "blocked@school.example", blocked=True)
    add_account(site_a, ADMIN)  # privileged: password login always refused
    c = site_a.client()
    _bad(password_login(c, "nobody@school.example", GOOD_PW))
    _bad(password_login(c, T, OTHER_PW))
    _bad(password_login(c, "invited@school.example", GOOD_PW))
    _bad(password_login(c, "pending@school.example", GOOD_PW))
    _bad(password_login(c, "blocked@school.example", GOOD_PW))
    _bad(password_login(c, ADMIN, GOOD_PW))
    _bad(password_login(c, "not-an-email", GOOD_PW))
    assert "auth_uid" not in session_data(c)


def test_error_keeps_email_value(site_a):
    r = password_login(site_a.client(), "x@school.example", "whatever-pass")
    assert 'value="x@school.example"' in r.text


def test_captcha_required_before_credentials(site_a):
    add_account(site_a, T)
    c = site_a.client()
    r = post_form(c, "/auth/login", {"email": T, "password": GOOD_PW})  # no captcha
    assert r.status_code == 400
    assert fr("auth.err.captcha") in r.text
    r = post_form(c, "/auth/login", {"email": T, "password": GOOD_PW, "altcha": "garbage"})
    assert r.status_code == 400
    # captcha failures are not password failures (no lockout progress)
    for _ in range(6):
        post_form(c, "/auth/login", {"email": T, "password": OTHER_PW, "altcha": "x"})
    assert password_login(c, T, GOOD_PW).status_code == 303


def test_csrf_required(site_a):
    add_account(site_a, T)
    c = site_a.client()
    c.get("/")
    r = c.post("/auth/login", data={"email": T, "password": GOOD_PW, "altcha": solve_captcha(c)},
               follow_redirects=False)
    assert r.status_code == 403
    assert fr("auth.denied.csrf") in r.text
    r = c.post("/auth/login", data={"email": T, "password": GOOD_PW, "altcha": solve_captcha(c),
                                    "csrf_token": "wrong"}, follow_redirects=False)
    assert r.status_code == 403
    assert "auth_uid" not in session_data(c)


def test_lockout_after_five_failures(site_a, clock):
    add_account(site_a, T)
    c = site_a.client()
    for _ in range(4):
        _bad(password_login(c, T, OTHER_PW))
    _bad(password_login(c, T, OTHER_PW))  # 5th failure: still the generic message
    # now locked: lock message regardless of password correctness
    r = password_login(c, T, GOOD_PW)
    assert r.status_code == 429
    assert fr("auth.err.locked_title") in r.text
    assert fr("auth.err.bad_credentials") not in r.text
    r = password_login(c, T, OTHER_PW)
    assert r.status_code == 429
    clock.advance(minutes=14)
    assert password_login(c, T, GOOD_PW).status_code == 429
    clock.advance(minutes=1, seconds=1)
    r = password_login(c, T, GOOD_PW)
    assert r.status_code == 303


def test_lock_counts_failures_within_window_only(site_a, clock):
    add_account(site_a, T)
    c = site_a.client()
    for _ in range(4):
        password_login(c, T, OTHER_PW)
    clock.advance(minutes=16)
    password_login(c, T, OTHER_PW)  # 5 failures but spread over > 15 min
    assert password_login(c, T, GOOD_PW).status_code == 303


def test_successful_login_clears_failures(site_a):
    add_account(site_a, T)
    c = site_a.client()
    for _ in range(4):
        password_login(c, T, OTHER_PW)
    assert password_login(c, T, GOOD_PW).status_code == 303
    c2 = site_a.client()
    for _ in range(4):
        _bad(password_login(c2, T, OTHER_PW))
    assert password_login(c2, T, GOOD_PW).status_code == 303


def test_lock_is_per_account(site_a):
    add_account(site_a, T)
    add_account(site_a, "other@school.example")
    c = site_a.client()
    for _ in range(5):
        password_login(c, T, OTHER_PW)
    assert password_login(c, "other@school.example", GOOD_PW).status_code == 303


def test_ip_limit(make_site, clock):
    site = make_site("A", ip_limit=3)
    add_account(site, T)
    c = site.client()
    for _ in range(3):
        _bad(password_login(c, T, OTHER_PW))
    r = password_login(c, T, GOOD_PW)
    assert r.status_code == 429
    assert fr("auth.err.locked_title") in r.text
    # forgot and signup POSTs count too and get 429
    r = post_form(c, "/auth/forgot", {"email": T}, captcha=True)
    assert r.status_code == 429 and fr("auth.err.too_many", minutes=15) in r.text
    clock.advance(minutes=16)
    assert password_login(c, T, GOOD_PW).status_code == 303


def test_ip_limit_counts_signup(make_site):
    site = make_site("B", ip_limit=2)
    c = site.client()
    post_form(c, "/auth/forgot", {"email": "a@example.org"}, captcha=True)
    post_form(c, "/auth/signup", {"name": "", "email": "", "password": "", "confirm": ""})
    r = post_form(c, "/auth/signup", {"name": "A", "email": "a@example.org", "password": GOOD_PW,
                                      "confirm": GOOD_PW}, captcha=True)
    assert r.status_code == 429 and fr("auth.err.too_many", minutes=15) in r.text


def test_rehash_on_login(site_b, monkeypatch):
    from argon2 import PasswordHasher

    from baltcore_auth import passwords
    from baltcore_auth.models import Account

    weak = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1).hash(GOOD_PW)
    with site_b.factory() as db:
        db.add(Account(email="old@example.org", name="Old", status="active", password_hash=weak))
        db.commit()
    assert passwords.needs_rehash(weak)
    assert password_login(site_b.client(), "old@example.org", GOOD_PW).status_code == 303
    new_hash = site_b.account("old@example.org").password_hash
    assert new_hash != weak and new_hash.startswith("$argon2id$") and not passwords.needs_rehash(new_hash)


def test_logout_kills_all_sessions(site_b):
    add_account(site_b, "sam.lee@example.org")
    c1, c2 = site_b.client(), site_b.client()
    password_login(c1, "sam.lee@example.org", GOOD_PW)
    password_login(c2, "sam.lee@example.org", GOOD_PW)
    r = post_form(c1, "/auth/logout", {})
    assert r.status_code == 303 and r.headers["location"] == "/login"
    assert session_data(c1) == {}
    assert "PUBLIC HOME" in c2.get("/").text
    assert "auth_uid" not in session_data(c2)  # stale keys cleared


def test_logout_requires_csrf(site_b):
    add_account(site_b, "sam.lee@example.org")
    c = site_b.client()
    password_login(c, "sam.lee@example.org", GOOD_PW)
    r = c.post("/auth/logout", data={"csrf_token": "nope"}, follow_redirects=False)
    assert r.status_code == 403
    assert "HOME sam.lee@example.org" in c.get("/").text


def test_blocked_account_session_dies(site_a):
    acc_id = add_account(site_a, T)
    c = site_a.client()
    password_login(c, T, GOOD_PW)
    with site_a.db() as db:
        site_a.auth.block(db, acc_id)
    assert fr("auth.login.heading") in c.get("/").text
    with site_a.db() as db:
        site_a.auth.unblock(db, acc_id)
    assert fr("auth.login.heading") in c.get("/").text  # version bumped: must log in again
    assert password_login(c, T, GOOD_PW).status_code == 303


def test_tampered_session_uid(site_a):
    add_account(site_a, T)
    c = site_a.client()
    password_login(c, T, GOOD_PW)
    with site_a.db() as db:
        from sqlalchemy import update

        from baltcore_auth.models import Account
        db.execute(update(Account).values(session_version=Account.session_version + 1))
        db.commit()
    assert fr("auth.login.heading") in c.get("/").text


def test_domain_field_not_required_for_login_on_b(site_b):
    add_account(site_b, "x@anything.example")
    assert password_login(site_b.client(), "x@anything.example", GOOD_PW).status_code == 303


def _set_email(site, old: str, new: str) -> None:
    from sqlalchemy import update

    from baltcore_auth.models import Account
    with site.db() as db:
        db.execute(update(Account).where(Account.email == old).values(email=new))
        db.commit()


def test_session_dropped_when_domain_no_longer_allowed(site_a):
    add_account(site_a, T)
    c = site_a.client()
    password_login(c, T, GOOD_PW)
    assert "HOME " + T in c.get("/").text
    _set_email(site_a, T, "alex@example.org")
    assert fr("auth.login.heading") in c.get("/").text
    assert "auth_uid" not in session_data(c) and "auth_ver" not in session_data(c)
    assert c.get("/auth/account", follow_redirects=False).status_code == 303
    _set_email(site_a, "alex@example.org", T)
    assert fr("auth.login.heading") in c.get("/").text  # keys were cleared: stays logged out


def test_password_login_refused_outside_allowed_domains(site_a):
    add_account(site_a, "old@example.org")
    r = password_login(site_a.client(), "old@example.org", GOOD_PW)
    assert r.status_code == 401 and fr("auth.err.bad_credentials") in r.text


def test_privileged_session_survives_domain_check(site_a, google_login):
    c = site_a.client()
    google_login(c, ADMIN)
    assert "HOME " + ADMIN in c.get("/").text
    assert "HOME " + ADMIN in c.get("/").text


def test_no_domain_check_when_allowed_domains_empty(site_b):
    add_account(site_b, "any@whatever.example")
    c = site_b.client()
    password_login(c, "any@whatever.example", GOOD_PW)
    assert "HOME any@whatever.example" in c.get("/").text
