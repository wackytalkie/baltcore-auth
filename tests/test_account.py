"""'Mon compte' page: profile + change password (SPEC §6 account)."""
from __future__ import annotations

from .conftest import (GOOD_PW, OTHER_PW, add_account, esc, fr, password_login, post_form, session_data)

T = "alex.martin@school.example"


def logged_in(site, email=T, **kw):
    add_account(site, email, **kw)
    c = site.client()
    assert password_login(c, email, GOOD_PW).status_code == 303
    return c


def change(c, current=GOOD_PW, password=OTHER_PW, confirm=None):
    return post_form(c, "/auth/account", {"current": current, "password": password,
                                          "confirm": password if confirm is None else confirm})


def test_requires_login(site_a):
    c = site_a.client()
    r = c.get("/auth/account", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/"
    r = post_form(c, "/auth/account", {"current": "x"})
    assert r.status_code == 303 and r.headers["location"] == "/"


def test_account_page(site_a):
    c = logged_in(site_a)
    r = c.get("/auth/account")
    assert r.status_code == 200
    assert esc("Mon compte") in r.text and "Alex Martin" in r.text and T in r.text
    assert esc("E-mail et mot de passe") in r.text
    assert esc("Changer le mot de passe") in r.text and 'name="current"' in r.text


def test_google_only_account_sees_profile_only(site_a, google_login):
    c = site_a.client()
    google_login(c, T)
    r = c.get("/auth/account")
    assert r.status_code == 200 and T in r.text
    assert 'name="current"' not in r.text
    r = change(c, current="")
    assert r.status_code == 303 and site_a.account(T).password_hash is None


def test_change_password_keeps_this_session_kills_others(site_a):
    c = logged_in(site_a)
    other = site_a.client()
    password_login(other, T, GOOD_PW)
    r = change(c)
    assert r.status_code == 303 and r.headers["location"] == "/auth/account?saved=1"
    r = c.get(r.headers["location"])
    assert esc("Mot de passe modifié.") in r.text
    assert session_data(c)["auth_ver"] == 1
    assert "HOME " + T in c.get("/").text
    assert fr("auth.login.heading") in other.get("/").text
    assert password_login(site_a.client(), T, OTHER_PW).status_code == 303
    assert site_a.account(T).password_changed_at is not None


def test_change_password_errors(site_a):
    c = logged_in(site_a)
    r = change(c, current="wrong-current-pw")
    assert r.status_code == 400 and fr("auth.err.current_password") in r.text
    r = change(c, password="short")
    assert r.status_code == 400 and fr("auth.err.pw_too_short", n=10) in r.text
    r = change(c, password=OTHER_PW, confirm=OTHER_PW + "x")
    assert r.status_code == 400 and fr("auth.err.pw_mismatch") in r.text
    r = change(c, password="1234567890")
    assert r.status_code == 400 and fr("auth.err.pw_common") in r.text
    assert password_login(site_a.client(), T, GOOD_PW).status_code == 303


def test_change_password_csrf(site_a):
    c = logged_in(site_a)
    r = c.post("/auth/account", data={"current": GOOD_PW, "password": OTHER_PW, "confirm": OTHER_PW,
                                      "csrf_token": "x"}, follow_redirects=False)
    assert r.status_code == 403
    assert password_login(site_a.client(), T, GOOD_PW).status_code == 303
