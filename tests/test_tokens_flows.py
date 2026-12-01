"""Invitation, reset, forgot-password and one-time tokens (SPEC §4, §6)."""
from __future__ import annotations

from sqlalchemy import select

from baltcore_auth.models import Token
from baltcore_auth.tokens import hash_token

from .conftest import (ADMIN, GOOD_PW, esc, form_path, open_link, OTHER_PW, add_account, fr, mail_link, password_login, post_form,
                       session_data)

T = "alex.martin@school.example"


def invite(site, text: str = f"{T}; Alex Martin", lang: str = "fr"):
    with site.db() as db:
        return site.auth.import_invites(db, text, lang)


def set_pw(client, path: str, password: str = GOOD_PW, confirm: str | None = None):
    """Open the one-time link, then submit the token-less form it redirects to."""
    open_link(client, path)
    return post_form(client, form_path(path),
                     {"password": password, "confirm": password if confirm is None else confirm})


# --------------------------------------------------------------------------- invite

def test_invite_page_and_activation(site_a):
    invite(site_a)
    path = mail_link(site_a.outbox.last(T), "invite")
    c = site_a.client()
    r = c.get(path)
    assert r.status_code == 200
    assert "Alex Martin" in r.text and T in r.text and ">AM<" in r.text
    assert esc("Activer mon compte") in r.text
    r = set_pw(c, path)
    assert r.status_code == 303 and r.headers["location"] == "/"
    assert "HOME " + T in c.get("/").text
    acc = site_a.account(T)
    assert acc.status == "active" and acc.password_hash.startswith("$argon2id$")
    assert acc.email_verified_at and acc.password_changed_at
    assert site_a.logins == [T]
    # single use
    assert site_a.client().get(path).status_code == 410
    assert set_pw(site_a.client(), path).status_code == 410
    # and the new password works
    assert password_login(site_a.client(), T, GOOD_PW).status_code == 303


def test_invite_password_errors(site_a):
    invite(site_a)
    path = mail_link(site_a.outbox.last(T), "invite")
    c = site_a.client()
    r = set_pw(c, path, "short")
    assert r.status_code == 400 and fr("auth.err.pw_too_short", n=10) in r.text
    r = set_pw(c, path, "x" * 129)
    assert r.status_code == 400 and fr("auth.err.pw_too_long", max=128) in r.text
    r = set_pw(c, path, T.upper())
    assert r.status_code == 400 and fr("auth.err.pw_is_email") in r.text
    r = set_pw(c, path, "alex.martin")
    assert r.status_code == 400 and fr("auth.err.pw_is_email") in r.text
    r = set_pw(c, path, "Password123")
    assert r.status_code == 400 and fr("auth.err.pw_common") in r.text
    r = set_pw(c, path, GOOD_PW, OTHER_PW)
    assert r.status_code == 400 and fr("auth.err.pw_mismatch") in r.text
    assert site_a.account(T).status == "invited"
    assert set_pw(c, path).status_code == 303  # token still valid after errors


def test_invite_csrf(site_a):
    invite(site_a)
    path = mail_link(site_a.outbox.last(T), "invite")
    c = site_a.client()
    c.get(path)
    r = c.post(form_path(path), data={"password": GOOD_PW, "confirm": GOOD_PW, "csrf_token": "bad"}, follow_redirects=False)
    assert r.status_code == 403
    assert site_a.account(T).status == "invited"


def test_invite_expiry(site_a, clock):
    invite(site_a)
    path = mail_link(site_a.outbox.last(T), "invite")
    clock.advance(days=7, seconds=1)
    r = site_a.client().get(path)
    assert r.status_code == 410
    assert esc("Lien expiré ou déjà utilisé") in r.text
    assert 'href="/auth/forgot"' in r.text
    with site_a.db() as db:
        acc = site_a.auth.get_by_email(db, T)
        assert site_a.auth.status(acc).status == "invite_expired"


def test_unknown_and_garbage_tokens(site_a):
    c = site_a.client()
    for p in ("/auth/invite/nope", "/auth/reset/nope", "/auth/verify/nope", "/auth/invite/" + "a" * 300):
        assert c.get(p).status_code == 410


def test_token_purpose_is_enforced(site_a):
    invite(site_a)
    raw = mail_link(site_a.outbox.last(T), "invite").rsplit("/", 1)[1]
    c = site_a.client()
    assert c.get("/auth/reset/" + raw).status_code == 410
    assert c.get("/auth/verify/" + raw).status_code == 410
    assert c.get("/auth/invite/" + raw).status_code == 200


def test_tokens_stored_hashed_only(site_a):
    invite(site_a)
    raw = mail_link(site_a.outbox.last(T), "invite").rsplit("/", 1)[1]
    with site_a.db() as db:
        rows = db.scalars(select(Token)).all()
        assert len(rows) == 1
        assert rows[0].token_hash == hash_token(raw) and raw not in rows[0].token_hash
        assert len(raw) >= 43


def test_new_invite_invalidates_old(site_a):
    invite(site_a)
    old = mail_link(site_a.outbox.last(T), "invite")
    acc = site_a.account(T)
    with site_a.db() as db:
        assert site_a.auth.resend_invite(db, acc.id) is True
    new = mail_link(site_a.outbox.last(T), "invite")
    assert old != new
    c = site_a.client()
    assert c.get(old).status_code == 410
    assert c.get(new).status_code == 200


def test_blocked_invited_cannot_use_link(site_a):
    invite(site_a)
    path = mail_link(site_a.outbox.last(T), "invite")
    with site_a.db() as db:
        site_a.auth.block(db, site_a.account(T).id)
    assert site_a.client().get(path).status_code == 410


# --------------------------------------------------------------------------- forgot / reset

def forgot(client, email: str):
    return post_form(client, "/auth/forgot", {"email": email}, captcha=True)


def test_forgot_page(site_a):
    r = site_a.client().get("/auth/forgot")
    assert r.status_code == 200 and 'name="altcha"' in r.text and 'name="email"' in r.text


def test_forgot_same_response_for_everyone(site_a):
    add_account(site_a, T)
    add_account(site_a, "blocked@school.example", blocked=True)
    add_account(site_a, ADMIN, password=None)
    bodies = []
    for email in (T, "nobody@school.example", "blocked@school.example", ADMIN):
        c = site_a.client()
        r = forgot(c, email)
        assert r.status_code == 200
        bodies.append(r.text.replace(email, "EMAIL").replace(c.cookies.get("session") or "", ""))
    import re
    norm = [re.sub(r'name="csrf_token" value="[^"]+"', "", b) for b in bodies]
    assert len(set(norm)) == 1
    assert esc("Vérifiez votre boîte mail") in bodies[0]
    assert [m["To"] for m in site_a.outbox.messages] == [T]  # only the real active account got a mail


def test_forgot_reset_flow(site_a):
    acc_id = add_account(site_a, T)
    other = site_a.client()
    password_login(other, T, GOOD_PW)
    assert "HOME" in other.get("/").text
    c = site_a.client()
    forgot(c, T)
    msg = site_a.outbox.last(T)
    assert msg["Subject"] == fr("auth.mail.reset.subject", site_name="Demo diary").replace("&#39;", "'")
    path = mail_link(msg, "reset")
    r = c.get(path)
    assert r.status_code == 200 and esc("Nouveau mot de passe") in r.text
    r = set_pw(c, path, OTHER_PW)
    assert r.status_code == 303
    assert "HOME " + T in c.get("/").text
    assert session_data(c)["auth_ver"] == 1
    # every other session died
    assert fr("auth.login.heading") in other.get("/").text
    assert password_login(site_a.client(), T, OTHER_PW).status_code == 303
    assert password_login(site_a.client(), T, GOOD_PW).status_code == 401
    assert site_a.client().get(path).status_code == 410
    assert site_a.account(T).id == acc_id


def test_reset_expires_after_one_hour(site_a, clock):
    add_account(site_a, T)
    forgot(site_a.client(), T)
    path = mail_link(site_a.outbox.last(T), "reset")
    clock.advance(minutes=61)
    assert site_a.client().get(path).status_code == 410


def test_forgot_keeps_earlier_links_and_use_kills_the_rest(site_a):
    """Forgot only ADDS a link (SPEC §6); using any link invalidates all the account's other links."""
    acc_id = add_account(site_a, T)
    with site_a.db() as db:
        admin_link = site_a.auth.new_link(db, acc_id).replace("http://testserver", "")
    forgot(site_a.client(), T)
    first = mail_link(site_a.outbox.last(T), "reset")
    forgot(site_a.client(), T)
    second = mail_link(site_a.outbox.last(T), "reset")
    for link in (admin_link, first, second):
        assert site_a.client().get(link).status_code == 200
    assert set_pw(site_a.client(), second, OTHER_PW).status_code == 303
    for link in (admin_link, first, second):
        assert site_a.client().get(link).status_code == 410


def test_reset_unlocks_account(site_a):
    add_account(site_a, T)
    c = site_a.client()
    for _ in range(5):
        password_login(c, T, OTHER_PW)
    assert password_login(c, T, GOOD_PW).status_code == 429
    forgot(c, T)
    set_pw(c, mail_link(site_a.outbox.last(T), "reset"), OTHER_PW)
    assert password_login(site_a.client(), T, OTHER_PW).status_code == 303


def test_forgot_for_invited_adds_short_invite(site_a, clock):
    invite(site_a)
    first = mail_link(site_a.outbox.last(T), "invite")  # admin's 7-day invite
    forgot(site_a.client(), T)
    path = mail_link(site_a.outbox.last(T), "invite")
    assert path != first
    assert site_a.client().get(first).status_code == 200  # the admin's link stays valid
    clock.advance(minutes=59)
    assert site_a.client().get(path).status_code == 200
    clock.advance(minutes=2)
    assert site_a.client().get(path).status_code == 410
    assert site_a.client().get(first).status_code == 200


def test_forgot_for_pending_sends_reset_that_activates(site_b):
    """Pending (unconfirmed) account: the address owner gets a reset link and chooses the password."""
    add_account(site_b, "sam.lee@example.org", status="pending", password=None)
    forgot(site_b.client(), "sam.lee@example.org")
    link = mail_link(site_b.outbox.last("sam.lee@example.org"), "reset")
    assert set_pw(site_b.client(), link, OTHER_PW).status_code == 303
    acc = site_b.account("sam.lee@example.org")
    assert acc.status == "active" and acc.email_verified_at is not None
    assert password_login(site_b.client(), "sam.lee@example.org", OTHER_PW).status_code == 303


def test_forgot_errors(site_a):
    c = site_a.client()
    r = post_form(c, "/auth/forgot", {"email": T})
    assert r.status_code == 400 and fr("auth.err.captcha") in r.text
    r = post_form(c, "/auth/forgot", {"email": "not an email"}, captcha=True)
    assert r.status_code == 400 and fr("auth.err.email_invalid") in r.text
    r = c.post("/auth/forgot", data={"email": T}, follow_redirects=False)
    assert r.status_code == 403
    assert site_a.outbox.messages == []


def test_forgot_mail_failure_same_response(site_a):
    add_account(site_a, T)
    site_a.outbox.fail = True
    r = forgot(site_a.client(), T)
    assert r.status_code == 200 and esc("Vérifiez votre boîte mail") in r.text


def test_reset_for_privileged_or_blocked_refused(site_a):
    acc_id = add_account(site_a, T)
    forgot(site_a.client(), T)
    path = mail_link(site_a.outbox.last(T), "reset")
    with site_a.db() as db:
        site_a.auth.block(db, acc_id)
    assert site_a.client().get(path).status_code == 410
