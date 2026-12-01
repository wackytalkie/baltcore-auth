"""Open sign-up and e-mail confirmation (SPEC §6 sign-up / verify)."""
from __future__ import annotations

import re

from .conftest import (GOOD_PW, OTHER_PW, add_account, esc, fr, mail_link, mail_text, password_login,
                       post_form, session_data)

J = "sam.lee@example.org"


def signup(client, name="Sam Lee", email=J, password=GOOD_PW, confirm=None, captcha=True):
    return post_form(client, "/auth/signup",
                     {"name": name, "email": email, "password": password,
                      "confirm": password if confirm is None else confirm}, captcha=captcha)


def test_signup_disabled_is_404(site_a):
    c = site_a.client()
    assert c.get("/auth/signup").status_code == 404
    assert post_form(c, "/auth/signup", {"email": "x@school.example"}).status_code == 404


def test_signup_page(site_b):
    r = site_b.client().get("/auth/signup")
    assert r.status_code == 200
    assert esc("Créer le compte") in r.text
    assert esc("Un lien de confirmation sera envoyé à votre adresse e-mail.") in r.text
    assert "/auth/google" not in r.text


def test_signup_page_google_variant(make_site):
    site = make_site("B", google_client_id="cid", google_client_secret="sec")
    r = site.client().get("/auth/signup")
    assert 'href="/auth/google"' in r.text
    assert esc("S'inscrire avec Google") in r.text


def test_signup_full_flow(site_b):
    c = site_b.client()
    c.cookies.set("lang", "lt")
    r = signup(c)
    assert r.status_code == 200
    assert J in r.text and '<html lang="lt">' in r.text  # sent page [20], in the visitor's language
    acc = site_b.account(J)
    assert acc.status == "pending" and acc.lang == "fr" and acc.name == ""  # name/lang live on the token
    msg = site_b.outbox.last(J)
    path = mail_link(msg, "verify")
    # pending accounts cannot log in yet
    assert password_login(site_b.client(), J, GOOD_PW).status_code == 401
    vc = site_b.client()
    r = vc.get(path)  # parks the link, shows the confirmation page — does NOT activate
    assert r.status_code == 200 and site_b.account(J).status == "pending"
    r = post_form(vc, "/auth/verify", {"password": GOOD_PW})
    assert r.status_code == 200
    assert esc("Adresse confirmée") in r.text
    assert "auth_uid" not in session_data(vc)  # no auto-login (screen 22: "Se connecter")
    acc = site_b.account(J)
    assert acc.status == "active" and acc.email_verified_at is not None and acc.name == "Sam Lee"
    assert acc.lang == "lt"  # language of the confirmed sign-up
    assert site_b.client().get(path).status_code == 410  # single use
    assert password_login(site_b.client(), J, GOOD_PW).status_code == 303


def test_verify_link_expires(site_b, clock):
    signup(site_b.client())
    path = mail_link(site_b.outbox.last(J), "verify")
    clock.advance(hours=24, seconds=1)
    assert site_b.client().get(path).status_code == 410


def test_identical_response_for_existing(site_b):
    add_account(site_b, "active@example.org")
    add_account(site_b, "invited@example.org", password=None, status="invited")
    add_account(site_b, "pending@example.org", status="pending")
    texts = []
    for email in ("new@example.org", "active@example.org", "invited@example.org", "pending@example.org"):
        r = signup(site_b.client(), email=email)
        assert r.status_code == 200 and esc("Confirmez votre adresse") in r.text
        texts.append(re.sub(r'value="[^"]*"', "", r.text.replace(email, "EMAIL")))
    assert len(set(texts)) == 1
    # active + invited: "already registered" notice; pending: verify mail again; new: verify mail
    assert "/auth/verify/" in mail_text(site_b.outbox.last("new@example.org"))
    for email in ("active@example.org", "invited@example.org"):
        msg = site_b.outbox.last(email)
        assert "/auth/verify/" not in mail_text(msg)
        assert "http://testserver/login" in mail_text(msg) and "http://testserver/auth/forgot" in mail_text(msg)
    assert "/auth/verify/" in mail_text(site_b.outbox.last("pending@example.org"))
    # no account was replaced, the active password is untouched
    assert password_login(site_b.client(), "active@example.org", GOOD_PW).status_code == 303


def test_existing_account_password_not_changed_by_signup(site_b):
    add_account(site_b, J)
    signup(site_b.client(), password=OTHER_PW)
    assert password_login(site_b.client(), J, OTHER_PW).status_code == 401
    assert password_login(site_b.client(), J, GOOD_PW).status_code == 303


def test_signup_validation_errors(site_b):
    c = site_b.client()
    r = signup(c, name="", email="bad", password="short", confirm="other")
    assert r.status_code == 400
    assert fr("auth.err.name_required") in r.text
    assert fr("auth.err.email_invalid") in r.text
    assert fr("auth.err.pw_too_short", n=10) in r.text
    assert fr("auth.err.pw_mismatch") in r.text
    r = signup(c, email=J, password="sam.lee", confirm="sam.lee")
    assert fr("auth.err.pw_is_email") in r.text
    r = signup(c, password="iloveyou123", confirm="iloveyou123")
    assert fr("auth.err.pw_common") in r.text
    assert 'value="Sam Lee"' in r.text and f'value="{J}"' in r.text  # values kept
    assert site_b.account(J) is None and site_b.outbox.messages == []


def test_signup_captcha_required(site_b):
    r = signup(site_b.client(), captcha=False)
    assert r.status_code == 400 and fr("auth.err.captcha") in r.text
    assert site_b.account(J) is None


def test_signup_csrf(site_b):
    c = site_b.client()
    c.get("/auth/signup")
    r = c.post("/auth/signup", data={"name": "J", "email": J, "password": GOOD_PW, "confirm": GOOD_PW,
                                     "csrf_token": "x"}, follow_redirects=False)
    assert r.status_code == 403 and site_b.account(J) is None


def test_signup_domain_restricted(make_site):
    site = make_site("B", allowed_domains=("school.example",))
    r = signup(site.client(), email=J)
    assert r.status_code == 400 and fr("auth.err.domain") in r.text
    assert signup(site.client(), email="ok@school.example").status_code == 200


def test_signup_privileged_silently_ignored(make_site):
    site = make_site("B", privileged_emails=lambda e: e == "root@example.org")
    r = signup(site.client(), email="root@example.org")
    assert r.status_code == 200
    assert site.account("root@example.org") is None and site.outbox.messages == []


def test_unverified_purged_after_7_days(site_b, clock):
    signup(site_b.client())
    path = mail_link(site_b.outbox.last(J), "verify")
    clock.advance(days=7, seconds=1)
    with site_b.db() as db:
        site_b.auth.purge(db)
    assert site_b.account(J) is None
    assert site_b.client().get(path).status_code == 410
    assert signup(site_b.client()).status_code == 200  # the address can be used again
    assert site_b.account(J).status == "pending"


def test_logged_in_signup_page_redirects(site_b):
    add_account(site_b, J)
    c = site_b.client()
    password_login(c, J, GOOD_PW)
    assert c.get("/auth/signup", follow_redirects=False).status_code == 303
