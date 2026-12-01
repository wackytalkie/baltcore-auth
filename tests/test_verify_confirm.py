"""Sign-up confirmation with the sign-up password (N1), names from the token (N2),
links refused while another account is logged in (N3)."""
from __future__ import annotations

import re

from baltcore_auth import mail, passwords

from .conftest import (GOOD_PW, OTHER_PW, add_account, confirm_signup, esc, fr, mail_link, mail_text, open_link,
                       password_login, post_form, session_data)

V = "victim@example.org"
ATTACKER_PW = "Attacker-Pass-991"
VICTIM_PW = "Victim-Own-Pass-55"


def signup(client, name, password, email=V):
    return post_form(client, "/auth/signup", {"name": name, "email": email, "password": password,
                                              "confirm": password}, captcha=True)


def verify_links(site, email=V):
    return [mail_link(m, "verify") for m in site.outbox.to(email) if "/auth/verify/" in mail_text(m)]


# --------------------------------------------------------------------------- N1

def test_confirmation_page_content(site_b):
    signup(site_b.client(), "Sam Lee", VICTIM_PW)
    c = site_b.client()
    r = open_link(c, verify_links(site_b)[0])
    assert r.status_code == 200
    assert esc("Confirmez votre adresse") in r.text
    assert esc("Pour terminer, saisissez le mot de passe choisi lors de l'inscription.") in r.text
    assert "Sam Lee" in r.text and V in r.text and ">SL<" in r.text
    assert 'name="password"' in r.text and 'name="confirm"' not in r.text
    assert 'name="altcha"' not in r.text  # no captcha on this page
    assert esc("Confirmer") in r.text and 'action="/auth/verify"' in r.text
    assert site_b.account(V).status == "pending"


def test_get_alone_confirms_nothing(site_b):
    """Mail scanners / link previews only GET: nothing is activated."""
    signup(site_b.client(), "Jo", VICTIM_PW)
    link = verify_links(site_b)[0]
    for _ in range(3):
        site_b.client().get(link)
    assert site_b.account(V).status == "pending"
    assert confirm_signup(site_b.client(), link, VICTIM_PW).status_code == 200
    assert site_b.account(V).status == "active"


def test_attacker_link_cannot_be_confirmed_by_victim(site_b):
    signup(site_b.client(), "Evil", ATTACKER_PW)
    signup(site_b.client(), "Victim", VICTIM_PW)
    attacker_link, victim_link = verify_links(site_b)
    c = site_b.client()
    r = confirm_signup(c, attacker_link, VICTIM_PW)  # victim clicks the older (attacker's) mail
    assert r.status_code == 401 and fr("auth.err.password_incorrect") in r.text
    assert site_b.account(V).status == "pending"
    assert confirm_signup(site_b.client(), victim_link, VICTIM_PW).status_code == 200
    assert password_login(site_b.client(), V, VICTIM_PW).status_code == 303
    assert password_login(site_b.client(), V, ATTACKER_PW).status_code == 401
    assert site_b.client().get(attacker_link).status_code == 410


def test_wrong_password_counts_toward_lockout(site_b, clock):
    signup(site_b.client(), "Jo", VICTIM_PW)
    link = verify_links(site_b)[0]
    c = site_b.client()
    open_link(c, link)
    for i in range(5):
        r = post_form(c, "/auth/verify", {"password": f"wrong-password-{i}"})
        assert r.status_code == 401
    r = post_form(c, "/auth/verify", {"password": VICTIM_PW})
    assert r.status_code == 429 and fr("auth.err.too_many", minutes=15) in r.text
    assert site_b.account(V).status == "pending"
    clock.advance(minutes=15, seconds=1)
    assert post_form(c, "/auth/verify", {"password": VICTIM_PW}).status_code == 200
    assert site_b.account(V).status == "active"


def test_wrong_password_counts_toward_ip_limit(make_site):
    site = make_site("B", ip_limit=4)
    signup(site.client(), "Jo", VICTIM_PW)  # sign-up POST counts (1)
    c = site.client()
    open_link(c, verify_links(site)[0])
    for _ in range(3):
        assert post_form(c, "/auth/verify", {"password": "nope-nope-nope"}).status_code == 401
    r = post_form(c, "/auth/verify", {"password": VICTIM_PW})
    assert r.status_code == 429 and fr("auth.err.too_many", minutes=15) in r.text


def test_verify_post_runs_argon2_once(site_b, monkeypatch):
    signup(site_b.client(), "Jo", VICTIM_PW)
    c = site_b.client()
    open_link(c, verify_links(site_b)[0])
    calls = []
    original = passwords.verify_password
    monkeypatch.setattr(passwords, "verify_password", lambda h, p: (calls.append(h), original(h, p))[1])
    post_form(c, "/auth/verify", {"password": "wrong-password-1"})
    assert len(calls) == 1


def test_verify_post_without_parked_link(site_b):
    assert post_form(site_b.client(), "/auth/verify", {"password": "x"}).status_code == 410
    assert site_b.client().get("/auth/verify").status_code == 410


def test_verify_csrf(site_b):
    signup(site_b.client(), "Jo", VICTIM_PW)
    c = site_b.client()
    open_link(c, verify_links(site_b)[0])
    r = c.post("/auth/verify", data={"password": VICTIM_PW, "csrf_token": "x"})
    assert r.status_code == 403 and site_b.account(V).status == "pending"


def test_legacy_token_without_password_cannot_confirm(site_b):
    from baltcore_auth import tokens
    from baltcore_auth.models import Account
    add_account(site_b, V, password=None, status="pending")
    with site_b.db() as db:
        raw = tokens.create(db, db.get(Account, site_b.account(V).id), "verify",
                            site_b.config.verify_ttl, site_b.auth.now())
        db.commit()
    r = confirm_signup(site_b.client(), f"/auth/verify/{raw}", "")
    assert r.status_code == 401
    assert site_b.account(V).status == "pending"


# --------------------------------------------------------------------------- N2

def test_verify_mail_greets_with_that_signups_name(site_b):
    signup(site_b.client(), "Evil Name", ATTACKER_PW)
    signup(site_b.client(), "Real Person", VICTIM_PW)
    first, second = [m for m in site_b.outbox.to(V)]
    assert "Evil Name" in mail_text(first) and "Real Person" not in mail_text(first)
    assert "Real Person" in mail_text(second) and "Evil Name" not in mail_text(second)
    assert site_b.account(V).name == ""


def test_reset_activating_pending_uses_local_part(site_b):
    signup(site_b.client(), "Evil Name", ATTACKER_PW)
    post_form(site_b.client(), "/auth/forgot", {"email": V}, captcha=True)
    msg = site_b.outbox.last(V)
    assert "Evil Name" not in mail_text(msg)
    c = site_b.client()
    open_link(c, mail_link(msg, "reset"))
    assert post_form(c, "/auth/reset", {"password": OTHER_PW, "confirm": OTHER_PW}).status_code == 303
    acc = site_b.account(V)
    assert acc.status == "active" and acc.name == "victim"


def test_google_activating_pending_uses_google_name(make_site, google_login):
    site = make_site("B", google_client_id="x", google_client_secret="y")
    signup(site.client(), "Evil Name", ATTACKER_PW)
    google_login(site.client(), V, "/auth/google/callback", name="Real Victim")
    assert site.account(V).name == "Real Victim"


# --------------------------------------------------------------------------- N3

def logged_in(site, email):
    add_account(site, email)
    c = site.client()
    assert password_login(c, email, GOOD_PW).status_code == 303
    return c


def test_links_refused_while_other_account_logged_in(site_a):
    c = logged_in(site_a, "me@school.example")
    with site_a.db() as db:
        site_a.auth.import_invites(db, "new@school.example", "fr")
    invite = mail_link(site_a.outbox.last("new@school.example"), "invite")
    other_id = add_account(site_a, "other@school.example")
    with site_a.db() as db:
        reset = site_a.auth.new_link(db, other_id).replace("http://testserver", "")
    for link in (invite, reset):
        r = c.get(link, follow_redirects=False)
        assert r.status_code == 409
        assert esc("Vous êtes connecté avec un autre compte. Déconnectez-vous puis rouvrez le lien.") in r.text
        assert 'action="/auth/logout"' in r.text and 'name="csrf_token"' in r.text
        assert r.headers["cache-control"] == "no-store"
        assert "auth_link" not in session_data(c)
    # the logout button works (CSRF token from the page), then the link can be opened
    token = re.search(r'name="csrf_token" value="([^"]+)"', r.text).group(1)
    assert c.post("/auth/logout", data={"csrf_token": token}, follow_redirects=False).status_code == 303
    r = c.get(invite, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/auth/invite"


def test_verify_link_refused_while_logged_in(make_site):
    site = make_site("B")
    signup(site.client(), "Jo", VICTIM_PW)
    c = logged_in(site, "me@example.org")
    assert c.get(verify_links(site)[0], follow_redirects=False).status_code == 409


def test_own_reset_link_allowed_while_logged_in(site_a):
    c = logged_in(site_a, "me@school.example")
    with site_a.db() as db:
        link = site_a.auth.new_link(db, site_a.account("me@school.example").id).replace("http://testserver", "")
    r = c.get(link, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/auth/reset"


def test_wrong_account_page_in_all_languages(site_a):
    c = logged_in(site_a, "me@school.example")
    other_id = add_account(site_a, "other@school.example")
    for lang in ("fr", "lt", "en"):
        with site_a.db() as db:
            link = site_a.auth.new_link(db, other_id).replace("http://testserver", "")
        c.cookies.set("lang", lang)
        r = c.get(link)
        assert r.status_code == 409 and f'<html lang="{lang}">' in r.text
        assert not re.search(r"\bauth\.[a-z_]+\.[a-z_]", r.text)


def _signup_in(site, lang, name, password):
    c = site.client()
    c.cookies.set("lang", lang)
    return signup(c, name, password)


def test_language_bound_to_the_signup_link(site_b):
    _signup_in(site_b, "en", "Evil", ATTACKER_PW)
    _signup_in(site_b, "lt", "Victim", VICTIM_PW)
    attacker_mail, victim_mail = site_b.outbox.to(V)
    assert attacker_mail["Subject"] == mail.translator("en")("auth.mail.verify.subject", site_name="Baltcore")
    assert victim_mail["Subject"] == mail.translator("lt")("auth.mail.verify.subject", site_name="Baltcore")
    assert site_b.account(V).lang == "fr"  # pending: default language, not an unconfirmed sign-up's
    # a mail sent to the pending account before confirmation (forgot) is not in the attacker's language
    post_form(site_b.client(), "/auth/forgot", {"email": V}, captcha=True)
    assert site_b.outbox.last(V)["Subject"] == mail.translator("fr")("auth.mail.reset.subject",
                                                                     site_name="Baltcore")
    assert confirm_signup(site_b.client(), mail_link(victim_mail, "verify"), VICTIM_PW).status_code == 200
    assert site_b.account(V).lang == "lt"


def test_google_activation_of_pending_takes_request_language(make_site, google_login):
    site = make_site("B", google_client_id="x", google_client_secret="y")
    _signup_in(site, "en", "Evil", ATTACKER_PW)
    c = site.client()
    c.cookies.set("lang", "lt")
    google_login(c, V, "/auth/google/callback")
    assert site.account(V).lang == "lt"
