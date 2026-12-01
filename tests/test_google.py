"""Google OIDC rules (SPEC §6). ``fetch_claims`` is always mocked: no network."""
from __future__ import annotations

from urllib.parse import parse_qs, urlparse

from baltcore_auth import google as google_mod

from .conftest import ADMIN, GOOD_PW, fr, add_account, password_login, session_data

T = "alex.martin@school.example"


def denied(r, reason: str, status: int = 403):
    assert r.status_code == status, r.text
    assert fr(f"auth.denied.{reason}") in r.text
    return True


def test_redirect_to_google_with_state_and_nonce(site_a):
    site_a.auth.oauth.google.server_metadata.update({
        "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
        "token_endpoint": "https://oauth2.googleapis.com/token",
        "jwks_uri": "https://www.googleapis.com/oauth2/v3/certs",
        "issuer": "https://accounts.google.com",
        "_loaded_at": 1,
    })
    c = site_a.client()
    r = c.get("/auth/google", follow_redirects=False)
    assert r.status_code == 302
    loc = urlparse(r.headers["location"])
    assert loc.netloc == "accounts.google.com"
    q = parse_qs(loc.query)
    assert q["redirect_uri"] == ["http://testserver/auth/callback"]  # configurable callback path
    assert q["client_id"] == ["test-client-id"]
    assert "openid" in q["scope"][0] and "email" in q["scope"][0]
    assert q["state"][0] and q["nonce"][0]
    assert any(k.startswith("_state_google_") for k in session_data(c))


def test_redirect_works_even_when_toggle_off(site_a):
    """Privileged users bookmark /auth/google: it always starts the flow when the client is configured."""
    site_a.toggles["google"] = False
    site_a.auth.oauth.google.server_metadata.update({
        "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth", "_loaded_at": 1})
    assert site_a.client().get("/auth/google", follow_redirects=False).status_code == 302


def test_google_not_configured_is_404(site_b, google_login):
    c = site_b.client()
    assert c.get("/auth/google", follow_redirects=False).status_code == 404
    assert c.get("/auth/google/callback", follow_redirects=False).status_code == 404


def test_metadata_failure_is_oauth_error(site_a, monkeypatch):
    async def boom(*a, **kw):
        raise ConnectionError("no network")

    monkeypatch.setattr(site_a.auth.oauth.google, "authorize_redirect", boom)
    assert denied(site_a.client().get("/auth/google"), "oauth_error", 502)


def test_real_callback_without_state_is_oauth_error(site_a):
    # Unpatched fetch_claims: Authlib finds no state in the session -> error, no network call.
    r = site_a.client().get("/auth/callback", params={"code": "x", "state": "y"})
    assert denied(r, "oauth_error", 400)


def test_fetch_claims_failure(site_a, monkeypatch):
    async def boom(request, oauth):
        raise ValueError("bad token")

    monkeypatch.setattr(google_mod, "fetch_claims", boom)
    assert denied(site_a.client().get("/auth/callback"), "oauth_error", 400)


def test_new_teacher_created_and_logged_in(site_a, google_login):
    c = site_a.client()
    c.get("/")
    before = session_data(c)["auth_csrf"]
    r = google_login(c, T)
    assert r.status_code == 303 and r.headers["location"] == "/"
    assert "HOME " + T in c.get("/").text
    assert session_data(c).get("auth_csrf") != before  # session cleared on login
    acc = site_a.account(T)
    assert acc.status == "active" and acc.google_sub == "sub-" + T and acc.email_verified_at
    assert acc.password_hash is None and acc.name == "Alex Martin"
    assert site_a.logins == [T]


def test_missing_email_or_sub(site_a, google_login):
    assert denied(google_login(site_a.client(), T, email=""), "oauth_error")
    assert denied(google_login(site_a.client(), T, sub=""), "oauth_error")


def test_unverified(site_a, google_login):
    assert denied(google_login(site_a.client(), T, email_verified=False), "unverified")
    assert denied(google_login(site_a.client(), T, email_verified="false"), "unverified")
    assert google_login(site_a.client(), T, email_verified="true").status_code == 303


def test_domain_rules(site_a, google_login):
    assert denied(google_login(site_a.client(), "x@example.org"), "domain")
    # right e-mail domain but hd claim missing/wrong (consumer account using a school.example address)
    assert denied(google_login(site_a.client(), T, hd=None), "domain")
    assert denied(google_login(site_a.client(), T, hd="example.org"), "domain")


def test_google_disabled_for_non_privileged(site_a, google_login):
    site_a.toggles["google"] = False
    assert denied(google_login(site_a.client(), T), "google_disabled")
    # privileged e-mail can always use Google
    r = google_login(site_a.client(), ADMIN)
    assert r.status_code == 303
    site_a.toggles["google"] = True
    assert google_login(site_a.client(), T).status_code == 303


def test_privileged_exempt_from_domain_and_hd(site_a, google_login):
    c = site_a.client()
    assert google_login(c, ADMIN).status_code == 303
    assert "HOME " + ADMIN in c.get("/").text


def test_link_existing_invited_account(site_a, google_login):
    acc_id = add_account(site_a, T, password=None, status="invited")
    with site_a.db() as db:
        link = site_a.auth.new_link(db, acc_id)
    r = google_login(site_a.client(), T)
    assert r.status_code == 303
    acc = site_a.account(T)
    assert acc.id == acc_id and acc.status == "active" and acc.google_sub == "sub-" + T
    assert acc.email_verified_at is not None
    # the outstanding invite link no longer works
    path = link.replace("http://testserver", "")
    assert site_a.client().get(path).status_code == 410


def test_link_existing_pending_account(make_site, google_login):
    site = make_site("A", signup_enabled=True)
    add_account(site, T, status="pending")
    assert google_login(site.client(), T).status_code == 303
    assert site.account(T).status == "active"


def test_match_by_sub_first(site_a, google_login):
    add_account(site_a, T, google_sub="sub-xyz")
    r = google_login(site_a.client(), T, sub="sub-xyz")
    assert r.status_code == 303


def test_email_already_linked_to_other_sub(site_a, google_login):
    add_account(site_a, T, google_sub="sub-original")
    assert denied(google_login(site_a.client(), T, sub="sub-impostor"), "oauth_error")


def test_existing_password_account_gets_google_method(site_a, google_login):
    add_account(site_a, T)
    assert google_login(site_a.client(), T).status_code == 303
    with site_a.db() as db:
        acc = site_a.auth.get_by_email(db, T)
        assert site_a.auth.status(acc).methods == frozenset({"password", "google"})
    # password still works too
    assert password_login(site_a.client(), T, GOOD_PW).status_code == 303


def test_blocked_denied(site_a, google_login):
    add_account(site_a, T, blocked=True)
    assert denied(google_login(site_a.client(), T), "blocked")
    assert site_a.account(T).google_sub is None  # nothing linked


def test_no_account_when_creation_off(make_site, google_login):
    site = make_site("A", google_creates_accounts=False)
    assert denied(google_login(site.client(), T), "no_account")
    assert site.account(T) is None
    add_account(site, "known@school.example", password=None, status="invited")
    assert google_login(site.client(), "known@school.example").status_code == 303


def test_signup_enabled_site_creates_via_google(make_site, google_login):
    site = make_site("B", google_client_id="cid", google_client_secret="sec")
    r = google_login(site.client(), "sam.lee@example.org", "/auth/google/callback")
    assert r.status_code == 303
    assert site.account("sam.lee@example.org").status == "active"


def test_google_account_lang_from_request(site_a, google_login):
    c = site_a.client()
    c.cookies.set("lang", "lt")
    google_login(c, T)
    assert site_a.account(T).lang == "lt"
