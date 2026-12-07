"""v0.4.0 host hooks for verified, request-scoped project joins."""
from __future__ import annotations

from baltcore_auth import __version__
from starlette.requests import Request

from .conftest import GOOD_PW, confirm_signup, mail_link, post_form


def test_version_is_040():
    assert __version__ == "0.4.0"


def test_signup_can_mark_only_a_new_account_domain_exempt(site_b):
    with site_b.db() as db:
        site_b.auth.signup(db, "Outside Person", "outside@other.test", GOOD_PW, "en",
                           domain_exempt=True)
    assert site_b.account("outside@other.test").domain_exempt is True

    # Existing pending accounts retain their established policy.
    with site_b.db() as db:
        site_b.auth.signup(db, "Same Person", "outside@other.test", GOOD_PW, "en",
                           domain_exempt=False)
    assert site_b.account("outside@other.test").domain_exempt is True


def test_on_verified_runs_with_activation_in_the_same_commit(make_site):
    calls = []

    def verified(db, account):
        calls.append((account.email, account.status, account.email_verified_at is not None))
        account.name += " (joined)"

    site = make_site("B", on_verified=verified)
    response = post_form(site.client(), "/auth/signup", {
        "name": "Sam Lee", "email": "sam@example.org", "password": GOOD_PW, "confirm": GOOD_PW,
    }, captcha=True)
    assert response.status_code == 200 and calls == []
    link = mail_link(site.outbox.last("sam@example.org"), "verify")
    assert confirm_signup(site.client(), link, GOOD_PW).status_code == 200
    assert calls == [("sam@example.org", "active", True)]
    assert site.account("sam@example.org").name == "Sam Lee (joined)"


def test_google_request_hook_allows_one_new_exempt_account(make_site, google_login):
    seen = []

    def allowed(request, email):
        seen.append((request.url.path, email))
        return True if request.session.get("join") == "yes" else None

    site = make_site(
        "A", google_creates_accounts=False, signup_enabled=False,
        google_hosted_domain="", google_signup_allowed=allowed,
    )
    outside = "person@outside.test"
    refused = google_login(site.client(), outside, hd=None)
    assert refused.status_code == 403 and site.account(outside) is None

    # Set a host-owned session value through a tiny test-only route.
    @site.app.get("/allow-google")
    def allow_google(request: Request):
        request.session["join"] = "yes"
        return {"ok": True}

    client = site.client()
    client.get("/allow-google")
    assert google_login(client, outside, hd=None).status_code == 303
    account = site.account(outside)
    assert account.google_sub and account.domain_exempt is True
    assert seen[-1] == ("/auth/callback", outside)

    # Once linked, the exempt Google account can sign in again without opening
    # global account creation or weakening exempt password-only invitations.
    assert google_login(site.client(), outside, hd=None).status_code == 303
