"""v0.3.0 domain-policy option, dual-method owner, and dynamic owner sets."""
from __future__ import annotations

from sqlalchemy import select

from baltcore_auth import Account

from .conftest import GOOD_PW, OTHER_PW, add_account, mail_link, password_login, post_form

OWNER = "owner@example.org"


def _accept_invite(site, email: str, password: str = GOOD_PW):
    client = site.client()
    client.get(mail_link(site.outbox.last(email), "invite"))
    response = post_form(client, "/auth/invite", {"password": password, "confirm": password})
    assert response.status_code == 303
    return client


def test_enforce_domains_defaults_to_true(site_a):
    assert site_a.config.enforce_domains is True


def test_enforce_domains_false_accepts_any_invite_without_exemption_and_google(make_site, google_login):
    site = make_site("A", enforce_domains=False, google_hosted_domain="")
    invited_email = "invited@example.org"
    assert site.config.domain_allowed(OWNER)
    with site.db() as db:
        result = site.auth.import_invites(
            db, f"{OWNER}; Alex Martin\n{invited_email}; Jordan Petit", "fr",
        )
        assert [account.email for account in result.sent] == [OWNER, invited_email]
        account = site.auth.get_by_email(db, OWNER)
        assert account.domain_exempt is False
        assert site.auth.get_by_email(db, invited_email).domain_exempt is False

    _accept_invite(site, OWNER)
    assert password_login(site.client(), OWNER, GOOD_PW).status_code == 303
    assert google_login(site.client(), OWNER, hd=None).status_code == 303
    assert google_login(site.client(), invited_email, hd=None).status_code == 303
    assert site.account(invited_email).status == "active"


def test_enforce_domains_false_still_honours_google_toggle_and_hosted_domain(make_site, google_login):
    site = make_site("A", enforce_domains=False)
    add_account(site, OWNER)
    assert google_login(site.client(), OWNER, hd=None).status_code == 403
    assert google_login(site.client(), OWNER, hd="school.example").status_code == 303
    site.toggles["google"] = False
    assert google_login(site.client(), OWNER, hd="school.example").status_code == 403


def test_enforce_domains_false_ignores_legacy_domain_exemption(make_site, google_login):
    site = make_site("A", enforce_domains=False, google_hosted_domain="")
    account_id = add_account(site, OWNER)
    with site.db() as db:
        site.auth.set_domain_exempt(db, account_id, True)
    assert google_login(site.client(), OWNER, hd=None).status_code == 303


def test_dual_method_owner_all_password_google_and_lockout_paths(make_site, google_login, clock):
    site = make_site(
        "A",
        privileged_emails=lambda _email: False,
        google_always=lambda email: email == OWNER,
    )
    with site.db() as db:
        result = site.auth.import_invites(db, f"{OWNER}; Alex Martin", "fr", allow_any_domain=True)
        account = result.sent[0]
        assert site.auth.resend_invite(db, account.id)

    owner_client = _accept_invite(site, OWNER)
    assert f"HOME {OWNER}" in owner_client.get("/").text
    with site.db() as db:
        account = db.scalar(select(Account).where(Account.email == OWNER))
        assert site.auth.has_password(db, account)

    assert password_login(site.client(), OWNER, GOOD_PW).status_code == 303
    site.toggles["google"] = False
    assert google_login(site.client(), OWNER, hd=None).status_code == 303

    post_form(site.client(), "/auth/forgot", {"email": OWNER}, captcha=True)
    reset_client = site.client()
    reset_client.get(mail_link(site.outbox.last(OWNER), "reset"))
    assert post_form(reset_client, "/auth/reset", {"password": OTHER_PW, "confirm": OTHER_PW}).status_code == 303
    assert post_form(reset_client, "/auth/account", {
        "current": OTHER_PW, "password": GOOD_PW, "confirm": GOOD_PW,
    }).status_code == 303

    locked_client = site.client()
    for _ in range(5):
        assert password_login(locked_client, OWNER, OTHER_PW).status_code == 401
    assert password_login(locked_client, OWNER, GOOD_PW).status_code == 429
    clock.advance(minutes=15, seconds=1)
    assert password_login(locked_client, OWNER, GOOD_PW).status_code == 303


def test_privileged_and_google_always_sets_are_dynamic_on_next_request(make_site, google_login):
    privileged: set[str] = set()
    owners = {OWNER}
    site = make_site(
        "A",
        privileged_emails=lambda email: email in privileged,
        google_always=lambda email: email in owners,
    )
    successor = "successor@example.org"
    privileged_account = "service@example.org"
    add_account(site, OWNER)
    add_account(site, successor)
    add_account(site, privileged_account)
    site.toggles["google"] = False

    assert google_login(site.client(), OWNER, hd=None).status_code == 303
    owners.clear()
    owners.add(successor)
    assert google_login(site.client(), OWNER, hd=None).status_code == 403
    assert google_login(site.client(), successor, hd=None).status_code == 303

    assert google_login(site.client(), privileged_account, hd=None).status_code == 403
    privileged.add(privileged_account)
    assert google_login(site.client(), privileged_account, hd=None).status_code == 303
    privileged.clear()
    assert google_login(site.client(), privileged_account, hd=None).status_code == 403
