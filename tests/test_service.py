"""Service API for site admin pages (SPEC §5, §11) and purge."""
from __future__ import annotations

import pytest
from sqlalchemy import func, select

from baltcore_auth import Account, AccountNotFound, AccountStatus, NotEligible
from baltcore_auth import mail
from baltcore_auth.models import AltchaUsed, Attempt, Token

from .conftest import ADMIN, GOOD_PW, add_account, mail_link, mail_text, password_login, post_form

T = "marie.dupont@REDACTED.lt"


def test_import_invites(site_a):
    add_account(site_a, "exists@REDACTED.lt")
    text = "\n".join([
        f"{T}; Marie Dupont",
        "",
        "jean.martin@REDACTED.lt, Martin, Jean",
        "  PAUL@REDACTED.LT\tPaul Durand  ",
        "solo@REDACTED.lt",
        f"{T}; duplicate",
        "exists@REDACTED.lt; Someone",
        "someone@gmail.com; Out",
        f"{ADMIN}; Boss",
        "not-an-email; X",
    ])
    with site_a.db() as db:
        res = site_a.auth.import_invites(db, text, "lt")
        assert sorted(a.email for a in res.sent) == ["jean.martin@REDACTED.lt", T, "paul@REDACTED.lt", "solo@REDACTED.lt"]
    assert res.existing == ["exists@REDACTED.lt"]
    assert res.rejected == [(8, "someone@gmail.com; Out", "domain"), (9, f"{ADMIN}; Boss", "privileged"),
                            (10, "not-an-email; X", "invalid_email")]
    assert res.mail_failed == []
    acc = site_a.account("jean.martin@REDACTED.lt")
    assert acc.name == "Martin, Jean" and acc.status == "invited" and acc.lang == "lt"
    assert site_a.account("paul@REDACTED.lt").name == "Paul Durand"
    assert site_a.account("solo@REDACTED.lt").name == ""
    assert len(site_a.outbox.messages) == 4
    msg = site_a.outbox.last(T)
    assert msg["From"] == "Journal de suivi <noreply@REDACTED>"
    assert mail.translator("lt")("auth.ttl.days_few", n=7) in mail_text(msg)
    with site_a.db() as db:
        acc = site_a.auth.get_by_email(db, T)
        st = site_a.auth.status(acc)
        assert st.status == AccountStatus.INVITED and st.methods == frozenset()
        assert st.invite_expires_at is not None


def test_import_mail_failure_keeps_account(site_a):
    site_a.outbox.fail = True
    with site_a.db() as db:
        res = site_a.auth.import_invites(db, T, "fr")
        assert res.sent == [] and [a.email for a in res.mail_failed] == [T]
    assert site_a.account(T).status == "invited"
    site_a.outbox.fail = False
    with site_a.db() as db:
        assert site_a.auth.resend_invite(db, site_a.account(T).id) is True
    assert site_a.client().get(mail_link(site_a.outbox.last(T), "invite")).status_code == 200


def test_import_default_lang_for_unknown(site_a):
    with site_a.db() as db:
        site_a.auth.import_invites(db, T, "de")
    assert site_a.account(T).lang == "fr"


def test_resend_invite_rules(site_a):
    active = add_account(site_a, "a@REDACTED.lt")
    with site_a.db() as db:
        assert site_a.auth.resend_invite(db, active) is False
        with pytest.raises(AccountNotFound):
            site_a.auth.resend_invite(db, 999)


def test_new_link_invited_and_active(site_a, clock):
    inv = add_account(site_a, "inv@REDACTED.lt", password=None, status="invited")
    act = add_account(site_a, T)
    with site_a.db() as db:
        inv_link = site_a.auth.new_link(db, inv)
        act_link = site_a.auth.new_link(db, act)
    assert inv_link.startswith("http://testserver/auth/invite/")
    assert act_link.startswith("http://testserver/auth/reset/")
    assert site_a.outbox.messages == []  # shown once to the admin, no mail
    clock.advance(days=6)
    c = site_a.client()
    assert c.get(act_link.replace("http://testserver", "")).status_code == 200  # valid invite_ttl
    r = post_form(c, "/auth/reset", {"password": "Brand-New-Secret-9", "confirm": "Brand-New-Secret-9"})
    assert r.status_code == 303
    clock.advance(days=1, seconds=1)
    assert c.get(inv_link.replace("http://testserver", "")).status_code == 410


def test_new_link_not_for_privileged_blocked_pending(make_site):
    site = make_site("A", signup_enabled=True)
    adm = add_account(site, ADMIN, password=None)
    blk = add_account(site, "b@REDACTED.lt", blocked=True)
    pen = add_account(site, "p@REDACTED.lt", status="pending")
    with site.db() as db:
        for acc_id in (adm, blk, pen):
            with pytest.raises(NotEligible):
                site.auth.new_link(db, acc_id)


def test_statuses(site_a, clock):
    ids = {
        "active": add_account(site_a, "a@REDACTED.lt"),
        "pending": add_account(site_a, "p@REDACTED.lt", status="pending"),
        "blocked_invited": add_account(site_a, "b@REDACTED.lt", status="invited", password=None, blocked=True),
        "expired": add_account(site_a, "e@REDACTED.lt", status="invited", password=None),
        "google": add_account(site_a, "g@REDACTED.lt", password=None, google_sub="s1"),
    }
    with site_a.db() as db:
        auth = site_a.auth

        def get(k):
            return db.get(Account, ids[k])

        assert auth.status(get("active")).status == AccountStatus.ACTIVE
        assert auth.status(get("active")).methods == frozenset({"password"})
        assert auth.status(get("google")).methods == frozenset({"google"})
        assert auth.status(get("pending")).status == AccountStatus.PENDING
        assert auth.status(get("blocked_invited")).status == AccountStatus.BLOCKED  # blocked wins
        assert auth.status(get("expired")).status == AccountStatus.INVITE_EXPIRED
        assert str(AccountStatus.INVITE_EXPIRED) == "invite_expired"
        assert [a.email for a in auth.list_accounts(db)] == sorted(
            ["a@REDACTED.lt", "p@REDACTED.lt", "b@REDACTED.lt", "e@REDACTED.lt", "g@REDACTED.lt"])
        assert auth.get_by_email(db, " A@REDACTED.LT ").id == ids["active"]
        assert auth.get_by_email(db, "") is None


def test_block_unblock(site_a):
    acc_id = add_account(site_a, T)
    with site_a.db() as db:
        site_a.auth.block(db, acc_id)
    assert password_login(site_a.client(), T, GOOD_PW).status_code == 401
    with site_a.db() as db:
        site_a.auth.unblock(db, acc_id)
        with pytest.raises(AccountNotFound):
            site_a.auth.block(db, 12345)
    assert password_login(site_a.client(), T, GOOD_PW).status_code == 303
    assert site_a.account(T).session_version == 1


def test_purge(site_b, clock):
    c = site_b.client()
    post_form(c, "/auth/signup", {"name": "Old", "email": "old@x.lt", "password": GOOD_PW,
                                  "confirm": GOOD_PW}, captcha=True)
    add_account(site_b, "older@x.lt", status="pending")
    add_account(site_b, "act@x.lt")
    password_login(site_b.client(), "act@x.lt", "wrong-password-1")
    with site_b.db() as db:
        assert db.scalar(select(func.count(Attempt.id))) > 0
        assert db.scalar(select(func.count()).select_from(AltchaUsed)) == 2
    clock.advance(days=7, seconds=1)
    add_account(site_b, "fresh@x.lt", status="pending")
    with site_b.db() as db:
        site_b.auth.purge(db)
        emails = {a.email for a in db.scalars(select(Account))}
        assert emails == {"act@x.lt", "fresh@x.lt"}
        assert db.scalar(select(func.count(Attempt.id))) == 0
        assert db.scalar(select(func.count()).select_from(AltchaUsed)) == 0
        assert db.scalar(select(func.count()).select_from(Token)) == 0  # tokens of purged accounts


def test_purge_runs_on_post(site_b, clock):
    password_login(site_b.client(), "nobody@x.lt", "whatever-pass")
    clock.advance(minutes=31)
    c = site_b.client()
    post_form(c, "/auth/forgot", {"email": "bad"})  # any POST purges
    with site_b.db() as db:
        # only the ip attempt of the last POST remains
        assert db.scalar(select(func.count(Attempt.id))) == 1


def test_create_tables_idempotent_and_prefixed(site_a):
    from sqlalchemy import inspect

    from baltcore_auth import Auth

    Auth.create_tables(site_a.engine)
    names = set(inspect(site_a.engine).get_table_names())
    assert names == {"auth_accounts", "auth_tokens", "auth_attempts", "auth_altcha_used"}
