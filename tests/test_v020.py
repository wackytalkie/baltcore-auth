"""v0.2.0: per-account domain exemption (invite allow_any_domain; password login + per-request re-check honour it;
Google refused for exempt accounts); create_tables adds the column to an existing database."""
from __future__ import annotations

from sqlalchemy import create_engine, inspect, select, text

from baltcore_auth import Account, Auth, __version__

from .conftest import GOOD_PW, add_account, mail_link, password_login, post_form

PARENT = "sam.lee@example.org"


def _accept(site, msg, password=GOOD_PW):
    c = site.client()
    r = c.get(mail_link(msg, "invite"), follow_redirects=True)
    assert r.status_code == 200
    return c, post_form(c, "/auth/invite", {"password": password, "confirm": password})


def test_version():
    assert __version__ == "0.3.0"


def test_invite_any_domain_creates_exempt_account(site_a):
    with site_a.db() as db:
        res = site_a.auth.import_invites(db, f"{PARENT}; Sam Lee\nalex@school.example; Alex Martin", "fr")
        assert [e for _n, _raw, e in res.rejected] == ["domain"] and [a.email for a in res.sent] == ["alex@school.example"]
        res = site_a.auth.import_invites(db, f"{PARENT}; Sam Lee\njordan@school.example; Jordan Petit", "fr",
                                         allow_any_domain=True)
        assert sorted(a.email for a in res.sent) == ["jordan@school.example", PARENT]
        accs = {a.email: a for a in db.scalars(select(Account)).all()}
        assert accs[PARENT].domain_exempt is True
        assert accs["jordan@school.example"].domain_exempt is False   # inside the domain: normal account
        assert accs["alex@school.example"].domain_exempt is False


def test_exempt_account_full_password_flow(site_a):
    with site_a.db() as db:
        site_a.auth.import_invites(db, f"{PARENT}; Sam Lee", "fr", allow_any_domain=True)
    c, r = _accept(site_a, site_a.outbox.last(PARENT))
    assert r.status_code == 303
    c2 = site_a.client()
    r = password_login(c2, PARENT, GOOD_PW)
    assert r.status_code == 303
    assert 'name="password"' not in c2.get("/").text
    with site_a.db() as db:
        acc = db.scalar(select(Account).where(Account.email == PARENT))
        assert site_a.auth.account_domain_ok(acc)
    # forgot-password works too
    post_form(c2, "/auth/forgot", {"email": PARENT}, captcha=True)
    assert mail_link(site_a.outbox.last(PARENT), "reset")


def test_exemption_removed_ends_session_and_login(site_a):
    with site_a.db() as db:
        site_a.auth.import_invites(db, f"{PARENT}; Sam Lee", "fr", allow_any_domain=True)
    _accept(site_a, site_a.outbox.last(PARENT))
    c = site_a.client()
    assert password_login(c, PARENT, GOOD_PW).status_code == 303
    assert 'name="password"' not in c.get("/").text          # signed in
    with site_a.db() as db:
        acc = db.scalar(select(Account).where(Account.email == PARENT))
        site_a.auth.set_domain_exempt(db, acc.id, False)
    r = c.get("/")
    with site_a.db() as db:
        acc = db.scalar(select(Account).where(Account.email == PARENT))
        assert not site_a.auth.account_domain_ok(acc)
    # login page again (session dropped), and password login refused
    assert 'name="password"' in r.text
    assert password_login(site_a.client(), PARENT, GOOD_PW).status_code != 303


def test_non_exempt_outside_domain_still_refused(site_a):
    add_account(site_a, "old@example.org")
    assert password_login(site_a.client(), "old@example.org", GOOD_PW).status_code != 303


def test_google_refused_for_exempt_accounts(site_a, google_login):
    # exempt account inside the domain (exemption set explicitly): Google refused, password still fine
    aid = add_account(site_a, "jordan@school.example")
    with site_a.db() as db:
        site_a.auth.set_domain_exempt(db, aid, True)
    r = google_login(site_a.client(), "jordan@school.example")
    assert r.status_code == 403
    with site_a.db() as db:
        assert db.get(Account, aid).google_sub is None
    assert password_login(site_a.client(), "jordan@school.example", GOOD_PW).status_code == 303
    # an any-domain address can never use Google
    with site_a.db() as db:
        site_a.auth.import_invites(db, f"{PARENT}; Sam", "fr", allow_any_domain=True)
    assert google_login(site_a.client(), PARENT, hd=None).status_code == 403


def test_create_tables_adds_column(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path}/old.db")
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE auth_accounts (id INTEGER PRIMARY KEY, email VARCHAR(320) NOT NULL UNIQUE, "
                          "name VARCHAR(200) NOT NULL, lang VARCHAR(8) NOT NULL, password_hash VARCHAR(255), "
                          "google_sub VARCHAR(255) UNIQUE, status VARCHAR(16) NOT NULL, blocked BOOLEAN NOT NULL, "
                          "session_version INTEGER NOT NULL, created_at DATETIME NOT NULL, last_login_at DATETIME, "
                          "password_changed_at DATETIME, email_verified_at DATETIME)"))
        conn.execute(text("INSERT INTO auth_accounts (email, name, lang, status, blocked, session_version, created_at)"
                          " VALUES ('a@school.example', 'A', 'fr', 'active', 0, 0, '2026-01-01 00:00:00')"))
    Auth.create_tables(engine)
    Auth.create_tables(engine)    # idempotent
    assert "domain_exempt" in {c["name"] for c in inspect(engine).get_columns("auth_accounts")}
    with engine.connect() as conn:
        assert conn.execute(text("SELECT domain_exempt FROM auth_accounts")).scalar() == 0
    engine.dispose()


# ---- google_always (v0.2.0): Google always allowed, password kept — distinct from privileged (Google only) ----

def test_google_always_separate_from_privileged(google_login, tmp_path):
    from .conftest import build_site
    admins = {"sam.lee@example.org"}
    s = build_site(tmp_path / "ga", "A", google_always=lambda e: e in admins)
    try:
        with s.db() as db:
            s.auth.import_invites(db, f"{PARENT}; Sam Lee", "fr", allow_any_domain=True)
        _accept(s, s.outbox.last(PARENT))
        # password allowed (unlike privileged accounts)
        assert password_login(s.client(), PARENT, GOOD_PW).status_code == 303
        # Google allowed: outside the domain, other hosted domain, exempt account, toggle OFF
        s.toggles["google"] = False
        r = google_login(s.client(), PARENT, hd=None)
        assert r.status_code == 303
        with s.db() as db:
            acc = db.scalar(select(Account).where(Account.email == PARENT))
            assert acc.google_sub and acc.domain_exempt and s.auth.account_domain_ok(acc)
            assert s.config.google_always_allowed("sam.lee@example.org")
            assert not s.config.is_privileged(PARENT)
        # an ordinary exempt account is still refused with the toggle on or off
        with s.db() as db:
            s.auth.import_invites(db, "other@example.org; O", "fr", allow_any_domain=True)
        s.toggles["google"] = True
        assert google_login(s.client(), "other@example.org", hd=None).status_code == 403
        # removing the e-mail from google_always: Google refused again, password still works
        admins.clear()
        assert google_login(s.client(), PARENT, hd=None).status_code == 403
        assert password_login(s.client(), PARENT, GOOD_PW).status_code == 303
    finally:
        s.engine.dispose()


def test_google_always_does_not_bypass_blocking(google_login, tmp_path):
    from .conftest import build_site
    s = build_site(tmp_path / "gb", "A", google_always=lambda e: e == PARENT)
    try:
        with s.db() as db:
            s.auth.import_invites(db, f"{PARENT}; Sam Lee", "fr", allow_any_domain=True)
            acc = db.scalar(select(Account).where(Account.email == PARENT))
            s.auth.block(db, acc.id)
        assert google_login(s.client(), PARENT, hd=None).status_code == 403
        # unverified e-mail claims stay refused
        assert google_login(s.client(), PARENT, hd=None, email_verified=False).status_code == 403
    finally:
        s.engine.dispose()
