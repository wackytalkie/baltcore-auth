"""v0.1.1: HEAD on /auth/static/*, role-specific invitation mails (service-call overrides + mail_override hook),
"Mon compte" site hooks."""
from __future__ import annotations

from pathlib import Path

import pytest
from jinja2 import ChoiceLoader, Environment, FileSystemLoader, select_autoescape
from fastapi.responses import HTMLResponse

from baltcore_auth import Auth, mail

from .conftest import (GOOD_PW, SITE_TEMPLATES, add_account, lang_from_cookie, mail_html, mail_link, mail_text,
                       merged_catalogs, password_login, post_form)

T = "jordan.petit@school.example"
SITE_MAIL_DIR = str(Path(__file__).resolve().parent / "site_mail_templates")
HOOK_DIR = Path(__file__).resolve().parent / "site_hook_templates"


def site_translator(lang: str):
    site = {"fr": {"site.invite_reader.subject": "Lecture du {site_name} — {role_label}"},
            "lt": {"site.invite_reader.subject": "Skaitymas — {role_label}"}}
    package_t = mail.translator(lang)

    def t(key: str, **fmt) -> str:
        text = site.get(lang, {}).get(key)
        if text is None:
            return package_t(key, **fmt)
        return text.format(**fmt) if fmt else text

    return t


def reader_site(make_site, **kw):
    return make_site("A", mail_template_dirs=(SITE_MAIL_DIR,), mail_translator=site_translator,
                     mail_context=lambda: {"student_label": "Alex Martin", "role_label": "SITE DEFAULT"}, **kw)


# --------------------------------------------------------------------------- HEAD on static

@pytest.mark.parametrize("asset", ["auth.css", "altcha.js"])
def test_static_head(site_a, asset):
    c = site_a.client()
    get = c.get(f"/auth/static/{asset}")
    head = c.head(f"/auth/static/{asset}")
    assert get.status_code == 200 and head.status_code == 200
    assert head.content == b""
    assert head.headers["content-type"] == get.headers["content-type"]
    assert head.headers["content-length"] == str(len(get.content))
    assert head.headers["cache-control"] == "public, max-age=3600"


def test_static_head_missing_and_traversal(site_a):
    c = site_a.client()
    assert c.head("/auth/static/nope.css").status_code == 404
    assert c.head("/auth/static/../service.py").status_code == 404
    assert c.head("/auth/static/").status_code == 404
    assert c.post("/auth/static/auth.css").status_code == 405


# --------------------------------------------------------------------------- import / resend overrides

def test_import_invites_with_mail_override(make_site):
    site = reader_site(make_site)
    with site.db() as db:
        res = site.auth.import_invites(db, f"{T}; Jordan Petit", "fr", mail_template="auth/mail/invite_reader",
                                       mail_context={"role_label": "Lecteur"},
                                       mail_subject_key="site.invite_reader.subject")
    assert [a.email for a in res.sent] == [T] and not res.mail_failed
    msg = site.outbox.last(T)
    assert msg["Subject"] == "Lecture du Demo diary — Lecteur"
    text, html = mail_text(msg), mail_html(msg)
    assert "READER INVITE Lecteur for Alex Martin" in text      # call context beats mail_context()
    assert "<strong>Lecteur</strong>" in html
    assert "Bonjour Jordan Petit" in text and "valable" not in text and "Valid 7 jours" in text
    # the one-time link is the package's own and works
    assert site.client().get(mail_link(msg, "invite")).status_code == 200


def test_import_bare_template_name_and_lang(make_site):
    site = reader_site(make_site)
    with site.db() as db:
        site.auth.import_invites(db, T, "lt", mail_template="invite_reader.html",
                                 mail_context={"role_label": "Skaitytojas"},
                                 mail_subject_key="site.invite_reader.subject")
    msg = site.outbox.last(T)
    assert msg["Subject"] == "Skaitymas — Skaitytojas"
    assert "READER INVITE Skaitytojas" in mail_text(msg)


def test_package_variables_win_over_call_context(make_site):
    site = reader_site(make_site)
    with site.db() as db:
        site.auth.import_invites(db, T, "fr", mail_template="auth/mail/invite_reader",
                                 mail_context={"link": "EVIL", "email": "x@y.z", "role_label": "R"})
    text = mail_text(site.outbox.last(T))
    assert "EVIL" not in text and "x@y.z" not in text and f"Login: {T}" in text


def test_import_without_override_is_unchanged(make_site):
    site = reader_site(make_site)
    with site.db() as db:
        site.auth.import_invites(db, T, "fr")
    msg = site.outbox.last(T)
    assert msg["Subject"] == mail.translator("fr")("auth.mail.invite.subject", site_name="Demo diary")
    assert "READER INVITE" not in mail_text(msg)


def test_missing_template_reports_mail_failed(make_site):
    site = reader_site(make_site)
    with site.db() as db:
        res = site.auth.import_invites(db, T, "fr", mail_template="auth/mail/does_not_exist")
    assert not res.sent and [a.email for a in res.mail_failed] == [T]
    assert site.account(T).status == "invited"           # account kept, like an SMTP failure
    assert site.outbox.to(T) == []


@pytest.mark.parametrize("bad", ["../secret", "/etc/passwd", "auth/../../x"])
def test_bad_template_name_rejected(make_site, bad):
    site = reader_site(make_site)
    with site.db() as db, pytest.raises(ValueError):
        site.auth.import_invites(db, T, "fr", mail_template=bad)
    assert site.account(T) is None


def test_resend_invite_with_override(make_site):
    site = reader_site(make_site)
    with site.db() as db:
        site.auth.import_invites(db, T, "fr")
        acc = site.auth.get_by_email(db, T)
        first = mail_link(site.outbox.last(T), "invite")
        assert site.auth.resend_invite(db, acc.id, mail_template="auth/mail/invite_reader",
                                       mail_context={"role_label": "Lecteur"},
                                       mail_subject_key="site.invite_reader.subject")
    msg = site.outbox.last(T)
    assert msg["Subject"] == "Lecture du Demo diary — Lecteur"
    assert "READER INVITE Lecteur" in mail_text(msg)
    c = site.client()
    assert c.get(first).status_code == 410                 # old link invalidated as before
    assert c.get(mail_link(msg, "invite")).status_code == 200


def test_resend_not_invited_still_false(make_site):
    site = reader_site(make_site)
    aid = add_account(site, T)
    with site.db() as db:
        assert site.auth.resend_invite(db, aid, mail_template="auth/mail/invite_reader") is False
    assert site.outbox.to(T) == []


# --------------------------------------------------------------------------- config hook

def test_mail_override_hook_used_for_forgot_of_invited(make_site):
    calls = []

    def hook(kind, account):
        calls.append((kind, account.email))
        if kind == "invite":
            return {"template": "auth/mail/invite_reader", "context": {"role_label": "HOOK"},
                    "subject_key": "site.invite_reader.subject"}
        return None

    site = reader_site(make_site, mail_override=hook)
    with site.db() as db:
        site.auth.import_invites(db, T, "fr")             # no explicit override → hook
    assert "READER INVITE HOOK" in mail_text(site.outbox.last(T))
    post_form(site.client(), "/auth/forgot", {"email": T}, captcha=True)   # invited → invite mail again
    msg = site.outbox.last(T)
    assert msg["Subject"] == "Lecture du Demo diary — HOOK" and len(site.outbox.to(T)) == 2
    assert ("invite", T) in calls


def test_explicit_override_beats_hook_and_hook_none_keeps_default(make_site):
    site = reader_site(make_site, mail_override=lambda kind, acc: {"template": "auth/mail/invite_reader",
                                                                   "context": {"role_label": "HOOK"}}
                       if acc.email == T else None)
    with site.db() as db:
        site.auth.import_invites(db, T, "fr", mail_template="auth/mail/invite_reader",
                                 mail_context={"role_label": "CALL"})
        site.auth.import_invites(db, "other@school.example", "fr")
    assert "READER INVITE CALL" in mail_text(site.outbox.last(T))
    assert "READER INVITE" not in mail_text(site.outbox.last("other@school.example"))


def test_hook_for_reset_and_failing_hook(make_site):
    def hook(kind, account):
        if kind == "reset":
            raise RuntimeError("boom")
        return None

    site = reader_site(make_site, mail_override=hook)
    add_account(site, T)
    post_form(site.client(), "/auth/forgot", {"email": T}, captcha=True)
    msg = site.outbox.last(T)                               # failing hook → package mail, still sent
    mail_link(msg, "reset")


# --------------------------------------------------------------------------- Mon compte hooks

def hook_renderer():
    catalogs = merged_catalogs()
    env = Environment(loader=ChoiceLoader([FileSystemLoader(str(HOOK_DIR)), FileSystemLoader(str(SITE_TEMPLATES)),
                                           FileSystemLoader(str(Auth.template_dir))]),
                      autoescape=select_autoescape(("html",)))

    def render(request, name, ctx, status=200):
        lang = lang_from_cookie(request)

        def t(key, **fmt):
            text = catalogs.get(lang, {}).get(key, catalogs["fr"].get(key, key))
            return text.format(**fmt) if fmt else text

        return HTMLResponse(env.get_template(name).render(t=t, lang=lang, request=request,
                                                          site_title=t("site.title"), **ctx), status_code=status)

    return render


def test_account_hooks_rendered_in_order(make_site):
    site = make_site("A", render=hook_renderer())
    add_account(site, T)
    c = site.client()
    assert password_login(c, T, GOOD_PW).status_code == 303
    html = c.get("/auth/account").text
    top, profile, prefs, pw = (html.index(f"SITE TOP HOOK {T}"), html.index("acc-grid"),
                               html.index("SITE PREFERENCES CARD"), html.index('name="current"'))
    assert top < profile < prefs < pw


def test_account_hooks_empty_by_default(site_a):
    add_account(site_a, T)
    c = site_a.client()
    assert password_login(c, T, GOOD_PW).status_code == 303
    html = c.get("/auth/account").text
    assert "SITE TOP HOOK" not in html and "SITE PREFERENCES" not in html and "acc-grid" in html
