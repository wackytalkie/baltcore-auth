"""Site-overridable mails (SPEC §3/§12): mail_template_dirs, mail_translator, mail_context."""
from __future__ import annotations

from pathlib import Path

from baltcore_auth import mail

from .conftest import add_account, mail_html, mail_link, mail_text, post_form

T = "marie.dupont@REDACTED.lt"
SITE_MAIL_DIR = str(Path(__file__).resolve().parent / "site_mail_templates")


def site_translator(lang: str):
    """Site t: site keys first, then the package catalogs (as a real site merges them)."""
    site = {"fr": {"auth.mail.invite.subject": "Votre accès au journal de suivi"}}
    package_t = mail.translator(lang)

    def t(key: str, **fmt) -> str:
        text = site.get(lang, {}).get(key)
        if text is None:
            return package_t(key, **fmt)
        return text.format(**fmt) if fmt else text

    return t


def test_diary_invite_mail_overridden(make_site):
    site = make_site("A", mail_template_dirs=(SITE_MAIL_DIR,), mail_translator=site_translator,
                     mail_context=lambda: {"student_label": "REDACTED L. · 4ème", "link": "IGNORED"})
    with site.db() as db:
        site.auth.import_invites(db, f"{T}; Marie Dupont", "fr")
    msg = site.outbox.last(T)
    assert msg["Subject"] == "Votre accès au journal de suivi"  # site key
    text, html = mail_text(msg), mail_html(msg)
    assert "du comportement de REDACTED L. · 4ème." in text  # extra context var
    assert "<strong>REDACTED L. · 4ème</strong>" in html
    assert "Adresse du journal : http://testserver" in text
    assert "valable 7 jours" in text
    assert "Bonjour Marie Dupont" in text  # package key through the site's t fallback
    # package variables win over mail_context: the real one-time link is in the mail
    assert "IGNORED" not in text
    assert site.client().get(mail_link(msg, "invite")).status_code == 200


def test_non_overridden_mails_fall_back_to_package(make_site):
    site = make_site("A", mail_template_dirs=(SITE_MAIL_DIR,), mail_translator=site_translator,
                     mail_context=lambda: {"student_label": "X"})
    add_account(site, T)
    post_form(site.client(), "/auth/forgot", {"email": T}, captcha=True)
    msg = site.outbox.last(T)
    assert msg["Subject"] == mail.translator("fr")("auth.mail.reset.subject", site_name="Journal de suivi")
    assert "1 heure" in mail_text(msg)
    mail_link(msg, "reset")


def test_defaults_unchanged_without_overrides(site_a):
    with site_a.db() as db:
        site_a.auth.import_invites(db, f"{T}; Marie Dupont", "fr")
    msg = site_a.outbox.last(T)
    assert msg["Subject"] == "Votre accès à Journal de suivi"
    assert "REDACTED" not in mail_text(msg)
