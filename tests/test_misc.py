"""Password policy, hashing, mails, i18n parity, static files, config (SPEC §7, §12, §13)."""
from __future__ import annotations

import json
import re
from datetime import timedelta
from pathlib import Path

import pytest

import baltcore_auth
from baltcore_auth import Auth, AuthConfig, mail, passwords

from .conftest import GOOD_PW, add_account, mail_html, mail_link, mail_text, password_login, post_form

T = "alex.martin@school.example"


# --------------------------------------------------------------------------- passwords

def test_argon2id():
    h = passwords.hash_password(GOOD_PW)
    assert h.startswith("$argon2id$")
    assert passwords.verify_password(h, GOOD_PW)
    assert not passwords.verify_password(h, GOOD_PW + "x")
    assert not passwords.verify_password(None, GOOD_PW)
    assert not passwords.verify_password("not-a-hash", GOOD_PW)
    assert not passwords.needs_rehash(h)


def test_policy_rules():
    check = passwords.check_policy
    assert check(GOOD_PW, T) == []
    assert check("a" * 9 + "Z", T) == []  # exactly 10 code points
    assert check("Abc-12345", T) == [passwords.ERR_TOO_SHORT]
    assert check("é" * 10, T) == []  # code points, not bytes
    assert check("x" * 129, T) == [passwords.ERR_TOO_LONG]
    assert check("Q" * 7 + "w-9" * 40, T) == []  # 127 chars
    assert passwords.ERR_IS_EMAIL in check("alex.martin@school.example", T)
    assert passwords.ERR_IS_EMAIL in check("alex.martin", T)
    assert check("qwertyuiop", T) == [passwords.ERR_COMMON]
    assert check("Password123", T) == [passwords.ERR_COMMON]
    assert check("Motdepasse2024", T) == [passwords.ERR_COMMON]
    assert passwords.check_new_password(GOOD_PW, "x", T, 10, 128) == ([], passwords.ERR_MISMATCH)


def test_common_list_bundled():
    common = passwords.common_passwords()
    assert len(common) >= 10_000
    assert all(p == p.lower() for p in common)
    assert {"123456", "password", "1234567890", "qwertyuiop", "iloveyou"} <= common


# --------------------------------------------------------------------------- mails

def test_invite_mail_content(site_a):
    with site_a.db() as db:
        site_a.auth.import_invites(db, f"{T}; Alex Martin", "fr")
    msg = site_a.outbox.last(T)
    assert msg["Subject"] == "Votre accès à Demo diary"
    assert msg["Message-ID"] and msg["Date"]
    text, html = mail_text(msg), mail_html(msg)
    assert "Bonjour Alex Martin" in text
    assert "7 jours" in text and "7 jours" in html
    link = "http://testserver" + mail_link(msg, "invite")
    assert link in text and f'href="{link}"' in html
    assert "Demo diary" in html and "#E1324A" in html.upper()  # header + rouge bar


def test_reset_mail_lang_lt(site_a):
    add_account(site_a, T, lang="lt")
    post_form(site_a.client(), "/auth/forgot", {"email": T}, captcha=True)
    msg = site_a.outbox.last(T)
    assert mail.translator("lt")("auth.ttl.hours_one", n=1) in mail_text(msg)
    assert msg["Subject"] == mail.translator("lt")("auth.mail.reset.subject", site_name="Demo diary")


def test_verify_mail_24h_en(site_b):
    c = site_b.client()
    c.cookies.set("lang", "en")
    post_form(c, "/auth/signup", {"name": "Jo", "email": "jo@example.org", "password": GOOD_PW,
                                  "confirm": GOOD_PW}, captcha=True)
    msg = site_b.outbox.last("jo@example.org")
    assert "24 hours" in mail_text(msg)
    assert msg["From"] == "Baltcore <noreply@example.org>"


def test_all_mail_kinds_render_in_all_languages(site_a):
    for lang in ("fr", "lt", "en"):
        for kind in mail.KINDS:
            msg = mail.build(site_a.config, kind, T, "Alex Martin <b>", lang, "http://testserver/x?a=1&b=2",
                             timedelta(hours=1))
            text, html = mail_text(msg), mail_html(msg)
            assert "Alex Martin <b>" in text and "Alex Martin &lt;b&gt;" in html  # text unescaped, HTML escaped
            assert "auth." not in msg["Subject"] and not RAW_KEY.search(text) and not RAW_KEY.search(html)
            assert not PLACEHOLDER.search(text) and not PLACEHOLDER.search(html), (lang, kind)
            if kind != "already_registered":
                assert "http://testserver/x?a=1&b=2" in text


def test_ttl_text_plurals():
    assert mail.ttl_text(timedelta(days=7), "fr", mail.translator("fr")) == "7 jours"
    assert mail.ttl_text(timedelta(hours=1), "fr", mail.translator("fr")) == "1 heure"
    assert mail.ttl_text(timedelta(hours=24), "fr", mail.translator("fr")) == "24 heures"
    assert mail.ttl_text(timedelta(minutes=30), "fr", mail.translator("fr")) == "30 minutes"
    assert mail.ttl_text(timedelta(hours=1), "en", mail.translator("en")) == "1 hour"
    assert mail.ttl_text(timedelta(days=2), "en", mail.translator("en")) == "2 days"
    lt = mail.translator("lt")
    for td, key, n in [(timedelta(days=7), "days_few", 7), (timedelta(days=10), "days_many", 10),
                       (timedelta(hours=21), "hours_one", 21), (timedelta(hours=1), "hours_one", 1),
                       (timedelta(hours=12), "hours_many", 12), (timedelta(minutes=5), "minutes_few", 5)]:
        assert mail.ttl_text(td, "lt", lt) == lt(f"auth.ttl.{key}", n=n), (td, key)
    assert [mail.plural_form("lt", n) for n in (1, 2, 9, 10, 11, 12, 19, 20, 21, 22, 101, 111)] == [
        "one", "few", "few", "many", "many", "many", "many", "many", "one", "few", "one", "many"]


# --------------------------------------------------------------------------- i18n

def test_i18n_key_parity_and_prefix():
    cats = Auth.i18n_catalogs()
    assert set(cats) == {"fr", "lt", "en"}
    keys = set(cats["fr"])
    assert keys
    for lang, cat in cats.items():
        assert set(cat) == keys, f"{lang} differs: {set(cat) ^ keys}"
        assert all(k.startswith("auth.") for k in cat)
        assert all(isinstance(v, str) for v in cat.values()), lang


def test_backend_keys_exist():
    """Every key the Python code emits is present (see I18N_KEYS_BACKEND.md)."""
    from baltcore_auth import google, passwords as pw, routes, service

    keys = {service.ERR_BAD_CREDENTIALS, service.ERR_CURRENT_PASSWORD, service.ERR_PASSWORD_INCORRECT, pw.ERR_TOO_SHORT, pw.ERR_TOO_LONG, pw.ERR_IS_EMAIL, pw.ERR_COMMON,
            pw.ERR_MISMATCH, routes.ERR_CAPTCHA, routes.ERR_TOO_MANY, routes.ERR_EMAIL_INVALID, routes.ERR_DOMAIN,
            routes.ERR_NAME_REQUIRED, routes.ERR_CURRENT_WRONG, f"auth.denied.{routes.DENIED_CSRF}"}
    keys |= {f"auth.denied.{r}" for r in google.REASONS}
    keys |= {f"auth.mail.{k}.subject" for k in mail.KINDS}
    keys |= {f"auth.ttl.{u}_{f}" for u in ("days", "hours", "minutes") for f in ("one", "few", "many")}
    fr = Auth.i18n_catalogs()["fr"]
    assert sorted(keys - set(fr)) == []
    doc = (Path(__file__).resolve().parent.parent / "I18N_KEYS_BACKEND.md").read_text(encoding="utf-8")
    assert all(k in doc or k.startswith("auth.ttl.") for k in keys)


# --------------------------------------------------------------------------- static / wiring

def test_static_files(site_a):
    c = site_a.client()
    r = c.get("/auth/static/altcha.js")
    assert r.status_code == 200 and "javascript" in r.headers["content-type"]
    assert c.get("/auth/static/auth.css").status_code == 200
    assert c.get("/auth/static/../service.py").status_code == 404
    assert c.get("/auth/static/%2e%2e/service.py").status_code == 404
    assert c.get("/auth/static/nope.js").status_code == 404


def test_package_paths_and_version():
    assert baltcore_auth.__version__ == "0.3.0"
    assert (Auth.template_dir / "auth" / "login.html").is_file()
    assert (Auth.static_dir / "altcha.js").is_file()
    for lang in ("fr", "lt", "en"):
        json.loads((Auth.i18n_dir / f"{lang}.json").read_text(encoding="utf-8"))


def test_config_validation():
    base = dict(site_name="S", base_url="https://example.org/", send_mail=lambda m: None,
                render=lambda *a: None)
    with pytest.raises(ValueError):
        AuthConfig(secret_key="", **base)
    with pytest.raises(ValueError):
        AuthConfig(secret_key="k", default_lang="de", **base)
    cfg = AuthConfig(secret_key="k", allowed_domains=(" @school.example ",), prefix="auth/", **base)
    assert cfg.allowed_domains == ("school.example",) and cfg.base_url == "https://example.org" and cfg.prefix == "/auth"
    assert not cfg.google_configured and not cfg.google_available()


def test_google_toggle_evaluated_per_request(site_a):
    c = site_a.client()
    assert 'href="/auth/google"' in c.get("/").text
    site_a.toggles["google"] = False
    assert 'href="/auth/google"' not in c.get("/").text
    site_a.toggles["google"] = True
    assert 'href="/auth/google"' in c.get("/").text


def test_site_template_override(site_b):
    """A site template with the same name earlier in the loader wins (tests/site_templates/auth/_lang.html)."""
    r = site_b.client().get("/login")
    assert 'data-test="site-lang"' in r.text


RAW_KEY = re.compile(r"\bauth\.[a-z_]+\.[a-z_]")
PLACEHOLDER = re.compile(r"\{[a-z_]+\}")


@pytest.mark.parametrize("lang", ["fr", "lt", "en"])
def test_every_page_renders_without_raw_keys(make_site, google_login, lang):
    a, b = make_site("A"), make_site("B")
    pages = []

    def get(site, path, status=200, client=None):
        c = client or site.client()
        c.cookies.set("lang", lang)
        r = c.get(path, follow_redirects=True)
        assert r.status_code == status, (path, r.status_code)
        pages.append((path, r.text))
        return r

    get(a, "/")
    get(b, "/login")
    get(a, "/auth/forgot")
    get(b, "/auth/signup")
    get(a, "/auth/invite/expired", 410)
    with a.db() as db:
        a.auth.import_invites(db, f"{T}; Alex Martin", lang)
    get(a, mail_link(a.outbox.last(T), "invite"))
    add_account(a, "r@school.example", lang=lang)
    with a.db() as db:
        link = a.auth.new_link(db, a.account("r@school.example").id)
    get(a, link.replace("http://testserver", ""))
    c = b.client()
    c.cookies.set("lang", lang)
    r = post_form(c, "/auth/signup", {"name": "Jo", "email": "jo@example.org", "password": GOOD_PW,
                                      "confirm": GOOD_PW}, captcha=True)
    pages.append(("signup_sent", r.text))
    get(b, mail_link(b.outbox.last("jo@example.org"), "verify"))
    r = post_form(c, "/auth/forgot", {"email": "jo@example.org"}, captcha=True)
    pages.append(("forgot_sent", r.text))
    r = post_form(c, "/auth/login", {"email": "jo@example.org", "password": "bad-password-1"}, captcha=True)
    pages.append(("login_error", r.text))
    gc = a.client()
    gc.cookies.set("lang", lang)
    pages.append(("denied", google_login(gc, "x@example.org").text))
    google_login(gc, "g@school.example")
    get(a, "/auth/account", client=gc)
    pc = b.client()
    pc.cookies.set("lang", lang)
    password_login(pc, "jo@example.org", GOOD_PW)
    get(b, "/auth/account", client=pc)
    for path, text in pages:
        assert f'<html lang="{lang}">' in text, path
        assert not RAW_KEY.search(text), (path, RAW_KEY.search(text).group(0))
        assert not PLACEHOLDER.search(text), (path, PLACEHOLDER.search(text).group(0))
