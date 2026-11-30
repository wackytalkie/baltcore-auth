"""E-mail builders (invite, reset, verify, already_registered) from templates/auth/mail/* (SPEC §12).

Mails are rendered with a mail-only Jinja environment (``config.mail_template_dirs`` first, then the package
templates) and ``config.mail_translator`` or the package i18n catalogs; ``config.mail_context()`` adds variables.
"""
from __future__ import annotations

import json
from datetime import timedelta
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from functools import lru_cache
from pathlib import Path
from typing import Callable

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .config import AuthConfig

PACKAGE_DIR = Path(__file__).resolve().parent
TEMPLATE_DIR = PACKAGE_DIR / "templates"
STATIC_DIR = PACKAGE_DIR / "static"
I18N_DIR = PACKAGE_DIR / "i18n"

KINDS = ("invite", "reset", "verify", "already_registered")


def load_catalogs(languages: tuple[str, ...] = ("fr", "lt", "en")) -> dict[str, dict[str, str]]:
    """Package catalogs, lang -> {key: text}. Missing files give empty catalogs."""
    out: dict[str, dict[str, str]] = {}
    for lang in languages:
        path = I18N_DIR / f"{lang}.json"
        if path.is_file():
            with open(path, encoding="utf-8") as fh:
                out[lang] = json.load(fh)
        else:
            out[lang] = {}
    return out


@lru_cache(maxsize=1)
def _cached_catalogs() -> dict[str, dict[str, str]]:
    return load_catalogs()


def translator(lang: str, default_lang: str = "fr",
               catalogs: dict[str, dict[str, str]] | None = None) -> Callable[..., str]:
    cats = catalogs if catalogs is not None else _cached_catalogs()

    def t(key: str, **fmt) -> str:
        text = cats.get(lang, {}).get(key)
        if text is None:
            text = cats.get(default_lang, {}).get(key)
        if text is None:
            text = key
        if fmt:
            try:
                return text.format(**fmt)
            except (KeyError, IndexError, ValueError):
                return text
        return text

    return t


def plural_form(lang: str, n: int) -> str:
    """CLDR-style category used by the ``auth.ttl.*`` keys: one | few | many."""
    if lang == "lt":
        if n % 10 == 1 and n % 100 != 11:
            return "one"
        if 2 <= n % 10 <= 9 and not 11 <= n % 100 <= 19:
            return "few"
        return "many"
    if lang == "fr":
        return "one" if n in (0, 1) else "many"
    return "one" if n == 1 else "many"


def ttl_text(ttl: timedelta, lang: str, t: Callable[..., str]) -> str:
    """'7 jours', '1 heure', '24 heures', '30 minutes' in the mail language."""
    seconds = int(ttl.total_seconds())
    if seconds % 86400 == 0 and seconds > 86400:  # exactly one day reads "24 heures" (mockup 21)
        n, unit = seconds // 86400, "days"
    elif seconds % 3600 == 0 and seconds >= 3600:
        n, unit = seconds // 3600, "hours"
    else:
        n, unit = max(1, seconds // 60), "minutes"
    return t(f"auth.ttl.{unit}_{plural_form(lang, n)}", n=n)


@lru_cache(maxsize=32)
def _env(extra_dirs: tuple[str, ...] = ()) -> Environment:
    """Mail Jinja env: site dirs first (overrides), then the package templates."""
    return Environment(loader=FileSystemLoader([str(d) for d in extra_dirs] + [str(TEMPLATE_DIR)]),
                       autoescape=select_autoescape(enabled_extensions=("html",), default_for_string=False),
                       keep_trailing_newline=True)


def _one_line(text: str) -> str:
    return " ".join(str(text).split())


def _template_stem(template: str | None, kind: str) -> str:
    """Template name without extension: the override (``auth/mail/invite_reader`` or ``invite_reader``)
    or ``auth/mail/<kind>``."""
    if not template:
        return f"auth/mail/{kind}"
    stem = str(template).strip()
    for ext in (".html", ".txt"):
        if stem.endswith(ext):
            stem = stem[: -len(ext)]
    if "/" not in stem:
        stem = f"auth/mail/{stem}"
    if not stem or ".." in stem.split("/") or stem.startswith("/"):
        raise ValueError(f"invalid mail template {template!r}")
    return stem


def build(config: AuthConfig, kind: str, to: str, name: str, lang: str, link: str = "",
          ttl: timedelta | None = None, template: str | None = None, context: dict | None = None,
          subject_key: str | None = None) -> EmailMessage:
    """Build one message (plain text + HTML alternative) in ``lang``.

    v0.1.1 overrides (e.g. role-specific invitations): ``template`` = another template stem rendered instead of
    ``auth/mail/<kind>`` (``.txt`` + ``.html`` must exist in the mail env); ``context`` = extra variables
    (above ``config.mail_context()``, below the package's own variables); ``subject_key`` = i18n key of the
    subject (formatted with ``site_name`` and the string values of ``context``)."""
    if kind not in KINDS:
        raise ValueError(f"unknown mail kind {kind!r}")
    stem = _template_stem(template, kind)
    extra = dict(context or {})
    if lang not in config.languages:
        lang = config.default_lang
    t = config.mail_translator(lang) if config.mail_translator else translator(lang, config.default_lang)
    login_url = config.url(config.login_path)
    forgot_url = config.url(config.prefix + "/forgot")
    ctx = {
        "site_name": config.site_name,
        "name": name or "",
        "link": link,
        "ttl_text": ttl_text(ttl, lang, t) if ttl is not None else "",
        "email": to,
        "base_url": config.base_url,
        "login_url": login_url,
        "forgot_url": forgot_url,
        "t": t,
        "lang": lang,
    }
    site_extra = (config.mail_context() or {}) if config.mail_context is not None else {}
    # site extras, then the call's extras; the package's own variables keep precedence
    ctx = {**site_extra, **extra, **ctx}
    if subject_key:
        fmt = {k: v for k, v in {**site_extra, **extra}.items() if isinstance(v, (str, int))}
        subject = _one_line(t(subject_key, **{**fmt, "site_name": config.site_name}))
    else:
        subject = _one_line(t(f"auth.mail.{kind}.subject", site_name=config.site_name))
    ctx["subject"] = subject
    env = _env(tuple(config.mail_template_dirs))
    text = env.get_template(f"{stem}.txt").render(ctx)
    html = env.get_template(f"{stem}.html").render(ctx)

    msg = EmailMessage()
    msg["Subject"] = subject
    if config.mail_from:
        msg["From"] = config.mail_from
    msg["To"] = to
    msg["Date"] = formatdate(usegmt=True)
    domain = config.mail_from.rsplit("@", 1)[-1].strip(" >") if "@" in config.mail_from else None
    msg["Message-ID"] = make_msgid(domain=domain or None)
    msg.set_content(text)
    msg.add_alternative(html, subtype="html")
    return msg
