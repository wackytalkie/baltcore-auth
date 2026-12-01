"""Two mini-sites built only from the package's public API (SPEC §13).

Site A (diary-like): invitations only, Google on with a runtime toggle, a privileged e-mail, allowed domain,
    login page served by the site's own index route, custom Google callback path.
Site B: open sign-up, any domain, Google not configured, login page served by the package at /login.

No network: Google is always mocked (``baltcore_auth.google.fetch_claims`` is monkeypatched).
Pages are rendered with the real package templates and i18n catalogs.
"""
from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Callable

import markupsafe
import pytest
from fastapi import Depends, FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.testclient import TestClient
from itsdangerous import TimestampSigner
from jinja2 import ChoiceLoader, Environment, FileSystemLoader, select_autoescape
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from starlette.middleware.sessions import SessionMiddleware

import baltcore_auth
from baltcore_auth import Account, Auth, AuthConfig
from baltcore_auth import altcha as altcha_mod
from baltcore_auth import google as google_mod
from baltcore_auth import models as models_mod

TESTS_DIR = Path(__file__).resolve().parent
SITE_TEMPLATES = TESTS_DIR / "site_templates"
SECRET = "test-secret-key-0123456789"
ADMIN = "privileged@example.org"
DOMAIN = "school.example"
GOOD_PW = "Tr0mbone-Velvet-42"
OTHER_PW = "Glacier-Pepper-77x"
BASE_URL = "http://testserver"

SITE_CATALOGS = {"fr": {"site.title": "Site de test"}, "lt": {"site.title": "Testinė svetainė"},
                 "en": {"site.title": "Test site"}}


# --------------------------------------------------------------------------- clock

class Clock:
    def __init__(self) -> None:
        self.offset = timedelta(0)
        self._real = models_mod.utcnow

    def now(self) -> datetime:
        return self._real() + self.offset

    def advance(self, **kw) -> None:
        self.offset += timedelta(**kw)


@pytest.fixture
def clock(monkeypatch) -> Clock:
    c = Clock()
    monkeypatch.setattr(models_mod, "utcnow", c.now)
    return c


# --------------------------------------------------------------------------- mail capture

@dataclass
class Outbox:
    messages: list[EmailMessage] = field(default_factory=list)
    fail: bool = False

    def send(self, msg: EmailMessage) -> None:
        if self.fail:
            raise ConnectionError("smtp down")
        self.messages.append(msg)

    def to(self, email: str) -> list[EmailMessage]:
        return [m for m in self.messages if m["To"] == email]

    def last(self, email: str) -> EmailMessage:
        msgs = self.to(email)
        assert msgs, f"no mail to {email}"
        return msgs[-1]


def mail_text(msg: EmailMessage) -> str:
    return msg.get_body(preferencelist=("plain",)).get_content()


def mail_html(msg: EmailMessage) -> str:
    return msg.get_body(preferencelist=("html",)).get_content()


def mail_link(msg: EmailMessage, kind: str) -> str:
    """Path of the one-time link (``/auth/<kind>/<token>``) found in the text part."""
    m = re.search(r"https?://[^/\s]+(/auth/" + kind + r"/[A-Za-z0-9_\-]+)", mail_text(msg))
    assert m, f"no {kind} link in mail:\n{mail_text(msg)}"
    return m.group(1)


# --------------------------------------------------------------------------- site builder

@dataclass
class Site:
    app: FastAPI
    auth: Auth
    config: AuthConfig
    factory: sessionmaker
    outbox: Outbox
    toggles: dict
    logins: list
    engine: Any

    def db(self) -> Session:
        return self.factory()

    def client(self) -> TestClient:
        return TestClient(self.app, base_url=BASE_URL)

    def account(self, email: str) -> Account | None:
        with self.factory() as db:
            acc = db.scalar(select(Account).where(Account.email == email.lower()))
            if acc is not None:
                db.expunge(acc)
            return acc


def make_renderer(catalogs: dict[str, dict[str, str]], lang_of: Callable[[Request], str]):
    env = Environment(loader=ChoiceLoader([FileSystemLoader(str(SITE_TEMPLATES)),
                                           FileSystemLoader(str(Auth.template_dir))]),
                      autoescape=select_autoescape(("html",)))

    def render(request: Request, name: str, ctx: dict, status: int = 200) -> HTMLResponse:
        lang = lang_of(request)

        def t(key: str, **fmt) -> str:
            text = catalogs.get(lang, {}).get(key, catalogs["fr"].get(key, key))
            return text.format(**fmt) if fmt else text

        html = env.get_template(name).render(t=t, lang=lang, request=request, site_title=t("site.title"), **ctx)
        return HTMLResponse(html, status_code=status)

    return render


def merged_catalogs() -> dict[str, dict[str, str]]:
    package = Auth.i18n_catalogs()
    return {lang: {**package.get(lang, {}), **SITE_CATALOGS.get(lang, {})} for lang in ("fr", "lt", "en")}


def lang_from_cookie(request: Request) -> str:
    lang = request.cookies.get("lang", "fr")
    return lang if lang in ("fr", "lt", "en") else "fr"


def build_site(tmp_path: Path, kind: str, **overrides) -> Site:
    tmp_path.mkdir(parents=True, exist_ok=True)
    engine = create_engine(f"sqlite:///{tmp_path}/site_{kind}.db")
    factory = sessionmaker(engine)
    outbox = Outbox()
    toggles = {"google": True}
    logins: list = []
    render = make_renderer(merged_catalogs(), lang_from_cookie)

    def on_login(db: Session, account: Account) -> None:
        logins.append(account.email)

    if kind == "A":
        config = AuthConfig(
            site_name="Demo diary",
            base_url=BASE_URL,
            secret_key=SECRET,
            send_mail=outbox.send,
            render=render,
            mail_from="Demo diary <noreply@example.org>",
            allowed_domains=(DOMAIN,),
            privileged_emails=lambda e: e == ADMIN,
            google_enabled=lambda: toggles["google"],
            google_client_id="test-client-id",
            google_client_secret="test-client-secret",
            google_hosted_domain=DOMAIN,
            google_creates_accounts=True,
            signup_enabled=False,
            lang_of=lang_from_cookie,
            google_callback_path="/auth/callback",
            login_path="/",
            after_login_url="/",
            after_logout_url="/",
            on_login=on_login,
        )
    else:
        config = AuthConfig(
            site_name="Baltcore",
            base_url=BASE_URL,
            secret_key=SECRET,
            send_mail=outbox.send,
            render=render,
            mail_from="Baltcore <noreply@example.org>",
            signup_enabled=True,
            lang_of=lang_from_cookie,
            login_path="/login",
            after_login_url="/",
            after_logout_url="/login",
        )
    if overrides:
        config = replace(config, **overrides)

    auth = Auth(config, factory)
    Auth.create_tables(engine)
    with factory() as db:
        auth.purge(db)

    app = FastAPI()
    app.add_middleware(SessionMiddleware, secret_key=SECRET, session_cookie="session", same_site="lax")

    def get_db():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    @app.get("/")
    async def index(request: Request, db: Session = Depends(get_db)):
        account = auth.current_account(request, db)
        if account is None:
            if config.login_path == "/":
                return auth.login_page(request)
            return HTMLResponse("PUBLIC HOME")
        return render(request, "home.html", {"account": account}, 200)

    app.include_router(auth.make_router(login_page=(config.login_path != "/")))
    return Site(app, auth, config, factory, outbox, toggles, logins, engine)


@pytest.fixture
def site_a(tmp_path, clock) -> Site:
    s = build_site(tmp_path, "A")
    yield s
    s.engine.dispose()


@pytest.fixture
def site_b(tmp_path, clock) -> Site:
    s = build_site(tmp_path, "B")
    yield s
    s.engine.dispose()


@pytest.fixture
def make_site(tmp_path, clock):
    made: list[Site] = []

    def _make(kind: str, **overrides) -> Site:
        s = build_site(tmp_path / f"{kind}{len(made)}", kind, **overrides)
        made.append(s)
        return s

    yield _make
    for s in made:
        s.engine.dispose()


# --------------------------------------------------------------------------- HTTP helpers

def session_data(client: TestClient) -> dict:
    cookie = client.cookies.get("session")
    if not cookie:
        return {}
    raw = TimestampSigner(SECRET).unsign(cookie.encode())
    return json.loads(base64.b64decode(raw))


def csrf(client: TestClient, path: str = "/auth/forgot") -> str:
    token = session_data(client).get("auth_csrf")
    if not token:
        client.get(path)
        token = session_data(client).get("auth_csrf")
    assert token, "no CSRF token in session"
    return token


def solve_captcha(client: TestClient) -> str:
    r = client.get("/auth/altcha/challenge")
    assert r.status_code == 200
    ch = r.json()
    number = altcha_mod.solve(ch)
    assert number is not None
    return altcha_mod.encode_payload(ch, number)


def post_form(client: TestClient, path: str, data: dict, captcha: bool = False, token: str | None = None):
    payload = dict(data)
    payload["csrf_token"] = token if token is not None else csrf(client)
    if captcha:
        payload["altcha"] = solve_captcha(client)
    return client.post(path, data=payload, follow_redirects=False)


def password_login(client: TestClient, email: str, password: str):
    return post_form(client, "/auth/login", {"email": email, "password": password}, captcha=True)


def add_account(site: Site, email: str, password: str | None = GOOD_PW, status: str = "active",
                name: str = "Alex Martin", lang: str = "fr", google_sub: str | None = None,
                blocked: bool = False) -> int:
    from baltcore_auth import passwords

    with site.factory() as db:
        acc = Account(email=email.lower(), name=name, lang=lang, status=status, blocked=blocked,
                      password_hash=passwords.hash_password(password) if password else None,
                      google_sub=google_sub, created_at=models_mod.utcnow())
        db.add(acc)
        db.commit()
        return acc.id


def claims_for(email: str, /, **overrides) -> dict:
    domain = email.split("@", 1)[1]
    claims = {"iss": "https://accounts.google.com", "sub": "sub-" + email, "email": email,
              "email_verified": True, "name": email.split("@")[0].replace(".", " ").title()}
    if domain != "example.org":
        claims["hd"] = domain
    claims.update(overrides)
    return {k: v for k, v in claims.items() if v is not None}


@pytest.fixture
def google_login(monkeypatch):
    """google_login(client, email, path="/auth/callback", **claim_overrides) -> callback response."""

    def do(client: TestClient, email: str, path: str = "/auth/callback", /, **overrides):
        claims = claims_for(email, **overrides)

        async def fake_fetch_claims(request, oauth):
            return claims

        monkeypatch.setattr(google_mod, "fetch_claims", fake_fetch_claims)
        return client.get(path, params={"code": "fake", "state": "fake"}, follow_redirects=False)

    return do


def alert_text(html: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html))


FR = baltcore_auth.Auth.i18n_catalogs()["fr"]


def fr(key: str, **fmt) -> str:
    """FR text of ``key`` as it appears in rendered (HTML-escaped) pages."""
    text = FR[key]
    return str(markupsafe.escape(text.format(**fmt) if fmt else text))


def esc(text: str) -> str:
    """Literal (mockup) text as it appears HTML-escaped in a rendered page."""
    return str(markupsafe.escape(text))


def form_path(link_path: str) -> str:
    """/auth/invite/<token> -> /auth/invite (the token-less form page the link redirects to)."""
    return link_path.rsplit("/", 1)[0]


def open_link(client: TestClient, link_path: str):
    """Follow a one-time link like a browser (token checked, kept in the session, 303 to the form)."""
    return client.get(link_path)


def confirm_signup(client: TestClient, link_path: str, password: str):
    """Open a sign-up confirmation link and confirm it with the sign-up password."""
    open_link(client, link_path)
    return post_form(client, "/auth/verify", {"password": password})
