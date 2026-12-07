# baltcore-auth

Reusable login module for Baltcore sites (FastAPI + Starlette sessions + SQLAlchemy 2 + Jinja2).
Each site keeps its **own** user base in its **own** database; the package only creates `auth_*` tables.

Features: e-mail + password (argon2id), Google OIDC (per-site / per-request toggle), invitations, forgot /
reset password, optional open sign-up with e-mail confirmation, "Mon compte" page, self-hosted ALTCHA
proof-of-work captcha, lockout and per-IP rate limit, FR/LT/EN pages and e-mails, service API for admin pages.
The binding contract is `SPEC.md`.

## 1. Install

Pin a release tag (tarball of the tag, no PyPI):

```
pip install "baltcore-auth @ https://github.com/example-org/baltcore-auth/archive/refs/tags/v0.4.0.tar.gz"
```

In `requirements.txt`: `baltcore-auth @ https://github.com/example-org/baltcore-auth/archive/refs/tags/v0.4.0.tar.gz`.
Templates, static files, i18n catalogs and the common-password list are package data (installed with it).

## 2. Configuration options

```python
from datetime import timedelta
from baltcore_auth import Auth, AuthConfig

config = AuthConfig(
    site_name="Demo diary",
    base_url="https://demo.example.org",          # absolute links in mails
    secret_key=settings.secret_key,                # HMAC key (ALTCHA)
    send_mail=lambda msg: smtp_send(settings, msg),  # receives a ready EmailMessage
    mail_from='"Demo diary" <noreply@example.org>',
    render=render,                                 # see §3
    lang_of=request_lang,                          # Request -> "fr" | "lt" | "en"
    allowed_domains=("school.example",),           # () = any domain when enforcement is enabled
    enforce_domains=True,                           # False when the site applies its own domain rules
    privileged_emails=settings.is_admin_email,     # Google-only, exempt from allowed_domains
    google_always=is_owner,                         # Google always allowed, password remains available
    google_client_id=settings.google_client_id,    # "" = Google not available at all
    google_client_secret=settings.google_client_secret,
    google_enabled=lambda: read_toggle(),          # evaluated on every request
    google_hosted_domain="school.example",         # independent hd claim restriction (non-privileged)
    google_creates_accounts=True,
    google_callback_path="/auth/callback",         # must match the URI registered at Google
    signup_enabled=False,
    login_path="/",                                # where the login page is shown
    after_login_url="/", after_logout_url="/",
    on_login=lambda db, account: upsert_site_user(db, account),  # optional hook (DB session, Account)
    on_verified=lambda db, account: apply_verified_signup(db, account),
    # Optional request-scoped Google admission. A true result allows this
    # verified Google address to create an account even when ordinary Google
    # account creation is disabled; outside allowed_domains it is domain-exempt.
    # Return None outside the host flow, False to refuse it, True to admit it.
    google_signup_allowed=lambda request, email: pending_join_matches(request, email),
)
auth = Auth(config, session_factory)               # session_factory() -> new SQLAlchemy Session
```

Defaults (see `baltcore_auth/config.py`): invite link 7 days, reset 1 hour, sign-up confirmation 24 hours,
unconfirmed sign-ups purged after 7 days, lockout 5 failures / 15 min → 15 min, IP limit 20 POSTs / 15 min,
passwords 10–128 characters, languages `("fr","lt","en")`, default `"fr"`, routes under `prefix="/auth"`.

`enforce_domains=True` preserves the domain behaviour of v0.2.0. With `False`, `domain_allowed()` always returns
true, invitations accept every valid address without setting `domain_exempt`, and Google can be linked to any
existing or invited account. `google_enabled` and a configured `google_hosted_domain` still apply. Use this mode
when the site enforces its own rules, such as per-project membership.

`privileged_emails` means Google-only: password login, invitations and resets are deliberately unavailable. To
give an owner both password and Google access, leave the owner out of `privileged_emails` and return true from
`google_always` instead. Both callables are evaluated at use time, so owner transfers take effect without a restart.

`google_signup_allowed(request, email)` is a request-scoped tri-state hook. Return `None` outside the host flow,
`False` to refuse that flow, or `True` to let the Google-verified address create an account even when ordinary
Google account creation is disabled. A newly admitted address outside `allowed_domains` is stored as
`domain_exempt`; accounts linked through this hook can keep using Google. `on_verified(db, account)` runs inside
the transaction that activates an e-mail-confirmed sign-up. With both hooks unset, v0.3 behavior is unchanged.

## 3. Templates and i18n

Package pages render **inside the site's Jinja environment** through `config.render(request, name, ctx, status)`.
The site:

1. adds the package template dir as a **fallback** loader (site templates first, so the site can override any
   package template by name, e.g. `auth/_brand.html`, `auth/_lang.html`, `auth/_footer.html`);
2. merges the package catalogs under its own (site keys win);
3. passes `t` (translator accepting `**format` arguments) plus whatever its base template needs.

```python
from jinja2 import ChoiceLoader, FileSystemLoader

templates = Jinja2Templates(directory=settings.templates_dir)
templates.env.loader = ChoiceLoader([templates.env.loader, FileSystemLoader(str(Auth.template_dir))])

for lang, catalog in Auth.i18n_catalogs().items():           # {"fr": {...}, "lt": {...}, "en": {...}}
    translations.catalogs[lang] = {**catalog, **translations.catalogs.get(lang, {})}

def render(request, name, ctx, status=200):
    lang = request_lang(request)
    full = {"t": translations.translator(lang), "lang": lang, "request": request, **ctx}
    return templates.TemplateResponse(request, name, full, status_code=status)
```

The site base template (`config.base_template`, default `base.html`) must define the blocks
`title`, `head_extra` (inside `<head>`), `body_class`, `layout` (whole body; full-screen auth pages override it),
`content` (in-app pages: account, denied) and `main_class`. The site CSS provides the design tokens and generic
components (card, btn, fld, alert, badge, avatar, login-split); `/auth/static/auth.css` adds the auth-only rules
and `/auth/static/altcha.js` the captcha widget (no inline JS, works under `script-src 'self'`).
Users without JavaScript cannot log in with a password (the captcha needs JS); Google login still works.

Every package render gets `auth` = `{google_available, signup_enabled, csrf_token, prefix, static,
challenge_url, login_url, forgot_url, signup_url, google_url, logout_url, account_url, site_name,
base_template, min_password, max_password}` plus the page variables of SPEC §14. Error values are full i18n keys.

E-mails (`auth/mail/*.html|.txt`) are rendered outside any request, in the account's language, by a mail-only
Jinja environment. By default it uses the package templates and catalogs; a site customises mails with:

```python
config = AuthConfig(
    ...,
    mail_template_dirs=(str(APP_DIR / "templates"),),   # searched first: e.g. templates/auth/mail/invite.html|.txt
    mail_translator=translations.translator,             # lang -> t (site keys win, package keys as fallback)
    mail_context=lambda: {"student_label": current_student_label()},  # extra variables for every mail
)
```

Mail template variables: `site_name, name, link, ttl_text, email, base_url, login_url, forgot_url, t, lang,
subject` plus the `mail_context()` extras (the package variables win on a name clash).

Per-account wording (v0.1.1) for mails the package sends on its own (e.g. forgot-password of an invited account):

```python
def mail_override(kind, account):            # kind: invite | reset | verify | already_registered
    if kind == "invite" and role_of(account.email) == "reader":
        return {"template": "auth/mail/invite_reader", "context": {}, "subject_key": "site.invite_reader.subject"}
    return None                              # package / site default mail

config = AuthConfig(..., mail_override=mail_override)
```

"Mon compte" hooks (v0.1.1): override `auth/_account_top.html` (rendered under the title) and/or
`auth/_account_extra.html` (between the profile and the password cards) to add site content to the account page.

## 4. Routes

```python
app.add_middleware(SessionMiddleware, secret_key=..., same_site="lax", https_only=True)  # site's own
app.include_router(auth.router)                      # package serves the login page at login_path
# or, when the site serves login_path itself (diary: "/" is the home page for logged-in users):
app.include_router(auth.make_router(login_page=False))

@app.get("/")
def index(request: Request, db: Session = Depends(get_db)):
    account = auth.current_account(request, db)
    if account is None:
        return auth.login_page(request)
    ...
```

| route | |
|---|---|
| `GET login_path` | login page (only with `login_page=True`) |
| `POST /auth/login`, `POST /auth/logout` | password login, logout (all sessions of the user end) |
| `GET /auth/google`, `GET <google_callback_path>` | Google OIDC |
| `GET /auth/{invite,reset,verify}/{token}` | check the one-time link, keep it in the session, 303 → token-less page (409 while another account is logged in) |
| `GET/POST /auth/invite`, `GET/POST /auth/reset` | set-password form (uses the link kept in the session) |
| `GET/POST /auth/verify` | sign-up confirmation: asks for the password chosen at sign-up, then "Adresse confirmée" |
| `GET/POST /auth/forgot` | forgot password (always the same answer) |
| `GET/POST /auth/signup` | open sign-up (404 when disabled) |
| `GET/POST /auth/account` | profile + change password |
| `GET /auth/altcha/challenge`, `GET /auth/static/...` | captcha challenge, package static files |

**Access logs:** the first GET of a one-time link (`/auth/invite/<token>`, `/auth/reset/<token>`,
`/auth/verify/<token>`) carries the token in the URL, so it appears in web-server access logs. Run uvicorn with
`--no-access-log` (or a log filter that drops these paths). After that first GET the token lives only in the
session; the pages it redirects to send `Cache-Control: no-store` and `Referrer-Policy: no-referrer`.
A link is not opened while a different account is logged in (409 page with a logout button).
Forgot / sign-up mails are sent after the response (Starlette `BackgroundTask`); failures are logged
(`baltcore_auth` logger). Package handlers never run argon2, DB or SMTP on the event loop; when a site calls
`auth.login_page(request)` or the service API itself, do it from a plain `def` route.

Every POST is CSRF-checked (session key `auth_csrf`, field `csrf_token`), anonymous forms included.
The package owns the session keys `auth_uid`, `auth_ver`, `auth_csrf`, `auth_link`; login clears the whole session first
(fixation-safe). On every request `current_account` also re-checks that a non-privileged account's e-mail domain
is still in `allowed_domains` (when set); otherwise the user is treated as logged out. Behind a reverse proxy run uvicorn with proxy headers so `request.client.host` is the client IP.

## 5. Database

```python
Auth.create_tables(engine)          # own MetaData, tables auth_accounts / auth_tokens / auth_attempts / auth_altcha_used
with session_factory() as db:
    auth.purge(db)                  # at startup; also on package POSTs (after CSRF, at most once a minute)
```

Timestamps are naive UTC. Tokens are stored as sha256 only. Sign-up password, name and language live on the verify
token until that link is confirmed (an unconfirmed sign-up never gives the account any of them). `create_tables` also adds
the nullable columns `auth_tokens.password_hash` / `name` / `lang` to a database created by an earlier build.

## 6. Service API (site admin pages)

```python
res = auth.import_invites(db, pasted_text, lang="fr")   # lines "email; name" (; , or tab), blank lines ignored
res.sent, res.mail_failed        # created invited accounts (mail sent / mail failed; account kept either way)
res.existing                     # e-mails that already had an account
res.rejected                     # [(line_no, raw_line, reason)] reason: invalid_email | domain | privileged
# v0.2.0: accept any domain for THIS import (e.g. parents / readers with personal addresses). Accounts outside
# allowed_domains are created with domain_exempt=True: password only, Google refused.
auth.import_invites(db, pasted_text, lang="fr", allow_any_domain=True)
auth.set_domain_exempt(db, account_id, True)   # change it later

# v0.4.0: a host-validated sign-up can create a pending exempt account.  The
# flag affects only a newly created account; existing-account anti-enumeration
# behavior is unchanged.
auth.signup(db, name, email, password, lang, domain_exempt=True)

auth.resend_invite(db, account_id) -> bool   # new invite link (old one stops working) + mail

# v0.1.1: role-specific wording for the invitation mails of one call (import or resend):
auth.import_invites(db, pasted_text, lang="fr",
                    mail_template="auth/mail/invite_reader",       # .txt + .html in mail_template_dirs
                    mail_context={"role_label": "Lecteur"},         # extra template variables
                    mail_subject_key="site.mail.invite_reader.subject")
auth.resend_invite(db, account_id, mail_template="auth/mail/invite_reader")
auth.new_link(db, account_id) -> str         # absolute URL shown once: invite (invited) or reset (active), 7 days
                                             # raises NotEligible for privileged / blocked / pending
auth.block(db, account_id); auth.unblock(db, account_id)   # block ends all sessions and kills all links
st = auth.status(account)        # AccountState(status=AccountStatus.*, methods={"password","google"}, invite_expires_at)
auth.has_password(db, account)   # persisted state; useful for enforcing an owner-password policy
auth.list_accounts(db); auth.get_by_email(db, email); auth.current_account(request, db)
```

`AccountStatus`: `active | invited | invite_expired | pending | blocked` (blocked wins).
Errors: `AuthError`, `AccountNotFound`, `NotEligible`.

## 7. Tests

```
pip install -e ".[test]"
pytest -q
```

The suite builds two mini-sites from the public API only (diary-like invitations + Google toggle; open sign-up
without Google) and never calls Google (`baltcore_auth.google.fetch_claims` is monkeypatched).
