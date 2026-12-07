# baltcore-auth — specification (source of truth)

Reusable login module for Baltcore sites (FastAPI + Starlette sessions + SQLAlchemy 2 + Jinja2).
Each site installs the package, keeps its OWN user base in its OWN database, and configures it.
Example consumer: Demo diary (`demo.example.org`). Anonymised mockup HTML sources live in `docs/mockups/src/`;
the real templates reproduce their structure, blocks, wording and controls.

## 1. Scope (all functional and tested; nothing stubbed)
- Email + password login (argon2id), always on.
- Google OIDC login (Authlib), per-site on/off (may be a callable evaluated per request).
- Invitations (admin-created accounts, one-time link to set a password).
- Forgot password / reset.
- Open sign-up with email confirmation (per-site option; off for the diary).
- "Mon compte" page: profile + change password.
- ALTCHA-protocol proof-of-work captcha, self-hosted (own JS widget, own server verification, no third parties).
- Rate limiting / lockout.
- E-mails (invite, reset, verify, already-registered notice) in FR/LT/EN, HTML + text.
- Service API for site admin pages (invite list import, resend, new link, block/unblock, status).

## 2. Package layout
```
baltcore_auth/
  __init__.py        # exports AuthConfig, Auth, AccountStatus, errors; __version__ = "0.4.0"
  config.py          # AuthConfig dataclass
  models.py          # own SQLAlchemy MetaData, tables prefixed auth_
  passwords.py       # argon2id hash/verify/needs_rehash, policy check, common-password list
  common_passwords.txt  # top ~10k common passwords (lowercase), bundled
  tokens.py          # one-time tokens (store sha256 only), purposes: invite, reset, verify
  ratelimit.py       # DB-backed attempt counters
  altcha.py          # challenge create/verify (HMAC-SHA256), replay store
  google.py          # Authlib registration, claim checks
  service.py         # Auth facade: business operations (no HTTP)
  routes.py          # APIRouter with all pages
  mail.py            # message builders (EmailMessage) using templates/auth/mail/*
  csrf.py            # session CSRF for package forms (anonymous forms too)
  i18n/{fr,lt,en}.json   # keys prefixed "auth."; identical key sets (test enforces)
  templates/auth/... # pages + mail templates
  static/altcha.js, static/auth.css
tests/               # pytest; includes two differently configured mini-apps
README.md            # how to plug into a new site
pyproject.toml       # setuptools, package data included; deps: fastapi, starlette, sqlalchemy>=2, jinja2,
                     # authlib, httpx, itsdangerous, argon2-cffi, python-multipart
```

## 3. Configuration — `AuthConfig` (frozen dataclass)
| field | type | meaning |
|---|---|---|
| site_name | str | shown in mails / titles ("Demo diary") |
| base_url | str | absolute URL for links in mails |
| secret_key | str | HMAC key (ALTCHA, CSRF); site passes its own secret |
| allowed_domains | tuple[str,...] | lowercase email domains allowed to have accounts; empty = any |
| enforce_domains | bool = True | when False, package domain checks are disabled: all valid invitation/sign-up addresses are accepted without exemption and existing/invited accounts may use Google; `google_enabled` and `google_hosted_domain` still apply. Use when the site owns domain rules, e.g. per-project access. |
| privileged_emails | Callable[[str], bool] | e.g. diary admins: exempt from allowed_domains; Google-only (password login, invites, reset, signup refused for them; they never get a password) |
| google_always | Callable[[str], bool] | e.g. owners needing password + Google: Google sign-in ALWAYS allowed (toggle off, outside allowed_domains / hosted domain, exempt account); password, invitations and reset still allowed. Blocked accounts and unverified e-mails refused. `config.google_always_allowed(email)` = privileged or google_always. Evaluated at use time. |
| google_enabled | Callable[[], bool] | per request; when False the Google button is hidden and Google login is refused for NON-privileged emails. Privileged emails can always use `/auth/google` (the diary admin bookmarks it). |
| google_client_id / google_client_secret | str | empty → Google not available at all (button never shown) |
| google_hosted_domain | str or "" | if set, non-privileged Google logins require `hd` claim == this |
| google_creates_accounts | bool | unknown email logging in via Google (and passing domain rules) gets an active account (diary: True — any @school.example teacher, "one simple link") |
| signup_enabled | bool | open registration (diary: False) |
| invite_ttl | timedelta = 7 days | invitation link and admin-generated links |
| reset_ttl | timedelta = 1 hour | forgot-password link |
| verify_ttl | timedelta = 24 hours | sign-up confirmation link |
| unverified_purge_after | timedelta = 7 days | unconfirmed sign-ups deleted |
| lockout_failures / lockout_window / lockout_duration | 5 / 15 min / 15 min | per account |
| ip_limit / ip_window | 20 / 15 min | per client IP over login+forgot+signup POSTs |
| min_password / max_password | 10 / 128 | |
| send_mail | Callable[[EmailMessage], None] | site's SMTP sender; package builds the message (From set by site via `mail_from` field) |
| mail_from | str | formatted From header |
| languages | tuple = ("fr","lt","en") ; default_lang "fr" | |
| lang_of | Callable[[Request], str] | site's current UI language |
| render | Callable[[Request, str, dict, int], Response] | site renderer: renders package templates inside the site's Jinja env (site adds the package template dir as a fallback loader and merges package i18n catalogs; site keys win) |
| after_login_url | str = "/" ; after_logout_url "/" | |
| google_callback_path | str = "/auth/google/callback" | diary uses "/auth/callback" (already registered at Google) |
| base_template | str = "base.html" | site template the package pages extend (see §14) |
| login_path | str = "/" | where the login page is served (diary: "/" index renders it when anonymous) |
| on_login | Callable[[Session, Account], None] or None | hook (diary upserts its own `users` row, last_seen) |
| on_verified | Callable[[Session, Account], None] or None | v0.4.0 hook called in the same transaction that activates a confirmed sign-up; unset preserves prior behavior |
| google_signup_allowed | Callable[[Request, str], bool or None] or None | v0.4.0 request-scoped Google admission: None = ordinary policy, False = deny this host flow, True = allow verified account creation and make an outside-domain account exempt |
| mail_template_dirs | tuple[str,...] = () | site dirs searched BEFORE the package templates by the mail Jinja env (override `auth/mail/*`) |
| mail_translator | Callable[[str], Callable[..., str]] or None | lang → site `t` (already falling back to package catalogs); used for mails when set, else package catalogs |
| mail_context | Callable[[], dict] or None | extra variables merged into every mail context (e.g. `student_label`); package variables win on name clash |
| mail_override | Callable[[str, Account], dict or None] or None | (v0.1.1) per-account mail wording: called with (kind, account) for every mail to an existing account; returns None (package mail) or `{"template": stem, "context": dict, "subject_key": key}` (see §12). A service call's own override wins. Exceptions in the hook are logged and the default mail is sent |

## 4. Data model (own `MetaData`; `Auth.create_tables(engine)`; never touches site tables)
- `auth_accounts`: id, email (unique, lowercase), name, lang, password_hash (nullable), google_sub (nullable, unique),
  status (`invited` | `pending` | `active`), blocked (bool), session_version (int), created_at, last_login_at,
  password_changed_at, email_verified_at. "Invite expired" is derived (invited + no valid invite token).
- `auth_tokens`: id, account_id, purpose (`invite`|`reset`|`verify`), token_hash (sha256 hex, unique), created_at,
  expires_at, used_at, password_hash + name + lang (nullable; sign-up data bound to a verify token, applied only when that
  token is used). Admin-side creation (import, resend_invite, new_link) invalidates older unused tokens of that
  purpose; /auth/forgot and sign-up only ADD a token. Using any token invalidates every other unused token of the
  account; password change (account page) invalidates reset+invite tokens; block() invalidates all.
  Tokens: 32 bytes `secrets.token_urlsafe`. Lookup by hash; constant-time not needed (hash lookup).
- `auth_attempts`: id, kind (`login_fail`|`ip`), key (account id or IP), at. Old rows purged opportunistically.
- `auth_lockouts` or computed: account locked if ≥5 `login_fail` in window → locked until last+duration.
- `auth_altcha_used`: salt (pk), expires_at — replay protection.
All timestamps naive UTC.

## 5. Statuses (for site admin UI)
`AccountStatus` = active | invited | invite_expired | pending | blocked (blocked wins). Plus `methods`: set of
{"password","google"} (password if password_hash, google if google_sub). `invite_expires_at` for invited.

## 6. Pages / routes (APIRouter, prefix configurable, default "/auth"; GET renders, POST acts; all POSTs CSRF-checked)
Mockup numbers in brackets.
- login page at `login_path` [1–4, 18, 18a]: Google button (only if google available AND google_enabled()) + divider,
  email, password ("Mot de passe oublié ?" link), captcha, "Se connecter". If signup_enabled: "Pas encore de compte ? Créer un compte".
  Form posts to `POST /auth/login`. Errors: generic "E-mail ou mot de passe incorrect." for every failure
  (unknown, wrong pw, invited without password, pending, privileged email, blocked). Locked: "Trop de tentatives…" [4] shown only
  when the account is locked AND the password is otherwise irrelevant (show lock message regardless of password
  correctness while locked). IP limit exceeded → same lock message, HTTP 429.
  Captcha required and verified before any credential check; invalid captcha → "Vérification anti-robot échouée, réessayez."
- `GET /auth/google` → Authlib redirect; `GET /auth/google/callback` → checks: email_verified, privileged OR
  (domain allowed AND hd rule AND google_enabled()); match account by google_sub, else by email (link sub on first
  Google login of an existing account, incl. invited/pending → becomes active, email verified; a pending account's
  password is cleared and its verify links die — an unconfirmed sign-up never keeps a password); else create if
  google_creates_accounts, signup_enabled, or a true request-scoped `google_signup_allowed`; else denied. The hook
  runs only after Google supplied a verified identity. A false result denies the host flow; None preserves ordinary
  policy. Blocked → denied page. Denials rendered via site
  template `auth/denied.html` with reason keys (domain, unverified, blocked, google_disabled, oauth_error, no_account).
  A concurrent first login (IntegrityError on insert/link) is retried once with a fresh lookup.
- One-time links: `GET /auth/{invite|reset|verify}/{token}` validates the token, stores it in the session (key
  `auth_link`) and 303-redirects to the token-less `/auth/{invite|reset|verify}` page; `GET/POST` there use the
  session token. That first GET carries the token in its URL and therefore appears in web-server access logs: run
  uvicorn with `--no-access-log` (or a log filter dropping `/auth/*/<token>` paths). The token-less pages are kept
  out of history and Referer. All these responses send `Cache-Control: no-store` and `Referrer-Policy: no-referrer`.
  While a DIFFERENT account is logged in, a link is not parked: HTTP 409, `auth/link_invalid.html` with
  `wrong_account=True` ("Vous êtes connecté avec un autre compte. Déconnectez-vous puis rouvrez le lien." + logout
  button, POST with CSRF). The same account may open its own links.
- `GET/POST /auth/invite` [6]: shows who (avatar initials, name, email), new password + rules + confirm,
  "Activer mon compte". Success → account active, token used, logged in, redirect after_login_url.
- `GET/POST /auth/reset` [10]: "Nouveau mot de passe", same form, "Enregistrer"; success → password set,
  session_version++ (all other sessions die), logged in; a pending account becomes active (address proven) and its
  name becomes the e-mail local part (no sign-up was confirmed, so no stored name is trusted). Google activation of
  a pending account takes the Google profile name and the request's language.
- invalid/expired/used token (any purpose) → [7] "Lien expiré ou déjà utilisé" + "Recevoir un nouveau lien" (→ forgot) + back link. HTTP 410.
- `GET/POST /auth/forgot` [8, 9]: email + captcha; ALWAYS same response [9]. Sends: active (non-privileged) account →
  reset mail (reset_ttl); invited account → invite mail with an additional invite token valid reset_ttl (1 h);
  pending → reset mail (the address owner chooses the password; completing it activates the account);
  unknown/privileged/blocked → nothing. Forgot never invalidates existing links (an admin's 7-day invite / new link
  stays valid). Mails of forgot and sign-up are sent after the response (BackgroundTask) so response time does not
  depend on the account's existence.
- `GET/POST /auth/signup` [19, 19a, 19b] (404 if signup disabled): name, email, password, rules, confirm, captcha,
  "Créer le compte"; with Google available+enabled: "S'inscrire avec Google" + divider and intro variant. Always [20]
  response. New email (allowed domain) → pending account (no password) + verify mail [21]; the password hash and name
  and language are stored on the verify token (the pending account itself has no password, an empty name and
  default_lang; each verify mail is written in its own sign-up's language and greets with its name). Existing pending → another verify token carrying the new password/name
  (earlier links stay valid; each applies its own). Existing active/invited → no new account; "already registered"
  notice mail (login + forgot link). The password is hashed on every path (flat timing).
- `GET /auth/verify/{token}` parks the link (above) — a GET alone never activates (mail scanners confirm nothing).
  `GET /auth/verify` (template `auth/verify_confirm.html`: who {name from the token, email, initials}, error,
  action): "Confirmez votre adresse", "Pour terminer, saisissez le mot de passe choisi lors de l'inscription.",
  e-mail read-only, one password field, no captcha, "Confirmer". `POST /auth/verify`: argon2 check against the hash
  carried by THAT token (dummy hash if none); wrong → "Mot de passe incorrect." (`auth.err.password_incorrect`,
  HTTP 401), counted toward the per-account lockout and the per-IP limit (locked / IP limit → `auth.err.too_many`,
  429). Success → active, email_verified_at, password/name/language from THIS token, all other links invalidated, screen [22]
  "Adresse confirmée" + "Se connecter" (no auto-login). So a link sent by someone else's sign-up cannot be
  confirmed without that person's password.
- `GET/POST /auth/account` [13] (login required): profile (name, email, connection method(s)); change password
  (current, new, rules, confirm). Google-only accounts (no password) see only the profile card. Success: session_version++ but current session re-issued with new version
  (stays logged in), alert "Mot de passe modifié. Vos autres sessions ont été fermées." A wrong current password
  counts as a failed login (same per-account lockout); while locked → `auth.err.too_many`, HTTP 429.
- `POST /auth/logout`: session_version++, session cleared.
- `GET /auth/altcha/challenge` → JSON {algorithm:"SHA-256", challenge, salt, signature, maxnumber}; `Cache-Control: no-store`.
- `GET /auth/static/...` package static (altcha.js, auth.css); `HEAD` answers too (same headers, no body; v0.1.1).

## 7. Password policy
10–128 chars (count code points), not equal to email or email local part (case-insensitive), not in the bundled
common list (case-insensitive), confirm must match. Error messages per rule (i18n). argon2id via argon2-cffi
defaults; rehash on login if needed.

## 8. ALTCHA
Server: `salt = token_hex(12) + "?expires=<unix>"` (5 min), `number = randbelow(maxnumber)` with maxnumber 100_000,
`challenge = sha256(salt + str(number)).hexdigest()`, `signature = hmac_sha256(secret, challenge)`.
Client posts field `altcha` = base64(JSON{algorithm, challenge, number, salt, signature}).
Verify: payload ≤ 1024 chars before decoding, algorithm SHA-256, number int in [0, maxnumber], salt must match
`^[0-9a-f]{24}\?expires=\d{1,11}$` (stops moving digits of the number into the salt), expires in
(now, now + 5 min + 30 s skew], recompute challenge, HMAC compare_digest, salt not in
`auth_altcha_used` (insert on success). Widget (`altcha.js`, no inline JS, CSP 'self'): renders the mockup box
(checkbox / "Je ne suis pas un robot" → "Vérification…" spinner → "Vérifié"), solves with WebCrypto SHA-256
in chunks (yield to UI), starts automatically when the user focuses any field of the form or clicks the box,
puts the payload into a hidden input, submit is blocked until solved (shows the error state otherwise).
Texts come from data-attributes rendered by the template (i18n). No-JS users cannot log in by password (acceptable; noted).

## 9. Rate limits
Per account: ≥5 failed password logins in 15 min → locked 15 min after the last failure (login refused even with
correct password, lock message). Successful login clears failures. Per IP: 20 counted POSTs in 15 min → further
POSTs get 429 + lock message. Counted: failed logins (bad captcha, bad credentials, locked), every forgot POST, every
sign-up POST — NOT successful logins (a school behind one NAT address). Argon2 runs on every non-locked login path
(dummy hash for unknown / password-less / refused accounts). Client IP = `request.client.host` (site runs uvicorn with proxy headers behind Caddy).

## 10. Sessions
Package owns session keys `auth_uid`, `auth_ver`, `auth_csrf`, `auth_link`. `Auth.current_account(request, db)` returns the
Account or None (wrong version, blocked, missing, or, while `enforce_domains=True`, a non-privileged, non-exempt
email whose domain is no longer in non-empty `allowed_domains` → None and keys cleared). Login =
`request.session.clear()` then set
keys (fixation-safe). Site keeps its own SessionMiddleware.

## 11. Service API (`Auth` instance methods, used by site admin pages)
- `import_invites(db, text, lang) -> ImportResult(sent: list[Account], existing: list[str], rejected: list[(line_no, raw, reason)])`
  — lines "email; name" (name optional, `;` or `,` or tab separator), blank lines ignored, dedup within the paste,
  reason keys: invalid_email, domain, privileged. Each new account: status invited, invite token (invite_ttl), mail sent.
  Mail failure does not drop the account: result lists `mail_failed`.
- `resend_invite(db, account_id) -> bool` (new token, old invalid, mail)
- (v0.2.0) per-account domain exemption: `Account.domain_exempt` (bool, added to existing databases by
  `create_tables`). `import_invites(..., allow_any_domain=True)` accepts addresses outside `allowed_domains`; those
  accounts are created exempt (addresses inside the domains are created normally). Exempt accounts: invitation,
  reset and password login work and the per-request domain re-check passes; Google sign-in is refused (reason
  `domain`). `Auth.set_domain_exempt(db, account_id, exempt)` changes it; `Auth.account_domain_ok(account)`. Exempt accounts
  listed by `google_always` may use Google too.
- (v0.4.0) `signup(..., domain_exempt=True)` marks a newly created pending account exempt; it never rewrites an
  existing account's policy. `google_signup_allowed` may create and link an exempt Google account for one verified
  request. `on_verified` lets the host apply server-side pending work during activation.
- (v0.1.1) both `import_invites` and `resend_invite` take keyword-only mail overrides `mail_template: str | None`,
  `mail_context: dict | None`, `mail_subject_key: str | None` for the invitation mails of THAT call (e.g. the site
  role chosen in the invite form: reader / student wording). `mail_template` is a template stem
  (`"auth/mail/invite_reader"`, or a bare name resolved under `auth/mail/`; `..` / absolute paths → ValueError)
  whose `.txt` and `.html` must exist in the mail env (a missing template = mail failed, reported like an SMTP
  failure). Without them `config.mail_override(kind, account)` decides, else the package mail.
- `new_link(db, account_id) -> str` absolute URL shown once: invited → invite link (invite_ttl); active → reset
  link with invite_ttl validity (purpose reset). Not for privileged/blocked.
- `block(db, id)`, `unblock(db, id)` (block also bumps session_version and invalidates all outstanding links)
- `status(account, now)`, `has_password(db, account)`, `list_accounts(db)`, `get_by_email(db, email)`
- `purge(db)` deletes pending accounts older than unverified_purge_after, stale attempts, used ALTCHA salts;
  called on startup and opportunistically on package POSTs (after the CSRF check, at most once per minute per process).
Blocking work (argon2, DB, rendering, SMTP) never runs on the event loop: package GET handlers are plain `def`,
POST handlers only await the form and run the rest in the threadpool. The service API is synchronous (sites call
it from `def` routes / a threadpool).

## 12. E-mails
Same visual language as the diary notification mail (inline styles, header site_name + rouge bar, card, primary
button). invite [5], reset, verify [21], already_registered. Language = account.lang. Plain-text alternative.
Subject lines i18n. Links absolute from base_url.
Site-overridable: mail env searches `mail_template_dirs` first, texts come from `mail_translator(lang)` when set,
`mail_context()` adds variables (diary: invite mail exactly as mockup 5 with the student label).
Overrides (v0.1.1): a mail may be rendered from another template stem with extra variables and its own subject key
(service-call keywords `mail_template` / `mail_context` / `mail_subject_key`, or the `mail_override` hook). Variable
precedence: package variables > call/hook `context` > `mail_context()`. The subject is `t(subject_key, site_name=…,
**string values of the extras)`, default `t("auth.mail.<kind>.subject", site_name=…)`.

## 13. Tests (pytest, no network)
Two mini-apps built only from the package's public API: (A) diary-like: invites only, Google on with a toggle,
privileged email, allowed domain; (B) open sign-up, any domain, Google off. Cover every route, every error path,
token expiry/reuse, lockout and IP limit, ALTCHA (valid, wrong number, bad signature, expired, replay), CSRF,
session invalidation, Google callback rules (mock `fetch_claims`), mails captured via a fake send_mail, i18n key
parity, purge, password policy.

## 14. Template contract (backend ↔ templates)
Site base template (config.base_template) MUST provide blocks: `title`, `head_extra` (inside <head>), `body_class`,
`layout` (whole body, overridden by full-screen auth pages), `content` (in-app pages), `main_class`.
Site CSS provides design tokens and generic components (card, btn, fld, alert, badge, avatar, login-split…, see
demo-diary `app/static/style.css`); `static/auth.css` adds only auth-specific rules (from docs/mockups/src/mock.css).
Site may override any package template by putting a file with the same name earlier in its Jinja loader.

Every package render passes `auth` = {google_available: bool (client configured AND google_enabled()),
signup_enabled, csrf_token, prefix ("/auth"), static ("/auth/static"), challenge_url, login_url, forgot_url,
signup_url, google_url} plus the page variables below. Error values are i18n keys (full key, e.g. "auth.err.bad_credentials").
- `auth/_auth_layout.html`: extends base_template; overrides `body_class` = "is-login", `head_extra` (links auth.css,
  `<script src=.../altcha.js defer>`), `layout` = login-split with `{% include "auth/_brand.html" %}` on the left and
  `{% block card %}` in the card. Footer like the diary login. Language switcher via site macro is site business:
  layout includes `auth/_lang.html` (default: empty; diary overrides with its switcher).
- `auth/_brand.html` (default: site_name + no facts; diary overrides).
- `auth/_captcha.html` macro `captcha()`: hidden input name="altcha" + widget markup with data-attributes
  (texts idle/busy/done/error, challenge url).
- `auth/login.html`: email (str), error (key|None), locked (bool).
- `auth/set_password.html`: mode ("invite"|"reset"), who {name, email, initials}, errors {password: [keys], confirm: key|None}, action (url).
- `auth/link_invalid.html` (no vars).
- `auth/forgot.html`: sent (bool), email (str), error (key|None).
- `auth/signup.html`: values {name, email}, errors {name|email|password(list)|confirm|captcha: key}.
- `auth/signup_sent.html`: email.
- `auth/verified.html`.
- `auth/account.html` (extends base_template, in-app, block content, main_class main-narrow): account {name, email,
  initials}, methods (set), has_password (bool), saved (bool), errors {current|password(list)|confirm: key}.
  Site hooks (v0.1.1): `{% include "auth/_account_top.html" %}` under the title and
  `{% include "auth/_account_extra.html" %}` between the profile card and the password card (both empty in the
  package; a site overrides them by name to add e.g. its own preferences card; same render context).
- `auth/denied.html` (in-app status card like diary denied.html): reason key "auth.denied.<reason>".
- `auth/mail/{invite,reset,verify,already_registered}.html` + `.txt`: vars site_name, name, link, ttl_text, email,
  base_url, login_url, forgot_url, t.
i18n keys all under "auth."; FR texts exactly as in the mockups.
