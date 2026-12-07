# Changelog

## 0.4.0 — 2026-12-07
- `Auth.signup(..., domain_exempt=True)` can exempt a newly created pending account from the package's global
  domain allow-list after the address is verified.
- Added request-scoped `AuthConfig.google_signup_allowed(request, email)`: a host can admit a Google-verified
  new account for one flow, including outside the global domain list, without enabling open Google sign-up.
- Added `AuthConfig.on_verified(db, account)`, called in the same transaction that activates an e-mail-verified
  sign-up. Existing `on_login` behavior is unchanged.

## 0.3.0 — 2026-12-01
- Added `AuthConfig.enforce_domains` (default true). Disabling it delegates domain policy to the site: invitations
  accept any valid address without exemptions, package session checks accept every domain, and Google works for
  existing/invited accounts subject to the Google toggle and optional hosted-domain restriction.
- Added `Auth.has_password(db, account)` for policies that require a dual-method owner to retain a password.
- Documented password + Google owners via dynamic `google_always`, without Google-only `privileged_emails`.
- Anonymised source, tests, documentation and examples for public release.
- Added the MIT license.

## 0.2.0 — 2026-11-30
- Per-account domain exemption: new column `auth_accounts.domain_exempt` (added to existing databases by
  `Auth.create_tables`, default false).
- `Auth.import_invites(..., allow_any_domain=True)`: addresses outside `allowed_domains` are accepted and created
  exempt (password only). Addresses inside the domains are unchanged (not exempt).
- Password login, invitation / reset links and the per-request domain re-check honour the exemption; Google
  sign-in is refused for exempt accounts (reason `domain`).
- `Auth.set_domain_exempt(db, account_id, exempt)` and `Auth.account_domain_ok(account)`.
- `AuthConfig.google_always(email) -> bool` (default never): Google sign-in is always allowed for these e-mails —
  even with `google_enabled()` off, outside `allowed_domains`, another `google_hosted_domain` or an exempt
  account — while password sign-in, invitations and reset links stay available. Separate from
  `privileged_emails` (Google only, no password, unchanged). `AuthConfig.google_always_allowed(email)` =
  privileged or google_always. Blocked accounts and unverified Google e-mails stay refused.
- Everything of 0.1.1 kept (HEAD on `/auth/static/*`, mail overrides, account hooks).

## 0.1.1 — 2026-11-30
- `/auth/static/*` answers `HEAD` as well as `GET` (was 405).
- Role-specific invitation mails: `Auth.import_invites(...)` and `Auth.resend_invite(...)` accept keyword-only
  `mail_template`, `mail_context`, `mail_subject_key` for the mails of that call.
- `AuthConfig.mail_override(kind, account)` hook: per-account template / extra variables / subject for mails the
  package sends on its own (forgot-password of an invited account, resend without explicit override, …).
- `mail.build(...)` takes `template`, `context`, `subject_key` (used by the two features above).
- Mail layout: the greeting is a `hello` block (overridable by site templates).
- "Mon compte": empty site hooks `auth/_account_top.html` and `auth/_account_extra.html` (site preferences card).
- No behaviour change for sites that use none of the above.

## 0.1.0 — 2026-11-30
- First release: password + Google login, invitations, reset, sign-up with confirmation, Mon compte, ALTCHA,
  rate limits, FR/LT/EN mails.
