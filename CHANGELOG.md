# Changelog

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
