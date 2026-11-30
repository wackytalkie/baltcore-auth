# i18n keys referenced by the Python code

Every key below is produced by the backend (passed to templates as an error / reason / subject key, or
translated by `mail.py`). All must exist in `fr.json`, `lt.json`, `en.json`. FR text = mockups / SPEC.

## Error keys (`error`, `errors.*` in page contexts)

| key | where | FR text | format args |
|---|---|---|---|
| `auth.err.bad_credentials` | login.html `error` | E-mail ou mot de passe incorrect. | |
| `auth.err.captcha` | login / forgot `error`, signup `errors.captcha` | Vérification anti-robot échouée, réessayez. | |
| `auth.err.too_many` | forgot `error`, signup `errors.captcha` (IP limit, HTTP 429) | Trop de tentatives. Réessayez dans {minutes} minutes. | `minutes` = context `lock_minutes` |
| `auth.err.email_invalid` | forgot `error`, signup `errors.email` | Adresse e-mail non valide. | |
| `auth.err.domain` | signup `errors.email` (domain not in allowed_domains) | Cette adresse e-mail n'est pas autorisée sur ce site. | |
| `auth.err.name_required` | signup `errors.name` | Indiquez votre nom. | |
| `auth.err.pw_too_short` | `errors.password` list | Le mot de passe doit contenir au moins {n} caractères. | `n` = min |
| `auth.err.pw_too_long` | `errors.password` list | Le mot de passe ne doit pas dépasser {max} caractères. | `max` |
| `auth.err.pw_is_email` | `errors.password` list | Le mot de passe doit être différent de votre adresse e-mail. | |
| `auth.err.pw_common` | `errors.password` list | Ce mot de passe est trop courant. Choisissez-en un autre. | |
| `auth.err.pw_mismatch` | `errors.confirm` | Les deux mots de passe ne correspondent pas. | |
| `auth.err.current_password` | account `errors.current` | Mot de passe actuel incorrect. | |
| `auth.err.password_incorrect` | verify_confirm `error` | Mot de passe incorrect. | |

Login lock state is not an error key: login.html gets `locked=True` (and `error=None`); the template shows
"Trop de tentatives." / "Réessayez dans 15 minutes ou utilisez « Mot de passe oublié »." (mockup 4).
`lock_minutes` (int) is in the login, forgot and signup contexts: lockout_duration for a locked account,
ip_window for the per-IP limit (both 15 by default).

## Page keys added by the backend agent (verify confirmation, wrong-account link page)

`auth.verify_confirm.heading` Confirmez votre adresse · `auth.verify_confirm.intro` Pour terminer, saisissez le mot de
passe choisi lors de l'inscription. · `auth.verify_confirm.submit` Confirmer ·
`auth.link_invalid.other_account_heading` Autre compte connecté · `auth.link_invalid.other_account_intro` Vous êtes
connecté avec un autre compte. Déconnectez-vous puis rouvrez le lien. · `auth.link_invalid.logout` Se déconnecter

## Denied reasons (`auth/denied.html`, `reason` = full key)

| key | FR text |
|---|---|
| `auth.denied.domain` | Ce compte Google n'est pas autorisé sur ce site. Connectez-vous avec une adresse autorisée. |
| `auth.denied.unverified` | L'adresse e-mail de ce compte Google n'est pas vérifiée. |
| `auth.denied.blocked` | Ce compte est bloqué. Contactez l'administrateur. |
| `auth.denied.google_disabled` | La connexion avec Google est désactivée. Connectez-vous avec votre e-mail et votre mot de passe. |
| `auth.denied.oauth_error` | La connexion avec Google a échoué. Veuillez réessayer. |
| `auth.denied.no_account` | Aucun compte n'existe pour cette adresse. Contactez l'administrateur pour recevoir une invitation. |
| `auth.denied.csrf` | La session a expiré. Rechargez la page et réessayez. (CSRF failure on any package POST, HTTP 403) |

## Mail subjects (`mail.py`, formatted with `site_name`)

| key | FR text |
|---|---|
| `auth.mail.invite.subject` | Votre accès à {site_name} |
| `auth.mail.reset.subject` | Réinitialisation du mot de passe — {site_name} |
| `auth.mail.verify.subject` | Confirmez votre adresse e-mail — {site_name} |
| `auth.mail.already_registered.subject` | Vous avez déjà un compte — {site_name} |

## Durations (`ttl_text` in mails, forgot.html `ttl_text`, signup_sent.html `ttl_text`)

`mail.ttl_text()` picks `auth.ttl.<unit>_<form>` with `n`; unit = days (only when > 1 day and whole days),
hours (whole hours), else minutes; form = `one` | `few` | `many` (LT uses all three; FR/EN `few` = `many`).
Exactly 24 h reads "24 heures" (mockup 21), 7 days "7 jours", 1 h "1 heure".

| key | FR | LT | EN |
|---|---|---|---|
| `auth.ttl.days_one` / `_few` / `_many` | {n} jour / {n} jours / {n} jours | {n} diena / {n} dienos / {n} dienų | {n} day / {n} days / {n} days |
| `auth.ttl.hours_one` / `_few` / `_many` | {n} heure / {n} heures / {n} heures | {n} valanda / {n} valandos / {n} valandų | {n} hour / {n} hours / {n} hours |
| `auth.ttl.minutes_one` / `_few` / `_many` | {n} minute / {n} minutes / {n} minutes | {n} minutė / {n} minutės / {n} minučių | {n} minute / {n} minutes / {n} minutes |

## Extra context the backend passes (beyond SPEC §14)

- `auth` dict also has: `logout_url`, `account_url`, `site_name`, `base_template`, `min_password`, `max_password`.
- Top-level `base_template` (same value as `auth.base_template`).
- login.html, forgot.html, signup.html: `lock_minutes`.
- forgot.html: `ttl_text` (reset_ttl, localized).
- signup_sent.html: `ttl_text` (verify_ttl, localized), `purge_days` (unverified_purge_after in days).
- Mail templates additionally get `lang` and `subject`.
