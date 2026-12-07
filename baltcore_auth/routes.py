"""HTTP layer: every package page (SPEC §6). GET renders, POST acts; every POST is CSRF-checked."""
from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any, Iterator

from fastapi import APIRouter, Depends, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response
from sqlalchemy.orm import Session
from starlette.background import BackgroundTask
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException

from . import csrf, google, mail
from .service import SESSION_UID, SESSION_VER, initials, normalize_email, clean_name, valid_email

if TYPE_CHECKING:  # pragma: no cover
    from .models import Account, Token
    from .service import Auth

ERR_CAPTCHA = "auth.err.captcha"
ERR_TOO_MANY = "auth.err.too_many"
ERR_EMAIL_INVALID = "auth.err.email_invalid"
ERR_DOMAIN = "auth.err.domain"
ERR_NAME_REQUIRED = "auth.err.name_required"
ERR_CURRENT_WRONG = "auth.err.current_password"
DENIED_CSRF = "csrf"
LINK_KEY = "auth_link"  # session: "<purpose>:<raw token>" between the link redirect and the form POST


def _redirect(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


def _str(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def auth_context(auth: "Auth", request: Request) -> dict:
    cfg = auth.config
    p = cfg.prefix
    return {
        "google_available": cfg.google_available(),
        "signup_enabled": cfg.signup_enabled,
        "csrf_token": csrf.get_token(request.session),
        "prefix": p,
        "static": p + "/static",
        "challenge_url": p + "/altcha/challenge",
        "login_url": cfg.login_path,
        "forgot_url": p + "/forgot",
        "signup_url": p + "/signup",
        "google_url": p + "/google",
        "logout_url": p + "/logout",
        "account_url": p + "/account",
        "site_name": cfg.site_name,
        "base_template": cfg.base_template,
        "min_password": cfg.min_password,
        "max_password": cfg.max_password,
    }


def render(auth: "Auth", request: Request, name: str, page: dict | None = None, status: int = 200) -> Response:
    ctx = {"auth": auth_context(auth, request), "base_template": auth.config.base_template}
    ctx.update(page or {})
    return auth.config.render(request, name, ctx, status)


def _logged_in(auth: "Auth", request: Request) -> bool:
    if request.session.get(SESSION_UID) is None:
        return False
    db = auth.session_factory()
    try:
        return auth.current_account(request, db) is not None
    finally:
        db.close()


def _minutes(td) -> int:
    return max(1, int(td.total_seconds() // 60))


def render_login(auth: "Auth", request: Request, email: str = "", error: str | None = None,
                 locked: bool = False, status: int = 200, check_session: bool = True,
                 lock_minutes: int | None = None) -> Response:
    if check_session and _logged_in(auth, request):
        return _redirect(auth.config.after_login_url)
    return render(auth, request, "auth/login.html",
                  {"email": email, "error": None if locked else error, "locked": locked,
                   "lock_minutes": lock_minutes or _minutes(auth.config.lockout_duration)}, status)


def _denied(auth: "Auth", request: Request, reason: str, status: int = 403) -> Response:
    return render(auth, request, "auth/denied.html", {"reason": f"auth.denied.{reason}"}, status)


def _link_invalid(auth: "Auth", request: Request) -> Response:
    return render(auth, request, "auth/link_invalid.html", {}, 410)


def _who(account: "Account") -> dict:
    return {"name": account.name, "email": account.email, "initials": initials(account.name, account.email)}


def _no_store(response: Response) -> Response:
    """One-time-link pages: never cached, never leak the URL through Referer."""
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def build_router(auth: "Auth", login_page: bool = True) -> APIRouter:
    """All package routes. Blocking work (argon2, DB, rendering, SMTP) never runs on the event loop:
    GET handlers are plain ``def`` (threadpool); POST handlers only read the form asynchronously and run
    the rest in the threadpool; forgot / sign-up mails are sent after the response (BackgroundTask)."""
    cfg = auth.config
    p = cfg.prefix
    router = APIRouter()
    static_root = Path(auth.static_dir).resolve()

    def get_db() -> Iterator[Session]:
        db = auth.session_factory()
        try:
            yield db
        finally:
            db.close()

    def post(path: str):
        """Register ``impl(request, form, db, mails) -> Response`` as a CSRF-checked POST route."""
        def deco(impl):
            def run(request: Request, fields: dict, submitted: object) -> Response:
                if not csrf.is_valid(request.session, submitted):
                    return _denied(auth, request, DENIED_CSRF)
                db = auth.session_factory()
                try:
                    auth.maybe_purge(db)
                    mails: list = []
                    response = impl(request, fields, db, mails)
                finally:
                    db.close()
                if mails:
                    response.background = BackgroundTask(auth.run_deferred, mails)
                return response

            async def endpoint(request: Request):
                form = await request.form()
                fields = {k: _str(form.get(k)) for k in form.keys() if k != csrf.FIELD}
                return await run_in_threadpool(run, request, fields, form.get(csrf.FIELD))

            endpoint.__name__ = impl.__name__
            router.add_api_route(path, endpoint, methods=["POST"], include_in_schema=False)
            return impl
        return deco

    # ------------------------------------------------------------------ login / logout
    if login_page:
        @router.get(cfg.login_path, include_in_schema=False)
        def login_get(request: Request):
            return render_login(auth, request)

    if cfg.login_path != p + "/login":
        @router.get(p + "/login", include_in_schema=False)
        def login_alias(request: Request):
            return _redirect(cfg.login_path)

    @post(p + "/login")
    def login_post(request: Request, form: dict, db: Session, mails: list):
        email = normalize_email(form.get("email"))[:320]
        ip = _client_ip(request)
        if auth.ip_blocked(db, ip):
            return render_login(auth, request, email, locked=True, status=429, check_session=False,
                                lock_minutes=_minutes(cfg.ip_window))
        if not auth.check_captcha(db, form.get("altcha")):
            auth.ip_record(db, ip)
            return render_login(auth, request, email, ERR_CAPTCHA, status=400, check_session=False)
        outcome = auth.authenticate(db, email, form.get("password", ""))
        if outcome.account is None:
            auth.ip_record(db, ip)  # only failed logins count toward the per-IP limit
            if outcome.locked:
                return render_login(auth, request, email, locked=True, status=429, check_session=False)
            return render_login(auth, request, email, outcome.error, status=401, check_session=False)
        auth.start_session(request, db, outcome.account)
        return _redirect(cfg.after_login_url)

    @post(p + "/logout")
    def logout(request: Request, form: dict, db: Session, mails: list):
        auth.logout(request, db)
        return _redirect(cfg.after_logout_url)

    # ------------------------------------------------------------------ Google
    @router.get(p + "/google", include_in_schema=False)
    async def google_start(request: Request):
        if not cfg.google_configured:
            raise HTTPException(404)
        try:
            return await auth.oauth.google.authorize_redirect(request, cfg.url(cfg.google_callback_path))
        except Exception:
            return await run_in_threadpool(_denied, auth, request, google.OAUTH_ERROR, 502)

    def _google_finish(request: Request, claims: object) -> Response:
        if not isinstance(claims, dict):
            return _denied(auth, request, google.OAUTH_ERROR, 400)
        db = auth.session_factory()
        try:
            account, reason = auth.google_login(db, claims, cfg.lang_for(request), request=request)
            if account is None:
                return _denied(auth, request, reason or google.OAUTH_ERROR, 403)
            auth.start_session(request, db, account)
        finally:
            db.close()
        return _redirect(cfg.after_login_url)

    @router.get(cfg.google_callback_path, include_in_schema=False)
    async def google_callback(request: Request):
        if not cfg.google_configured:
            raise HTTPException(404)
        try:
            claims = await google.fetch_claims(request, auth.oauth)
        except Exception:
            claims = None
        return await run_in_threadpool(_google_finish, request, claims)

    # ------------------------------------------------------------------ invite / reset (set password)
    # GET /auth/<purpose>/<token> checks the token, keeps it in the session and redirects to the token-less
    # /auth/<purpose> page, so the token is not left in access logs, history or Referer of the form page.
    def _set_password_page(request: Request, mode: str, account: "Account", errors: dict | None = None,
                           status: int = 200) -> Response:
        return _no_store(render(auth, request, "auth/set_password.html", {
            "mode": mode,
            "who": _who(account),
            "errors": errors or {"password": [], "confirm": None},
            "action": f"{p}/{mode}",
        }, status))

    def _session_token(request: Request, purpose: str, db: Session):
        value = request.session.get(LINK_KEY)
        if not isinstance(value, str) or not value.startswith(purpose + ":"):
            return None
        found = auth.token_account(db, value.split(":", 1)[1], purpose)
        if found is None:
            request.session.pop(LINK_KEY, None)
        return found

    def _park(purpose: str, token: str, request: Request, db: Session) -> Response:
        """GET /auth/<purpose>/<token>: check, keep the token in the session, 303 to the token-less page.
        Refused while a different account is logged in (no accidental switch / login-CSRF via a planted link)."""
        found = auth.token_account(db, token, purpose)
        if found is None:
            return _no_store(_link_invalid(auth, request))
        current = auth.current_account(request, db)
        if current is not None and current.id != found[1].id:
            return _no_store(render(auth, request, "auth/link_invalid.html", {"wrong_account": True}, 409))
        request.session[LINK_KEY] = f"{purpose}:{token}"
        return _no_store(_redirect(f"{p}/{purpose}"))

    def _token_routes(purpose: str) -> None:
        def enter(token: str, request: Request, db: Session = Depends(get_db)):
            return _park(purpose, token, request, db)

        def page(request: Request, db: Session = Depends(get_db)):
            found = _session_token(request, purpose, db)
            if found is None:
                return _no_store(_link_invalid(auth, request))
            return _set_password_page(request, purpose, found[1])

        def submit(request: Request, form: dict, db: Session, mails: list):
            found = _session_token(request, purpose, db)
            if found is None:
                return _no_store(_link_invalid(auth, request))
            tok, account = found
            password = form.get("password", "")
            pw_errors, confirm_err = auth.password_errors(password, form.get("confirm", ""), account.email)
            if pw_errors or confirm_err:
                return _set_password_page(request, purpose, account,
                                          {"password": pw_errors, "confirm": confirm_err}, 400)
            if purpose == "invite":
                auth.complete_invite(db, tok, account, password)
            else:
                auth.complete_reset(db, tok, account, password)
            auth.start_session(request, db, account)  # also drops the link from the session
            return _redirect(cfg.after_login_url)

        enter.__name__, page.__name__, submit.__name__ = f"{purpose}_enter", f"{purpose}_page", f"{purpose}_submit"
        router.add_api_route(f"{p}/{purpose}/{{token}}", enter, methods=["GET"], include_in_schema=False)
        router.add_api_route(f"{p}/{purpose}", page, methods=["GET"], include_in_schema=False)
        post(f"{p}/{purpose}")(submit)

    _token_routes("invite")
    _token_routes("reset")

    # ------------------------------------------------------------------ forgot password
    def _forgot_page(request: Request, sent: bool = False, email: str = "", error: str | None = None,
                     status: int = 200) -> Response:
        lang = cfg.lang_for(request)
        return render(auth, request, "auth/forgot.html", {
            "sent": sent, "email": email, "error": error, "lock_minutes": _minutes(cfg.ip_window),
            "ttl_text": mail.ttl_text(cfg.reset_ttl, lang, mail.translator(lang, cfg.default_lang)),
        }, status)

    @router.get(p + "/forgot", include_in_schema=False)
    def forgot_get(request: Request):
        return _forgot_page(request)

    @post(p + "/forgot")
    def forgot_post(request: Request, form: dict, db: Session, mails: list):
        email = normalize_email(form.get("email"))[:320]
        ip = _client_ip(request)
        if auth.ip_blocked(db, ip):
            return _forgot_page(request, email=email, error=ERR_TOO_MANY, status=429)
        auth.ip_record(db, ip)
        if not auth.check_captcha(db, form.get("altcha")):
            return _forgot_page(request, email=email, error=ERR_CAPTCHA, status=400)
        if not valid_email(email):
            return _forgot_page(request, email=email, error=ERR_EMAIL_INVALID, status=400)
        auth.request_reset(db, email, defer=mails)
        return _forgot_page(request, sent=True, email=email)

    # ------------------------------------------------------------------ sign-up
    def _signup_errors() -> dict:
        return {"name": None, "email": None, "password": [], "confirm": None, "captcha": None}

    def _signup_page(request: Request, values: dict | None = None, errors: dict | None = None,
                     status: int = 200) -> Response:
        return render(auth, request, "auth/signup.html",
                      {"values": values or {"name": "", "email": ""}, "errors": errors or _signup_errors(),
                       "lock_minutes": _minutes(cfg.ip_window)},
                      status)

    @router.get(p + "/signup", include_in_schema=False)
    def signup_get(request: Request):
        if not cfg.signup_enabled:
            raise HTTPException(404)
        if _logged_in(auth, request):
            return _redirect(cfg.after_login_url)
        return _signup_page(request)

    def signup_post(request: Request, form: dict, db: Session, mails: list):
        name = clean_name(form.get("name"))
        email = normalize_email(form.get("email"))[:320]
        values = {"name": name, "email": email}
        errors = _signup_errors()
        ip = _client_ip(request)
        if auth.ip_blocked(db, ip):
            errors["captcha"] = ERR_TOO_MANY
            return _signup_page(request, values, errors, 429)
        auth.ip_record(db, ip)
        if not auth.check_captcha(db, form.get("altcha")):
            errors["captcha"] = ERR_CAPTCHA
            return _signup_page(request, values, errors, 400)
        if not name:
            errors["name"] = ERR_NAME_REQUIRED
        if not valid_email(email):
            errors["email"] = ERR_EMAIL_INVALID
        elif not cfg.domain_allowed(email):
            errors["email"] = ERR_DOMAIN
        password = form.get("password", "")
        errors["password"], errors["confirm"] = auth.password_errors(password, form.get("confirm", ""), email)
        if any(errors.values()):
            return _signup_page(request, values, errors, 400)
        auth.signup(db, name, email, password, cfg.lang_for(request), defer=mails)
        lang = cfg.lang_for(request)
        return render(auth, request, "auth/signup_sent.html", {
            "email": email,
            "ttl_text": mail.ttl_text(cfg.verify_ttl, lang, mail.translator(lang, cfg.default_lang)),
            "purge_days": max(1, cfg.unverified_purge_after.days),
        })

    if cfg.signup_enabled:
        post(p + "/signup")(signup_post)
    else:
        @router.post(p + "/signup", include_in_schema=False)
        def signup_disabled():
            raise HTTPException(404)

    # Sign-up confirmation: the link is parked like invite/reset; the page asks for the sign-up password.
    def _verify_page(request: Request, tok: "Token", account: "Account", error: str | None = None,
                     status: int = 200, lock_minutes: int | None = None) -> Response:
        name = tok.name or ""
        return _no_store(render(auth, request, "auth/verify_confirm.html", {
            "who": {"name": name, "email": account.email, "initials": initials(name, account.email)},
            "error": error,
            "action": f"{p}/verify",
            "lock_minutes": lock_minutes or _minutes(cfg.lockout_duration),
        }, status))

    @router.get(p + "/verify/{token}", include_in_schema=False)
    def verify_enter(token: str, request: Request, db: Session = Depends(get_db)):
        return _park("verify", token, request, db)

    @router.get(p + "/verify", include_in_schema=False)
    def verify_page(request: Request, db: Session = Depends(get_db)):
        found = _session_token(request, "verify", db)
        if found is None:
            return _no_store(_link_invalid(auth, request))
        return _verify_page(request, *found)

    @post(p + "/verify")
    def verify_submit(request: Request, form: dict, db: Session, mails: list):
        found = _session_token(request, "verify", db)
        if found is None:
            return _no_store(_link_invalid(auth, request))
        tok, account = found
        ip = _client_ip(request)
        if auth.ip_blocked(db, ip):
            return _verify_page(request, tok, account, ERR_TOO_MANY, 429, _minutes(cfg.ip_window))
        outcome = auth.confirm_verify(db, tok, account, form.get("password", ""))
        if outcome.account is None:
            auth.ip_record(db, ip)
            if outcome.locked:
                return _verify_page(request, tok, account, ERR_TOO_MANY, 429)
            return _verify_page(request, tok, account, outcome.error, 401)
        request.session.pop(LINK_KEY, None)
        return _no_store(render(auth, request, "auth/verified.html", {}))

    # ------------------------------------------------------------------ my account
    def _account_page(request: Request, account: "Account", saved: bool = False, errors: dict | None = None,
                      status: int = 200) -> Response:
        return render(auth, request, "auth/account.html", {
            "account": _who(account),
            "methods": set(auth.status(account).methods),
            "has_password": bool(account.password_hash),
            "saved": saved,
            "errors": errors or {"current": None, "password": [], "confirm": None},
            "lock_minutes": _minutes(cfg.lockout_duration),
        }, status)

    @router.get(p + "/account", include_in_schema=False)
    def account_get(request: Request, db: Session = Depends(get_db)):
        account = auth.current_account(request, db)
        if account is None:
            return _redirect(cfg.login_path)
        return _account_page(request, account, saved=request.query_params.get("saved") == "1")

    @post(p + "/account")
    def account_post(request: Request, form: dict, db: Session, mails: list):
        account = auth.current_account(request, db)
        if account is None:
            return _redirect(cfg.login_path)
        if not account.password_hash:
            return _redirect(p + "/account")
        errors = {"current": None, "password": [], "confirm": None}
        check = auth.check_current_password(db, account, form.get("current", ""))
        if check.locked:
            errors["current"] = ERR_TOO_MANY
            return _account_page(request, account, errors=errors, status=429)
        if check.account is None:
            errors["current"] = ERR_CURRENT_WRONG
        password = form.get("password", "")
        errors["password"], errors["confirm"] = auth.password_errors(password, form.get("confirm", ""),
                                                                     account.email)
        if any(errors.values()):
            return _account_page(request, account, errors=errors, status=400)
        auth.change_password(db, account, password)
        # Re-issue the current session with the new version: this browser stays logged in.
        request.session.clear()
        request.session[SESSION_UID] = account.id
        request.session[SESSION_VER] = account.session_version
        return _redirect(p + "/account?saved=1")

    # ------------------------------------------------------------------ ALTCHA + static
    @router.get(p + "/altcha/challenge", include_in_schema=False)
    def altcha_challenge():
        return JSONResponse(auth.new_challenge(), headers={"Cache-Control": "no-store"})

    # GET and HEAD (uptime checks, caches and proxies probe assets with HEAD; v0.1.1)
    @router.api_route(p + "/static/{path:path}", methods=["GET", "HEAD"], include_in_schema=False)
    def static(path: str):
        target = (static_root / path).resolve()
        if not path or not target.is_relative_to(static_root) or not target.is_file():
            raise HTTPException(404)
        return FileResponse(target, headers={"Cache-Control": "public, max-age=3600"})

    return router
