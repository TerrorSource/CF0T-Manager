"""CF0T-Manager - web UI for managing Cloudflare Zero Trust apps and tunnel."""
from __future__ import annotations

import csv
import io
import json
import asyncio
import datetime as dt
import hmac
import ipaddress
import logging
import re
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from fastapi import Depends, FastAPI, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import auth, backups, cf, changelog, drift, entries, services
from .cf import CloudflareClient, CloudflareError
from .config import active_tunnel_id, set_active_tunnel_id, settings
from .services import ZeroTrustManager

logging.basicConfig(
    level=logging.INFO,
    format="%(levelname)s:     %(message)s",  # lines up with uvicorn's own output
)
logger = logging.getLogger("cf0t")
BASE_DIR = Path(__file__).resolve().parent
OPEN_PATHS = {"/healthz", "/favicon.ico"}

_client: CloudflareClient | None = None
_client_key: tuple[str, str] | None = None
_stale_clients: list[CloudflareClient] = []


async def collect_backup(reason: str) -> dict:
    """Everything a backup holds, fetched in parallel."""
    mgr = manager()
    tunnel, config, apps, policies = await asyncio.gather(
        client().get_tunnel(mgr.tunnel_id),
        client().get_tunnel_config(mgr.tunnel_id),
        client().list_access_apps(),
        client().list_policies(),
    )
    try:
        dns = await mgr.dns_snapshot(await client().list_zones())
    except CloudflareError as exc:
        logger.warning("backup without DNS records: %s", exc)
        dns = []
    try:
        groups = await client().list_groups()
    except CloudflareError as exc:
        logger.warning("backup without Access groups: %s", exc)
        groups = None
    return backups.build_payload(mgr.tunnel_id, tunnel.get("name", ""), config, apps,
                                 policies, reason, dns, groups, entries.everything())


async def store_backup(kind: str, reason: str, label: str = "") -> tuple[str, str]:
    """Write a backup into /data and trim the old ones.
    Returns (file name, error message); never raises."""
    try:
        payload = await collect_backup(reason)
        path = backups.write(payload, kind, label)
        backups.prune(kind, settings.backup_keep)
        return path.name, ""
    except Exception as exc:
        logger.warning("could not store a %s backup: %s", kind, exc)
        return "", str(exc) or exc.__class__.__name__


def backup_due(now: float | None = None) -> bool:
    """Whether an automatic backup should be written right now."""
    if not (settings.auto_backup and settings.configured and active_tunnel_id()):
        return False
    newest = backups.newest_time("auto")
    if newest is None:
        return True
    return ((now or time.time()) - newest) >= settings.auto_backup_hours * 3600


async def background_jobs() -> None:
    """Make an automatic backup whenever the newest one is old enough, and take
    out entries whose end date has passed. Checking rather than sleeping a full
    day keeps both correct across restarts."""
    while True:
        try:
            if backup_due():
                name, error = await store_backup("auto", "automatic")
                if name:
                    logger.info("automatic backup written: %s", name)
                else:
                    logger.warning("automatic backup failed: %s", error)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("automatic backup failed: %s", exc)
        try:
            if settings.configured:
                await expire_entries()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("carrying out end dates failed: %s", exc)
        await asyncio.sleep(900)


RESTORE_TTL = 3600  # an abandoned restore upload is worthless after an hour


def purge_restore_uploads() -> None:
    for path in settings.data_dir.glob("restore-*.json"):
        try:
            if time.time() - path.stat().st_mtime > RESTORE_TTL:
                path.unlink()
        except OSError:
            pass


@asynccontextmanager
async def lifespan(app: FastAPI):
    problem = settings.check_data_writable()
    if problem:
        logger.error("the /data volume is not writable (%s) - settings and backups "
                     "cannot be stored. Give the mounted folder to uid 1000.", problem)
    purge_restore_uploads()
    scheduler = asyncio.create_task(background_jobs())
    yield
    scheduler.cancel()
    try:
        await scheduler
    except asyncio.CancelledError:
        pass
    for stale in [*_stale_clients, _client]:
        if stale is not None:
            await stale.aclose()


CSRF_COOKIE = "cf0t_csrf"
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))
templates.env.filters["provider_label"] = services.provider_label
templates.env.filters["idp_name"] = lambda idp, names: names.get(idp, "unknown")


def client() -> CloudflareClient:
    """Rebuilt automatically when the token or account changes."""
    global _client, _client_key
    key = (settings.api_token, settings.account_id)
    if _client is None or _client_key != key:
        _retire(_client)
        _client = CloudflareClient(*key)
        _client_key = key
    return _client


def forget_cached_data() -> None:
    services.invalidate_overview()


def _retire(old: CloudflareClient | None) -> None:
    """Close a replaced client in the background instead of keeping every one
    of them around until the process stops."""
    if old is None:
        return
    try:
        asyncio.get_running_loop().create_task(old.aclose())
    except RuntimeError:  # no loop yet, e.g. at import time
        _stale_clients.append(old)


def reset_client() -> None:
    global _client, _client_key
    _retire(_client)
    _client = None
    _client_key = None
    forget_cached_data()


async def probe_credentials(token: str, account_id: str) -> tuple[str, list[dict]]:
    """Check a token/account pair without touching the cached client.
    Returns (error message, tunnels)."""
    probe = CloudflareClient(token, account_id)
    try:
        await probe.verify_token()
        return "", await probe.list_tunnels()
    except CloudflareError as exc:
        return str(exc), []
    finally:
        await probe.aclose()


def manager() -> ZeroTrustManager:
    return ZeroTrustManager(client(), active_tunnel_id())


DATA_UNWRITABLE = ("Could not write to the /data volume: {error}. "
                   "Nothing was saved. Check that the mounted folder is writable "
                   "by the user the container runs as (uid 1000).")


def log_partial(action: str, target: str, steps: list[str], request: Request,
                why: str) -> None:
    """Work that stopped halfway still happened, so it still belongs in the
    change log - otherwise it later reads as something done elsewhere."""
    if steps:
        changelog.record(action, target, f"{', '.join(steps)} ({why})", client_ip(request))


def client_ip(request: Request) -> str:
    """With --proxy-headers uvicorn has already resolved X-Forwarded-For."""
    return request.client.host if request.client else "unknown"


def save_settings(**values) -> str:
    """Store settings, returning an error message instead of failing silently."""
    try:
        settings.save(**values)
        return ""
    except OSError as exc:
        logger.error("could not persist settings: %s", exc)
        return DATA_UNWRITABLE.format(error=exc)


def redirect(path: str, ok: str = "", err: str = "") -> RedirectResponse:
    params = {k: v for k, v in (("ok", ok), ("err", err)) if v}
    if not params:
        return RedirectResponse(path, status_code=303)
    separator = "&" if "?" in path else "?"
    return RedirectResponse(f"{path}{separator}{urlencode(params)}", status_code=303)


def render(request: Request, template: str, status_code: int = 200, **ctx) -> HTMLResponse:
    ctx.setdefault("ok_msg", request.query_params.get("ok", ""))
    ctx.setdefault("err_msg", request.query_params.get("err", ""))
    ctx.setdefault("settings", settings)
    ctx.setdefault("tunnel_id", active_tunnel_id())
    ctx.setdefault("csp_nonce", getattr(request.state, "csp_nonce", ""))

    token = request.cookies.get(CSRF_COOKIE) or secrets.token_hex(16)
    ctx["csrf_token"] = token
    response = templates.TemplateResponse(request, template, ctx, status_code=status_code)
    response.set_cookie(CSRF_COOKIE, token, httponly=True, samesite="lax",
                        secure=settings.secure_cookie, path="/")
    # Logging in rotates the token, so a page served from the back/forward
    # cache would carry a dead one. no-store also keeps these pages, which are
    # all behind the login, out of a shared cache.
    response.headers["Cache-Control"] = "no-store"
    return response


def rotate_csrf(response) -> None:
    """A new token when the session changes, so one handed out before logging
    in does not stay valid afterwards."""
    response.set_cookie(CSRF_COOKIE, secrets.token_hex(16), httponly=True, samesite="lax",
                        secure=settings.secure_cookie, path="/")


def secure_cookie_mismatch(request: Request) -> bool:
    """True when cookies are marked Secure but this request cannot carry one.

    The browser silently drops every Secure cookie on a plain-http origin, so
    the CSRF cookie never comes back and no session can ever be established:
    the password is correct and the login still goes nowhere. Loopback is
    exempt because browsers count it as a trustworthy origin either way.
    """
    if not settings.secure_cookie:
        return False
    if request.url.scheme == "https":
        return False
    return (request.url.hostname or "") not in ("localhost", "127.0.0.1", "::1")


INSECURE_ORIGIN = (
    "This page was opened over plain http, but the setting \u201conly send the session "
    "cookie over https\u201d is on, so your browser is throwing the cookie away and the "
    "login cannot complete. Reach the tool over https, or set CF0T_SECURE_COOKIE=false "
    "in your .env or Portainer stack variables and restart the container."
)


class FormExpired(Exception):
    """The form did not echo the CSRF cookie back. Usually a page that was
    reopened from the browser's history after the token had moved on, not an
    attack, so it is answered with something readable."""


async def csrf_guard(request: Request) -> None:
    """Every POST must echo the cookie back in the form. Blocks another site
    from submitting to this one with your session attached."""
    if request.method != "POST":
        return
    cookie = request.cookies.get(CSRF_COOKIE, "")
    form = await request.form()  # cached, so the route can read it again
    sent = str(form.get("csrf_token") or "")
    if not cookie or not hmac.compare_digest(cookie, sent):
        raise FormExpired()


app = FastAPI(title="CF0T-Manager", lifespan=lifespan, docs_url=None, redoc_url=None,
              openapi_url=None, dependencies=[Depends(csrf_guard)])
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")

EXPIRED_MESSAGE = "That page had been open too long and the form expired. Please try again."


@app.exception_handler(FormExpired)
async def form_expired(request: Request, _exc: FormExpired) -> Response:
    """Nothing was changed, so the reply is the page itself with a fresh token.
    A login form reopened from history lands here, and sending it on to a bare
    400 would leave no way forward."""
    # A dropped Secure cookie looks exactly like a stale token, so name the real
    # cause rather than sending someone off to reload a page that cannot work.
    message = INSECURE_ORIGIN if secure_cookie_mismatch(request) else EXPIRED_MESSAGE
    if request.url.path in ("/login", "/logout"):
        return redirect("/login", err=message)
    return render(request, "expired.html", status_code=400, err_msg=message)


@app.middleware("http")
async def guard(request: Request, call_next):
    path = request.url.path
    if path.startswith("/static") or path in OPEN_PATHS:
        return await call_next(request)

    # Nothing configured yet: everything goes to the first-run wizard.
    if settings.needs_setup:
        if path == "/welcome":
            return await call_next(request)
        return RedirectResponse("/welcome", status_code=303)
    if path == "/welcome":
        return RedirectResponse("/", status_code=303)

    if path == "/login":
        return await call_next(request)
    if not auth.is_logged_in(request):
        return RedirectResponse("/login", status_code=303)
    if not active_tunnel_id() and not path.startswith("/settings") and path != "/logout":
        return redirect("/settings", err="Pick a tunnel first.")
    return await call_next(request)


def content_security_policy(nonce: str) -> str:
    """Scripts only run when they carry this response's nonce, so markup that
    slipped through somewhere cannot execute. Styles stay inline-friendly: the
    templates use style attributes, and a style cannot delete an application."""
    return "; ".join((
        "default-src 'self'",
        f"script-src 'self' 'nonce-{nonce}'",
        "style-src 'self' 'unsafe-inline'",
        "img-src 'self' data:",
        "object-src 'none'",
        "base-uri 'none'",
        "form-action 'self'",
        "frame-ancestors 'none'",
    ))


# Added after guard, which makes it the outer layer: the redirects guard hands
# out get the headers as well.
@app.middleware("http")
async def security_headers(request: Request, call_next):
    """This page has Delete buttons, so it must not be framed by another site
    (clickjacking), nor have its responses second-guessed by the browser."""
    nonce = secrets.token_urlsafe(16)
    request.state.csp_nonce = nonce
    response = await call_next(request)
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    response.headers.setdefault("Content-Security-Policy", content_security_policy(nonce))
    return response


@app.get("/healthz")
async def healthz() -> JSONResponse:
    return JSONResponse({"status": "ok"})


# ----------------------------------------------------------------- login ---
@app.get("/login", response_class=HTMLResponse)
async def login_form(request: Request):
    if not settings.auth_enabled or auth.is_logged_in(request):
        return RedirectResponse("/", status_code=303)
    return render(request, "login.html",
                  insecure_origin=INSECURE_ORIGIN if secure_cookie_mismatch(request) else "")


@app.post("/login")
async def login(request: Request, password: str = Form("")):
    who = client_ip(request)
    blocked_for = auth.lockout_remaining(who)
    if blocked_for:
        return redirect("/login", err=f"Too many attempts. Try again in {blocked_for}.")

    if not auth.check_password(password):
        await asyncio.sleep(0.5)  # never time.sleep here: it blocks every request
        left = auth.register_failure(who)
        if left:
            return redirect("/login", err=f"Wrong password. {left} attempts left.")
        return redirect("/login",
                        err=f"Too many attempts. Try again in {auth.lockout_remaining(who)}.")

    auth.register_success(who)
    response = RedirectResponse("/", status_code=303)
    auth.set_session_cookie(response, auth.make_token())
    rotate_csrf(response)
    return response


@app.post("/logout")
async def logout():
    response = RedirectResponse("/login", status_code=303)
    auth.clear_session_cookie(response)
    rotate_csrf(response)
    return response


# --------------------------------------------------- first-run wizard ---
@app.get("/welcome", response_class=HTMLResponse)
async def welcome_form(request: Request):
    return render(request, "welcome.html",
                  need_password=not (settings.auth_enabled or settings.login_disabled),
                  need_cloudflare=not settings.configured, form={})


@app.post("/welcome")
async def welcome_submit(request: Request):
    form = await request.form()
    need_password = not (settings.auth_enabled or settings.login_disabled)
    need_cloudflare = not settings.configured

    api_token = (form.get("api_token") or "").strip() or settings.api_token
    account_id = (form.get("account_id") or "").strip() or settings.account_id
    kept = {"api_token": "", "account_id": account_id}

    if need_password:
        problem = auth.password_problem(form.get("password") or "", form.get("password_confirm") or "")
        if problem:
            return render(request, "welcome.html", need_password=True,
                          need_cloudflare=need_cloudflare, form=kept, err_msg=problem)

    if need_cloudflare and not (api_token and account_id):
        return render(request, "welcome.html", need_password=need_password, need_cloudflare=True,
                      form=kept, err_msg="Both the API token and the account ID are required.")

    error, tunnels = await probe_credentials(api_token, account_id)
    if error:
        return render(request, "welcome.html", need_password=need_password,
                      need_cloudflare=need_cloudflare, form=kept,
                      err_msg=f"Cloudflare rejected these credentials: {error}")

    try:
        settings.save(api_token=api_token, account_id=account_id)
        if need_password:
            settings.set_password_hash(auth.hash_password(form.get("password")))
        if len(tunnels) == 1:
            set_active_tunnel_id(tunnels[0]["id"])
    except OSError as exc:
        return render(request, "welcome.html", need_password=need_password,
                      need_cloudflare=need_cloudflare, form=kept,
                      err_msg=DATA_UNWRITABLE.format(error=exc))
    reset_client()

    response = RedirectResponse("/", status_code=303)
    auth.set_session_cookie(response, auth.make_token())
    return response


# -------------------------------------------------------------- settings ---
@app.get("/settings", response_class=HTMLResponse)
async def settings_page(request: Request):
    tunnels: list[dict] = []
    token_info: dict | None = None
    error = ""
    try:
        token_info = await client().verify_token()
        tunnels = await client().list_tunnels()
        if not active_tunnel_id() and len(tunnels) == 1:
            set_active_tunnel_id(tunnels[0]["id"])
            return redirect("/", ok=f"Selected tunnel '{tunnels[0]['name']}'.")
    except CloudflareError as exc:
        error = str(exc)
    providers = await safe_identity_providers()
    return render(request, "settings.html", tunnels=tunnels, token_info=token_info,
                  cf_error=error, source=settings.source, providers=providers,
                  default_idps=settings.default_idps)


@app.post("/settings/cloudflare")
async def settings_cloudflare(request: Request, api_token: str = Form(""),
                              account_id: str = Form("")):
    api_token = api_token.strip() or settings.api_token
    account_id = account_id.strip() or settings.account_id
    if not (api_token and account_id):
        return redirect("/settings", err="Both the API token and the account ID are required.")
    error, tunnels = await probe_credentials(api_token, account_id)
    if error:
        return redirect("/settings", err=f"Cloudflare rejected these credentials: {error}")

    changed_account = account_id != settings.account_id
    error = save_settings(api_token=api_token, account_id=account_id)
    if error:
        return redirect("/settings", err=error)
    if changed_account or not any(t["id"] == active_tunnel_id() for t in tunnels):
        save_settings(tunnel_id=tunnels[0]["id"] if len(tunnels) == 1 else "")
    reset_client()
    return redirect("/settings", ok="Cloudflare credentials saved.")


@app.post("/settings/tunnel")
async def settings_tunnel(request: Request, tunnel_id: str = Form("")):
    if not tunnel_id:
        return redirect("/settings", err="No tunnel selected.")
    error = save_settings(tunnel_id=tunnel_id)
    if error:
        return redirect("/settings", err=error)
    forget_cached_data()
    return redirect("/", ok="Tunnel saved.")


@app.post("/settings/password")
async def settings_password(request: Request, current_password: str = Form(""),
                            password: str = Form(""), password_confirm: str = Form("")):
    if settings.env_password:
        return redirect("/settings", err="The password is set through CF0T_PASSWORD; change it there.")
    if settings.auth_enabled and not auth.check_password(current_password):
        return redirect("/settings", err="The current password is not correct.")
    problem = auth.password_problem(password, password_confirm)
    if problem:
        return redirect("/settings", err=problem)

    try:
        settings.set_password_hash(auth.hash_password(password))
    except OSError as exc:
        return redirect("/settings", err=DATA_UNWRITABLE.format(error=exc))
    response = redirect("/settings", ok="Password changed. Other sessions have been signed out.")
    auth.set_session_cookie(response, auth.make_token())
    return response


@app.post("/settings/idps")
async def settings_idps(request: Request):
    form = await request.form()
    providers = await safe_identity_providers()
    if not providers:
        return redirect("/settings", err=IDP_PERMISSION)
    known = {p.get("id") for p in providers}
    picked = [i for i in form_list(form, "default_idps") if i in known]
    error = save_settings(default_idps=picked)
    if error:
        return redirect("/settings", err=error)
    return redirect("/settings", ok="Default identity providers saved."
                    if picked else "Default cleared: new applications start with every "
                                   "provider except one-time PIN.")


@app.post("/settings/backups")
async def settings_backups(request: Request, auto_backup: str = Form(""),
                           auto_backup_hours: str = Form("24"), backup_keep: str = Form("14"),
                           backup_before_delete: str = Form("")):
    try:
        hours = max(1, min(int(auto_backup_hours), 24 * 30))
        keep = max(1, min(int(backup_keep), 365))
    except ValueError:
        return redirect("/settings", err="Interval and retention must be numbers.")
    error = save_settings(auto_backup=bool(auto_backup), auto_backup_hours=hours,
                          backup_keep=keep, backup_before_delete=bool(backup_before_delete))
    return redirect("/settings", err=error) if error else \
        redirect("/settings", ok="Backup settings saved.")


@app.post("/settings/preferences")
async def settings_preferences(request: Request, session_hours: str = Form("12"),
                               secure_cookie: str = Form(""), default_origin_host: str = Form("")):
    try:
        hours = max(1, min(int(session_hours), 24 * 365))
    except ValueError:
        return redirect("/settings", err="Session duration must be a number of hours.")
    error = save_settings(session_hours=hours, secure_cookie=bool(secure_cookie),
                          default_origin_host=default_origin_host.strip() or "192.168.1.9")
    return redirect("/settings", err=error) if error else \
        redirect("/settings", ok="Preferences saved.")


# ------------------------------------------------------------- dashboard ---
@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request):
    mgr = manager()
    refresh = request.query_params.get("refresh") == "1"
    try:
        (rows, meta), tunnel = await asyncio.gather(
            mgr.load_overview(refresh=refresh),
            client().get_tunnel(mgr.tunnel_id),
        )
    except CloudflareError as exc:
        return render(request, "index.html", rows=[], meta={}, tunnel=None, err_msg=str(exc))
    return render(request, "index.html", rows=rows, meta=meta, tunnel=tunnel)


IDP_PERMISSION = ("The API token cannot read your login methods. Add "
                  "\u201cAccess: Organizations, Identity Providers, and Groups\u201d (Read) "
                  "to it in the Cloudflare dashboard.")


def chosen_idps(form, providers: list[dict]) -> tuple[list[str] | None, str]:
    """(allowed_idps, error).

    An empty list means every provider, which is what Cloudflare does with no
    value at all, one-time PIN included. None means the list could not be read,
    so the caller must leave the application's current choice alone.
    """
    if form.get("accept_all_idps"):
        return [], ""
    if not providers:
        return None, ""
    known = {p.get("id") for p in providers}
    picked = [i for i in form_list(form, "allowed_idps") if i in known]
    if not picked:
        return None, ("Pick at least one identity provider, or tick the box that accepts "
                      "every one of them.")
    return picked, ""


async def safe_identity_providers() -> list[dict]:
    """Empty when the token may not read them, which the forms then explain."""
    try:
        return await client().list_identity_providers()
    except CloudflareError as exc:
        logger.info("could not read identity providers: %s", exc)
        return []


def default_idps(providers: list[dict]) -> list[str]:
    """What the new-application form starts with: the configured default, or
    everything except one-time PIN."""
    configured = [i for i in settings.default_idps if i in {p.get("id") for p in providers}]
    if configured:
        return configured
    return [p["id"] for p in providers if p.get("id") and not services.is_one_time_pin(p)]


def destructive_warnings(form, row=None) -> list[str]:
    """Changes that quietly remove protection, spelled out before they happen."""
    warnings: list[str] = []
    keeps_app = bool(form.get("create_app"))
    policies = form_list(form, "policies")

    if row is not None and row.has_app and not keeps_app:
        warnings.append(
            f"The Access application \u201c{row.app_name}\u201d will be deleted. "
            f"{row.hostname} stays reachable through the tunnel, but without any "
            f"authentication in front of it."
        )
    if keeps_app and not policies:
        had = len(row.policies) if row is not None else 0
        if had:
            warnings.append(
                f"{'The policy' if had == 1 else f'All {had} policies'} will be removed "
                f"from this application. "
                f"Cloudflare Access denies everyone while an application has no policy."
            )
        else:
            warnings.append(
                "This application will be created without a policy. Cloudflare Access "
                "denies everyone until you attach one."
            )
    return warnings


def confirmation_page(request: Request, action: str, form, warnings: list[str],
                      confirm_label: str = "Yes, apply it") -> HTMLResponse:
    fields = [(k, v) for k, v in form.multi_items()
              if k not in {"confirmed", "csrf_token"}]
    return render(request, "confirm.html", action=action, fields=fields, warnings=warnings,
                  confirm_label=confirm_label)


EXPORT_COLUMNS = ("Hostname", "Path", "Origin / service", "Access app", "Login methods",
                  "Policies", "Session duration", "In App Launcher", "Tunnel route",
                  "Access app present", "DNS type", "DNS target")


def export_rows(rows, idp_names: dict[str, str] | None = None) -> list[list[str]]:
    names = idp_names or {}
    table = []
    for row in rows:
        app = row.app or {}
        if not row.has_app:
            methods = ""
        elif not row.allowed_idps:
            methods = "all methods (incl. one-time PIN)"
        else:
            methods = ", ".join(names.get(i, i) for i in row.allowed_idps)
        table.append([
            row.hostname,
            row.path,
            row.service,
            row.app_name,
            methods,
            ", ".join(p.get("name", "") for p in row.policies),
            app.get("session_duration", ""),
            "yes" if app.get("app_launcher_visible") else "no" if app else "",
            "yes" if row.has_route else "no",
            "yes" if row.has_app else "no",
            (row.dns or {}).get("type", ""),
            (row.dns or {}).get("content", ""),
        ])
    return table


@app.get("/export.csv")
async def export_csv():
    try:
        rows, meta = await manager().load_overview()
    except CloudflareError as exc:
        return redirect("/", err=str(exc))
    buffer = io.StringIO()
    writer = csv.writer(buffer, delimiter=";")  # opens straight into Excel on a Dutch locale
    writer.writerow(EXPORT_COLUMNS)
    writer.writerows(export_rows(rows, meta.get("idp_names")))
    stamp = time.strftime("%Y%m%d-%H%M%S")
    return Response(
        "\ufeff" + buffer.getvalue(),  # BOM so Excel reads the UTF-8 correctly
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="applications-{stamp}.csv"'},
    )


@app.get("/export.xlsx")
async def export_xlsx():
    from openpyxl import Workbook
    from openpyxl.styles import Font
    from openpyxl.utils import get_column_letter

    try:
        rows, meta = await manager().load_overview()
    except CloudflareError as exc:
        return redirect("/", err=str(exc))

    table = export_rows(rows, meta.get("idp_names"))

    book = Workbook()
    sheet = book.active
    sheet.title = "Applications"
    sheet.append(list(EXPORT_COLUMNS))
    for cell in sheet[1]:
        cell.font = Font(bold=True)
    for line in table:
        sheet.append(line)
    sheet.freeze_panes = "A2"
    sheet.auto_filter.ref = f"A1:{get_column_letter(len(EXPORT_COLUMNS))}{sheet.max_row}"
    for index, header in enumerate(EXPORT_COLUMNS, start=1):
        longest = max([len(header)] + [len(str(line[index - 1])) for line in table])
        sheet.column_dimensions[get_column_letter(index)].width = min(48, longest + 3)

    stream = io.BytesIO()
    book.save(stream)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    return Response(
        stream.getvalue(),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="applications-{stamp}.xlsx"'},
    )


# ------------------------------------------------------ add application ---
@app.get("/new", response_class=HTMLResponse)
async def new_form(request: Request):
    try:
        policies, zones = await asyncio.gather(
            client().list_policies(), client().list_zones())
    except CloudflareError as exc:
        return redirect("/", err=str(exc))
    providers = await safe_identity_providers()
    return render(request, "form.html", mode="new", providers=providers,
                  selected_idps=default_idps(providers), accept_all_idps=False, policies=policies, zones=zones,
                  row=None, form={}, selected_policies=[])


@app.post("/new")
async def new_submit(request: Request):
    form = await request.form()
    mgr = manager()
    try:
        hostname, service, path, origin = _parse_route_form(form)
    except ValueError as exc:
        return redirect("/new", err=str(exc))

    allowed_idps: list[str] | None = []
    if form.get("create_app"):
        providers = await safe_identity_providers()
        allowed_idps, problem = chosen_idps(form, providers)
        if problem:
            return redirect("/new", err=problem)
        if allowed_idps is None:
            return redirect("/new", err=IDP_PERMISSION + " Until then, tick \u201cAccept every "
                                       "login method\u201d if you really want that.")

    warnings = destructive_warnings(form)
    if warnings and not form.get("confirmed"):
        return confirmation_page(request, "/new", form, warnings)

    steps: list[str] = []
    try:
        await mgr.save_route(hostname, path, service, origin)
        steps.append("tunnel route")

        if form.get("create_app"):
            policy_ids = form_list(form, "policies")
            domain = hostname + path if path else hostname
            await mgr.create_app(
                name=(form.get("app_name") or hostname.split(".")[0]).strip(),
                domain=domain,
                policy_ids=policy_ids,
                session_duration=(form.get("session_duration") or "24h"),
                launcher_visible=bool(form.get("launcher_visible")),
                allowed_idps=allowed_idps,
                auto_redirect=bool(form.get("auto_redirect")),
            )
            steps.append(f"Access app ({services.plural(len(policy_ids), 'policy', 'policies')}, "
                         + (services.plural(len(allowed_idps), 'login method') if allowed_idps
                            else "all login methods") + ")")

        if form.get("create_dns"):
            zones = await client().list_zones()
            steps.append(await mgr.ensure_dns(hostname, zones))
    except services.DnsConflict as conflict:
        log_partial("created", hostname + path, steps, request, "DNS record left for you to decide")
        return render(request, "dns_conflict.html", conflict=conflict, steps=steps)
    except CloudflareError as exc:
        log_partial("created", hostname + path, steps, request, "then stopped on an error")
        done = ", ".join(steps) or "nothing"
        return redirect("/", err=f"{exc} — already done: {done}.")

    changelog.record("created", hostname + path, ", ".join(steps), client_ip(request))
    return redirect("/", ok=f"Created {hostname}: " + ", ".join(steps))


# ----------------------------------------------------- edit application ---
@app.get("/edit", response_class=HTMLResponse)
async def edit_form(request: Request):
    hostname = request.query_params.get("h", "")
    path = services.normalize_path(request.query_params.get("p", ""))
    mgr = manager()
    try:
        row, policies, zones = await asyncio.gather(
            mgr.get_row(hostname, path), client().list_policies(), client().list_zones())
        providers = await safe_identity_providers()
    except CloudflareError as exc:
        return redirect("/", err=str(exc))
    if row is None:
        return redirect("/", err=f"{hostname} not found.")
    if not row.editable:
        return redirect("/", err=f"{row.hostname} is a {row.app_type.replace('_', ' ')} "
                               f"application with no tunnel route, so there is nothing to "
                               f"edit here. Change it in the Cloudflare dashboard.")

    origin = (row.rule or {}).get("originRequest") or {}
    parsed = services.parse_service_url(row.service)
    # Show the subdomain on its own when the domain dropdown already carries
    # the zone, so the two fields do not repeat each other.
    subdomain, zone_name = services.split_hostname(row.hostname, zones)
    form: dict[str, Any] = {
        "hostname": subdomain,
        "zone": zone_name,
        "path": row.path,
        "app_name": row.app_name or row.hostname.split(".")[0],
        "session_duration": (row.app or {}).get("session_duration") or "24h",
        "launcher_visible": (row.app or {}).get("app_launcher_visible", True),
        "auto_redirect_to_identity": (row.app or {}).get("auto_redirect_to_identity", False),
        "create_app": row.has_app,
        **parsed,
        **origin,
    }
    current_idps = (row.app or {}).get("allowed_idps") or []
    return render(request, "form.html", mode="edit", policies=policies, zones=zones, row=row,
                  form=form, selected_policies=[p.get("id") for p in row.policies],
                  providers=providers, selected_idps=current_idps,
                  accept_all_idps=bool(row.app) and not current_idps)


@app.post("/edit")
async def edit_submit(request: Request):
    form = await request.form()
    original_host = (form.get("original_hostname") or "").strip().lower()
    original_path = services.normalize_path(form.get("original_path") or "")
    mgr = manager()

    try:
        hostname, service, path, origin = _parse_route_form(form)
        row = await mgr.get_row(original_host, original_path)
    except (ValueError, CloudflareError) as exc:
        return redirect(f"/edit?h={original_host}&p={original_path}", err=str(exc))
    if row is None:
        return redirect("/", err=f"{original_host} not found.")

    allowed_idps: list[str] | None = []
    if form.get("create_app"):
        providers = await safe_identity_providers()
        allowed_idps, problem = chosen_idps(form, providers)
        if problem:
            return redirect(f"/edit?h={original_host}&p={original_path}", err=problem)

    warnings = destructive_warnings(form, row)
    if warnings and not form.get("confirmed"):
        return confirmation_page(request, "/edit", form, warnings)

    steps: list[str] = []
    # The old name goes into the log too: without it a rename reads as one
    # hostname appearing and another vanishing with no explanation.
    renamed_from = [f"renamed from {original_host}"] if hostname != original_host else []
    try:
        if row.has_route:
            await mgr.save_route(hostname, path, service, origin, original_host, original_path)
            steps.append("route updated")
        elif form.get("create_route"):
            await mgr.save_route(hostname, path, service, origin)
            steps.append("route created")

        policy_ids = form_list(form, "policies")
        domain = hostname + path if path else hostname
        name = (form.get("app_name") or hostname.split(".")[0]).strip()
        duration = form.get("session_duration") or "24h"
        visible = bool(form.get("launcher_visible"))

        if row.has_app and form.get("create_app"):
            await mgr.update_app(row.app, name, domain, policy_ids, duration, visible,
                                 allowed_idps, bool(form.get("auto_redirect")))
            steps.append("Access app updated")
        elif row.has_app and not form.get("create_app"):
            await client().delete_access_app(row.app["id"])
            services.invalidate_overview(mgr.tunnel_id)
            steps.append("Access app deleted")
        elif not row.has_app and form.get("create_app"):
            await mgr.create_app(name, domain, policy_ids, duration, visible,
                                 allowed_idps=allowed_idps,
                                 auto_redirect=bool(form.get("auto_redirect")))
            steps.append("Access app created")

        # A rename needs its own DNS record. If the old hostname had a dedicated
        # one, carry it over even when the checkbox was left unticked: that
        # checkbox described the old hostname, not this one.
        renamed = hostname != original_host
        inherits_dns = renamed and row.dns_ok
        if form.get("create_dns") or inherits_dns:
            zones = await client().list_zones()
            steps.append(await mgr.ensure_dns(hostname, zones))
            if inherits_dns:
                steps.append(f"{original_host} still has a DNS record of its own, "
                             f"listed on the overview so you can remove it")
    except services.DnsConflict as conflict:
        log_partial("edited", hostname + path, renamed_from + steps if steps else [], request,
                    "DNS record left for you to decide")
        return render(request, "dns_conflict.html", conflict=conflict, steps=steps)
    except CloudflareError as exc:
        log_partial("edited", hostname + path, renamed_from + steps if steps else [], request,
                    "then stopped on an error")
        done = ", ".join(steps) or "nothing"
        return redirect("/", err=f"{exc} — already done: {done}.")

    if steps:
        changelog.record("edited", hostname + path, ", ".join(renamed_from + steps),
                         client_ip(request))
    return redirect("/", ok=f"{hostname}: " + ", ".join(steps or ["no changes"]))


# --------------------------------------------------- delete application ---
@app.get("/delete", response_class=HTMLResponse)
async def delete_form(request: Request):
    hostname = request.query_params.get("h", "")
    path = services.normalize_path(request.query_params.get("p", ""))
    mgr = manager()
    try:
        row = await mgr.get_row(hostname, path)
        if row is None:
            return redirect("/", err=f"{hostname} not found.")
        zones = await client().list_zones()
        dns_records = await mgr.dns_records_for(row.hostname, zones)
    except CloudflareError:
        dns_records = []
    return render(request, "delete.html", row=row, dns_records=dns_records)


@app.post("/delete")
async def delete_submit(request: Request):
    form = await request.form()
    hostname = (form.get("hostname") or "").strip().lower()
    path = services.normalize_path(form.get("path") or "")
    mgr = manager()
    try:
        row = await mgr.get_row(hostname, path)
    except CloudflareError as exc:
        return redirect("/", err=str(exc))
    if row is None:
        return redirect("/", err=f"{hostname} not found.")

    steps: list[str] = []
    try:
        if settings.backup_before_delete:
            name, error = await store_backup("predelete", f"before deleting {hostname}", hostname)
            if error and not form.get("confirmed"):
                return confirmation_page(request, "/delete", form, [
                    f"The backup that is normally made before a delete did not work: {error}",
                    f"If you continue, {hostname}{path} is deleted without one, and there is "
                    f"nothing to restore from afterwards.",
                ], confirm_label="Delete without a backup")
            steps.append(f"backup stored ({name})" if name
                         else "backup failed, continued on request")

        if form.get("del_app") and row.has_app:
            await client().delete_access_app(row.app["id"])
            services.invalidate_overview(mgr.tunnel_id)
            steps.append("Access app deleted")
        if form.get("del_route") and row.has_route:
            await mgr.delete_route(hostname, path)
            steps.append("tunnel route deleted")
        record_ids = form_list(form, "del_dns_ids")
        if record_ids:
            zones = await client().list_zones()
            steps.append(await mgr.delete_dns(hostname, zones, record_ids))
    except CloudflareError as exc:
        log_partial("deleted", hostname + path, steps, request, "then stopped on an error")
        done = ", ".join(steps) or "nothing"
        return redirect("/", err=f"{exc} — already done: {done}.")

    if steps:
        changelog.record("deleted", hostname + path, ", ".join(steps), client_ip(request))
    return redirect("/", ok=f"{hostname}: " + ", ".join(steps or ["nothing selected"]))


@app.post("/dns/overwrite")
async def dns_overwrite(request: Request, hostname: str = Form("")):
    """Only reached after the user confirmed it on the conflict screen."""
    try:
        zones = await client().list_zones()
        message = await manager().ensure_dns(hostname, zones, overwrite=True)
    except (CloudflareError, services.DnsConflict) as exc:
        return redirect("/", err=str(exc))
    changelog.record("dns overwritten", hostname, message, client_ip(request))
    return redirect("/", ok=f"{hostname}: {message.lower()}")


# ----------------------------------------------------------- route order ---
@app.get("/routes", response_class=HTMLResponse)
async def routes_order(request: Request):
    try:
        config = await client().get_tunnel_config(manager().tunnel_id)
    except CloudflareError as exc:
        return redirect("/", err=str(exc))
    rules, catch_all = cf.split_ingress(config.get("ingress") or [])
    return render(request, "routes.html", rules=rules, catch_all=catch_all)


@app.post("/routes/move")
async def routes_move(request: Request, hostname: str = Form(""), path: str = Form(""),
                      direction: str = Form("")):
    """Identified by hostname and path rather than by position: the list may
    have changed since the page was drawn."""
    mgr = manager()
    try:
        config = await client().get_tunnel_config(mgr.tunnel_id)
        rules, _ = cf.split_ingress(config.get("ingress") or [])
        order = [cf.rule_key(r.get("hostname"), r.get("path")) for r in rules]
        wanted = cf.rule_key(hostname, path)
        if wanted not in order:
            return redirect("/routes", err=f"{hostname} is no longer in the tunnel "
                                           f"configuration. The list has been reloaded.")

        position = order.index(wanted)
        target = position - 1 if direction == "up" else position + 1
        if not 0 <= target < len(order):
            return redirect("/routes", err="That route is already at the end.")

        order[position], order[target] = order[target], order[position]
        await client().put_tunnel_config(mgr.tunnel_id, cf.reorder_rules(config, order))
        services.invalidate_overview(mgr.tunnel_id)
    except CloudflareError as exc:
        return redirect("/routes", err=str(exc))

    changelog.record("reordered", hostname + path, f"moved {direction}", client_ip(request))
    return redirect("/routes", ok=f"Moved {hostname}{path} {direction}.")


# ------------------------------------------------------------- policies ---
# Cloudflare ids are hex or UUIDs; anything else must not reach the API path.
CF_ID = re.compile(r"[A-Za-z0-9-]{1,64}")
GROUP_PERMISSION = ("The API token may not change Access groups. Set \u201cAccess: "
                    "Organizations, Identity Providers, and Groups\u201d to Edit on the token "
                    "in the Cloudflare dashboard.")
# kind -> (read, write, fields a PUT does not take)
HOLDERS = {
    "policy": ("get_policy", "update_policy", services.READ_ONLY_POLICY_FIELDS),
    "group": ("get_group", "update_group", services.READ_ONLY_GROUP_FIELDS),
}


def policy_users(apps: list[dict], policy_id: str) -> list[str]:
    return sorted(a.get("name") or a.get("domain") or "unnamed" for a in apps
                  if any(p.get("id") == policy_id for p in a.get("policies") or []))


def public_ip(request: Request) -> str:
    """The address this request came from, when Cloudflare could see it as such.
    A LAN address never reaches an Access rule, so there is nothing to offer."""
    try:
        address = ipaddress.ip_address(client_ip(request))
    except ValueError:
        return ""
    return str(address) if address.is_global else ""


def plan_include(holder: dict, key: str, typed_emails: str, typed_ips: str,
                 today: dt.date) -> dict:
    """What saving these two lists would do to a policy or group. Entries that
    were already there keep the exact spelling Cloudflare has."""
    emails, email_meta, email_errors = services.parse_entries(typed_emails, "email")
    ips, ip_meta, ip_errors = services.parse_entries(typed_ips, "ip")
    meta = {**email_meta, **ip_meta}
    stored = entries.get(key)
    # A date that has passed is refused, unless it is the one already stored:
    # that is an entry the end date could not remove, and it must not block a save.
    errors = email_errors + ip_errors + [
        f"{info['until']} has already passed." for entry, info in meta.items()
        if info.get("until") and dt.date.fromisoformat(info["until"]) < today
        and (stored.get(entry) or {}).get("until") != info["until"]]
    if errors:
        return {"error": " ".join(dict.fromkeys(errors))}

    old_emails, old_ips, others = services.policy_entries(holder)
    kept_emails = {e.lower(): e for e in old_emails}
    kept_ips = {services.entry_key(i, "ip"): i for i in old_ips}
    new_emails = [e for e in emails if e not in kept_emails]
    added = new_emails + [i for i in ips if i not in kept_ips]
    staying = [e for e in emails if e in kept_emails] + [i for i in ips if i in kept_ips]
    return {
        "error": "",
        "new_emails": new_emails,
        "added": added,
        "removed": ([e for e in old_emails if e.lower() not in emails]
                    + [i for i in old_ips if services.entry_key(i, "ip") not in ips]),
        "include": services.build_include(others, [kept_emails.get(e, e) for e in emails],
                                          [kept_ips.get(i, i) for i in ips]),
        "meta": meta,
        "meta_changed": {e: {k: v for k, v in i.items() if v} for e, i in meta.items()
                         if i.get("note") or i.get("until")}
                        != {e: {k: v for k, v in i.items() if k != "stuck"}
                            for e, i in stored.items()},
        # End dates decide who gets in, so a change to one is logged like an entry.
        "dates_changed": [f"{e} until {(meta.get(e) or {}).get('until') or 'no end date'}"
                          for e in staying
                          if (meta.get(e) or {}).get("until") != (stored.get(e) or {}).get("until")],
    }


def change_summary(plan: dict) -> str:
    def dated(entry: str) -> str:
        until = (plan["meta"].get(entry) or {}).get("until")
        return f"{entry} until {until}" if until else entry
    return "; ".join(
        ([f"added {', '.join(dated(e) for e in plan['added'])}"] if plan["added"] else [])
        + ([f"removed {', '.join(plan['removed'])}"] if plan["removed"] else [])
        + ([f"end dates: {', '.join(plan['dates_changed'])}"] if plan["dates_changed"] else []))


async def safe_groups() -> dict[str, dict]:
    """Empty when the token may not read groups; the pages then show ids."""
    try:
        return {g["id"]: g for g in await client().list_groups() if g.get("id")}
    except CloudflareError as exc:
        logger.info("could not read Access groups: %s", exc)
        return {}


@app.get("/policies", response_class=HTMLResponse)
async def policies_page(request: Request):
    try:
        policies, apps, groups = await asyncio.gather(
            client().list_policies(), client().list_access_apps(), safe_groups())
    except CloudflareError as exc:
        return render(request, "policies.html", rows=[], err_msg=str(exc))
    names = {gid: g.get("name") or gid for gid, g in groups.items()}
    rows = []
    for policy in sorted(policies, key=lambda p: (p.get("name") or "").lower()):
        # Most entries live in the groups a policy points at, so show those too.
        sources = [(policy, entries.get(entries.holder_key("policy", policy.get("id") or "")))]
        sources += [(groups[gid], entries.get(entries.holder_key("group", gid)))
                    for gid in dict.fromkeys(services.group_ids(policy)) if gid in groups]
        emails, ips = [], []
        for holder, meta in sources:
            found_emails, found_ips, _ = services.policy_entries(holder)
            emails += [services.describe_entry(e, meta, "email") for e in found_emails]
            ips += [services.describe_entry(i, meta, "ip") for i in found_ips]
        rows.append({"policy": policy, "emails": list(dict.fromkeys(emails)),
                     "ips": list(dict.fromkeys(ips)),
                     "others": [services.describe_rule(r, names)
                                for r in services.policy_entries(policy)[2]],
                     "apps": policy_users(apps, policy.get("id") or "")})
    return render(request, "policies.html", rows=rows)


async def render_policy_form(request: Request, policy_id: str,
                             typed: dict[str, tuple[str, str]] | None = None,
                             err_msg: str = "") -> Response:
    """typed: what was entered per form ("policy" or a group id), to show again."""
    if not CF_ID.fullmatch(policy_id or ""):
        return redirect("/policies", err="Unknown policy.")
    try:
        policy, apps, policies, groups = await asyncio.gather(
            client().get_policy(policy_id), client().list_access_apps(),
            client().list_policies(), safe_groups())
    except CloudflareError as exc:
        return redirect("/policies", err=str(exc))
    typed = typed or {}
    names = {gid: g.get("name") or gid for gid, g in groups.items()}
    my_ip = public_ip(request)

    def panel(form_key: str, kind: str, holder: dict) -> dict:
        found_emails, found_ips, others = services.policy_entries(holder)
        meta = entries.get(entries.holder_key(kind, holder.get("id") or ""))
        emails, ips = typed.get(form_key) or (
            services.format_entries(found_emails, meta, "email"),
            services.format_entries(found_ips, meta, "ip"))
        return {"emails": emails, "ips": ips, "others": others,
                "has_my_ip": bool(my_ip) and services.entry_key(my_ip, "ip")
                in {services.entry_key(i, "ip") for i in found_ips}}

    editable_groups = []
    for gid in dict.fromkeys(services.group_ids(policy)):
        if gid not in groups:
            continue
        shared = [p.get("name") or p.get("id") for p in policies
                  if p.get("id") != policy_id and gid in services.group_ids(p)]
        editable_groups.append({"group": groups[gid], "shared_with": shared,
                                **panel(gid, "group", groups[gid])})
    own = panel("policy", "policy", policy)
    ctx = {"err_msg": err_msg} if err_msg else {}
    return render(request, "policy.html", policy=policy, groups=editable_groups, own=own,
                  others=[services.describe_rule(r, names) for r in own["others"]
                          if not (isinstance(r, dict) and r.get("group", {}).get("id") in groups)],
                  apps=policy_users(apps, policy_id), my_ip=my_ip,
                  describe=services.describe_rule, **ctx)


@app.get("/policy", response_class=HTMLResponse)
async def policy_form(request: Request):
    return await render_policy_form(request, request.query_params.get("id", ""))


async def save_entries(request: Request, kind: str) -> Response:
    """Email addresses and IP addresses of a policy, or of an Access group a
    policy points at. A group can sit in more than one policy, so every one of
    them changes with it."""
    form = await request.form()
    holder_id = str(form.get("id") or "")
    policy_id = str(form.get("policy") or holder_id) if kind == "group" else holder_id
    typed = (str(form.get("emails") or ""), str(form.get("ips") or ""))

    def again(message: str):
        # Back to the form with what was typed, rather than losing it to a redirect.
        return render_policy_form(request, policy_id,
                                  {"policy" if kind == "policy" else holder_id: typed}, message)

    if not CF_ID.fullmatch(holder_id) or not CF_ID.fullmatch(policy_id):
        return redirect("/policies", err=f"Unknown {kind}.")
    read, write, read_only = HOLDERS[kind]
    try:
        holder, policies, apps = await asyncio.gather(
            getattr(client(), read)(holder_id), client().list_policies(),
            client().list_access_apps())
    except CloudflareError as exc:
        return redirect("/policies" if kind == "policy" else f"/policy?id={policy_id}",
                        err=str(exc))

    key = entries.holder_key(kind, holder_id)
    plan = plan_include(holder, key, *typed, dt.date.today())
    name = holder.get("name") or holder_id
    back = f"/policy?id={policy_id}"
    using = [holder] if kind == "policy" else \
        [p for p in policies if holder_id in services.group_ids(p)]
    if plan["error"]:
        return await again(plan["error"])
    if not plan["added"] and not plan["removed"]:
        if not plan["meta_changed"]:
            return redirect(back, ok="Nothing changed.")
        entries.put(key, plan["meta"])
        if plan["dates_changed"]:
            changelog.record(f"{kind} edited", name, change_summary(plan), client_ip(request))
        return redirect(back, ok=f"{name}: notes and end dates saved.")

    if kind == "policy" and services.is_bypass(holder) and plan["new_emails"]:
        return await again("A bypass policy lets people in without logging in, so it cannot "
                           "know their email address. Put email addresses in an Allow "
                           "policy; IP addresses work here.")
    if kind == "group" and plan["new_emails"] and using \
            and all(services.is_bypass(p) for p in using):
        return await again(f"\u201c{name}\u201d is only used by bypass policies, which let "
                           f"people in without logging in and so cannot know their email "
                           f"address. IP addresses work here.")
    if not plan["include"]:
        return await again(f"A {kind} needs at least one rule. Leave one entry in"
                           + (", or remove the policy from its applications in Cloudflare."
                              if kind == "policy" else "."))
    if plan["removed"] and not form.get("confirmed"):
        return confirmation_page(request, f"/{kind}", form,
                                 removal_warnings(kind, name, plan["removed"], using, apps))

    payload = {k: v for k, v in holder.items() if k not in read_only}
    payload["include"] = plan["include"]
    try:
        await getattr(client(), write)(holder_id, payload)
    except CloudflareError as exc:
        return await again(GROUP_PERMISSION if kind == "group" and exc.status in (401, 403)
                           else str(exc))
    entries.put(key, plan["meta"])
    services.invalidate_overview()
    changelog.record(f"{kind} edited", name, change_summary(plan), client_ip(request))
    return redirect(back, ok=f"{name}: {change_summary(plan)}.")


def removal_warnings(kind: str, name: str, removed: list[str], using: list[dict],
                     apps: list[dict]) -> list[str]:
    if kind == "policy":
        users = policy_users(apps, using[0].get("id") or "")
        return [f"Taken out of \u201c{name}\u201d: {', '.join(removed)}.",
                (f"This policy is used by {', '.join(users)}, so this changes who gets into "
                 f"{'it' if len(users) == 1 else 'all of them'}.")
                if users else "No application uses this policy right now."]
    reached = sorted({a for p in using for a in policy_users(apps, p.get("id") or "")})
    names = [f"\u201c{p.get('name') or 'unnamed'}\u201d" for p in using]
    if not using:
        reach = "No policy uses this group right now."
    elif len(using) == 1:
        reach = f"The group is in the policy {names[0]}" + (
            f", which protects {', '.join(reached)}." if reached else ".")
    else:
        reach = f"The group is in the policies {', '.join(names)}" + (
            f", which protect {', '.join(reached)}" if reached else "") + ". All of them change."
    return [f"Taken out of the group \u201c{name}\u201d: {', '.join(removed)}.", reach]


@app.post("/policy")
async def policy_save(request: Request):
    return await save_entries(request, "policy")


@app.post("/group")
async def group_save(request: Request):
    return await save_entries(request, "group")


async def expire_entries(today: dt.date | None = None) -> None:
    """Take out every entry whose end date has passed. Runs with the backups."""
    today = today or dt.date.today()
    for key, gone in entries.expired(today).items():
        kind, holder_id = key.split(":", 1)
        read, write, read_only = HOLDERS[kind]
        try:
            holder = await getattr(client(), read)(holder_id)
        except CloudflareError as exc:
            if exc.status == 404:  # the policy or group itself is gone
                entries.forget(key, gone)
            else:
                logger.warning("could not check end dates of %s: %s", key, exc)
            continue

        def ends(rule) -> str:
            for field, sort in (("email", "email"), ("ip", "ip")):
                if isinstance(rule, dict) and isinstance(rule.get(field), dict):
                    value = services.entry_key(rule[field].get(field) or "", sort)
                    return value if value in gone else ""
            return ""

        include = holder.get("include") or []
        removed = [ends(r) for r in include if ends(r)]
        keep = [r for r in include if not ends(r)]
        name = holder.get("name") or holder_id
        if not removed:  # already taken out by hand
            entries.forget(key, gone)
            continue
        if not keep:
            for entry in gone:
                entries.mark_stuck(key, entry)
            changelog.record(f"{kind} edited", name,
                             f"could not remove {', '.join(removed)} on its end date: it is "
                             f"the only entry left, so take it out by hand", "end date")
            continue
        payload = {k: v for k, v in holder.items() if k not in read_only}
        payload["include"] = keep
        try:
            await getattr(client(), write)(holder_id, payload)
        except CloudflareError as exc:
            logger.warning("could not remove expired entries from %s: %s", name, exc)
            continue
        entries.forget(key, gone)
        services.invalidate_overview()
        changelog.record(f"{kind} edited", name,
                         f"end date passed: removed {', '.join(removed)}", "end date")
        logger.info("end date passed, removed from %s: %s", name, ", ".join(removed))


@app.get("/changes", response_class=HTMLResponse)
async def changes_page(request: Request):
    return render(request, "changes.html", entries=changelog.entries())


@app.get("/drift", response_class=HTMLResponse)
async def drift_page(request: Request):
    """The live configuration next to a stored backup. The change log only
    knows what this tool did; this shows what happened anywhere else."""
    stored = backups.listing()
    if not stored:
        return render(request, "drift.html", stored=[], chosen="", result=None)

    chosen = request.query_params.get("against") or stored[0]["name"]
    backup = backups.read(chosen)
    if backup is None or not backups.is_ours(backup.get("format") or ""):
        return render(request, "drift.html", stored=stored, chosen="", result=None,
                      err_msg="That backup could not be read.")
    try:
        live, providers = await asyncio.gather(collect_backup("comparison"),
                                               safe_identity_providers())
    except CloudflareError as exc:
        return render(request, "drift.html", stored=stored, chosen=chosen, result=None,
                      err_msg=str(exc))

    idp_names = {p["id"]: services.provider_label(p) for p in providers if p.get("id")}
    differences, notes = drift.compare(backup, live, idp_names)
    notes += drift.attribute(differences, changelog.entries(changelog.MAX_LINES),
                             backup.get("exported_at") or "")
    result = {
        "outside": [d for d in differences if not d["logged"]],
        "through": [d for d in differences if d["logged"]],
        "notes": notes,
        "when": next((e["when"] for e in stored if e["name"] == chosen), ""),
    }
    return render(request, "drift.html", stored=stored, chosen=chosen, result=result)


# ---------------------------------------------------------------- backup ---
@app.get("/backup", response_class=HTMLResponse)
async def backup_page(request: Request):
    return render(request, "backup.html", preview=None, stored=backups.listing())


@app.get("/backup/export")
async def backup_export():
    try:
        payload = await collect_backup("manual download")
    except CloudflareError as exc:
        return redirect("/backup", err=str(exc))
    stamp = time.strftime("%Y%m%d-%H%M%S")
    return Response(
        json.dumps(payload, indent=2, ensure_ascii=False),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="cf0t-backup-{stamp}.json"'},
    )


@app.post("/backup/create")
async def backup_create():
    name, error = await store_backup("manual", "made by hand")
    if not name:
        return redirect("/backup", err=f"Nothing was stored: {error}")
    return redirect("/backup", ok=f"Backup stored as {name}.")


@app.get("/backup/download")
async def backup_download(request: Request):
    name = request.query_params.get("name", "")
    path = backups.resolve(name)
    if path is None:
        return redirect("/backup", err="That backup no longer exists.")
    return Response(
        path.read_text(encoding="utf-8"),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{path.name}"'},
    )


@app.post("/backup/remove")
async def backup_remove(name: str = Form("")):
    if not backups.remove(name):
        return redirect("/backup", err="That backup no longer exists.")
    return redirect("/backup", ok=f"Deleted {name}.")


@app.post("/backup/stored", response_class=HTMLResponse)
async def backup_preview_stored(request: Request, name: str = Form("")):
    data = backups.read(name)
    if data is None:
        return redirect("/backup", err="That backup could not be read.")
    return await render_restore_preview(request, data)


@app.post("/backup/preview", response_class=HTMLResponse)
async def backup_preview(request: Request, backup: UploadFile | None = None):
    if backup is None or not backup.filename:
        return redirect("/backup", err="No file selected.")
    try:
        data = json.loads((await backup.read()).decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        return redirect("/backup", err=f"Could not read that file: {exc}")
    return await render_restore_preview(request, data)


async def render_restore_preview(request: Request, data: dict):
    """Show what a restore would change, from an upload or a stored backup."""
    if not backups.is_ours(data.get("format") or ""):
        return redirect("/backup", err="That doesn't look like a CF0T-Manager backup.")

    try:
        current_config = await client().get_tunnel_config(manager().tunnel_id)
        current_apps = await client().list_access_apps()
    except CloudflareError as exc:
        return redirect("/backup", err=str(exc))

    backup_rules, _ = cf.split_ingress(data.get("tunnel_config", {}).get("ingress") or [])
    current_keys = {cf.rule_key(r.get("hostname"), r.get("path"))
                    for r in cf.split_ingress(current_config.get("ingress") or [])[0]}
    backup_keys = {cf.rule_key(r.get("hostname"), r.get("path")) for r in backup_rules}

    app_domains = {services.normalize_domain(a.get("domain") or "") for a in current_apps}
    missing_apps = [
        a for a in data.get("access_apps") or []
        if services.normalize_domain(a.get("domain") or "") not in app_domains
        and (a.get("type") or "") == "self_hosted"
    ]

    purge_restore_uploads()
    token = secrets.token_urlsafe(16)
    (settings.data_dir / f"restore-{token}.json").write_text(
        json.dumps(data), encoding="utf-8"
    )

    missing_dns = 0
    try:
        for zone in data.get("dns_zones") or []:
            if not zone.get("zone_id"):
                continue
            present = {(r.get("name") or "").lower()
                       for r in await client().list_dns_records(zone["zone_id"])}
            missing_dns += sum(1 for r in zone.get("records") or []
                               if (r.get("name") or "").lower() not in present)
    except CloudflareError:
        missing_dns = 0

    groups_back = data.get("access_groups")
    group_changes, groups_gone = [], []
    if groups_back is not None:
        current_groups = await safe_groups()
        for group in groups_back:
            now = current_groups.get(group.get("id") or "")
            if now is None:
                groups_gone.append(group.get("name") or group.get("id"))
                continue
            then_emails, then_ips, then_rest = services.policy_entries(group)
            now_emails, now_ips, now_rest = services.policy_entries(now)
            back = [x for x in then_emails + then_ips if x not in now_emails + now_ips]
            gone = [x for x in now_emails + now_ips if x not in then_emails + then_ips]
            if back or gone or then_rest != now_rest:
                group_changes.append({"name": now.get("name") or group.get("name"),
                                      "back": back, "gone": gone,
                                      "other": then_rest != now_rest})

    preview = {
        "groups": None if groups_back is None else group_changes,
        "groups_gone": groups_gone,
        "token": token,
        "missing_dns": missing_dns,
        "tunnel_name": (data.get("tunnel") or {}).get("name"),
        "exported_at": data.get("exported_at"),
        "routes_total": len(backup_rules),
        "routes_new": sorted(h for h, _ in backup_keys - current_keys),
        "routes_removed": sorted(h for h, _ in current_keys - backup_keys),
        "missing_apps": missing_apps,
    }
    return render(request, "backup.html", preview=preview, stored=backups.listing())


@app.post("/backup/apply")
async def backup_apply(request: Request, token: str = Form(""), restore_routes: str = Form(""),
                       restore_apps: str = Form(""), restore_dns: str = Form(""),
                       restore_groups: str = Form("")):
    path = settings.data_dir / f"restore-{Path(token).name}.json"
    if not token or not path.exists():
        return redirect("/backup", err="Upload expired, please try again.")
    data = json.loads(path.read_text(encoding="utf-8"))
    mgr = manager()
    steps: list[str] = []
    try:
        if restore_routes:
            config = data.get("tunnel_config") or {}
            rules, catch_all = cf.split_ingress(config.get("ingress") or [])
            config["ingress"] = cf.build_ingress(rules, catch_all)
            await client().put_tunnel_config(mgr.tunnel_id, config)
            services.invalidate_overview(mgr.tunnel_id)
            steps.append(f"restored {len(rules)} tunnel routes")
        if restore_apps:
            current = {services.normalize_domain(a.get("domain") or "")
                       for a in await client().list_access_apps()}
            created = 0
            for app_def in data.get("access_apps") or []:
                domain = app_def.get("domain") or ""
                if (app_def.get("type") or "") != "self_hosted":
                    continue
                if services.normalize_domain(domain) in current:
                    continue
                await mgr.recreate_app(app_def)
                created += 1
            steps.append(f"created {services.plural(created, 'Access app')}")
        if restore_groups:
            steps.append(await restore_group_entries(data, request))
        if restore_dns:
            created, skipped, unreachable = await mgr.restore_dns(data.get("dns_zones") or [])
            steps.append(f"created {services.plural(created, 'DNS record')}"
                         + (f", left {services.plural(skipped, 'existing one')} alone"
                            if skipped else "")
                         + (f", could not reach {', '.join(unreachable)}" if unreachable else ""))
    except CloudflareError as exc:
        log_partial("restored", data.get("tunnel", {}).get("name", "tunnel"), steps, request,
                    "then stopped on an error")
        return redirect("/backup", err=f"{exc} — already done: {', '.join(steps) or 'nothing'}.")
    finally:
        path.unlink(missing_ok=True)
    changelog.record("restored", data.get("tunnel", {}).get("name", "tunnel"),
                     ", ".join(steps), client_ip(request))
    return redirect("/", ok="Restore finished: " + ", ".join(steps or ["nothing selected"]))


async def restore_group_entries(data: dict, request: Request) -> str:
    """Put each Access group's Include back as the backup has it, with the notes
    and end dates that went with it. Groups deleted since are not recreated:
    a new group gets a new id, which no policy points at."""
    current = await safe_groups()
    notes = data.get("entry_notes") or {}
    today = dt.date.today()
    restored = 0
    for group in data.get("access_groups") or []:
        now = current.get(group.get("id") or "")
        if now is None or not group.get("include") or now.get("include") == group["include"]:
            continue
        payload = {k: v for k, v in now.items() if k not in services.READ_ONLY_GROUP_FIELDS}
        payload["include"] = group["include"]
        try:
            await client().update_group(group["id"], payload)
        except CloudflareError as exc:
            raise CloudflareError(GROUP_PERMISSION if exc.status in (401, 403) else str(exc),
                                  exc.status) from exc
        key = entries.holder_key("group", group["id"])
        # An end date that has passed since the backup would only be undone again.
        entries.put(key, {e: i for e, i in (notes.get(key) or {}).items()
                          if not i.get("until") or dt.date.fromisoformat(i["until"]) >= today})
        changelog.record("group edited", now.get("name") or group["id"],
                         f"put back as in the backup of {data.get('exported_at') or 'unknown date'}",
                         client_ip(request))
        restored += 1
    services.invalidate_overview()
    return f"put back {services.plural(restored, 'Access group')}"


# -------------------------------------------------------------- helpers ----
def form_list(form, key: str) -> list[str]:
    """Multi-select fields: FormData.getlist, otherwise a plain dict."""
    if hasattr(form, "getlist"):
        return [v for v in form.getlist(key) if v]
    value = form.get(key)
    if isinstance(value, list):
        return [v for v in value if v]
    return [value] if value else []


def _parse_route_form(form) -> tuple[str, str, str, dict]:
    hostname = (form.get("hostname") or "").strip().lower().rstrip(".")
    zone = (form.get("zone") or "").strip().lower()
    if zone and not hostname.endswith(zone):
        hostname = f"{hostname}.{zone}" if hostname else zone
    if not hostname or "." not in hostname:
        raise ValueError("Enter a valid hostname.")
    service = services.build_service_url(
        form.get("scheme", "http"), form.get("origin_host", ""),
        form.get("origin_port", ""), form.get("raw_service", ""),
    )
    path = services.normalize_path(form.get("path") or "")
    origin = services.build_origin_request(form)
    return hostname, service, path, origin
