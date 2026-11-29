"""Shared plumbing for every page: the Cloudflare client, templates, redirects,
the CSRF token and the small helpers the routes have in common."""
from __future__ import annotations

import asyncio
import hmac
import logging
import secrets
from pathlib import Path
from urllib.parse import urlencode

from fastapi import Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from . import changelog, services
from .cf import CloudflareClient, CloudflareError
from .config import active_tunnel_id, settings
from .services import ZeroTrustManager

logger = logging.getLogger("cf0t")
BASE_DIR = Path(__file__).resolve().parent

_client: CloudflareClient | None = None
_client_key: tuple[str, str] | None = None
_stale_clients: list[CloudflareClient] = []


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

EXPIRED_MESSAGE = "That page had been open too long and the form expired. Please try again."


async def safe_identity_providers() -> list[dict]:
    """Empty when the token may not read them, which the forms then explain."""
    try:
        return await client().list_identity_providers()
    except CloudflareError as exc:
        logger.info("could not read identity providers: %s", exc)
        return []


def confirmation_page(request: Request, action: str, form, warnings: list[str],
                      confirm_label: str = "Yes, apply it") -> HTMLResponse:
    fields = [(k, v) for k, v in form.multi_items()
              if k not in {"confirmed", "csrf_token"}]
    return render(request, "confirm.html", action=action, fields=fields, warnings=warnings,
                  confirm_label=confirm_label)


# -------------------------------------------------------------- helpers ----
def form_list(form, key: str) -> list[str]:
    """Multi-select fields: FormData.getlist, otherwise a plain dict."""
    if hasattr(form, "getlist"):
        return [v for v in form.getlist(key) if v]
    value = form.get(key)
    if isinstance(value, list):
        return [v for v in value if v]
    return [value] if value else []
