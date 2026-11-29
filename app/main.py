"""CF0T-Manager - web UI for managing Cloudflare Zero Trust apps and tunnel."""
from __future__ import annotations

import asyncio
import logging
import secrets
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles

from . import auth, web
from .config import active_tunnel_id, settings
from .jobs import background_jobs, purge_restore_uploads
from .routes import account, applications, backup, history, policies
from .web import (BASE_DIR, csrf_guard, EXPIRED_MESSAGE, FormExpired,
                  INSECURE_ORIGIN, logger, redirect, render, secure_cookie_mismatch)

logging.basicConfig(
    level=logging.INFO,
    format="%(levelname)s:     %(message)s",  # lines up with uvicorn's own output
)
OPEN_PATHS = {"/healthz", "/favicon.ico"}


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
    # Through the module: the client is replaced at runtime, an imported copy would be stale.
    for stale in [*web._stale_clients, web._client]:
        if stale is not None:
            await stale.aclose()


app = FastAPI(title="CF0T-Manager", lifespan=lifespan, docs_url=None, redoc_url=None,
              openapi_url=None, dependencies=[Depends(csrf_guard)])
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
for pages in (account, applications, policies, history, backup):
    app.include_router(pages.router)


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
