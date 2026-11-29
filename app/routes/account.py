"""Logging in and out, the first-run wizard and the Settings page."""
from __future__ import annotations

import asyncio

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from .. import auth
from ..cf import CloudflareError
from ..config import active_tunnel_id, set_active_tunnel_id, settings
from ..web import (client, client_ip, DATA_UNWRITABLE, forget_cached_data, form_list,
                   INSECURE_ORIGIN, probe_credentials, redirect, render, reset_client,
                   rotate_csrf, safe_identity_providers, save_settings, secure_cookie_mismatch)
from .applications import IDP_PERMISSION

router = APIRouter()


# ----------------------------------------------------------------- login ---
@router.get("/login", response_class=HTMLResponse)
async def login_form(request: Request):
    if not settings.auth_enabled or auth.is_logged_in(request):
        return RedirectResponse("/", status_code=303)
    return render(request, "login.html",
                  insecure_origin=INSECURE_ORIGIN if secure_cookie_mismatch(request) else "")


@router.post("/login")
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


@router.post("/logout")
async def logout():
    response = RedirectResponse("/login", status_code=303)
    auth.clear_session_cookie(response)
    rotate_csrf(response)
    return response


# --------------------------------------------------- first-run wizard ---
@router.get("/welcome", response_class=HTMLResponse)
async def welcome_form(request: Request):
    return render(request, "welcome.html",
                  need_password=not (settings.auth_enabled or settings.login_disabled),
                  need_cloudflare=not settings.configured, form={})


@router.post("/welcome")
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
@router.get("/settings", response_class=HTMLResponse)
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


@router.post("/settings/cloudflare")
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


@router.post("/settings/tunnel")
async def settings_tunnel(request: Request, tunnel_id: str = Form("")):
    if not tunnel_id:
        return redirect("/settings", err="No tunnel selected.")
    error = save_settings(tunnel_id=tunnel_id)
    if error:
        return redirect("/settings", err=error)
    forget_cached_data()
    return redirect("/", ok="Tunnel saved.")


@router.post("/settings/password")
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


@router.post("/settings/idps")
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


@router.post("/settings/backups")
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


@router.post("/settings/preferences")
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
