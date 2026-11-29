"""The overview and everything that adds, edits, deletes or reorders an
application: tunnel route, Access application and DNS record together."""
from __future__ import annotations

import asyncio
import csv
import io
import time
from typing import Any

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, Response

from .. import cf, changelog, services
from ..cf import CloudflareError
from ..config import settings
from ..jobs import store_backup
from ..web import (client, client_ip, confirmation_page, form_list, log_partial, manager,
                   redirect, render, safe_identity_providers)

router = APIRouter()


# ------------------------------------------------------------- dashboard ---
@router.get("/", response_class=HTMLResponse)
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


@router.get("/export.csv")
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


@router.get("/export.xlsx")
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
@router.get("/new", response_class=HTMLResponse)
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


@router.post("/new")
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
@router.get("/edit", response_class=HTMLResponse)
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


@router.post("/edit")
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
@router.get("/delete", response_class=HTMLResponse)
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


@router.post("/delete")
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


@router.post("/dns/overwrite")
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
@router.get("/routes", response_class=HTMLResponse)
async def routes_order(request: Request):
    try:
        config = await client().get_tunnel_config(manager().tunnel_id)
    except CloudflareError as exc:
        return redirect("/", err=str(exc))
    rules, catch_all = cf.split_ingress(config.get("ingress") or [])
    return render(request, "routes.html", rules=rules, catch_all=catch_all)


@router.post("/routes/move")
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
