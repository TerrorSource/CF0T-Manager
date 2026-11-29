"""Backups: download, store, and restore after showing what would change."""
from __future__ import annotations

import datetime as dt
import json
import secrets
import time
from pathlib import Path

from fastapi import APIRouter, Form, Request, UploadFile
from fastapi.responses import HTMLResponse, Response

from .. import backups, cf, changelog, entries, services
from ..cf import CloudflareError
from ..config import settings
from ..jobs import collect_backup, purge_restore_uploads, store_backup
from ..web import client, client_ip, log_partial, manager, redirect, render
from .policies import GROUP_PERMISSION, safe_groups

router = APIRouter()


# ---------------------------------------------------------------- backup ---
@router.get("/backup", response_class=HTMLResponse)
async def backup_page(request: Request):
    return render(request, "backup.html", preview=None, stored=backups.listing())


@router.get("/backup/export")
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


@router.post("/backup/create")
async def backup_create():
    name, error = await store_backup("manual", "made by hand")
    if not name:
        return redirect("/backup", err=f"Nothing was stored: {error}")
    return redirect("/backup", ok=f"Backup stored as {name}.")


@router.get("/backup/download")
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


@router.post("/backup/remove")
async def backup_remove(name: str = Form("")):
    if not backups.remove(name):
        return redirect("/backup", err="That backup no longer exists.")
    return redirect("/backup", ok=f"Deleted {name}.")


@router.post("/backup/stored", response_class=HTMLResponse)
async def backup_preview_stored(request: Request, name: str = Form("")):
    data = backups.read(name)
    if data is None:
        return redirect("/backup", err="That backup could not be read.")
    return await render_restore_preview(request, data)


@router.post("/backup/preview", response_class=HTMLResponse)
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


@router.post("/backup/apply")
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
