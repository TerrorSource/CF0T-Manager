"""What changed: the change log, and the comparison with a backup that finds
what was changed outside this tool."""
from __future__ import annotations

import asyncio

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse

from .. import backups, changelog, drift, services
from ..cf import CloudflareError
from ..jobs import collect_backup
from ..web import render, safe_identity_providers

router = APIRouter()


@router.get("/changes", response_class=HTMLResponse)
async def changes_page(request: Request):
    return render(request, "changes.html", entries=changelog.entries())


@router.get("/drift", response_class=HTMLResponse)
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
