"""Notes and end dates for the email addresses and IP addresses in policies
and Access groups. Cloudflare has no field for either, so they live in /data,
keyed by "group:<id>" or "policy:<id>" and then by the normalized entry."""
from __future__ import annotations

import datetime as dt

from .config import Store, settings

FILE = "entries.json"
_store: Store | None = None


def store() -> Store:
    global _store
    if _store is None:
        _store = Store(settings.data_dir / FILE)
    return _store


def holder_key(kind: str, holder_id: str) -> str:
    return f"{kind}:{holder_id}"


def get(key: str) -> dict[str, dict]:
    return dict(store().get(key) or {})


def put(key: str, meta: dict[str, dict]) -> None:
    """Replace what is known for one policy or group. Entries with neither a
    note nor a date are left out, so the file only holds what says something."""
    kept = {entry: {k: v for k, v in info.items() if v}
            for entry, info in meta.items() if info.get("note") or info.get("until")}
    if kept != get(key):
        store().update(**{key: kept})


def everything() -> dict[str, dict[str, dict]]:
    return {k: v for k, v in store().as_dict().items() if v}


def expired(today: dt.date) -> dict[str, list[str]]:
    """Entries whose end date lies before today, per policy or group."""
    due: dict[str, list[str]] = {}
    for key, meta in everything().items():
        for entry, info in meta.items():
            until = info.get("until")
            if until and not info.get("stuck") and dt.date.fromisoformat(until) < today:
                due.setdefault(key, []).append(entry)
    return due


def forget(key: str, gone: list[str]) -> None:
    put(key, {e: i for e, i in get(key).items() if e not in gone})


def mark_stuck(key: str, entry: str) -> None:
    """An end date that cannot be carried out: logged once, not every round."""
    meta = get(key)
    if entry in meta:
        meta[entry] = {**meta[entry], "stuck": True}
        store().update(**{key: meta})
