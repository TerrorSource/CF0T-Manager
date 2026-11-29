"""Backups, and the background job that writes them and carries out end dates."""
from __future__ import annotations

import asyncio
import time

from .routes.policies import expire_entries
from . import backups, entries
from .cf import CloudflareError
from .config import active_tunnel_id, settings
from .web import client, logger, manager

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
