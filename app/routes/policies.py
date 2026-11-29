"""Reusable policies and the Access groups they point at: their email
addresses and IP addresses, with notes and end dates."""
from __future__ import annotations

import asyncio
import datetime as dt
import ipaddress
import re

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, Response

from .. import changelog, entries, services
from ..cf import CloudflareError
from ..web import client, client_ip, confirmation_page, form_list, logger, redirect, render

router = APIRouter()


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


@router.get("/policies", response_class=HTMLResponse)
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
    used = {gid for policy in policies for gid in services.group_ids(policy)}
    # Only reachable from here: the group editor otherwise sits on a policy's page.
    unused = sorted((g for gid, g in groups.items() if gid not in used),
                    key=lambda g: (g.get("name") or "").lower())
    return render(request, "policies.html", rows=rows, unused_groups=unused)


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


@router.get("/policy", response_class=HTMLResponse)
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


@router.post("/policy")
async def policy_save(request: Request):
    return await save_entries(request, "policy")


@router.post("/group")
async def group_save(request: Request):
    return await save_entries(request, "group")


DECISIONS = {"allow": "Allow", "bypass": "Bypass", "deny": "Block"}


async def render_new_form(request: Request, kind: str, form=None, err_msg: str = "") -> Response:
    groups = await safe_groups() if kind == "policy" else {}
    form = form or {}
    chosen = form.getlist("groups") if hasattr(form, "getlist") else \
        [request.query_params.get("group", "")]
    ctx = {"err_msg": err_msg} if err_msg else {}
    my_ip = public_ip(request)
    return render(request, "rule_set_new.html", kind=kind, my_ip=my_ip,
                  name=form.get("name") or "", decision=form.get("decision") or "allow",
                  decisions=DECISIONS, chosen=[g for g in chosen if g],
                  groups=sorted(groups.values(), key=lambda g: (g.get("name") or "").lower()),
                  entries_of=lambda g: sum(map(len, services.policy_entries(g)[:2])),
                  item={"emails": form.get("emails") or "", "ips": form.get("ips") or "",
                        "has_my_ip": False}, **ctx)


@router.get("/group/new", response_class=HTMLResponse)
async def new_group_form(request: Request):
    return await render_new_form(request, "group")


@router.get("/policy/new", response_class=HTMLResponse)
async def new_policy_form(request: Request):
    return await render_new_form(request, "policy")


async def create_rule_set(request: Request, kind: str) -> Response:
    """A new Access group, or a new reusable policy that can point at groups.
    Either one starts with at least one rule, because Cloudflare needs that."""
    form = await request.form()

    def again(message: str):
        return render_new_form(request, kind, form, message)

    name = str(form.get("name") or "").strip()
    if not name:
        return await again(f"Give the {kind} a name.")
    try:
        existing = await (client().list_groups() if kind == "group" else client().list_policies())
        groups = await safe_groups() if kind == "policy" else {}
    except CloudflareError as exc:
        return await again(str(exc))
    if any((x.get("name") or "").strip().lower() == name.lower() for x in existing):
        return await again(f"There is already a {kind} called \u201c{name}\u201d.")

    # An empty holder: every entry counts as added, a passed end date is refused.
    plan = plan_include({}, entries.holder_key(kind, "new"), str(form.get("emails") or ""),
                        str(form.get("ips") or ""), dt.date.today())
    if plan["error"]:
        return await again(plan["error"])
    payload: dict = {"name": name}
    if kind == "policy":
        decision = str(form.get("decision") or "")
        if decision not in DECISIONS:
            return await again("Pick what the policy does.")
        if decision == "bypass" and plan["new_emails"]:
            return await again("A bypass policy lets people in without logging in, so it "
                               "cannot know their email address. Use Allow for those.")
        picked = [g for g in form_list(form, "groups") if g in groups]
        plan["include"] = [{"group": {"id": g}} for g in picked] + plan["include"]
        payload.update(decision=decision, exclude=[], require=[])
    if not plan["include"]:
        return await again("Add at least one email address or IP address"
                           + (", or pick a group." if kind == "policy" else "."))
    payload["include"] = plan["include"]

    try:
        created = await (client().create_group(payload) if kind == "group"
                         else client().create_policy(payload))
    except CloudflareError as exc:
        return await again(GROUP_PERMISSION if kind == "group" and exc.status in (401, 403)
                           else str(exc))
    new_id = (created or {}).get("id") or ""
    if new_id:
        entries.put(entries.holder_key(kind, new_id), plan["meta"])
    services.invalidate_overview()
    picked_names = [groups[g].get("name") or g for g in form_list(form, "groups") if g in groups]
    detail = "; ".join(([f"groups {', '.join(picked_names)}"] if picked_names else [])
                       + ([change_summary(plan).replace("added ", "with ", 1)]
                          if plan["added"] else []))
    changelog.record(f"{kind} created", name, detail, client_ip(request))
    if kind == "policy" and new_id:
        return redirect(f"/policy?id={new_id}",
                        ok=f"{name} created. Attach it to an application on that "
                           f"application's Edit page.")
    return redirect("/policies", ok=f"Group {name} created. A policy has to point at it "
                                    f"before it lets anyone in; see below.")


@router.post("/group/new")
async def new_group_save(request: Request):
    return await create_rule_set(request, "group")


@router.post("/policy/new")
async def new_policy_save(request: Request):
    return await create_rule_set(request, "policy")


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
