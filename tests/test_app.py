"""Smoke/unit tests against a fake Cloudflare API (httpx MockTransport)."""
import copy, io, json, os, sys

os.environ.setdefault("TESTDATA", "/tmp/cfzt-test-data")
os.environ.update({
    "CF_API_TOKEN": "fake-token", "CF_ACCOUNT_ID": "acct123",
    "CF0T_PASSWORD": "secret", "CF0T_SECRET_KEY": "x" * 32,
    "CF0T_DATA_DIR": os.environ["TESTDATA"],
})
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import httpx
import pytest
from fastapi.testclient import TestClient
from app import auth, backups, cf, changelog, entries, jobs, services, main, web
from app.routes import account, applications, policies
from app.cf import CloudflareError
from app.config import settings

TUNNEL = "tunnel-abc-123"
VALID_TOKENS = {"fake-token", "replacement-token"}
STATE = {}


def reset_state():
    entries.store().clear()
    STATE.clear()
    STATE.update({
        "config": {"ingress": [
            {"hostname": "ha.makooy.nl", "service": "https://192.168.1.12:8123",
             "originRequest": {"noTLSVerify": True}},
            {"hostname": "sonarr.makooy.nl", "service": "http://192.168.1.9:8989"},
            {"service": "http_status:404"},
        ]},
        "apps": [{"id": "app1", "name": "Sonarr", "domain": "sonarr.makooy.nl",
                  "type": "self_hosted", "session_duration": "24h", "aud": "aud-hash",
                  "created_at": "2026-01-01T00:00:00Z",
                  "allowed_idps": ["google-idp-id"],
                  "auto_redirect_to_identity": True,
                  "custom_deny_message": "Ask Marc for access",
                  "enable_binding_cookie": True,
                  "destinations": [{"type": "public", "uri": "sonarr.makooy.nl"}],
                  "policies": [{"id": "pol1", "name": "GoogleIDP-Marc-Policy", "precedence": 1}]},
                 {"id": "app2", "name": "Google Workspace", "domain": "workspace.makooy.nl",
                  "type": "saas", "policies": []},
                 {"id": "app3", "name": "Books", "domain": "readarr.makooy.nl",
                  "type": "self_hosted", "policies": [],
                  "destinations": [{"type": "public", "uri": "readarr.makooy.nl"},
                                   {"type": "public", "uri": "calibre.makooy.nl"}]}],
        "dns": [{"id": "dns1", "type": "CNAME", "name": "sonarr.makooy.nl",
                 "content": f"{TUNNEL}.cfargotunnel.com", "proxied": True}],
        "policies": [{"id": "pol1", "name": "GoogleIDP-Marc-Policy", "decision": "allow",
                      "include": [{"email": {"email": "Marc@Example.com"}},
                                  {"email_domain": {"domain": "makooy.nl"}}],
                      "exclude": [], "require": [{"login_method": {"id": "idp-google"}}],
                      "session_duration": "24h", "reusable": True, "app_count": 1,
                      "created_at": "2026-01-01T00:00:00Z"},
                     {"id": "pol2", "name": "Everyone-Policy", "decision": "allow",
                      "include": [{"everyone": {}}]},
                     {"id": "pol3", "name": "IP-Home-Policy", "decision": "bypass",
                      "include": [{"ip": {"ip": "203.0.113.4"}}]},
                     # The usual shape: the entries live in an Access group.
                     {"id": "pol4", "name": "IP-Books-Policy", "decision": "bypass",
                      "include": [{"group": {"id": "grp1"}}]},
                     {"id": "pol5", "name": "Friends-Policy", "decision": "allow",
                      "include": [{"group": {"id": "grp2"}}]},
                     {"id": "pol6", "name": "Friends-Weekend-Policy", "decision": "allow",
                      "include": [{"group": {"id": "grp2"}}]}],
        "groups": [{"id": "grp1", "name": "IP Books", "is_default": False,
                    "include": [{"ip": {"ip": "84.83.54.160/32"}},
                                {"ip": {"ip": "2001:db8:7304::/64"}}],
                    "exclude": [], "require": [], "created_at": "2026-01-01T00:00:00Z"},
                   {"id": "grp2", "name": "Friends", "include": [
                       {"email": {"email": "friend@example.org"}},
                       {"email_domain": {"domain": "family.nl"}}],
                    "exclude": [{"ip": {"ip": "192.0.2.1/32"}}], "require": []}],
    })


reset_state()


def handler(request: httpx.Request) -> httpx.Response:
    path, method = request.url.path, request.method
    body = json.loads(request.content) if request.content else None
    page = request.url.params.get("page", "1")

    def ok(result):
        return httpx.Response(200, json={"success": True, "errors": [], "result": result})

    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    if token not in VALID_TOKENS:
        return httpx.Response(400, json={"success": False, "result": None, "errors": [
            {"code": 6003, "message": "Invalid request headers"}]})

    if path.endswith("/user/tokens/verify"):
        return ok({"status": "active"})
    if path.endswith("/cfd_tunnel") and method == "GET":
        return ok([{"id": TUNNEL, "name": "HATunnel", "status": "healthy"}] if page == "1" else [])
    if path.endswith(f"/cfd_tunnel/{TUNNEL}"):
        return ok({"id": TUNNEL, "name": "HATunnel", "status": "healthy"})
    if path.endswith("/configurations"):
        if method == "PUT":
            STATE["config"] = body["config"]
            return ok({"config": body["config"]})
        return ok({"config": STATE["config"]})
    if path.endswith("/access/apps") and method == "GET":
        return ok(STATE["apps"] if page == "1" else [])
    if path.endswith("/access/apps") and method == "POST":
        new = dict(body, id=f"app{len(STATE['apps']) + 1}")
        new["policies"] = [{"id": p["id"], "name": "pol", "precedence": p["precedence"]}
                           for p in body.get("policies", [])]
        STATE["apps"].append(new)
        return ok(new)
    if "/access/apps/" in path and method == "PUT":
        aid = path.rsplit("/", 1)[-1]
        for field in ("id", "aud", "created_at", "updated_at"):
            assert field not in body, f"{field} is read-only and must not be sent back"
        # Cloudflare replaces the whole object: whatever is not sent is lost.
        for i, a in enumerate(STATE["apps"]):
            if a["id"] == aid:
                STATE["apps"][i] = {"id": a["id"], "aud": a.get("aud"),
                                    "created_at": a.get("created_at"), **body}
        return ok(body)
    if "/access/apps/" in path and method == "DELETE":
        aid = path.rsplit("/", 1)[-1]
        STATE["apps"] = [a for a in STATE["apps"] if a["id"] != aid]
        return ok({"id": aid})
    if path.endswith("/access/identity_providers"):
        return ok([{"id": "idp-google", "name": "Google", "type": "google"},
                   {"id": "idp-otp", "name": "", "type": "onetimepin"}]
                  if page == "1" else [])
    if path.endswith("/access/policies") and method == "POST":
        assert body.get("include"), "Cloudflare refuses a policy without a rule"
        new = dict(body, id=f"pol{len(STATE['policies']) + 1}")
        STATE["policies"].append(new)
        return ok(new)
    if path.endswith("/access/policies"):
        return ok(STATE["policies"] if page == "1" else [])
    if path.endswith("/access/groups") and method == "POST":
        if STATE.get("groups_read_only"):
            return httpx.Response(403, json={"success": False, "result": None, "errors": [
                {"code": 10000, "message": "Authentication error"}]})
        new = dict(body, id=f"grp{len(STATE['groups']) + 1}")
        STATE["groups"].append(new)
        return ok(new)
    if path.endswith("/access/groups"):
        return ok(STATE["groups"] if page == "1" else [])
    if "/access/groups/" in path:
        gid = path.rsplit("/", 1)[-1]
        found = [g for g in STATE["groups"] if g["id"] == gid]
        if not found:
            return httpx.Response(404, json={"success": False, "result": None, "errors": [
                {"code": 12130, "message": "access.api.error.not_found"}]})
        if method == "PUT":
            if STATE.get("groups_read_only"):
                return httpx.Response(403, json={"success": False, "result": None, "errors": [
                    {"code": 10000, "message": "Authentication error"}]})
            for field in ("id", "created_at", "updated_at"):
                assert field not in body, f"{field} is read-only and must not be sent back"
            STATE["groups"][STATE["groups"].index(found[0])] = {"id": gid, **body}
            return ok({"id": gid, **body})
        return ok(found[0])
    if "/access/policies/" in path:
        pid = path.rsplit("/", 1)[-1]
        found = [p for p in STATE["policies"] if p["id"] == pid]
        if not found:
            return httpx.Response(404, json={"success": False, "result": None, "errors": [
                {"code": 12130, "message": "access.api.error.not_found"}]})
        if method == "PUT":
            for field in ("id", "created_at", "updated_at", "app_count", "reusable"):
                assert field not in body, f"{field} is read-only and must not be sent back"
            # Cloudflare replaces the whole policy: whatever is not sent is lost.
            STATE["policies"][STATE["policies"].index(found[0])] = {"id": pid, **body}
            return ok({"id": pid, **body})
        return ok(found[0])
    if path == "/client/v4/zones":
        return ok([{"id": "zone1", "name": "makooy.nl"}] if page == "1" else [])
    if path.endswith("/dns_records") and method == "GET":
        name = request.url.params.get("name")
        recs = [r for r in STATE["dns"] if not name or r["name"] == name]
        return ok(recs if page == "1" else [])
    if path.endswith("/dns_records") and method == "POST":
        rec = dict(body, id=f"dns{len(STATE['dns']) + 1}")
        STATE["dns"].append(rec)
        return ok(rec)
    if "/dns_records/" in path and method == "PATCH":
        rid = path.rsplit("/", 1)[-1]
        for i, r in enumerate(STATE["dns"]):
            if r["id"] == rid:
                STATE["dns"][i] = dict(r, **body)
                return ok(STATE["dns"][i])
        return ok({"id": rid})
    if "/dns_records/" in path and method == "DELETE":
        rid = path.rsplit("/", 1)[-1]
        STATE["dns"] = [r for r in STATE["dns"] if r["id"] != rid]
        return ok({"id": rid})
    return httpx.Response(404, json={"success": False, "result": None, "errors": [
        {"code": 1, "message": f"no mock for {method} {path}"}]})


def make_client(token: str, account_id: str, timeout: float = 30.0) -> cf.CloudflareClient:
    """A CloudflareClient whose transport is the mock above."""
    client = cf.CloudflareClient.__new__(cf.CloudflareClient)
    client.account_id = account_id
    client._client = httpx.AsyncClient(
        base_url=cf.API_BASE, transport=httpx.MockTransport(handler),
        headers={"Authorization": f"Bearer {token}"},
    )
    return client


web.CloudflareClient = make_client
settings.store.clear()
settings.save(tunnel_id=TUNNEL)

tc = TestClient(main.app)


@pytest.fixture(autouse=True)
def clean_state():
    web.reset_client()
    services.invalidate_overview()
    yield


def post(client, url, data=None, **kwargs):
    """POST the way a browser does: echo the CSRF cookie back in the form."""
    token = client.cookies.get(web.CSRF_COOKIE)
    if not token:
        client.get("/login")
        token = client.cookies.get(web.CSRF_COOKIE)
    payload = dict(data or {})
    payload.setdefault("csrf_token", token)
    return client.post(url, data=payload, **kwargs)


def login(client=tc, password="secret"):
    r = post(client, "/login", data={"password": password}, follow_redirects=False)
    assert r.status_code == 303, r.text
    return r


# ----------------------------------------------------------------- basics ---
def test_auth_required():
    auth.reset_throttle()
    fresh = TestClient(main.app)
    r = fresh.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"
    r = post(fresh, "/login", data={"password": "wrong"}, follow_redirects=False)
    assert "err=" in r.headers["location"]


def test_a_form_without_a_csrf_token_is_refused():
    auth.reset_throttle()
    fresh = TestClient(main.app)
    fresh.get("/login")  # gets the cookie, which we then do not echo back
    r = fresh.post("/login", data={"password": "secret"}, follow_redirects=False)
    assert r.status_code == 303, "the login form comes back rather than a bare error"
    assert r.headers["location"].startswith("/login") and "err=" in r.headers["location"]
    assert not fresh.cookies.get(auth.COOKIE_NAME), "but no session was handed out"

    r = fresh.post("/login", data={"password": "secret", "csrf_token": "something else"},
                   follow_redirects=False)
    assert r.status_code == 303 and "err=" in r.headers["location"], "a wrong token too"
    assert not fresh.cookies.get(auth.COOKIE_NAME)

    r = post(fresh, "/login", data={"password": "secret"}, follow_redirects=False)
    assert r.status_code == 303 and "err=" not in r.headers.get("location", "err=")


def test_the_login_form_still_works_after_reopening_it_from_history():
    """Logging in rotates the CSRF token. A login page left in another tab, or
    come back to with the back button, used to submit the old one and dead-end
    on a raw JSON 400 with no way forward."""
    auth.reset_throttle()
    fresh = TestClient(main.app)
    fresh.get("/login")
    stale = fresh.cookies.get(web.CSRF_COOKIE)

    r = post(fresh, "/login", data={"password": "secret"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/"
    assert fresh.cookies.get(web.CSRF_COOKIE) != stale, "the token moved on"

    r = fresh.post("/login", data={"password": "secret", "csrf_token": stale},
                   follow_redirects=False)
    assert r.status_code == 303, "the stale form is not a dead end"
    assert r.headers["location"].startswith("/login")

    # Still signed in, so following that lands straight in the application.
    page = fresh.get("/login", follow_redirects=True)
    assert page.status_code == 200 and 'name="password"' not in page.text

    # And once the session really is gone, the form comes back with the reason.
    fresh.cookies.delete(auth.COOKIE_NAME)
    r = fresh.post("/login", data={"password": "secret", "csrf_token": stale},
                   follow_redirects=True)
    assert r.status_code == 200
    assert 'name="password"' in r.text, "the form is usable again"
    assert "expired" in r.text, "and says why the first try did nothing"


def test_https_only_cookies_on_a_plain_address_say_so():
    """Ticking "only send the session cookie over https" and then opening the
    tool on a plain http LAN address makes the browser drop every cookie, so
    the right password still lands back on the login page. That used to be
    reported as an expired form, which sends you off fixing the wrong thing."""
    from app.config import settings as cfg
    cfg.store.update(secure_cookie=True)
    try:
        fresh = TestClient(main.app, base_url="http://192.168.1.10:8099")
        page = fresh.get("/login")
        assert "throwing the cookie away" in page.text
        assert "CF0T_SECURE_COOKIE=false" in page.text, "and how to get back in"

        # The same request without a cookie reads as a stale form; it must not.
        r = fresh.post("/login", data={"password": "secret", "csrf_token": "x"},
                       follow_redirects=False)
        assert "CF0T_SECURE_COOKIE" in r.headers["location"]

        # Loopback is a trustworthy origin, so nothing is wrong there.
        local = TestClient(main.app, base_url="http://127.0.0.1:8099")
        assert "throwing the cookie away" not in local.get("/login").text
    finally:
        cfg.store.update(secure_cookie=False)


def test_pages_behind_the_login_are_not_cached():
    """Without this the browser can serve a login page from its back/forward
    cache, carrying a CSRF token that was rotated away when you signed in."""
    auth.reset_throttle()
    fresh = TestClient(main.app)
    assert fresh.get("/login").headers.get("cache-control") == "no-store"
    login(fresh)
    assert fresh.get("/").headers.get("cache-control") == "no-store"


def test_a_stale_form_elsewhere_gets_a_page_not_json():
    auth.reset_throttle()
    fresh = TestClient(main.app)
    login(fresh)
    r = fresh.post("/settings/preferences", data={"csrf_token": "no longer the one"},
                   follow_redirects=False)
    assert r.status_code == 400
    assert r.headers["content-type"].startswith("text/html"), "a readable page, not JSON"
    assert "expired" in r.text and "Go back" in r.text


def test_login_is_throttled():
    auth.reset_throttle()
    fresh = TestClient(main.app)
    for attempt in range(auth.MAX_ATTEMPTS):
        r = post(fresh, "/login", data={"password": "wrong"}, follow_redirects=False)
        assert "err=" in r.headers["location"]
    # the next one is refused before the password is even looked at
    r = post(fresh, "/login", data={"password": "secret"}, follow_redirects=False)
    assert "Too+many+attempts" in r.headers["location"]
    assert auth.lockout_remaining("testclient"), "the address is locked out"

    auth.reset_throttle()
    r = post(fresh, "/login", data={"password": "secret"}, follow_redirects=False)
    assert "err=" not in r.headers.get("location", "err="), "and can log in once cleared"


def test_a_failed_attempt_does_not_block_the_event_loop():
    """The delay after a wrong password must be awaited, not slept through:
    time.sleep in an async route freezes every other request."""
    import inspect
    code = [line.split("#")[0] for line in inspect.getsource(account.login).splitlines()]
    assert any("await asyncio.sleep" in line for line in code)
    assert not any("time.sleep" in line for line in code)


def test_dashboard():
    reset_state()
    login()
    r = tc.get("/")
    assert r.status_code == 200
    assert "ha.makooy.nl" in r.text and "sonarr.makooy.nl" in r.text
    assert "GoogleIDP-Marc-Policy" in r.text
    assert "https://192.168.1.12:8123" in r.text


# ------------------------------------------------------------------- crud ---
def test_create_full_app():
    reset_state()
    login()
    r = post(tc, "/new", data={
        "hostname": "jellyfin", "zone": "makooy.nl", "scheme": "http",
        "origin_host": "192.168.1.9", "origin_port": "8096",
        "create_app": "1", "app_name": "Jellyfin", "session_duration": "24h",
        "allowed_idps": ["idp-google"],
        "policies": ["pol1", "pol2"], "launcher_visible": "1", "create_dns": "1",
    }, follow_redirects=False)
    assert r.status_code == 303 and "err=" not in r.headers["location"], r.headers["location"]

    rule = cf.find_rule(STATE["config"]["ingress"], "jellyfin.makooy.nl")
    assert rule and rule["service"] == "http://192.168.1.9:8096"
    assert cf.is_catch_all(STATE["config"]["ingress"][-1]), "catch-all must stay last"
    app = [a for a in STATE["apps"] if a["domain"] == "jellyfin.makooy.nl"][0]
    assert app["type"] == "self_hosted"
    assert [p["id"] for p in app["policies"]] == ["pol1", "pol2"], "both policies attached"
    record = [d for d in STATE["dns"] if d["name"] == "jellyfin.makooy.nl"][0]
    assert record["content"].endswith("cfargotunnel.com")
    assert "comment" not in record, "do not write anything of our own into the user's DNS record"


def test_edit_form_splits_the_hostname_from_the_domain():
    """The hostname field and the domain dropdown must not repeat the zone."""
    reset_state()
    login()
    page = tc.get("/edit?h=sonarr.makooy.nl&p=").text
    assert 'name="hostname" value="sonarr"' in page, "only the subdomain belongs in the field"
    assert 'value="makooy.nl" selected' in page, "the zone belongs in the dropdown"
    assert 'value="sonarr.makooy.nl"' not in page.split('name="original_hostname"')[0]


def test_hostname_splitting():
    zones = [{"id": "z", "name": "makooy.nl"}]
    assert services.split_hostname("sonarr.makooy.nl", zones) == ("sonarr", "makooy.nl")
    assert services.split_hostname("a.b.makooy.nl", zones) == ("a.b", "makooy.nl")
    assert services.split_hostname("makooy.nl", zones) == ("makooy.nl", ""), "apex has no subdomain"
    assert services.split_hostname("host.example.org", zones) == ("host.example.org", "")
    assert services.split_hostname("host.example.org", []) == ("host.example.org", "")


def test_edit_changes_service_and_policies():
    reset_state()
    login()
    r = tc.get("/edit?h=sonarr.makooy.nl&p=")
    assert r.status_code == 200 and "8989" in r.text
    r = post(tc, "/edit", data={
        "original_hostname": "sonarr.makooy.nl", "original_path": "",
        "hostname": "sonarr.makooy.nl", "scheme": "http",
        "origin_host": "192.168.1.9", "origin_port": "9999", "noTLSVerify": "1",
        "create_app": "1", "app_name": "Sonarr", "session_duration": "6h",
        "allowed_idps": ["idp-google"],
        "policies": ["pol2"], "launcher_visible": "1",
    }, follow_redirects=False)
    assert r.status_code == 303 and "err=" not in r.headers["location"], r.headers["location"]
    rule = cf.find_rule(STATE["config"]["ingress"], "sonarr.makooy.nl")
    assert rule["service"] == "http://192.168.1.9:9999"
    assert rule["originRequest"]["noTLSVerify"] is True
    app = [a for a in STATE["apps"] if a["domain"] == "sonarr.makooy.nl"][0]
    assert app["session_duration"] == "6h"
    assert len(STATE["config"]["ingress"]) == 3, "no duplicate rule"


def test_rename_carries_the_dns_record_over():
    """Renaming a hostname must not leave the new one without DNS (error 1016)."""
    reset_state()
    login()
    # sonarr has a dedicated CNAME; the DNS checkbox is deliberately NOT sent,
    # which is what the edit form does for a hostname that already has one.
    r = post(tc, "/edit", data={
        "original_hostname": "sonarr.makooy.nl", "original_path": "",
        "hostname": "series.makooy.nl", "scheme": "http",
        "origin_host": "192.168.1.9", "origin_port": "8989",
        "create_app": "1", "app_name": "Sonarr", "session_duration": "24h",
        "allowed_idps": ["idp-google"],
        "policies": ["pol1"], "launcher_visible": "1",
    }, follow_redirects=False)
    assert r.status_code == 303 and "err=" not in r.headers["location"], r.headers["location"]

    new = [d for d in STATE["dns"] if d["name"] == "series.makooy.nl"]
    assert new and new[0]["content"].endswith(".cfargotunnel.com"), "new hostname needs DNS"
    assert cf.find_rule(STATE["config"]["ingress"], "series.makooy.nl")
    assert cf.find_rule(STATE["config"]["ingress"], "sonarr.makooy.nl") is None


def test_leftover_dns_is_listed_so_it_can_be_removed():
    reset_state()
    # A record pointing at the tunnel with no route and no Access app behind it.
    STATE["config"] = cf.remove_rule(STATE["config"], "sonarr.makooy.nl")
    STATE["apps"] = []
    login()
    page = tc.get("/").text
    assert "sonarr.makooy.nl" in page and "unused DNS" in page

    r = post(tc, "/delete", data={"hostname": "sonarr.makooy.nl", "path": "", "del_dns_ids": "dns1"},
                follow_redirects=False)
    assert r.status_code == 303 and "err=" not in r.headers["location"], r.headers["location"]
    assert not [d for d in STATE["dns"] if d["name"] == "sonarr.makooy.nl"]


def test_edit_keeps_settings_this_tool_does_not_manage():
    """A PUT replaces the whole app, so identity providers and friends must be
    carried over instead of silently falling back to the defaults."""
    reset_state()
    login()
    r = post(tc, "/edit", data={
        "original_hostname": "sonarr.makooy.nl", "original_path": "",
        "hostname": "series.makooy.nl", "scheme": "http",
        "origin_host": "192.168.1.9", "origin_port": "8989",
        "create_app": "1", "app_name": "Series", "session_duration": "6h",
        "allowed_idps": ["idp-google"],
        "policies": ["pol2"], "launcher_visible": "1",
    }, follow_redirects=False)
    assert r.status_code == 303 and "err=" not in r.headers["location"], r.headers["location"]

    app = [a for a in STATE["apps"] if a["id"] == "app1"][0]
    # Login methods and instant auth are the form's own fields now, so they are
    # whatever was submitted. Everything the form does not know about must
    # still come through untouched.
    assert app["allowed_idps"] == ["idp-google"]
    assert app["custom_deny_message"] == "Ask Marc for access"
    assert app["enable_binding_cookie"] is True
    assert app["destinations"] == [{"type": "public", "uri": "series.makooy.nl"}], \
        "a rename moves the hostname in destinations too"
    # ...while the fields the tool does manage are updated
    assert app["name"] == "Series" and app["session_duration"] == "6h"
    assert [p["id"] for p in app["policies"]] == ["pol2"]
    assert app["domain"] == "series.makooy.nl"


def test_adding_a_hostname_that_already_has_a_route_is_refused():
    reset_state()
    login()
    before = list(STATE["config"]["ingress"])
    r = post(tc, "/new", data={
        "hostname": "sonarr", "zone": "makooy.nl", "scheme": "http",
        "origin_host": "10.0.0.1", "origin_port": "1234",
    }, follow_redirects=False)
    assert "err=" in r.headers["location"], "must not silently replace the existing route"
    assert "already+has+a+tunnel+route" in r.headers["location"]
    assert STATE["config"]["ingress"] == before, "nothing was changed"


def test_renaming_onto_an_existing_hostname_is_refused():
    reset_state()
    login()
    r = post(tc, "/edit", data={
        "original_hostname": "ha.makooy.nl", "original_path": "",
        "hostname": "sonarr.makooy.nl", "scheme": "http",
        "origin_host": "192.168.1.12", "origin_port": "8123",
    }, follow_redirects=False)
    assert "err=" in r.headers["location"]
    assert cf.find_rule(STATE["config"]["ingress"], "ha.makooy.nl"), "original left alone"
    assert len([r for r in STATE["config"]["ingress"]
                if r.get("hostname") == "sonarr.makooy.nl"]) == 1, "no duplicate rule"


def test_edit_and_delete_target_the_exact_path():
    """A hostname with several paths must not fall back to the wrong rule."""
    reset_state()
    STATE["config"]["ingress"].insert(1, {"hostname": "ha.makooy.nl", "path": "/api",
                                          "service": "http://192.168.1.12:9000"})
    login()
    r = tc.get("/edit?h=ha.makooy.nl&p=/api")
    assert "9000" in r.text and "8123" not in r.text, "the /api rule is the one being edited"

    r = post(tc, "/delete", data={"hostname": "ha.makooy.nl", "path": "/api", "del_route": "1"},
                follow_redirects=False)
    assert "err=" not in r.headers["location"], r.headers["location"]
    assert cf.find_rule(STATE["config"]["ingress"], "ha.makooy.nl", "/api") is None
    assert cf.find_rule(STATE["config"]["ingress"], "ha.makooy.nl"), "the catch-all rule survived"

    # A path that does not exist must not hit a different rule.
    r = tc.get("/delete?h=ha.makooy.nl&p=/nope", follow_redirects=False)
    assert r.status_code == 303 and "not+found" in r.headers["location"]


def test_restore_keeps_every_setting_in_the_backup():
    reset_state()
    login()
    data = tc.get("/backup/export").json()
    STATE["apps"] = []
    r = post(tc, "/backup/preview", files={"backup": ("b.json", json.dumps(data), "application/json")})
    token = r.text.split('name="token" value="')[1].split('"')[0]
    r = post(tc, "/backup/apply", data={"token": token, "restore_apps": "1"},
                follow_redirects=False)
    assert "err=" not in r.headers["location"], r.headers["location"]

    restored = [a for a in STATE["apps"] if a["domain"] == "sonarr.makooy.nl"][0]
    assert restored["allowed_idps"] == ["google-idp-id"]
    assert restored["auto_redirect_to_identity"] is True
    assert restored["custom_deny_message"] == "Ask Marc for access"
    assert [p["id"] for p in restored["policies"]] == ["pol1"]


def test_deleting_an_app_asks_first():
    reset_state()
    login()
    data = {
        "original_hostname": "sonarr.makooy.nl", "original_path": "",
        "hostname": "sonarr.makooy.nl", "scheme": "http",
        "origin_host": "192.168.1.9", "origin_port": "8989",
        "policies": ["pol1", "pol2"], "noTLSVerify": "1",
    }  # note: no create_app, so the Access app would be deleted
    r = post(tc, "/edit", data=data)
    assert r.status_code == 200 and "Are you sure?" in r.text
    assert "without any authentication" in r.text
    # the whole submission is carried through, including multi-value fields
    assert 'name="policies" value="pol1"' in r.text
    assert 'name="policies" value="pol2"' in r.text
    assert 'name="noTLSVerify" value="1"' in r.text
    assert [a for a in STATE["apps"] if a["id"] == "app1"], "app still there"

    r = post(tc, "/edit", data={**data, "confirmed": "1"}, follow_redirects=False)
    assert r.status_code == 303 and "err=" not in r.headers["location"], r.headers["location"]
    assert not [a for a in STATE["apps"] if a["id"] == "app1"], "deleted after confirming"


def test_removing_every_policy_asks_first():
    reset_state()
    login()
    data = {
        "original_hostname": "sonarr.makooy.nl", "original_path": "",
        "hostname": "sonarr.makooy.nl", "scheme": "http",
        "origin_host": "192.168.1.9", "origin_port": "8989",
        "create_app": "1", "app_name": "Sonarr", "session_duration": "24h",
        "allowed_idps": ["idp-google"],
    }  # no policies selected
    r = post(tc, "/edit", data=data)
    assert r.status_code == 200 and "Are you sure?" in r.text
    assert "denies everyone" in r.text
    app = [a for a in STATE["apps"] if a["id"] == "app1"][0]
    assert [p["id"] for p in app["policies"]] == ["pol1"], "policies untouched"

    r = post(tc, "/edit", data={**data, "confirmed": "1"}, follow_redirects=False)
    assert r.status_code == 303 and "err=" not in r.headers["location"]
    app = [a for a in STATE["apps"] if a["id"] == "app1"][0]
    assert app["policies"] == []


def test_only_the_ticked_dns_records_are_deleted():
    reset_state()
    # two address records on the same hostname
    STATE["dns"].append({"id": "dns-extra", "type": "A", "name": "sonarr.makooy.nl",
                         "content": "192.168.1.77", "proxied": False})
    login()
    page = tc.get("/delete?h=sonarr.makooy.nl&p=").text
    assert "192.168.1.77" in page and "cfargotunnel.com" in page, "both records are shown"
    assert "does not point at the tunnel" in page

    r = post(tc, "/delete", data={"hostname": "sonarr.makooy.nl", "path": "",
                                 "del_dns_ids": "dns1"}, follow_redirects=False)
    assert "err=" not in r.headers["location"], r.headers["location"]
    left = [d["id"] for d in STATE["dns"] if d["name"] == "sonarr.makooy.nl"]
    assert left == ["dns-extra"], "the record that was not ticked survives"


def test_abandoned_restore_uploads_are_cleaned_up():
    import time as _time
    from app.config import settings as _settings
    stale = _settings.data_dir / "restore-stale.json"
    stale.write_text("{}", encoding="utf-8")
    old = _time.time() - jobs.RESTORE_TTL - 60
    os.utime(stale, (old, old))
    fresh = _settings.data_dir / "restore-fresh.json"
    fresh.write_text("{}", encoding="utf-8")

    jobs.purge_restore_uploads()
    assert not stale.exists(), "an hour-old upload is removed"
    assert fresh.exists(), "a recent one is kept"
    fresh.unlink()


def test_delete_everything():
    reset_state()
    login()
    r = post(tc, "/delete", data={"hostname": "sonarr.makooy.nl", "path": "",
                                 "del_route": "1", "del_app": "1", "del_dns_ids": "dns1"},
                follow_redirects=False)
    assert r.status_code == 303 and "err=" not in r.headers["location"], r.headers["location"]
    assert cf.find_rule(STATE["config"]["ingress"], "sonarr.makooy.nl") is None
    assert not [a for a in STATE["apps"] if a["domain"] == "sonarr.makooy.nl"]
    assert not [d for d in STATE["dns"] if d["name"] == "sonarr.makooy.nl"]


def test_backup_roundtrip():
    reset_state()
    login()
    r = tc.get("/backup/export")
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]
    data = r.json()
    assert data["format"] == backups.FORMAT

    STATE["config"] = cf.remove_rule(STATE["config"], "ha.makooy.nl")
    assert cf.find_rule(STATE["config"]["ingress"], "ha.makooy.nl") is None
    r = post(tc, "/backup/preview", files={"backup": ("b.json", json.dumps(data), "application/json")})
    assert r.status_code == 200 and "ha.makooy.nl" in r.text
    token = r.text.split('name="token" value="')[1].split('"')[0]
    r = post(tc, "/backup/apply", data={"token": token, "restore_routes": "1", "restore_apps": "1"},
                follow_redirects=False)
    assert r.status_code == 303 and "err=" not in r.headers["location"], r.headers["location"]
    assert cf.find_rule(STATE["config"]["ingress"], "ha.makooy.nl") is not None


def test_non_self_hosted_apps_are_listed_but_not_editable():
    reset_state()
    login()
    page = tc.get("/").text
    assert "workspace.makooy.nl" in page, "a SaaS app is still shown"
    assert "saas" in page and "not editable here" in page

    r = tc.get("/edit?h=workspace.makooy.nl&p=", follow_redirects=False)
    assert r.status_code == 303 and "err=" in r.headers["location"]
    assert "saas+application" in r.headers["location"]

    # a self-hosted one is of course still editable
    r = tc.get("/edit?h=sonarr.makooy.nl&p=")
    assert r.status_code == 200


def test_an_app_covering_several_hostnames_is_matched_on_all_of_them():
    reset_state()
    # a tunnel route for the second hostname of the Books application
    STATE["config"]["ingress"].insert(0, {"hostname": "calibre.makooy.nl",
                                          "service": "http://192.168.1.9:8090"})
    login()
    rows, _ = __import__("asyncio").run(_overview())
    by_host = {r.hostname: r for r in rows}
    assert by_host["calibre.makooy.nl"].app_name == "Books", \
        "matched through destinations, not just domain"
    assert by_host["calibre.makooy.nl"].other_hostnames == ["readarr.makooy.nl"]
    assert len([r for r in rows if r.app_name == "Books"]) == 1, "no duplicate row for one app"


async def _overview():
    web.reset_client()
    services.invalidate_overview()
    return await web.manager().load_overview()


def test_route_order_can_be_changed():
    reset_state()
    login()
    page = tc.get("/routes").text
    assert "ha.makooy.nl" in page and "always last" in page

    before = [r.get("hostname") for r in STATE["config"]["ingress"] if r.get("hostname")]
    r = post(tc, "/routes/move", data={"hostname": before[1], "path": "", "direction": "up"},
             follow_redirects=False)
    assert "err=" not in r.headers["location"], r.headers["location"]
    after = [r.get("hostname") for r in STATE["config"]["ingress"] if r.get("hostname")]
    assert after[0] == before[1] and after[1] == before[0], "the two swapped"
    assert cf.is_catch_all(STATE["config"]["ingress"][-1]), "catch-all still last"

    r = post(tc, "/routes/move", data={"hostname": after[0], "path": "", "direction": "up"},
             follow_redirects=False)
    assert "err=" in r.headers["location"], "cannot move the first one up"

    # a route that disappeared between drawing the page and pressing the button
    r = post(tc, "/routes/move", data={"hostname": "gone.makooy.nl", "path": "",
                                       "direction": "up"}, follow_redirects=False)
    assert "no+longer+in+the+tunnel" in r.headers["location"], \
        "must not shuffle a different route when the list changed"


def test_backup_contains_dns_and_can_put_it_back():
    reset_state()
    login()
    data = tc.get("/backup/export").json()
    zones = data["dns_zones"]
    assert zones and zones[0]["zone_name"] == "makooy.nl"
    assert any(r["name"] == "sonarr.makooy.nl" for r in zones[0]["records"])

    # the record disappears, a restore brings it back
    STATE["dns"] = [d for d in STATE["dns"] if d["name"] != "sonarr.makooy.nl"]
    r = post(tc, "/backup/preview",
             files={"backup": ("b.json", json.dumps(data), "application/json")})
    assert r.status_code == 200 and "Missing DNS records" in r.text
    token = r.text.split('name="token" value="')[1].split('"')[0]
    r = post(tc, "/backup/apply", data={"token": token, "restore_dns": "1"},
             follow_redirects=False)
    assert "err=" not in r.headers["location"], r.headers["location"]
    assert any(d["name"] == "sonarr.makooy.nl" for d in STATE["dns"])


def test_restore_never_overwrites_an_existing_dns_record():
    reset_state()
    login()
    data = tc.get("/backup/export").json()
    for record in STATE["dns"]:
        if record["name"] == "sonarr.makooy.nl":
            record["content"] = "192.168.1.250"
            record["type"] = "A"
    r = post(tc, "/backup/preview",
             files={"backup": ("b.json", json.dumps(data), "application/json")})
    token = r.text.split('name="token" value="')[1].split('"')[0]
    post(tc, "/backup/apply", data={"token": token, "restore_dns": "1"}, follow_redirects=False)
    kept = [d for d in STATE["dns"] if d["name"] == "sonarr.makooy.nl"]
    assert len(kept) == 1 and kept[0]["content"] == "192.168.1.250", "left exactly as it was"


def test_the_overview_shows_which_login_methods_each_app_allows():
    reset_state()
    STATE["apps"][0]["allowed_idps"] = ["idp-google"]      # Sonarr: Google only
    STATE["apps"][1]["allowed_idps"] = []                  # SaaS app: everything
    STATE["apps"][2]["allowed_idps"] = ["idp-google", "idp-otp"]
    login()
    page = tc.get("/").text

    assert "Login methods" in page
    assert "all methods" in page, "an empty list is every method, and is flagged"
    assert "One-time PIN" in page, "a nameless provider still reads properly"
    assert page.count(">Google<") >= 2


def test_login_methods_are_in_the_exports():
    reset_state()
    STATE["apps"][0]["allowed_idps"] = ["idp-google"]
    STATE["apps"][1]["allowed_idps"] = []
    login()
    lines = tc.get("/export.csv").text.lstrip("\ufeff").splitlines()
    assert "Login methods" in lines[0]
    sonarr = [line for line in lines if line.startswith("sonarr.makooy.nl;")][0]
    assert "Google" in sonarr
    saas = [line for line in lines if line.startswith("workspace.makooy.nl;")][0]
    assert "all methods (incl. one-time PIN)" in saas


def test_a_new_app_does_not_accept_one_time_pin_by_default():
    """An empty allowed_idps means Cloudflare accepts every login method, PIN
    included. The form must always send the choice explicitly."""
    reset_state()
    login()
    page = tc.get("/new").text
    assert 'value="idp-google" selected' in page
    assert 'value="idp-otp" selected' not in page, "one-time PIN is not preselected"
    assert "sends a PIN by email" in page
    assert "One-time PIN — onetimepin" in page, "a nameless provider still reads properly"

    r = post(tc, "/new", data={
        "hostname": "vmfleet", "zone": "makooy.nl", "scheme": "http",
        "origin_host": "192.168.1.9", "origin_port": "8080",
        "create_app": "1", "app_name": "Vmfleet", "policies": ["pol1"],
        "allowed_idps": ["idp-google"],
    }, follow_redirects=False)
    assert "err=" not in r.headers["location"], r.headers["location"]

    app = [a for a in STATE["apps"] if a["domain"] == "vmfleet.makooy.nl"][0]
    assert app["allowed_idps"] == ["idp-google"], "only Google may be used"
    assert app["auto_redirect_to_identity"] is False


def test_accepting_every_method_has_to_be_asked_for():
    reset_state()
    login()
    base = {"hostname": "open", "zone": "makooy.nl", "scheme": "http",
            "origin_host": "192.168.1.9", "origin_port": "8080",
            "create_app": "1", "app_name": "Open", "policies": ["pol1"]}

    # nothing picked and the box unticked is a mistake, not "allow everything"
    r = post(tc, "/new", data=base, follow_redirects=False)
    assert "err=" in r.headers["location"]
    assert "at+least+one+identity+provider" in r.headers["location"]
    assert not [a for a in STATE["apps"] if a["domain"] == "open.makooy.nl"]

    r = post(tc, "/new", data={**base, "accept_all_idps": "1"}, follow_redirects=False)
    assert "err=" not in r.headers["location"], r.headers["location"]
    app = [a for a in STATE["apps"] if a["domain"] == "open.makooy.nl"][0]
    assert app["allowed_idps"] == [], "empty is Cloudflare's way of saying all of them"


def test_login_methods_can_be_changed_on_an_existing_app():
    reset_state()
    STATE["apps"][0]["allowed_idps"] = []  # an app that currently accepts everything
    login()
    page = tc.get("/edit?h=sonarr.makooy.nl&p=").text
    assert 'id="accept_all_idps" name="accept_all_idps" value="1"\n           checked' in page \
        or 'name="accept_all_idps" value="1" checked' in page.replace("\n           ", " ")

    r = post(tc, "/edit", data={
        "original_hostname": "sonarr.makooy.nl", "original_path": "",
        "hostname": "sonarr.makooy.nl", "scheme": "http",
        "origin_host": "192.168.1.9", "origin_port": "8989",
        "create_app": "1", "app_name": "Sonarr", "session_duration": "24h",
        "allowed_idps": ["idp-google"],
        "policies": ["pol1"], "allowed_idps": ["idp-google"], "auto_redirect": "1",
    }, follow_redirects=False)
    assert "err=" not in r.headers["location"], r.headers["location"]
    app = [a for a in STATE["apps"] if a["id"] == "app1"][0]
    assert app["allowed_idps"] == ["idp-google"]
    assert app["auto_redirect_to_identity"] is True
    assert app["custom_deny_message"] == "Ask Marc for access", "the rest still survives"


def test_an_unreadable_provider_list_never_opens_an_app_up(monkeypatch):
    """Without the identity-provider permission the list comes back empty. That
    must not be written back as "accept everything"."""
    reset_state()
    STATE["apps"][0]["allowed_idps"] = ["idp-google"]
    login()

    async def no_providers():
        return []

    monkeypatch.setattr(applications, "safe_identity_providers", no_providers)

    page = tc.get("/edit?h=sonarr.makooy.nl&p=").text
    assert "cannot be read" in page and "Identity Providers" in page
    assert 'name="allowed_idps"' not in page, "no empty picker to submit by accident"

    r = post(tc, "/edit", data={
        "original_hostname": "sonarr.makooy.nl", "original_path": "",
        "hostname": "sonarr.makooy.nl", "scheme": "http",
        "origin_host": "192.168.1.9", "origin_port": "8989",
        "create_app": "1", "app_name": "Sonarr", "session_duration": "24h",
        "policies": ["pol1"],
    }, follow_redirects=False)
    assert "err=" not in r.headers["location"], r.headers["location"]
    app = [a for a in STATE["apps"] if a["id"] == "app1"][0]
    assert app["allowed_idps"] == ["idp-google"], "left exactly as it was"


def test_creating_an_app_is_refused_while_the_list_is_unreadable(monkeypatch):
    reset_state()
    login()

    async def no_providers():
        return []

    monkeypatch.setattr(applications, "safe_identity_providers", no_providers)
    base = {"hostname": "blind", "zone": "makooy.nl", "scheme": "http",
            "origin_host": "192.168.1.9", "origin_port": "8080",
            "create_app": "1", "app_name": "Blind", "policies": ["pol1"]}

    r = post(tc, "/new", data=base, follow_redirects=False)
    assert "err=" in r.headers["location"]
    assert "Identity+Providers" in r.headers["location"]
    assert not [a for a in STATE["apps"] if a["domain"] == "blind.makooy.nl"]

    # deliberately accepting everything still works
    r = post(tc, "/new", data={**base, "accept_all_idps": "1"}, follow_redirects=False)
    assert "err=" not in r.headers["location"], r.headers["location"]
    app = [a for a in STATE["apps"] if a["domain"] == "blind.makooy.nl"][0]
    assert app["allowed_idps"] == []


def test_the_default_login_methods_can_be_set_once():
    reset_state()
    login()
    r = post(tc, "/settings/idps", data={"default_idps": ["idp-otp"]}, follow_redirects=False)
    assert "err=" not in r.headers["location"], r.headers["location"]
    assert settings.default_idps == ["idp-otp"]
    page = tc.get("/new").text
    assert 'value="idp-otp" selected' in page and 'value="idp-google" selected' not in page

    post(tc, "/settings/idps", data={}, follow_redirects=False)
    assert settings.default_idps == []
    page = tc.get("/new").text
    assert 'value="idp-google" selected' in page, "back to everything but the PIN"
    assert 'value="idp-otp" selected' not in page


# ------------------------------------------------------- export & backups ---
def test_csv_export():
    reset_state()
    login()
    r = tc.get("/export.csv")
    assert r.status_code == 200
    assert "attachment" in r.headers["content-disposition"]
    body = r.text
    assert body.startswith("\ufeff"), "a BOM so Excel reads UTF-8 properly"
    lines = body.lstrip("\ufeff").strip().splitlines()
    assert lines[0].startswith("Hostname;Path;Origin / service"), lines[0]
    assert any(line.startswith("sonarr.makooy.nl;") for line in lines)
    assert any("GoogleIDP-Marc-Policy" in line for line in lines)


def test_xlsx_export():
    from openpyxl import load_workbook
    reset_state()
    login()
    r = tc.get("/export.xlsx")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith(
        "application/vnd.openxmlformats-officedocument.spreadsheetml")
    sheet = load_workbook(io.BytesIO(r.content)).active
    assert sheet.title == "Applications"
    assert [c.value for c in sheet[1]][:3] == ["Hostname", "Path", "Origin / service"]
    hostnames = [row[0] for row in sheet.iter_rows(min_row=2, values_only=True)]
    assert "sonarr.makooy.nl" in hostnames and "ha.makooy.nl" in hostnames


def test_stored_backup_roundtrip():
    reset_state()
    login()
    for item in backups.listing():
        backups.remove(item["name"])

    r = post(tc, "/backup/create", follow_redirects=False)
    assert "err=" not in r.headers["location"], r.headers["location"]
    stored = backups.listing()
    assert len(stored) == 1 and stored[0]["kind"] == "manual"
    assert stored[0]["routes"] == 2 and stored[0]["apps"] == len(STATE["apps"])

    page = tc.get("/backup").text
    assert stored[0]["when"] in page and "by hand" in page

    # restoring a stored backup goes through the same diff screen
    STATE["config"] = cf.remove_rule(STATE["config"], "ha.makooy.nl")
    r = post(tc, "/backup/stored", data={"name": stored[0]["name"]})
    assert r.status_code == 200 and "ha.makooy.nl" in r.text
    token = r.text.split('name="token" value="')[1].split('"')[0]
    r = post(tc, "/backup/apply", data={"token": token, "restore_routes": "1"},
                follow_redirects=False)
    assert "err=" not in r.headers["location"], r.headers["location"]
    assert cf.find_rule(STATE["config"]["ingress"], "ha.makooy.nl")

    r = tc.get(f"/backup/download?name={stored[0]['name']}")
    assert r.status_code == 200 and r.json()["format"] == backups.FORMAT

    r = post(tc, "/backup/remove", data={"name": stored[0]["name"]}, follow_redirects=False)
    assert "err=" not in r.headers["location"]
    assert backups.listing() == []


def test_backup_names_cannot_escape_the_backup_directory():
    reset_state()
    login()
    for attempt in ("../secret.key", "..%2Fconfig.json", "/etc/passwd", "config.json"):
        assert backups.resolve(attempt) is None, attempt
        r = tc.get(f"/backup/download?name={attempt}", follow_redirects=False)
        assert r.status_code == 303 and "err=" in r.headers["location"]


def test_backup_is_written_before_a_delete():
    reset_state()
    login()
    for item in backups.listing():
        backups.remove(item["name"])

    r = post(tc, "/delete", data={"hostname": "sonarr.makooy.nl", "path": "", "del_route": "1"},
                follow_redirects=False)
    assert "err=" not in r.headers["location"], r.headers["location"]
    stored = backups.listing()
    assert len(stored) == 1 and stored[0]["kind"] == "predelete"
    assert "sonarr" in stored[0]["name"]
    # the backup still holds the route that was just removed
    data = backups.read(stored[0]["name"])
    assert cf.find_rule(data["tunnel_config"]["ingress"], "sonarr.makooy.nl")
    for item in stored:
        backups.remove(item["name"])


def test_backup_before_delete_can_be_switched_off():
    reset_state()
    login()
    for item in backups.listing():
        backups.remove(item["name"])
    post(tc, "/settings/backups", data={"auto_backup": "1", "auto_backup_hours": "24",
                                       "backup_keep": "14"}, follow_redirects=False)
    assert settings.backup_before_delete is False

    post(tc, "/delete", data={"hostname": "sonarr.makooy.nl", "path": "", "del_route": "1"},
            follow_redirects=False)
    assert backups.listing() == [], "no backup when the option is off"

    post(tc, "/settings/backups", data={"auto_backup": "1", "auto_backup_hours": "24",
                                       "backup_keep": "14", "backup_before_delete": "1"},
            follow_redirects=False)
    assert settings.backup_before_delete is True


def test_a_failed_predelete_backup_asks_before_continuing(monkeypatch):
    reset_state()
    login()
    for item in backups.listing():
        backups.remove(item["name"])

    async def broken(reason):
        raise CloudflareError("Cloudflare is unreachable")

    monkeypatch.setattr(jobs, "collect_backup", broken)
    data = {"hostname": "sonarr.makooy.nl", "path": "", "del_route": "1", "del_app": "1"}

    r = post(tc, "/delete", data=data)
    assert r.status_code == 200, "a failed backup must not delete anything yet"
    assert "did not work" in r.text and "Cloudflare is unreachable" in r.text
    assert "Delete without a backup" in r.text
    assert cf.find_rule(STATE["config"]["ingress"], "sonarr.makooy.nl"), "route untouched"
    assert [a for a in STATE["apps"] if a["id"] == "app1"], "app untouched"

    r = post(tc, "/delete", data={**data, "confirmed": "1"}, follow_redirects=False)
    assert r.status_code == 303 and "err=" not in r.headers["location"], r.headers["location"]
    assert "backup+failed" in r.headers["location"], "the result says the backup was skipped"
    assert cf.find_rule(STATE["config"]["ingress"], "sonarr.makooy.nl") is None


def test_backups_from_before_the_rename_still_restore():
    reset_state()
    login()
    data = tc.get("/backup/export").json()
    assert data["format"] == "cf0t-manager/1"
    legacy = dict(data, format="cfzerotrustcontrol/1")
    r = post(tc, "/backup/preview",
                files={"backup": ("old.json", json.dumps(legacy), "application/json")})
    assert r.status_code == 200 and "Check this before restoring" in r.text


def test_retention_keeps_only_the_newest():
    import time as _time
    for item in backups.listing():
        backups.remove(item["name"])
    for i in range(5):
        path = backups.write({"format": backups.FORMAT, "n": i}, "auto")
        assert path.exists(), "each write gets its own file, even within one second"
        os.utime(path, (_time.time() - (10 - i), _time.time() - (10 - i)))
    assert len(backups.listing()) == 5
    assert backups.prune("auto", 2) == 3
    left = backups.listing()
    assert len(left) == 2
    assert [backups.read(e["name"])["n"] for e in left] == [4, 3], "the newest two survive"
    for item in left:
        backups.remove(item["name"])


def test_the_global_throttle_cannot_be_sidestepped_by_changing_address():
    """Anyone who can set X-Forwarded-For gets a fresh per-address budget, so a
    global counter has to catch it as well."""
    auth.reset_throttle()
    for i in range(auth.MAX_ATTEMPTS_GLOBAL):
        auth.register_failure(f"10.0.0.{i % 200}")
    assert auth.lockout_remaining("10.0.0.99"), "a brand new address is locked out too"
    auth.reset_throttle()
    assert not auth.lockout_remaining("10.0.0.99")


def test_the_throttle_table_does_not_grow_without_bound():
    auth.reset_throttle()
    for i in range(auth.MAX_TRACKED_ADDRESSES + 200):
        auth.register_failure(f"10.1.{i // 250}.{i % 250}")
    assert len(auth._failures) <= auth.MAX_TRACKED_ADDRESSES
    auth.reset_throttle()


def test_logging_in_hands_out_a_new_csrf_token():
    auth.reset_throttle()
    fresh = TestClient(main.app)
    fresh.get("/login")
    before = fresh.cookies.get(web.CSRF_COOKIE)
    post(fresh, "/login", data={"password": "secret"}, follow_redirects=False)
    after = fresh.cookies.get(web.CSRF_COOKIE)
    assert before and after and before != after, "a token from before the login is not reused"


def test_backup_due_logic():
    import time as _time
    for item in backups.listing():
        backups.remove(item["name"])
    assert jobs.backup_due() is True, "with no backup at all, one is due"

    backups.write({"format": backups.FORMAT}, "auto")
    assert jobs.backup_due() is False, "one was just written"
    assert jobs.backup_due(_time.time() + 25 * 3600) is True, "a day later it is due again"

    settings.save(auto_backup=False)
    assert jobs.backup_due(_time.time() + 25 * 3600) is False, "unless it is switched off"
    settings.save(auto_backup=True)
    for item in backups.listing():
        backups.remove(item["name"])


def test_changes_are_recorded():
    reset_state()
    login()
    path = settings.data_dir / changelog.FILE
    path.unlink(missing_ok=True)

    post(tc, "/new", data={
        "hostname": "grafana", "zone": "makooy.nl", "scheme": "http",
        "origin_host": "192.168.1.9", "origin_port": "3000",
    }, follow_redirects=False)
    post(tc, "/delete", data={"hostname": "grafana.makooy.nl", "path": "", "del_route": "1"},
         follow_redirects=False)

    entries = changelog.entries()
    assert [e["action"] for e in entries[:2]] == ["deleted", "created"], "newest first"
    assert all(e["target"] == "grafana.makooy.nl" for e in entries[:2])
    assert entries[0]["from"] == "testclient"

    page = tc.get("/changes").text
    assert "grafana.makooy.nl" in page and "deleted" in page
    path.unlink(missing_ok=True)


def test_the_change_log_is_trimmed():
    path = settings.data_dir / changelog.FILE
    path.unlink(missing_ok=True)
    for i in range(changelog.MAX_LINES + 50):
        changelog.record("edited", f"host{i}.makooy.nl")
    assert len(path.read_text().splitlines()) <= changelog.MAX_LINES
    assert changelog.entries(1)[0]["target"].endswith(f"{changelog.MAX_LINES + 49}.makooy.nl")
    path.unlink(missing_ok=True)


# -------------------------------------------------------------- unit bits ---
def test_ingress_helpers():
    cfg = {"ingress": [{"hostname": "a.nl", "service": "http://1:1"}, {"service": "http_status:404"}]}
    out = cf.upsert_rule(cfg, {"hostname": "b.nl", "service": "http://2:2"})
    assert [r.get("hostname") for r in out["ingress"]] == ["a.nl", "b.nl", None]
    out = cf.upsert_rule(out, {"hostname": "a.nl", "service": "http://9:9"})
    assert len(out["ingress"]) == 3 and out["ingress"][0]["service"] == "http://9:9"
    out = cf.remove_rule(out, "a.nl")
    assert len(out["ingress"]) == 2 and cf.is_catch_all(out["ingress"][-1])
    out = cf.upsert_rule({"ingress": []}, {"hostname": "c.nl", "service": "http://3:3"})
    assert out["ingress"][-1]["service"] == "http_status:404", "a config without a catch-all gets one"


def test_service_url_parsing():
    assert services.build_service_url("http", "192.168.1.9", "8096") == "http://192.168.1.9:8096"
    assert services.build_service_url("https", "1.2.3.4", "") == "https://1.2.3.4"
    assert services.build_service_url("http", "", "", "http_status:404") == "http_status:404"
    assert services.parse_service_url("https://192.168.1.18:8006") == {
        "scheme": "https", "host": "192.168.1.18", "port": "8006", "raw": ""}
    assert services.normalize_domain("App.Example.com/api/") == ("app.example.com", "/api")


def test_password_hashing():
    stored = auth.hash_password("hunter2hunter2")
    assert auth.verify_hash("hunter2hunter2", stored)
    assert not auth.verify_hash("something else", stored)
    assert not auth.verify_hash("hunter2hunter2", "garbage")
    assert auth.password_problem("short", "short")
    assert auth.password_problem("longenough", "different")
    assert auth.password_problem("longenough", "longenough") == ""


def test_existing_dns_record_is_never_overwritten_silently():
    reset_state()
    STATE["dns"].append({"id": "dns9", "type": "A", "name": "nas.makooy.nl",
                         "content": "192.168.1.50", "proxied": False})
    login()
    r = post(tc, "/new", data={
        "hostname": "nas", "zone": "makooy.nl", "scheme": "http",
        "origin_host": "192.168.1.9", "origin_port": "5000", "create_dns": "1",
    }, follow_redirects=False)
    assert r.status_code == 200, "a conflict shows a confirmation screen, it does not redirect"
    assert "already has a DNS record" in r.text and "192.168.1.50" in r.text

    record = [d for d in STATE["dns"] if d["name"] == "nas.makooy.nl"][0]
    assert record["type"] == "A" and record["content"] == "192.168.1.50", "untouched"
    assert cf.find_rule(STATE["config"]["ingress"], "nas.makooy.nl"), "route was still created"


def test_dns_record_is_overwritten_once_confirmed():
    reset_state()
    STATE["dns"].append({"id": "dns9", "type": "A", "name": "nas.makooy.nl",
                         "content": "192.168.1.50", "proxied": False})
    login()
    r = post(tc, "/dns/overwrite", data={"hostname": "nas.makooy.nl"}, follow_redirects=False)
    assert r.status_code == 303 and "err=" not in r.headers["location"], r.headers["location"]
    record = [d for d in STATE["dns"] if d["name"] == "nas.makooy.nl"][0]
    assert record["type"] == "CNAME"
    assert record["content"] == f"{TUNNEL}.cfargotunnel.com"
    assert record["proxied"] is True


def test_every_response_carries_the_security_headers():
    auth.reset_throttle()
    fresh = TestClient(main.app)
    r = fresh.get("/", follow_redirects=False)  # a redirect from the guard counts too
    assert r.headers["x-frame-options"] == "DENY"
    page = fresh.get("/login")
    assert page.headers["x-content-type-options"] == "nosniff"
    csp = page.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in csp and "'unsafe-inline'" not in csp.split("style-src")[0]
    nonce = csp.split("'nonce-")[1].split("'")[0]
    assert f'<script nonce="{nonce}">' in page.text, "the inline script may still run"


def test_bypass_is_labelled_on_the_overview():
    row = services.ServiceRow(hostname="ha.makooy.nl", app={"policies": [{"id": "p"}]},
                              reusable={"p": {"id": "p", "name": "Everyone-Policy",
                                              "decision": "bypass",
                                              "include": [{"everyone": {}}]}})
    assert row.has_bypass and row.bypass_only and row.open_to_everyone
    limited = services.ServiceRow(hostname="x.makooy.nl", app={"policies": [
        {"id": "q", "decision": "bypass", "include": [{"ip": {"ip": "1.2.3.4/32"}}]}]})
    assert limited.bypass_only and not limited.open_to_everyone, "an IP bypass is not public"
    plain = services.ServiceRow(hostname="y.makooy.nl", app={"policies": [
        {"id": "r", "decision": "allow"}]})
    assert not plain.has_bypass


# ------------------------------------------------------------------ drift ---
def _fresh_backup_and_log():
    reset_state()
    login()
    for item in backups.listing():
        backups.remove(item["name"])
    (settings.data_dir / changelog.FILE).unlink(missing_ok=True)
    r = post(tc, "/backup/create", follow_redirects=False)
    assert r.status_code == 303 and "err=" not in r.headers["location"], r.headers["location"]


def test_drift_tells_dashboard_changes_from_our_own():
    """The change log only knows what this tool did. Comparing with a backup
    has to show the rest, and must not blame the dashboard for our own work."""
    from app import drift
    _fresh_backup_and_log()

    # Through the tool.
    post(tc, "/new", data={
        "hostname": "grafana", "zone": "makooy.nl", "scheme": "http",
        "origin_host": "192.168.1.9", "origin_port": "3000",
    }, follow_redirects=False)

    # Behind its back, as the Cloudflare dashboard would.
    STATE["config"]["ingress"].insert(0, {"hostname": "rogue.makooy.nl",
                                          "service": "http://10.0.0.5:80"})
    STATE["apps"][0]["allowed_idps"] = []
    STATE["dns"].append({"id": "dns9", "type": "A", "name": "mail.makooy.nl",
                         "content": "203.0.113.7", "proxied": False})
    services.invalidate_overview()

    page = tc.get("/drift")
    assert page.status_code == 200
    outside, through = page.text.split("Made through this tool")
    assert "rogue.makooy.nl" in outside and "10.0.0.5" in outside
    assert "Sonarr" in outside and "every method" in outside, "the login methods were widened"
    assert "mail.makooy.nl" in outside
    assert "grafana.makooy.nl" not in outside, "our own change is not blamed on the dashboard"
    assert "grafana.makooy.nl" in through and "created" in through


def test_drift_with_nothing_changed_and_with_no_backup():
    _fresh_backup_and_log()
    page = tc.get("/drift").text
    assert "Nothing was changed outside this tool" in page

    for item in backups.listing():
        backups.remove(item["name"])
    assert "no backup to compare with" in tc.get("/drift").text


def test_a_rename_is_explained_by_the_log():
    """Without the old name in the log, a rename through this tool reads as one
    hostname vanishing for no reason."""
    _fresh_backup_and_log()
    post(tc, "/edit", data={
        "original_hostname": "sonarr.makooy.nl", "original_path": "",
        "hostname": "series.makooy.nl", "scheme": "http",
        "origin_host": "192.168.1.9", "origin_port": "8989",
        "create_app": "1", "app_name": "Sonarr", "session_duration": "24h",
        "allowed_idps": ["idp-google"], "policies": ["pol1"], "launcher_visible": "1",
    }, follow_redirects=False)
    assert "renamed from sonarr.makooy.nl" in changelog.entries()[0]["detail"]

    outside = tc.get("/drift").text.split("Made through this tool")[0]
    assert "sonarr.makooy.nl" not in outside and "series.makooy.nl" not in outside


def test_drift_comparison_details():
    from app import drift
    base = {"tunnel_config": {"ingress": [{"hostname": "a.x.nl", "service": "http://1:1"},
                                          {"hostname": "b.x.nl", "service": "http://2:2"},
                                          {"service": "http_status:404"}]},
            "access_apps": [{"id": "1", "name": "A", "domain": "a.x.nl", "policies": []}],
            "policies": [{"id": "p", "name": "Everyone", "decision": "allow",
                          "include": [{"everyone": {}}], "app_count": 1}],
            "dns_zones": []}
    live = json.loads(json.dumps(base))
    # Bookkeeping and spelled-out defaults are not changes.
    live["policies"][0]["app_count"] = 4
    live["access_apps"][0]["allowed_idps"] = []
    live["access_apps"][0]["updated_at"] = "2026-11-11T00:00:00Z"
    differences, notes = drift.compare(base, live)
    assert differences == [], differences
    assert any("no DNS records" in n for n in notes), "a backup without DNS says so"

    live["policies"][0]["decision"] = "bypass"
    live["tunnel_config"]["ingress"][:2] = reversed(live["tunnel_config"]["ingress"][:2])
    differences, _ = drift.compare(base, live)
    found = {(d["kind"], d["name"]): d for d in differences}
    assert "decision: allow → bypass" in found[("policy", "Everyone")]["details"]
    assert ("route", "route order") in found

    # A policy change is never ours; a reorder is, when the log says so.
    drift.attribute(differences, [{"at": "2026-11-11T10:00:00Z", "action": "reordered",
                                   "target": "a.x.nl", "detail": "moved up"}], "2026-11-01T00:00:00Z")
    assert found[("route", "route order")]["logged"] and not found[("policy", "Everyone")]["logged"]

    assert drift._mentions("renamed from ha.x.nl", "ha.x.nl")
    assert not drift._mentions("alpha.x.nl", "ha.x.nl"), "a hostname only matches as a whole"


def test_work_that_stopped_halfway_is_still_logged():
    """A DNS conflict leaves the route and the application created. That used
    to stay out of the change log altogether."""
    _fresh_backup_and_log()
    STATE["dns"].append({"id": "dns8", "type": "A", "name": "taken.makooy.nl",
                         "content": "198.51.100.4", "proxied": False})
    r = post(tc, "/new", data={
        "hostname": "taken", "zone": "makooy.nl", "scheme": "http",
        "origin_host": "192.168.1.9", "origin_port": "3000", "create_dns": "1",
    }, follow_redirects=False)
    assert "already has a DNS record" in r.text
    newest = changelog.entries()[0]
    assert newest["target"] == "taken.makooy.nl" and "left for you to decide" in newest["detail"]



# --------------------------------------------------------------- policies ---
def _policy(pid):
    return next(p for p in STATE["policies"] if p["id"] == pid)


def test_adding_emails_and_ips_to_a_policy_keeps_everything_else():
    reset_state()
    login()
    (settings.data_dir / changelog.FILE).unlink(missing_ok=True)
    assert "Marc@Example.com" in tc.get("/policy?id=pol1").text
    r = post(tc, "/policy", data={
        "id": "pol1",
        "emails": "Marc@Example.com\nnew.person@example.org, new.person@example.org",
        "ips": "198.51.100.7\n2001:db8::/48",
    }, follow_redirects=False)
    assert r.status_code == 303 and "err=" not in r.headers["location"], r.headers["location"]

    policy = _policy("pol1")
    assert policy["include"] == [
        {"email_domain": {"domain": "makooy.nl"}},
        {"email": {"email": "Marc@Example.com"}},   # existing entry keeps its spelling
        {"email": {"email": "new.person@example.org"}},
        {"ip": {"ip": "198.51.100.7/32"}},
        {"ip": {"ip": "2001:db8::/48"}},
    ]
    assert policy["require"] == [{"login_method": {"id": "idp-google"}}], "a PUT replaces all"
    assert policy["session_duration"] == "24h" and policy["decision"] == "allow"
    entry = changelog.entries()[0]
    assert entry["action"] == "policy edited" and entry["target"] == "GoogleIDP-Marc-Policy"
    assert "new.person@example.org" in entry["detail"] and "Marc@" not in entry["detail"]


def test_a_range_with_host_bits_is_refused_not_widened():
    """192.168.1.10/24 rounded down would let in 254 other addresses."""
    reset_state()
    login()
    before = copy.deepcopy(_policy("pol1"))
    r = post(tc, "/policy", data={"id": "pol1", "emails": "Marc@Example.com",
                                  "ips": "192.168.1.10/24\nnot-an-ip"})
    assert "did you mean 192.168.1.0/24" in r.text and "not-an-ip is not an IP" in r.text
    assert "192.168.1.10/24" in r.text, "what was typed is kept"
    assert _policy("pol1") == before, "nothing was written"
    r = post(tc, "/policy", data={"id": "pol1", "emails": "nope", "ips": ""})
    assert "nope is not an email address" in r.text and _policy("pol1") == before


def test_taking_an_entry_out_asks_first():
    reset_state()
    login()
    data = {"id": "pol3", "emails": "", "ips": "198.51.100.9"}
    r = post(tc, "/policy", data=data, follow_redirects=False)
    assert r.status_code == 200 and "Are you sure" in r.text and "203.0.113.4" in r.text
    assert _policy("pol3")["include"] == [{"ip": {"ip": "203.0.113.4"}}], "not yet"

    r = post(tc, "/policy", data={**data, "confirmed": "1"}, follow_redirects=False)
    assert r.status_code == 303
    assert _policy("pol3")["include"] == [{"ip": {"ip": "198.51.100.9/32"}}]


def test_policy_edits_that_cannot_work_are_refused():
    reset_state()
    login()
    before = copy.deepcopy(STATE["policies"])
    r = post(tc, "/policy", data={"id": "pol3", "emails": "someone@example.org",
                                  "ips": "203.0.113.4"})
    assert "cannot know their email address" in r.text, "bypass has no identity"
    r = post(tc, "/policy", data={"id": "pol3", "emails": "", "ips": "", "confirmed": "1"})
    assert "needs at least one rule" in r.text
    r = post(tc, "/policy", data={"id": "../../zones", "emails": "", "ips": ""},
             follow_redirects=False)
    assert "err=" in r.headers["location"]
    assert STATE["policies"] == before
    # The existing IP written as Cloudflare has it is not a change.
    r = post(tc, "/policy", data={"id": "pol3", "emails": "", "ips": "203.0.113.4/32"},
             follow_redirects=False)
    assert "Nothing+changed" in r.headers["location"]


def test_policy_edits_count_as_ours_in_drift():
    _fresh_backup_and_log()
    post(tc, "/policy", data={"id": "pol2", "emails": "a@example.org", "ips": ""})
    _policy("pol1")["decision"] = "block"   # behind the tool's back
    outside, through = tc.get("/drift").text.split("Made through this tool")
    assert "GoogleIDP-Marc-Policy" in outside and "Everyone-Policy" not in outside
    assert "Everyone-Policy" in through


def test_policy_pages_list_and_link():
    reset_state()
    login()
    page = tc.get("/policies").text
    assert "IP-Home-Policy" in page and "203.0.113.4" in page and "email domain makooy.nl" in page
    assert "Sonarr" in page, "shows which applications use a policy"
    assert 'href="/policy?id=pol1"' in tc.get("/").text, "the overview badge links to it"



# ------------------------------------------------------------ access groups ---
def _group(gid):
    return next(g for g in STATE["groups"] if g["id"] == gid)


def test_entries_in_a_group_are_shown_on_the_policy():
    """A policy that only points at a group used to look empty."""
    reset_state()
    login()
    page = tc.get("/policy?id=pol4").text
    assert "Group: IP Books" in page and "84.83.54.160/32" in page and "2001:db8:7304::/64" in page
    listing = tc.get("/policies").text
    row = listing.split("IP-Books-Policy")[1].split("</tr>")[0]
    assert "84.83.54.160/32" in row, "the overview shows what the group lets in"
    shared = tc.get("/policy?id=pol5").text
    assert "also in Friends-Weekend-Policy" in shared and "email domain family.nl" in shared


def test_adding_an_ip_to_a_group_keeps_the_rest_of_it():
    reset_state()
    login()
    (settings.data_dir / changelog.FILE).unlink(missing_ok=True)
    r = post(tc, "/group", data={"id": "grp1", "policy": "pol4", "emails": "",
                                 "ips": "84.83.54.160/32\n2001:db8:7304::/64\n198.51.100.20"},
             follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/policy?id=pol4")
    assert "err=" not in r.headers["location"], r.headers["location"]
    group = _group("grp1")
    assert group["include"][-1] == {"ip": {"ip": "198.51.100.20/32"}}
    assert len(group["include"]) == 3 and group["name"] == "IP Books"
    assert group["is_default"] is False and group["exclude"] == [], "a PUT replaces it all"
    entry = changelog.entries()[0]
    assert entry["action"] == "group edited" and entry["target"] == "IP Books"
    assert entry["detail"] == "added 198.51.100.20/32"


def test_taking_an_entry_out_of_a_shared_group_names_every_policy():
    reset_state()
    login()
    data = {"id": "grp2", "policy": "pol5", "emails": "", "ips": ""}
    r = post(tc, "/group", data=data, follow_redirects=False)
    assert "Are you sure" in r.text and "friend@example.org" in r.text
    assert "Friends-Policy" in r.text and "Friends-Weekend-Policy" in r.text
    assert _group("grp2")["include"][0] == {"email": {"email": "friend@example.org"}}, "not yet"

    assert "the policies \u201cFriends-Policy\u201d, \u201cFriends-Weekend-Policy\u201d" in r.text

    r = post(tc, "/group", data={**data, "confirmed": "1"}, follow_redirects=False)
    assert r.status_code == 303
    one = post(tc, "/group", data={"id": "grp1", "policy": "pol4", "emails": "",
                                   "ips": "84.83.54.160/32"}, follow_redirects=False)
    assert "in the policy \u201cIP-Books-Policy\u201d." in one.text, "one policy, singular"
    group = _group("grp2")
    assert group["include"] == [{"email_domain": {"domain": "family.nl"}}]
    assert group["exclude"] == [{"ip": {"ip": "192.0.2.1/32"}}]


def test_group_edits_that_cannot_work_are_refused():
    reset_state()
    login()
    before = copy.deepcopy(STATE["groups"])
    r = post(tc, "/group", data={"id": "grp1", "policy": "pol4",
                                 "emails": "someone@example.org", "ips": "84.83.54.160/32"})
    assert "only used by bypass policies" in r.text
    assert "someone@example.org" in r.text, "what was typed is kept"
    r = post(tc, "/group", data={"id": "grp1", "policy": "pol4", "emails": "",
                                 "ips": "", "confirmed": "1"})
    assert "needs at least one rule" in r.text

    STATE["groups_read_only"] = True
    r = post(tc, "/group", data={"id": "grp1", "policy": "pol4", "emails": "",
                                 "ips": "84.83.54.160/32\n2001:db8:7304::/64\n198.51.100.5"})
    assert "Organizations, Identity Providers, and Groups" in r.text and "to Edit" in r.text
    assert STATE["groups"] == before


def test_groups_are_backed_up_and_compared():
    from app import drift
    _fresh_backup_and_log()
    stored = backups.read(backups.listing()[0]["name"])
    assert [g["name"] for g in stored["access_groups"]] == ["IP Books", "Friends"]

    post(tc, "/group", data={"id": "grp1", "policy": "pol4", "emails": "",
                             "ips": "84.83.54.160/32\n2001:db8:7304::/64\n198.51.100.20"})
    _group("grp2")["include"].append({"email": {"email": "stranger@example.org"}})
    outside, through = tc.get("/drift").text.split("Made through this tool")
    assert "Friends" in outside and "include: added stranger@example.org" in outside
    assert "IP Books" in through and "198.51.100.20/32" in through

    old = dict(stored)
    old.pop("access_groups")
    _, notes = drift.compare(old, stored)
    assert any("no groups" in n for n in notes), "an older backup says so instead of guessing"



# ------------------------------------------------- notes, end dates, my IP ---
import asyncio
import datetime as _dt

TODAY = _dt.date.today()
LATER = (TODAY + _dt.timedelta(days=7)).isoformat()


def test_entry_lines_carry_a_date_and_a_note():
    found, meta, errors = services.parse_entries(
        f"84.83.54.160  # Jordy\n198.51.100.7, 198.51.100.8 until {LATER}  # hotel Rome\n"
        "203.0.113.9 UNTIL 2026-13-40", "ip")
    assert found == ["84.83.54.160/32", "198.51.100.7/32", "198.51.100.8/32"]
    assert meta["84.83.54.160/32"] == {"note": "Jordy", "until": ""}
    assert meta["198.51.100.8/32"] == {"note": "hotel Rome", "until": LATER}, "shared by the line"
    assert errors == ["\u201cUNTIL 2026-13-40\u201d needs a date like until 2026-12-31."]
    text = services.format_entries(["84.83.54.160/32", "198.51.100.7/32"], meta, "ip")
    assert text == f"84.83.54.160/32  # Jordy\n198.51.100.7/32  until {LATER}  # hotel Rome"
    assert services.parse_entries(text, "ip")[1] == {k: meta[k] for k in
                                                     ("84.83.54.160/32", "198.51.100.7/32")}


def test_a_note_alone_is_kept_here_and_not_sent_to_cloudflare():
    reset_state()
    login()
    before = copy.deepcopy(STATE["groups"])
    r = post(tc, "/group", data={"id": "grp1", "policy": "pol4", "emails": "",
                                 "ips": "84.83.54.160/32  # Jordy thuis\n2001:db8:7304::/64"},
             follow_redirects=False)
    assert "notes+and+end+dates+saved" in r.headers["location"]
    assert STATE["groups"] == before, "nothing to tell Cloudflare"
    assert "84.83.54.160/32  # Jordy thuis" in tc.get("/policy?id=pol4").text
    assert "84.83.54.160/32 (Jordy thuis)" in tc.get("/policies").text


def test_an_end_date_is_logged_and_carried_out():
    reset_state()
    login()
    (settings.data_dir / changelog.FILE).unlink(missing_ok=True)
    r = post(tc, "/group", data={"id": "grp1", "policy": "pol4", "emails": "",
                                 "ips": f"84.83.54.160/32\n2001:db8:7304::/64\n"
                                        f"198.51.100.7 until {LATER}  # hotel"},
             follow_redirects=False)
    assert "err=" not in r.headers["location"], r.headers["location"]
    assert changelog.entries()[0]["detail"] == f"added 198.51.100.7/32 until {LATER}"

    web.reset_client()
    asyncio.run(policies.expire_entries(_dt.date.fromisoformat(LATER)))
    assert any(i["ip"]["ip"] == "198.51.100.7/32" for i in _group("grp1")["include"]), \
        "still in on its last day"
    asyncio.run(policies.expire_entries(_dt.date.fromisoformat(LATER) + _dt.timedelta(days=1)))
    web.reset_client()
    assert [r["ip"]["ip"] for r in _group("grp1")["include"]] == \
        ["84.83.54.160/32", "2001:db8:7304::/64"]
    assert _group("grp1")["name"] == "IP Books", "the rest of the group is kept"
    entry = changelog.entries()[0]
    assert entry["action"] == "group edited" and entry["from"] == "end date"
    assert entry["detail"] == "end date passed: removed 198.51.100.7/32"
    assert entries.get("group:grp1") == {}


def test_end_dates_that_cannot_be_used():
    reset_state()
    login()
    yesterday = (TODAY - _dt.timedelta(days=1)).isoformat()
    r = post(tc, "/group", data={"id": "grp1", "policy": "pol4", "emails": "",
                                 "ips": f"84.83.54.160/32 until {yesterday}"})
    assert f"{yesterday} has already passed" in r.text

    # The last entry cannot go, since a group needs a rule: say so once, keep it.
    (settings.data_dir / changelog.FILE).unlink(missing_ok=True)
    _group("grp1")["include"] = [{"ip": {"ip": "84.83.54.160/32"}}]
    entries.put("group:grp1", {"84.83.54.160/32": {"until": yesterday}})
    web.reset_client()
    asyncio.run(policies.expire_entries())
    asyncio.run(policies.expire_entries())
    web.reset_client()
    assert _group("grp1")["include"] == [{"ip": {"ip": "84.83.54.160/32"}}]
    assert len(changelog.entries()) == 1 and "only entry left" in changelog.entries()[0]["detail"]
    # ...and the passed date does not block saving the form as it stands.
    r = post(tc, "/group", data={"id": "grp1", "policy": "pol4", "emails": "",
                                 "ips": f"84.83.54.160/32 until {yesterday}\n198.51.100.30"},
             follow_redirects=False)
    assert "err=" not in r.headers["location"], r.text


def test_my_ip_is_offered_only_when_cloudflare_could_see_it():
    reset_state()
    # A documentation range like 198.51.100.0/24 is not public either, hence 1.1.1.1.
    away = TestClient(main.app, client=("1.1.1.1", 50000))
    login(away)
    page = away.get("/policy?id=pol4").text
    assert 'data-add-ip="1.1.1.1"' in page
    home = TestClient(main.app, client=("84.83.54.160", 50000))
    login(home)
    assert "Your IP address right now" in home.get("/policy?id=pol4").text
    lan = TestClient(main.app, client=("192.168.1.20", 50000))
    login(lan)
    assert 'data-add-ip="' not in lan.get("/policy?id=pol4").text, "a LAN address never matches"


def test_groups_can_be_put_back_from_a_backup():
    _fresh_backup_and_log()
    entries.put("group:grp1", {"84.83.54.160/32": {"note": "Jordy"}})
    post(tc, "/backup/create", follow_redirects=False)
    stored = backups.listing()[0]["name"]
    assert backups.read(stored)["entry_notes"] == {"group:grp1": {"84.83.54.160/32": {"note": "Jordy"}}}

    _group("grp1")["include"] = [{"ip": {"ip": "84.83.54.160/32"}}, {"ip": {"ip": "192.0.2.50/32"}}]
    entries.put("group:grp1", {})
    preview = post(tc, "/backup/stored", data={"name": stored}).text
    assert "+ 2001:db8:7304::/64" in preview and "&minus; 192.0.2.50/32" in preview
    assert "Friends" not in preview.split("Access groups that differ")[1].split("</dd>")[0]
    assert 'name="restore_groups"' in preview
    token = preview.split('name="token" value="')[1].split('"')[0]

    r = post(tc, "/backup/apply", data={"token": token, "restore_groups": "1"},
             follow_redirects=False)
    assert "err=" not in r.headers["location"], r.headers["location"]
    assert "put+back+1+Access+group" in r.headers["location"]
    assert _group("grp1")["include"] == [{"ip": {"ip": "84.83.54.160/32"}},
                                        {"ip": {"ip": "2001:db8:7304::/64"}}]
    assert _group("grp2")["name"] == "Friends", "an unchanged group is left alone"
    assert entries.get("group:grp1") == {"84.83.54.160/32": {"note": "Jordy"}}
    assert [e["action"] for e in changelog.entries()[:2]] == ["restored", "group edited"]
    assert changelog.entries()[1]["target"] == "IP Books"



# ------------------------------------------------------ new groups, policies ---
def test_a_new_group_starts_with_its_entries_and_notes():
    reset_state()
    login()
    (settings.data_dir / changelog.FILE).unlink(missing_ok=True)
    assert 'name="name"' in tc.get("/group/new").text
    r = post(tc, "/group/new", data={"name": "IP Jordy", "emails": "",
                                     "ips": f"203.0.113.80  # Jordy thuis\n198.51.100.9 until {LATER}"},
             follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/policies"), r.text
    group = STATE["groups"][-1]
    assert group["name"] == "IP Jordy"
    assert group["include"] == [{"ip": {"ip": "203.0.113.80/32"}}, {"ip": {"ip": "198.51.100.9/32"}}]
    assert entries.get(f"group:{group['id']}") == {
        "203.0.113.80/32": {"note": "Jordy thuis"}, "198.51.100.9/32": {"until": LATER}}
    entry = changelog.entries()[0]
    assert (entry["action"], entry["target"]) == ("group created", "IP Jordy")
    page = tc.get("/policies").text
    assert "Groups no policy uses yet" in page and f"/policy/new?group={group['id']}" in page


def test_a_new_policy_points_at_groups_and_shows_up_for_editing():
    reset_state()
    login()
    form = tc.get("/policy/new?group=grp1").text
    assert 'value="grp1" checked' in form and "IP Books" in form
    r = post(tc, "/policy/new", data={"name": "IP-Jordy-Policy", "decision": "bypass",
                                      "groups": ["grp1"], "emails": "", "ips": "203.0.113.81"},
             follow_redirects=False)
    assert r.status_code == 303, r.text
    policy = STATE["policies"][-1]
    assert r.headers["location"].startswith(f"/policy?id={policy['id']}")
    assert policy["decision"] == "bypass" and policy["name"] == "IP-Jordy-Policy"
    assert policy["include"] == [{"group": {"id": "grp1"}}, {"ip": {"ip": "203.0.113.81/32"}}]
    assert "Group: IP Books" in tc.get(f"/policy?id={policy['id']}").text
    assert "IP-Jordy-Policy" in tc.get("/new").text, "offered on the application form"
    assert changelog.entries()[0]["detail"] == "groups IP Books; with 203.0.113.81/32"


def test_new_groups_and_policies_that_cannot_work_are_refused():
    reset_state()
    login()
    before = (copy.deepcopy(STATE["groups"]), copy.deepcopy(STATE["policies"]))
    r = post(tc, "/group/new", data={"name": "ip books", "emails": "", "ips": "203.0.113.1"})
    assert "already a group called" in r.text
    r = post(tc, "/group/new", data={"name": "Empty", "emails": "", "ips": ""})
    assert "at least one email address or IP address" in r.text
    r = post(tc, "/group/new", data={"name": "Typo", "emails": "", "ips": "192.168.1.10/24"})
    assert "did you mean 192.168.1.0/24" in r.text and 'value="Typo"' in r.text
    r = post(tc, "/policy/new", data={"name": "P", "decision": "bypass",
                                      "emails": "someone@example.org", "ips": ""})
    assert "cannot know their email address" in r.text
    r = post(tc, "/policy/new", data={"name": "P", "decision": "allow",
                                      "groups": ["not-a-group"], "emails": "", "ips": ""})
    assert "or pick a group" in r.text, "an unknown group does not count as a rule"
    r = post(tc, "/policy/new", data={"name": "P", "decision": "maybe", "ips": "203.0.113.1"})
    assert "Pick what the policy does" in r.text
    STATE["groups_read_only"] = True
    r = post(tc, "/group/new", data={"name": "New", "emails": "", "ips": "203.0.113.1"})
    assert "to Edit" in r.text
    assert (STATE["groups"], STATE["policies"]) == before


def test_created_groups_count_as_ours_in_drift():
    _fresh_backup_and_log()
    post(tc, "/group/new", data={"name": "IP Jordy", "emails": "", "ips": "203.0.113.80"})
    outside, through = tc.get("/drift").text.split("Made through this tool")
    assert "IP Jordy" not in outside and "IP Jordy" in through
