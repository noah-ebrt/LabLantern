"""Pi-hole appliance connector (read-only): supports Pi-hole v6 REST API (/api/auth + /api/info/version + /api/dns/blocking)
with fallback to Pi-hole v5 (/admin/api.php)."""
import http.client
import json
import ssl
from urllib.parse import quote

from .appliances import MAX_MESSAGE, TIMEOUT, ApplianceError, _check_pin, _split, _unverified
from .rules import classify_update


def _call(url: str, fingerprint: str, method: str, path: str, headers: dict | None = None, body: bytes | None = None):
    scheme, host, port = _split(url)
    hdrs = {"User-Agent": "lablantern", "Accept": "application/json", **(headers or {})}
    if body is not None:
        hdrs["Content-Type"] = "application/json"
    conn = (http.client.HTTPSConnection(host, port, timeout=TIMEOUT, context=_unverified())
            if scheme == "https" else http.client.HTTPConnection(host, port, timeout=TIMEOUT))
    try:
        conn.connect()
        if scheme == "https" and fingerprint:
            _check_pin(conn.sock, fingerprint)
        conn.request(method, path, body=body, headers=hdrs)
        r = conn.getresponse()
        return r.status, r.read(MAX_MESSAGE)
    except (OSError, ssl.SSLError, http.client.HTTPException) as e:
        raise ApplianceError(f"Pi-hole unreachable ({e})") from None
    finally:
        conn.close()


def _fetch_v6(url: str, fingerprint: str, token: str) -> dict | None:
    status, raw = _call(url, fingerprint, "POST", "/api/auth", body=json.dumps({"password": token}).encode())
    if status == 404:
        return None   # Pi-hole v5
    if status in (401, 403):
        raise ApplianceError("Pi-hole rejected the app password")
    if status != 200:
        raise ApplianceError(f"Pi-hole answered HTTP {status} on /api/auth")
    try:
        auth_data = json.loads(raw)
    except ValueError:
        return None
    sid = (auth_data.get("session") or {}).get("sid")
    if not sid:
        raise ApplianceError("Pi-hole login returned no session")
    hdr = {"sid": sid}
    try:
        vs, vraw = _call(url, fingerprint, "GET", "/api/info/version", headers=hdr)
        if vs != 200:
            raise ApplianceError(f"Pi-hole answered HTTP {vs} on /api/info/version")
        vdata = (json.loads(vraw) or {}).get("version") or {}
        bs, braw = _call(url, fingerprint, "GET", "/api/dns/blocking", headers=hdr)
        blocking = True
        if bs == 200:
            blocking = (json.loads(braw) or {}).get("blocking") == "enabled"
    finally:
        try:
            _call(url, fingerprint, "DELETE", "/api/auth", headers=hdr)
        except ApplianceError:
            pass

    def ver(part: str) -> tuple[str, str]:
        p = vdata.get(part) or {}
        loc = str(((p.get("local") or {}).get("version")) or "").lstrip("v")
        rem = str(((p.get("remote") or {}).get("version")) or "").lstrip("v")
        return loc, rem

    core_loc, core_rem = ver("core")
    ftl_loc, ftl_rem = ver("ftl")
    web_loc, web_rem = ver("web")
    updates = []
    for label, loc, rem in (("Core", core_loc, core_rem), ("FTL", ftl_loc, ftl_rem), ("Web", web_loc, web_rem)):
        if loc and rem and loc != rem:
            updates.append({"component": f"Pi-hole {label}", "installed": loc, "latest": rem})
    return {"version": core_loc or ftl_loc or "?", "blocking": blocking, "updates": updates}


def _fetch_v5(url: str, fingerprint: str, token: str) -> dict:
    status, raw = _call(url, fingerprint, "GET", f"/admin/api.php?versions&auth={quote(token, safe='')}")
    if status in (401, 403):
        raise ApplianceError("Pi-hole rejected the API token")
    if status != 200:
        raise ApplianceError(f"Pi-hole answered HTTP {status}")
    try:
        v = json.loads(raw)
    except ValueError:
        raise ApplianceError("Pi-hole sent no JSON") from None
    if not isinstance(v, dict) or not v:
        raise ApplianceError("Pi-hole rejected the API token or returned empty version info")
    updates = []
    for label, lk, rk in (("Core", "core_current", "core_latest"), ("FTL", "FTL_current", "FTL_latest"),
                          ("Web", "web_current", "web_latest")):
        loc = str(v.get(lk) or "").lstrip("v")
        rem = str(v.get(rk) or "").lstrip("v")
        if loc and rem and loc != rem:
            updates.append({"component": f"Pi-hole {label}", "installed": loc, "latest": rem})
    blocking = True
    try:
        bs, braw = _call(url, fingerprint, "GET", f"/admin/api.php?status&auth={quote(token, safe='')}")
        if bs == 200:
            blocking = json.loads(braw).get("status") != "disabled"
    except (ApplianceError, ValueError):
        pass
    return {"version": str(v.get("core_current") or "?").lstrip("v"), "blocking": blocking, "updates": updates}


def fetch_pihole(url: str, fingerprint: str, token: str) -> dict:
    v6 = _fetch_v6(url, fingerprint, token)
    return v6 if v6 is not None else _fetch_v5(url, fingerprint, token)


def pihole_findings(data: dict) -> list[dict]:
    out: list[dict] = []
    for u in data.get("updates") or []:
        slug = u["component"].lower().replace(" ", "-")
        out.append({
            "target": f"update:{slug}",
            "cve_id": "LL-UPDATE",
            "component": u["component"],
            "severity": classify_update(u["installed"], u["latest"]),
            "installed_version": u["installed"],
            "fixed_version": u["latest"],
            "title": f"{u['component']} update available: {u['installed']} → {u['latest']}",
        })
    if data.get("blocking") is False:
        out.append({
            "target": "config:blocking",
            "cve_id": "LL-CONFIG",
            "component": "Pi-hole DNS blocking",
            "severity": "mittel",
            "installed_version": "disabled",
            "fixed_version": "enable DNS blocking",
            "title": "Pi-hole DNS blocking is turned off",
        })
    return out
