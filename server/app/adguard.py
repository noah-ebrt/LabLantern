"""AdGuard Home appliance connector (read-only): reads version, available updates, and DNS protection status."""
import base64
import http.client
import json
import ssl

from .appliances import MAX_MESSAGE, TIMEOUT, ApplianceError, _check_pin, _split, _unverified
from .rules import classify_update


def _req(url: str, fingerprint: str, path: str, account: str, password: str, method: str = "GET", body: bytes | None = None):
    scheme, host, port = _split(url)
    auth = base64.b64encode(f"{account}:{password}".encode()).decode()
    headers = {"Authorization": f"Basic {auth}", "User-Agent": "lablantern", "Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    conn = (http.client.HTTPSConnection(host, port, timeout=TIMEOUT, context=_unverified())
            if scheme == "https" else http.client.HTTPConnection(host, port, timeout=TIMEOUT))
    try:
        conn.connect()
        if scheme == "https" and fingerprint:
            _check_pin(conn.sock, fingerprint)
        conn.request(method, path, body=body, headers=headers)
        r = conn.getresponse()
        status, raw = r.status, r.read(MAX_MESSAGE)
    except (OSError, ssl.SSLError, http.client.HTTPException) as e:
        raise ApplianceError(f"AdGuard Home unreachable ({e})") from None
    finally:
        conn.close()
    if status in (401, 403):
        raise ApplianceError("AdGuard Home rejected the username or password")
    if status != 200:
        raise ApplianceError(f"AdGuard Home answered HTTP {status} on {path}")
    try:
        return json.loads(raw)
    except ValueError:
        raise ApplianceError(f"AdGuard Home sent no JSON on {path}") from None


def fetch_adguard(url: str, fingerprint: str, account: str, password: str) -> dict:
    st = _req(url, fingerprint, "/control/status", account, password)
    if not isinstance(st, dict):
        raise ApplianceError("Unexpected status from AdGuard Home")
    version = str(st.get("version") or "").lstrip("v")
    protection = bool(st.get("protection_enabled", True))
    running = bool(st.get("running", True))
    latest = ""
    try:
        ver = _req(url, fingerprint, "/control/version.json", account, password, method="POST", body=b'{"recheck_now":false}')
        if isinstance(ver, dict) and not ver.get("disabled"):
            nv = str(ver.get("new_version") or "").lstrip("v")
            if nv and nv != version:
                latest = nv
    except ApplianceError:
        pass
    return {
        "version": version or "?",
        "latest": latest,
        "protection_enabled": protection,
        "running": running,
    }


def adguard_findings(data: dict) -> list[dict]:
    out: list[dict] = []
    installed, latest = data.get("version") or "", data.get("latest") or ""
    if latest and latest != installed:
        out.append({
            "target": "update:adguard",
            "cve_id": "LL-UPDATE",
            "component": "AdGuard Home",
            "severity": classify_update(installed, latest),
            "installed_version": installed,
            "fixed_version": latest,
            "title": f"AdGuard Home update available: {installed} → {latest}",
        })
    if data.get("protection_enabled") is False:
        out.append({
            "target": "config:protection",
            "cve_id": "LL-CONFIG",
            "component": "AdGuard Home DNS protection",
            "severity": "mittel",
            "installed_version": "disabled",
            "fixed_version": "enable DNS protection",
            "title": "AdGuard Home DNS protection is turned off",
        })
    return out
