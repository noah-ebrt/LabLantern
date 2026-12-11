"""Tailscale Funnel / Serve exposure source: reads devices from the Tailscale API v2 (read-only API key),
identifies devices with Funnel or external exposure enabled, and matches them to monitored systems."""
import json
import logging
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select

from .containers import HOST
from .context import Context
from .guards import Guards
from .models import System, put_setting, setting

log = logging.getLogger("lablantern.tailscale")

API = "https://api.tailscale.com/api/v2"
TS_CONFIG = "tailscale.config"
TS_SECRET = "tailscale.token"
TS_STATE = "tailscale.state"
_TAILNET = re.compile(r"^[A-Za-z0-9._@+-]{1,128}$")


class TailscaleError(Exception):
    pass


def fetch_devices(tailnet: str, token: str) -> list[dict]:
    url = f"{API}/tailnet/{urllib.parse.quote(tailnet, safe='')}/devices?fields=all"
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}", "User-Agent": "lablantern"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            data = json.loads(r.read(10_000_000))
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            raise TailscaleError(f"Tailscale rejected the API key (HTTP {e.code})") from None
        raise TailscaleError(f"Tailscale answered HTTP {e.code}") from None
    except (urllib.error.URLError, OSError) as e:
        raise TailscaleError(f"Tailscale API unreachable ({getattr(e, 'reason', e)})") from None
    except json.JSONDecodeError:
        raise TailscaleError("Tailscale API sent no JSON") from None
    devices = data.get("devices") if isinstance(data, dict) else None
    if not isinstance(devices, list):
        raise TailscaleError("Unexpected answer from Tailscale API")
    return devices


def _is_funnel_device(d: dict) -> tuple[bool, list[str]]:
    """Checks whether a Tailscale device advertises public Funnel access."""
    reasons: list[str] = []
    if d.get("funnelEnabled") is True or d.get("isExternal") is True:
        reasons.append(d.get("name") or d.get("hostname") or "funnel")
    # Also check enabledRoutes / tags hinting at funnel if present
    tags = [str(t).lower() for t in (d.get("tags") or [])]
    if any("funnel" in t for t in tags) and not reasons:
        reasons.append(f"{d.get('name') or d.get('hostname')} (funnel tag)")
    return bool(reasons), reasons


def map_devices(devices: list[dict], systems: list[System]) -> tuple[dict[int, list[str]], dict, list[dict]]:
    by_name = {s.name.lower(): s for s in systems}
    by_ip = {s.ip: s for s in systems if s.ip}
    exposed: dict[int, set[str]] = {}
    via: dict[int, dict[str, list[str]]] = {}
    unmatched: list[dict] = []

    for d in devices:
        is_pub, details = _is_funnel_device(d)
        if not is_pub:
            continue
        hostname = (d.get("hostname") or "").lower()
        short_name = (d.get("name") or "").split(".", 1)[0].lower()
        addrs = [str(a) for a in (d.get("addresses") or [])]
        sys = by_name.get(hostname) or by_name.get(short_name) or next((by_ip[a] for a in addrs if a in by_ip), None)
        if sys is not None:
            exposed.setdefault(sys.id, set()).add(HOST)
            via.setdefault(sys.id, {}).setdefault(HOST, []).extend(details)
        else:
            unmatched.append({
                "what": d.get("name") or d.get("hostname") or "unknown device",
                "reason": "Tailscale Funnel device does not match any monitored host by name or IP",
            })
    return {k: sorted(v) for k, v in exposed.items()}, via, unmatched


def refresh_tailscale(ctx: Context) -> dict:
    from .exposure import last_success

    with ctx.session_factory() as s:
        cfg = setting(s, TS_CONFIG)
    token = ctx.secrets.get(TS_SECRET)
    if not cfg or not token:
        return {"configured": False}
    state = {"configured": True, "at": time.time()}
    try:
        devices = fetch_devices(cfg["tailnet"], token)
        with ctx.session_factory() as s:
            systems = s.scalars(select(System).where(System.status == "active")).all()
            exposed, via, unmatched = map_devices(devices, systems)
        state.update(
            ok=True, error="", checked_at=state["at"], devices=len(devices),
            exposed={str(k): v for k, v in exposed.items()},
            via={str(k): v for k, v in via.items()},
            unmatched=unmatched[:200],
        )
    except TailscaleError as e:
        with ctx.session_factory() as s:
            old = setting(s, TS_STATE) or {}
        state.update(
            ok=False, error=str(e)[:300], checked_at=last_success(old),
            devices=old.get("devices", 0), exposed=old.get("exposed", {}),
            via=old.get("via", {}), unmatched=old.get("unmatched", []),
        )
        log.warning("Tailscale connector: %s", e)
    with ctx.session_factory() as s:
        put_setting(s, TS_STATE, state)
        s.commit()
    return state


class TailscaleIn(BaseModel):
    tailnet: str = Field(default="-", min_length=1, max_length=128)
    token: str | None = Field(default=None, min_length=8, max_length=512)


def build_tailscale_router(ctx: Context, guards: Guards) -> APIRouter:
    router = APIRouter(prefix="/settings/tailscale")

    @router.get("", dependencies=[Depends(guards.require_session)])
    def read():
        with ctx.session_factory() as s:
            return {
                "config": setting(s, TS_CONFIG),
                "token": ctx.secrets.meta(TS_SECRET, session=s),
                "state": setting(s, TS_STATE),
            }

    @router.put("")
    def save(body: TailscaleIn, found=Depends(guards.require_admin)):
        tailnet = body.tailnet.strip()
        if not _TAILNET.match(tailnet):
            raise HTTPException(422, "Invalid tailnet name (use '-' for the default tailnet)")
        with ctx.session_factory() as s:
            if body.token is None and not ctx.secrets.meta(TS_SECRET, session=s)["set"]:
                raise HTTPException(422, "API token required")
            put_setting(s, TS_CONFIG, {"tailnet": tailnet})
            if body.token:
                ctx.secrets.set(TS_SECRET, body.token, session=s)
            ctx.audit(s, found[0].username, "tailscale.saved", tailnet)
            s.commit()
        return {"ok": True}

    @router.post("/test")
    def test(found=Depends(guards.require_admin)):
        res = refresh_tailscale(ctx)
        if not res.get("configured"):
            raise HTTPException(409, "Tailscale is not configured yet")
        return res

    @router.delete("")
    def remove(found=Depends(guards.require_admin)):
        with ctx.session_factory() as s:
            put_setting(s, TS_CONFIG, None)
            put_setting(s, TS_STATE, None)
            ctx.secrets.delete(TS_SECRET, session=s)
            ctx.audit(s, found[0].username, "tailscale.removed")
            s.commit()
        return {"ok": True}

    return router
