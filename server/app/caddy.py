"""Caddy Admin API exposure source: reads HTTP reverse_proxy routes from GET /config/apps/http/servers,
checks public DNS just like NPM, and maps upstream targets to containers or hosts."""
import json
import logging
import time
import urllib.error
import urllib.request

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .connectors import _URL, match_hosts, split_public
from .context import Context
from .guards import Guards
from .models import put_setting, setting
from .publicdns import load_overrides

log = logging.getLogger("lablantern.caddy")

CADDY_CONFIG = "caddy.config"
CADDY_SECRET = "caddy.token"
CADDY_STATE = "caddy.state"
MAX_ROUTES = 2000


class CaddyError(Exception):
    pass


def _parse_dial(dial: str) -> tuple[str, int] | None:
    d = (dial or "").strip()
    if not d or d.startswith("unix/"):
        return None
    if "://" in d:
        d = d.split("://", 1)[1]
    d = d.split("/", 1)[0]
    if d.startswith("["):
        host, _, rest = d[1:].partition("]")
        port_s = rest.lstrip(":")
    else:
        host, _, port_s = d.rpartition(":")
        if not host:
            return None
    if not port_s.isdigit():
        return None
    port = int(port_s)
    return (host, port) if 0 < port < 65536 else None


def _walk_handlers(handlers: list, domains: list[str], out: list[dict]) -> None:
    for h in handlers or []:
        if not isinstance(h, dict):
            continue
        kind = h.get("handler")
        if kind == "reverse_proxy":
            for up in h.get("upstreams") or []:
                parsed = _parse_dial(up.get("dial", "")) if isinstance(up, dict) else None
                if parsed and len(out) < MAX_ROUTES:
                    out.append({
                        "domains": [str(d)[:253] for d in domains][:20],
                        "forward_host": parsed[0][:253],
                        "forward_port": parsed[1],
                        "enabled": True,
                    })
        elif kind == "subroute":
            _walk_routes(h.get("routes") or [], domains, out)


def _walk_routes(routes: list, inherited_domains: list[str], out: list[dict]) -> None:
    for r in routes or []:
        if not isinstance(r, dict):
            continue
        doms: list[str] = []
        for m in r.get("match") or []:
            if isinstance(m, dict) and isinstance(m.get("host"), list):
                doms.extend(str(d) for d in m["host"] if d)
        effective = doms or inherited_domains
        _walk_handlers(r.get("handle") or [], effective, out)


def parse_caddy_servers(servers: dict) -> list[dict]:
    """Extracts NPM-compatible host entries from Caddy's /config/apps/http/servers JSON."""
    out: list[dict] = []
    if not isinstance(servers, dict):
        return out
    for srv in servers.values():
        if isinstance(srv, dict):
            _walk_routes(srv.get("routes") or [], [], out)
    return out


def fetch_caddy(url: str, token: str | None = None) -> list[dict]:
    headers = {"Accept": "application/json", "User-Agent": "lablantern"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url.rstrip("/") + "/config/apps/http/servers", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:  # noqa: S310
            data = json.loads(r.read(5_000_000))
    except urllib.error.HTTPError as e:
        raise CaddyError(f"Caddy answered HTTP {e.code}") from None
    except (urllib.error.URLError, OSError) as e:
        raise CaddyError(f"Caddy unreachable ({getattr(e, 'reason', e)})") from None
    except json.JSONDecodeError:
        raise CaddyError("Caddy sent no JSON") from None
    if data is None:
        return []
    if not isinstance(data, dict):
        raise CaddyError("Unexpected answer from Caddy admin API")
    return parse_caddy_servers(data)


def refresh_caddy(ctx: Context) -> dict:
    from .exposure import last_success

    with ctx.session_factory() as s:
        cfg = setting(s, CADDY_CONFIG)
    if not cfg:
        return {"configured": False}
    token = ctx.secrets.get(CADDY_SECRET)
    state = {"configured": True, "at": time.time()}
    try:
        hosts = fetch_caddy(cfg["url"], token)
        with ctx.session_factory() as s:
            public, lan_only, dns_failed = split_public(hosts, load_overrides(s))
            via: dict[int, dict[str, list[str]]] = {}
            exposed, unmatched = match_hosts(s, public, cfg.get("system_id"), via)
        state.update(
            ok=True, error="", checked_at=state["at"], routes=len(hosts),
            exposed={str(k): v for k, v in exposed.items()}, via={str(k): v for k, v in via.items()},
            lan_only=lan_only[:200], dns_failed=dns_failed[:50], unmatched=unmatched[:200],
        )
    except CaddyError as e:
        with ctx.session_factory() as s:
            old = setting(s, CADDY_STATE) or {}
        state.update(
            ok=False, error=str(e)[:300], checked_at=last_success(old),
            routes=old.get("routes", 0), exposed=old.get("exposed", {}), via=old.get("via", {}),
            lan_only=old.get("lan_only", []), dns_failed=[], unmatched=old.get("unmatched", []),
        )
        log.warning("Caddy connector: %s", e)
    with ctx.session_factory() as s:
        put_setting(s, CADDY_STATE, state)
        s.commit()
    return state


class CaddyIn(BaseModel):
    url: str = Field(max_length=300)
    token: str | None = Field(default=None, max_length=512)
    system_id: int | None = None


def build_caddy_router(ctx: Context, guards: Guards) -> APIRouter:
    router = APIRouter(prefix="/settings/caddy")

    @router.get("", dependencies=[Depends(guards.require_session)])
    def read():
        with ctx.session_factory() as s:
            return {
                "config": setting(s, CADDY_CONFIG),
                "token": ctx.secrets.meta(CADDY_SECRET, session=s),
                "state": setting(s, CADDY_STATE),
            }

    @router.put("")
    def save(body: CaddyIn, found=Depends(guards.require_admin)):
        url = body.url.strip().rstrip("/")
        if not _URL.match(url):
            raise HTTPException(422, "URL must look like http://caddy.lan:2019")
        with ctx.session_factory() as s:
            put_setting(s, CADDY_CONFIG, {"url": url, "system_id": body.system_id})
            if body.token is not None:
                if body.token:
                    ctx.secrets.set(CADDY_SECRET, body.token, session=s)
                else:
                    ctx.secrets.delete(CADDY_SECRET, session=s)
            ctx.audit(s, found[0].username, "caddy.saved", url)
            s.commit()
        return {"ok": True}

    @router.post("/test")
    def test(found=Depends(guards.require_admin)):
        res = refresh_caddy(ctx)
        if not res.get("configured"):
            raise HTTPException(409, "Caddy is not configured yet")
        return res

    @router.delete("")
    def remove(found=Depends(guards.require_admin)):
        with ctx.session_factory() as s:
            put_setting(s, CADDY_CONFIG, None)
            put_setting(s, CADDY_STATE, None)
            ctx.secrets.delete(CADDY_SECRET, session=s)
            ctx.audit(s, found[0].username, "caddy.removed")
            s.commit()
        return {"ok": True}

    return router
