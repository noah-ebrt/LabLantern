import json
import logging
from urllib.parse import parse_qsl, quote, urlsplit

import apprise
from apprise import NotifyFormat

from .context import Context
from .models import put_setting, setting

log = logging.getLogger("lablantern.notify")
NOTIFY_SECRET_KEY = "notifications.urls"
MAIL_SCHEMES = ("mailto", "mailtos")
DEFAULTS_KEY = "notifications.defaults"
NTFY_SCHEMES = ("ntfy", "ntfys")

# Arten von Benachrichtigungen. Die Vorgabe sagt, was überhaupt rausgeht; jeder Kanal kann einzelne Arten
# ein- oder ausschalten (überschreiben), alles andere folgt der Vorgabe. ntfy-Priorität je Art: Ausfälle klingeln.
EVENTS = {
    "report": {"label": "Scan reports", "hint": "Daily briefing and scan summaries", "priority": "low"},
    "alert": {"label": "Scan alerts", "hint": "New critical findings, failed runs, red canary", "priority": "high"},
    "outage": {"label": "Outages", "hint": "Monitored hosts going down and coming back", "priority": "urgent"},
    "early_warning": {"label": "Early warnings", "hint": "New advisories that match your systems", "priority": "high"},
    "service": {"label": "LabLantern problems", "hint": "Feeds or the early warning service failing", "priority": "default"},
    "coverage": {"label": "Coverage checks", "hint": "Exploited issues the early warning missed", "priority": "low"},
}
KIND_PATH = {
    "report": "/funde",
    "alert": "/funde",
    "outage": "/gesundheit",
    "early_warning": "/fruehwarnungen",
    "service": "/fruehwarnungen",
    "coverage": "/fruehwarnungen",
}
# Ältere Kanäle kannten nur report/alerts/both
_GETS_OFF = {"report": [e for e in EVENTS if e not in ("report", "coverage")], "alerts": ["report", "coverage"]}


def events_from_gets(gets: str | None) -> dict[str, bool]:
    return {e: False for e in _GETS_OFF.get(gets or "", [])}


def scheme_of(url: str) -> str:
    return url.split("://", 1)[0].lower() if "://" in url else ""


def is_valid_url(url: str) -> bool:
    """Prüft nur das Format (kein Netzwerkzugriff)."""
    return bool(scheme_of(url)) and apprise.Apprise().add(url)


def _channels_from(raw: str | None) -> list[dict]:
    """Gespeichert wird eine JSON-Liste aus {name, url}. Ältere Stände (Liste aus Strings oder Zeilen) lesen wir mit."""
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        data = [line.strip() for line in raw.splitlines() if line.strip()]
    if not isinstance(data, list):
        data = [raw]
    out = []
    for i, item in enumerate(data, 1):
        if isinstance(item, str):
            out.append({"name": f"Channel {i}", "url": item, "enabled": True, "events": {}})
        elif isinstance(item, dict) and item.get("url"):
            events = item.get("events") if isinstance(item.get("events"), dict) else events_from_gets(item.get("gets"))
            out.append({"name": str(item.get("name") or f"Channel {i}"), "url": item["url"],
                        "enabled": item.get("enabled") is not False,
                        "events": {k: bool(v) for k, v in events.items() if k in EVENTS and v is not None}})
    return out


def load_channels(ctx: Context) -> list[dict]:
    return _channels_from(ctx.secrets.get(NOTIFY_SECRET_KEY))


def save_channels(ctx: Context, channels: list[dict]) -> None:
    if channels:
        ctx.secrets.set(NOTIFY_SECRET_KEY, json.dumps(channels))
    else:
        ctx.secrets.delete(NOTIFY_SECRET_KEY)


def load_defaults(ctx: Context) -> dict[str, bool]:
    with ctx.session_factory() as s:
        stored = setting(s, DEFAULTS_KEY) or {}
    return {e: stored.get(e, True) is not False for e in EVENTS}


def save_defaults(ctx: Context, values: dict[str, bool]) -> dict[str, bool]:
    merged = {**load_defaults(ctx), **{k: bool(v) for k, v in values.items() if k in EVENTS}}
    with ctx.session_factory() as s:
        put_setting(s, DEFAULTS_KEY, merged)
        s.commit()
    return merged


def channel_gets(channel: dict, event: str, defaults: dict[str, bool]) -> bool:
    return channel["enabled"] and channel["events"].get(event, defaults.get(event, True))


def load_notification_urls(ctx: Context, kind: str | None = None) -> list[str]:
    """Alle Kanal-URLs, mit `kind` (eine Art aus EVENTS) nur die eingeschalteten Kanäle, die diese Art bekommen."""
    channels = load_channels(ctx)
    if kind is None:
        return [c["url"] for c in channels]
    defaults = load_defaults(ctx)
    return [_with_priority(c["url"], kind) for c in channels if channel_gets(c, kind, defaults)]


def _with_priority(url: str, kind: str, click_url: str = "") -> str:
    """ntfy bekommt Priorität der Art und optional einen Klick-Link auf LabLantern, sofern die URL nichts eigenes nennt."""
    if scheme_of(url) not in NTFY_SCHEMES or kind not in EVENTS:
        return url
    existing = {k for k, _ in parse_qsl(urlsplit(url).query)}
    params = []
    if "priority" not in existing:
        params.append(f"priority={EVENTS[kind]['priority']}")
    if click_url and "click" not in existing:
        params.append(f"click={quote(click_url, safe='')}")
    if not params:
        return url
    return f"{url}{'&' if '?' in url else '?'}{'&'.join(params)}"


def compact_push_body(body: str, max_chars: int = 1200) -> str:
    """Kürzt lange Klartext-Berichte (mit „===“-Trennlinien) für Push- und Chat-Kanäle (ntfy, Telegram, Discord)."""
    if "=" * 20 not in body and len(body) <= max_chars:
        return body
    out: list[str] = []
    for raw in body.splitlines():
        line = raw.strip()
        if not line or set(line) == {"="}:
            continue
        if line.startswith(("Canary test: green", "Scanner database: fresh", "Second source (OSV-Scanner): ok",
                            "Config version:", "Coverage:")):
            continue
        if line.startswith("- ") and "data " in line and "old):" in line:
            continue
        out.append(raw.rstrip())
    text = "\n".join(out).strip()
    if len(text) > max_chars:
        text = text[: max_chars - 24].rsplit("\n", 1)[0].rstrip() + "\n… (open LabLantern)"
    return text or body[:max_chars]


def send_notification(urls: list[str], title: str, body: str, html: str | None = None) -> tuple[bool, str | None]:
    """Versendet eine Benachrichtigung über alle konfigurierten Apprise-URLs.

    Mail bekommt die HTML-Vorlage, alle anderen Kanäle einen kompakten Klartext. Das Format wird immer genannt: Ohne
    Angabe behandelt der Mail-Plugin Klartext als HTML und verschluckt jeden Zeilenumbruch."""
    if not urls:
        return False, "No notification channels configured"

    mail, plain_mail, push = apprise.Apprise(), apprise.Apprise(), apprise.Apprise()
    valid_count = 0
    for u in urls:
        is_mail = scheme_of(u) in MAIL_SCHEMES
        target = mail if (html and is_mail) else (plain_mail if is_mail else push)
        if target.add(u):
            valid_count += 1
        else:
            log.warning("Invalid Apprise URL (%s://…) skipped", scheme_of(u) or "?")

    if valid_count == 0:
        return False, "No valid notification channels found"

    success = True
    if len(mail):
        success &= bool(mail.notify(title=title, body=html, body_format=NotifyFormat.HTML))
    if len(plain_mail):
        success &= bool(plain_mail.notify(title=title, body=body, body_format=NotifyFormat.TEXT))
    if len(push):
        success &= bool(push.notify(title=title, body=compact_push_body(body), body_format=NotifyFormat.TEXT))
    if success:
        return True, None
    return False, "Delivery to at least one channel failed"


def _summary_preview(body: str) -> str:
    for line in body.splitlines():
        s = line.strip()
        if s and set(s) != {"="}:
            return s[:220]
    return ""


def notify_via_apprise(ctx: Context, title: str, body: str, html: str | None = None,
                       kind: str = "report") -> tuple[bool, str | None]:
    """Standard-Kanal des Servers: die in der Oberfläche hinterlegten Apprise-URLs, die diese Art bekommen.

    Ohne eigene HTML-Vorlage bekommt Mail den Klartext im gemeinsamen Rahmen, damit jede Mail gleich aussieht."""
    from .briefing import get_notify_policy, record_event

    channels = load_channels(ctx)
    defaults = load_defaults(ctx)
    policy = get_notify_policy(ctx)
    base_url = policy.get("base_url") or ""
    click_url = f"{base_url}{KIND_PATH.get(kind, '/')}" if base_url else ""
    matched = [c for c in channels if channel_gets(c, kind, defaults)]
    urls = [_with_priority(c["url"], kind, click_url) for c in matched]
    if not urls:
        err = (f"No channel gets {EVENTS.get(kind, {}).get('label', kind).lower()}"
               if channels else "No notification channels configured")
        record_event(ctx, kind, "suppressed", title, summary=_summary_preview(body), reason=err)
        return False, err
    if html is None and any(scheme_of(u) in MAIL_SCHEMES for u in urls):
        from .mailtpl import notice_html
        html = notice_html(title, body, kind, base_url=base_url)
    ok, err = send_notification(urls, title, body, html)
    names = [c["name"] for c in matched]
    record_event(ctx, kind, "sent" if ok else "failed", title, summary=_summary_preview(body),
                 reason="" if ok else (err or "delivery failed"), channels=names)
    return ok, err
