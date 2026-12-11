"""Benachrichtigungsregeln, Ruhezeiten, Morgen-Briefing (Digest) und Protokoll.

Trennt dringende Unterbrechungen (Ausfall, ausgenutzte Lücke, neuer kritischer Fund, kaputter Lauf) von einem
einzelnen ruhigen Morgen-Briefing, das tägliche Scan-Änderungen, mittlere/unklare Frühwarnungen, erledigte Funde
und die Abdeckungsprüfung bündelt."""
from __future__ import annotations

import json
import logging
import re
from datetime import date, datetime, timezone
from typing import Any
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

from sqlalchemy import delete, func, select

from .context import Context
from .models import EarlyWarning, Finding, NotificationEvent, ScanRun, put_setting, setting
from .report import EN, MAX_LISTED_FINDINGS

log = logging.getLogger("lablantern.briefing")

POLICY_KEY = "notifications.policy"
LAST_BRIEFING_KEY = "notifications.last_briefing"
_TIME = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")

SHORT_RUN_THRESHOLDS = ("critical", "critical_with_fix", "high")
EW_IMMEDIATE_MODES = ("exploited", "affected_high", "high", "all")

DEFAULT_POLICY: dict[str, Any] = {
    "base_url": "",
    "digest_enabled": True,
    "digest_time": "08:00",
    "digest_skip_empty": True,
    "quiet_enabled": False,
    "quiet_start": "22:00",
    "quiet_end": "07:30",
    "alert_on_known_critical": False,
    "short_run_threshold": "critical",
    "early_warning_immediate": "affected_high",
    "outage_cooldown_minutes": 10,
}

MAX_LOG_ROWS = 250


def clean_base_url(raw: str | None) -> str:
    """Prüft und normalisiert die optionale Web-Adresse für klickbare Links in Mails und Push-Meldungen."""
    val = (raw or "").strip().rstrip("/")
    if not val:
        return ""
    if len(val) > 300 or any(c in val for c in ("\r", "\n", " ")):
        raise ValueError("External URL must not contain spaces or line breaks")
    p = urlsplit(val)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("External URL must start with http:// or https:// and include a host")
    if p.username or p.password:
        raise ValueError("External URL must not contain credentials")
    return val


def get_notify_policy(ctx: Context) -> dict[str, Any]:
    with ctx.session_factory() as s:
        stored = setting(s, POLICY_KEY) or {}
    return {**DEFAULT_POLICY, **(stored if isinstance(stored, dict) else {})}


def set_notify_policy(ctx: Context, patch: dict[str, Any]) -> dict[str, Any]:
    merged = {**get_notify_policy(ctx), **{k: v for k, v in patch.items() if k in DEFAULT_POLICY}}
    merged["base_url"] = clean_base_url(merged.get("base_url"))
    for key in ("digest_time", "quiet_start", "quiet_end"):
        if not isinstance(merged[key], str) or not _TIME.match(merged[key]):
            raise ValueError(f"{key} must be HH:MM (24 h)")
    if merged["short_run_threshold"] not in SHORT_RUN_THRESHOLDS:
        raise ValueError(f"short_run_threshold must be one of {', '.join(SHORT_RUN_THRESHOLDS)}")
    if merged["early_warning_immediate"] not in EW_IMMEDIATE_MODES:
        raise ValueError(f"early_warning_immediate must be one of {', '.join(EW_IMMEDIATE_MODES)}")
    cd = merged.get("outage_cooldown_minutes", 10)
    if isinstance(cd, bool) or not isinstance(cd, int) or not 0 <= cd <= 1440:
        raise ValueError("outage_cooldown_minutes must be 0 to 1440")
    for bkey in ("digest_enabled", "digest_skip_empty", "quiet_enabled", "alert_on_known_critical"):
        merged[bkey] = bool(merged[bkey])
    with ctx.session_factory() as s:
        put_setting(s, POLICY_KEY, merged)
        s.commit()
    return merged


# --- Ruhezeiten & Dringlichkeit -----------------------------------------------------------------------------------

def _local_now(ctx: Context) -> datetime:
    from .schedule import get_timezone
    return datetime.fromtimestamp(ctx.clock(), ZoneInfo(get_timezone(ctx)))


def in_quiet_hours(policy: dict[str, Any], now_local: datetime) -> bool:
    if not policy.get("quiet_enabled"):
        return False
    sh, sm = map(int, policy.get("quiet_start", "22:00").split(":"))
    eh, em = map(int, policy.get("quiet_end", "07:30").split(":"))
    start, end = sh * 60 + sm, eh * 60 + em
    if start == end:
        return False
    cur = now_local.hour * 60 + now_local.minute
    return (start <= cur < end) if start < end else (cur >= start or cur < end)


def short_run_is_notable(info: dict[str, Any], threshold: str = "high") -> bool:
    """Entscheidet, ob ein Kurzlauf / Einzelhost-Scan sofort unterbrechen soll."""
    if (info.get("status") != "success" or not info.get("canary_ok", True) or not info.get("db_ok", True)
            or bool(info.get("system_errors")) or bool(info.get("repeat_no_data")) or bool(info.get("sharp_drops"))):
        return True
    new = info.get("new_findings") or []
    if threshold == "high":
        return any(f.get("severity") in ("kritisch", "hoch") for f in new)
    if threshold == "critical_with_fix":
        return any(f.get("severity") == "kritisch" and (f.get("fixed_version") or f.get("kev")) for f in new)
    # "critical": neue kritische Funde oder KEV
    return any(f.get("severity") == "kritisch" or f.get("kev") for f in new)


def scan_run_is_urgent(info: dict[str, Any], alert_on_known_critical: bool = False) -> bool:
    """Ob ein geplanter Scan-Lauf sofort als Alarm rausgeht (und Berichtspause / Digest übersteuert).

    Kaputte Läufe, roter Canary, Sharp-Drops, fehlende Daten, ungeprüfte Systeme und NEUE kritische Funde
    alarmieren immer sofort. Bereits bekannte kritische Funde von gestern nur, wenn ausdrücklich gewünscht."""
    if (info.get("status") == "failed" or not info.get("canary_ok", True) or not info.get("db_ok", True)
            or bool(info.get("repeat_no_data")) or bool(info.get("sharp_drops"))
            or bool(info.get("system_errors"))):
        return True
    new = info.get("new_findings")
    if new is not None:
        if any(f.get("severity") == "kritisch" or f.get("kev") for f in new):
            return True
        if any(x.get("severity") == "kritisch" for x in (info.get("snooze_ended") or [])):
            return True
    elif (info.get("summary") or {}).get("kritisch", 0) > 0:
        # Aufrufer ohne new_findings-Liste (z. B. Minimal-Dicts)
        return True
    if alert_on_known_critical and (info.get("summary") or {}).get("kritisch", 0) > 0:
        return True
    return False


def early_warning_is_immediate(w: EarlyWarning, mode: str = "affected_high") -> bool:
    """Entscheidet, ob eine alarmierende Frühwarnung sofort unterbricht oder ins Morgen-Briefing wandert."""
    if mode == "all":
        return True
    if w.exploited == "ja":
        return True
    if mode == "exploited":
        return False
    if mode == "affected_high":
        return w.status == "betroffen" and w.severity == "hoch"
    # "high": betroffen hoch ODER unklar hoch (mit Produkttreffer)
    return w.severity == "hoch"


# --- Protokoll & Warteschlange ------------------------------------------------------------------------------------

def record_event(ctx: Context, kind: str, status: str, title: str, summary: str = "", reason: str = "",
                 channels: list[str] | None = None, payload: dict[str, Any] | None = None) -> int:
    now = ctx.clock()
    with ctx.session_factory() as s:
        row = NotificationEvent(
            ts=now, kind=kind, status=status, title=title[:240], summary=summary[:2000],
            reason=reason[:300], channels=", ".join(channels or [])[:300],
            payload_json=json.dumps(payload or {}),
        )
        s.add(row)
        s.flush()
        row_id = row.id
        _prune(s)
        s.commit()
    return row_id


def queue_for_briefing(ctx: Context, kind: str, title: str, summary: str, payload: dict[str, Any],
                       reason: str = "queued for morning briefing") -> int:
    return record_event(ctx, kind, "queued", title, summary=summary, reason=reason, payload=payload)


def hold_for_quiet(ctx: Context, kind: str, title: str, summary: str, payload: dict[str, Any],
                   reason: str = "held during quiet hours") -> int:
    return record_event(ctx, kind, "quiet", title, summary=summary, reason=reason, payload=payload)


def _prune(s) -> None:
    """Behält alle noch offenen Warteschlangen-Einträge und höchstens MAX_LOG_ROWS abgeschlossene."""
    done_ids = s.scalars(
        select(NotificationEvent.id)
        .where(NotificationEvent.status.notin_(("queued", "quiet")))
        .order_by(NotificationEvent.ts.desc(), NotificationEvent.id.desc())
        .offset(MAX_LOG_ROWS)
    ).all()
    if done_ids:
        s.execute(delete(NotificationEvent).where(NotificationEvent.id.in_(done_ids)))


def list_events(ctx: Context, limit: int = 40) -> list[dict[str, Any]]:
    limit = max(1, min(limit, 100))
    with ctx.session_factory() as s:
        rows = s.scalars(
            select(NotificationEvent)
            .order_by(NotificationEvent.ts.desc(), NotificationEvent.id.desc())
            .limit(limit)
        ).all()
    return [{
        "id": r.id, "ts": r.ts, "kind": r.kind, "status": r.status, "title": r.title,
        "summary": r.summary, "reason": r.reason,
        "channels": [c.strip() for c in r.channels.split(",") if c.strip()],
        "delivered_at": r.delivered_at,
    } for r in rows]


def pending_counts(ctx: Context) -> dict[str, int]:
    with ctx.session_factory() as s:
        rows = s.execute(
            select(NotificationEvent.status, func.count(NotificationEvent.id))
            .where(NotificationEvent.status.in_(("queued", "quiet")))
            .group_by(NotificationEvent.status)
        ).all()
    counts = dict(rows)
    return {"queued": counts.get("queued", 0), "quiet": counts.get("quiet", 0),
            "total": counts.get("queued", 0) + counts.get("quiet", 0)}


# --- Morgen-Briefing zusammenstellen & senden ---------------------------------------------------------------------

def _dedupe_findings(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen = {}
    for f in items:
        key = (f.get("system_name"), f.get("target", "host"), f.get("cve_id"), f.get("component"))
        if key not in seen or (f.get("fixed_version") and not seen[key].get("fixed_version")):
            seen[key] = f
    return list(seen.values())


def _dedupe_warnings(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen = {}
    for w in items:
        key = (w.get("link") or w.get("title") or "").strip().lower()
        if key not in seen:
            seen[key] = w
    return list(seen.values())


def _live_snapshot(ctx: Context) -> dict[str, Any]:
    """Aktueller Stand aus der Datenbank für Vorschau oder ruhiges Morgen-Briefing."""
    with ctx.session_factory() as s:
        counts = {"kritisch": 0, "hoch": 0, "mittel": 0, "info": 0}
        for sev, n in s.execute(select(Finding.severity, func.count(Finding.id))
                                .where(Finding.status == "open").group_by(Finding.severity)):
            if sev in counts:
                counts[sev] = n
        last_run = s.scalar(select(ScanRun).where(ScanRun.finished_at.is_not(None))
                            .order_by(ScanRun.id.desc()).limit(1))
        ew_rows = s.scalars(
            select(EarlyWarning)
            .where(EarlyWarning.status.in_(("betroffen", "unklar")), EarlyWarning.severity.in_(("hoch", "mittel")),
                   EarlyWarning.duplicate_of.is_(None))
            .order_by(EarlyWarning.id.desc()).limit(5)
        ).all()
        ew_items = []
        for w in ew_rows:
            result = json.loads(w.ai_json or "{}").get("result") or {}
            ew_items.append({
                "title": w.title[:200], "link": w.link, "status": w.status,
                "exploited": w.exploited == "ja", "severity": w.severity,
                "detail": w.detail[:1200], "actions": json.loads(w.actions or "[]")[:4],
                "mitigations": (result.get("mitigations") or [])[:2],
            })
        return {
            "summary": counts,
            "run_id": last_run.id if last_run else None,
            "coverage_percent": last_run.coverage_percent if last_run else None,
            "canary_ok": (last_run.canary_status == "ok") if last_run else True,
            "early_warnings": ew_items,
        }


def compose_briefing(ctx: Context, *, include_live_if_empty: bool = False) -> dict[str, Any]:
    """Fasst alle wartenden Briefing- und Ruhezeit-Einträge zu einer ruhigen Nachricht zusammen."""
    policy = get_notify_policy(ctx)
    base_url = policy.get("base_url", "")
    with ctx.session_factory() as s:
        rows = s.scalars(
            select(NotificationEvent)
            .where(NotificationEvent.status.in_(("queued", "quiet")))
            .order_by(NotificationEvent.ts.asc(), NotificationEvent.id.asc())
        ).all()

    new_findings: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    coverage_notes: list[dict[str, Any]] = []
    quiet_notices: list[dict[str, Any]] = []
    system_errors: list[tuple[str, str]] = []
    snooze_ended: list[dict[str, Any]] = []
    resolved = reopened = changed = 0
    latest_report: dict[str, Any] | None = None
    period = "daily"

    for r in rows:
        try:
            data = json.loads(r.payload_json or "{}")
        except ValueError:
            data = {}
        if r.status == "quiet":
            quiet_notices.append({"kind": r.kind, "title": r.title, "summary": r.summary, "ts": r.ts})
        if r.kind in ("report", "scan_delta"):
            new_findings.extend(data.get("new_findings") or [])
            resolved += int(data.get("resolved_count") or 0)
            reopened += int(data.get("reopened_count") or 0)
            changed += int(data.get("changed_count") or 0)
            for pair in data.get("system_errors") or []:
                if isinstance(pair, (list, tuple)) and len(pair) == 2 and tuple(pair) not in system_errors:
                    system_errors.append((pair[0], pair[1]))
            snooze_ended.extend(data.get("snooze_ended") or [])
            for w in (data.get("early_warnings") or {}).get("affected") or []:
                warnings.append({
                    "title": w.get("title", ""), "link": w.get("link", ""), "status": "betroffen",
                    "exploited": w.get("exploited") == "ja" or w.get("exploited") is True,
                    "severity": w.get("severity", "mittel"), "detail": w.get("detail", ""),
                    "actions": w.get("actions") or [], "mitigations": w.get("mitigations") or [],
                })
            if r.kind == "report":
                latest_report = data
                if data.get("period") == "weekly":
                    period = "weekly"
        elif r.kind == "early_warning":
            warnings.extend(data.get("items") or [])
        elif r.kind == "coverage":
            coverage_notes.append(data)

    new_findings = _dedupe_findings(new_findings)
    warnings = _dedupe_warnings(warnings)
    has_changes = bool(new_findings or resolved or reopened or changed or warnings or coverage_notes
                       or quiet_notices or system_errors or snooze_ended or period == "weekly")
    has_rows = bool(rows)

    live = _live_snapshot(ctx)
    summary = (latest_report or {}).get("summary") or live["summary"]
    coverage = (latest_report or {}).get("coverage") or {}
    snoozed = (latest_report or {}).get("snoozed") or {}
    run_id = (latest_report or {}).get("run_id") or live["run_id"]
    if include_live_if_empty and not has_changes and not warnings:
        warnings = live["early_warnings"]

    # Betreff & Text
    actionable = [f for f in new_findings if f.get("severity") in ("kritisch", "hoch") and f.get("fixed_version")]
    per_new = {lvl: sum(1 for f in new_findings if f.get("severity") == lvl) for lvl in ("kritisch", "hoch", "mittel", "info")}
    bits = []
    if per_new["kritisch"]:
        bits.append(f"{per_new['kritisch']} new critical")
    if per_new["hoch"]:
        bits.append(f"{per_new['hoch']} new high")
    if per_new["mittel"] and not bits:
        bits.append(f"{per_new['mittel']} new medium")
    if warnings:
        bits.append(f"{len(warnings)} {'advisory' if len(warnings) == 1 else 'advisories'}")
    if resolved:
        bits.append(f"{resolved} resolved")
    if quiet_notices:
        bits.append(f"{len(quiet_notices)} held overnight")
    if system_errors:
        bits.append(f"{len(system_errors)} host error{'s' if len(system_errors) != 1 else ''}")

    prefix = "Weekly briefing" if period == "weekly" else "Morning briefing"
    subject = f"LabLantern · {prefix}: " + (", ".join(bits[:4]) if bits else "all quiet")

    briefing_data = {
        "period": period, "summary": summary, "per_new": per_new, "new_findings": new_findings,
        "actionable_count": len(actionable), "resolved_count": resolved, "reopened_count": reopened,
        "changed_count": changed, "warnings": warnings, "coverage_notes": coverage_notes,
        "quiet_notices": quiet_notices, "system_errors": system_errors, "snooze_ended": snooze_ended,
        "coverage": coverage, "coverage_percent": coverage.get("coverage_percent", live["coverage_percent"]),
        "snoozed": snoozed, "run_id": run_id, "queued_count": len(rows), "base_url": base_url,
    }
    body = _format_briefing_text(subject, briefing_data)
    from .mailtpl import briefing_html
    html = briefing_html(subject, briefing_data, MAX_LISTED_FINDINGS)

    return {
        "has_rows": has_rows, "has_changes": has_changes, "row_ids": [r.id for r in rows],
        "subject": subject, "body": body, "html": html, "data": briefing_data,
    }


def _format_briefing_text(subject: str, d: dict[str, Any]) -> str:
    lines = [subject, ""]
    per_new = d["per_new"]
    highlights = []
    if d["actionable_count"]:
        highlights.append(f"{d['actionable_count']} new critical/high with a fix")
    if d["resolved_count"]:
        highlights.append(f"{d['resolved_count']} resolved")
    if d["warnings"]:
        highlights.append(f"{len(d['warnings'])} early warning(s)")
    if d["quiet_notices"]:
        highlights.append(f"{len(d['quiet_notices'])} held during quiet hours")
    lines.append(" · ".join(highlights) if highlights else "Nothing new since the last briefing.")

    if d["system_errors"]:
        lines += ["", "Needs attention:"]
        lines += [f"- {name}: {err}" for name, err in d["system_errors"]]

    pool = sorted(
        (f for f in d["new_findings"] if f.get("severity") in ("kritisch", "hoch")),
        key=lambda f: (not bool(f.get("fixed_version")), f.get("severity") != "kritisch", not f.get("kev"), f.get("cve_id", "")),
    )
    if pool:
        lines += ["", f"New critical & high ({len(pool)}):"]
        for nf in pool[:12]:
            fix = f" -> {nf['fixed_version']}" if nf.get("fixed_version") else " (no fix yet)"
            kev = " [KEV]" if nf.get("kev") else ""
            lines.append(f"- [{EN.get(nf['severity'], nf['severity']).upper()}]{kev} {nf['component']} "
                         f"{nf.get('installed_version', '')}{fix} · {nf['cve_id']} on {nf.get('system_name', '?')}")
        if len(pool) > 12:
            lines.append(f"  … and {len(pool) - 12} more")

    if d["warnings"]:
        lines += ["", f"Early warnings ({len(d['warnings'])}):"]
        for w in d["warnings"][:8]:
            tag = "AFFECTED" if w.get("status") == "betroffen" else "CHECK"
            lines.append(f"- [{tag}] {w['title'][:140]}")
            for st in (w.get("actions") or [])[:2]:
                lines.append(f"  -> {st['system']}: {st['text']}" + (f" ({st['command']})" if st.get("command") else ""))

    if d["quiet_notices"]:
        lines += ["", f"Held during quiet hours ({len(d['quiet_notices'])}):"]
        for q in d["quiet_notices"][:8]:
            lines.append(f"- {q['title']}")

    if d["coverage_notes"]:
        lines += ["", "Coverage check:"]
        for note in d["coverage_notes"]:
            if note.get("headline"):
                lines.append(f"- {note['headline']}")

    s = d["summary"]
    lines += ["", f"Open totals: {s.get('kritisch', 0)} critical · {s.get('hoch', 0)} high · "
                  f"{s.get('mittel', 0)} medium · {s.get('info', 0)} info"]
    if d["base_url"]:
        lines.append(f"Open LabLantern: {d['base_url']}/")
    return "\n".join(lines)


def send_daily_briefing(ctx: Context, *, force: bool = False) -> dict[str, Any]:
    """Sendet das gesammelte Morgen-Briefing. Mit `force=True` auch manuell aus den Einstellungen."""
    policy = get_notify_policy(ctx)
    if not force and not policy["digest_enabled"]:
        return {"ok": False, "sent": False, "reason": "digest disabled"}

    from .reportpolicy import get_report_policy, set_report_policy
    rpol = get_report_policy(ctx)
    now_local = _local_now(ctx)
    paused = rpol.get("paused_until")
    is_paused = bool(paused and now_local.date() <= date.fromisoformat(paused))

    composed = compose_briefing(ctx, include_live_if_empty=force)
    row_ids = composed["row_ids"]
    has_quiet = bool(composed["data"]["quiet_notices"])

    if not force and is_paused and not has_quiet:
        if row_ids:
            _mark_batched(ctx, row_ids, reason=f"paused until {paused}")
        record_event(ctx, "briefing", "suppressed", "Morning briefing skipped",
                     reason=f"paused until {paused}")
        return {"ok": True, "sent": False, "reason": f"paused until {paused}"}

    if not force and not composed["has_changes"] and policy["digest_skip_empty"]:
        if row_ids:
            _mark_batched(ctx, row_ids, reason="nothing new")
        record_event(ctx, "briefing", "suppressed", "Morning briefing skipped",
                     reason="nothing new since last briefing")
        return {"ok": True, "sent": False, "reason": "nothing new"}

    if ctx.notifier is None:
        return {"ok": False, "sent": False, "reason": "no notification channel"}

    ok, err = ctx.notifier(composed["subject"], composed["body"], composed["html"], kind="report")
    if not ok:
        return {"ok": False, "sent": False, "reason": err or "delivery failed"}

    now = ctx.clock()
    if row_ids:
        _mark_batched(ctx, row_ids, reason="sent in morning briefing")
    with ctx.session_factory() as s:
        put_setting(s, LAST_BRIEFING_KEY, datetime.fromtimestamp(now, timezone.utc).isoformat(), raw=True)
        s.commit()
    set_report_policy(ctx, {"last_regular_sent": datetime.fromtimestamp(now, timezone.utc).isoformat()})
    return {"ok": True, "sent": True, "bundled": len(row_ids), "subject": composed["subject"]}


def _mark_batched(ctx: Context, row_ids: list[int], reason: str = "") -> None:
    now = ctx.clock()
    with ctx.session_factory() as s:
        for r in s.scalars(select(NotificationEvent).where(NotificationEvent.id.in_(row_ids))):
            r.status = "batched"
            r.delivered_at = now
            if reason:
                r.reason = reason[:300]
        s.commit()


def flush_quiet_events(ctx: Context) -> int:
    """Liefert Meldungen nach, die während der Ruhezeit zurückgehalten wurden, sobald die Ruhezeit vorbei ist.
    Wenn das Morgen-Briefing aktiviert ist und innerhalb von 90 Minuten ansteht, nimmt das Briefing sie mit."""
    policy = get_notify_policy(ctx)
    now_local = _local_now(ctx)
    if in_quiet_hours(policy, now_local):
        return 0
    if policy["digest_enabled"]:
        dh, dm = map(int, policy["digest_time"].split(":"))
        diff = (dh * 60 + dm) - (now_local.hour * 60 + now_local.minute)
        if 0 <= diff <= 90:
            return 0   # Morgen-Briefing kommt gleich, keine doppelte Mail
    with ctx.session_factory() as s:
        rows = s.scalars(
            select(NotificationEvent).where(NotificationEvent.status == "quiet").order_by(NotificationEvent.ts.asc())
        ).all()
    if not rows or ctx.notifier is None:
        return 0
    title = (rows[0].title if len(rows) == 1
             else f"LabLantern: {len(rows)} notifications held during quiet hours")
    lines = ["Held during quiet hours:"] if len(rows) > 1 else []
    for r in rows:
        lines.append(f"- {r.title}")
        if r.summary:
            for sub in r.summary.splitlines()[:3]:
                lines.append(f"  {sub}")
    kind = rows[0].kind if len(rows) == 1 and rows[0].kind in ("alert", "early_warning", "service", "coverage") else "report"
    ok, _ = ctx.notifier(title, "\n".join(lines), None, kind=kind)
    if not ok:
        return 0
    _mark_batched(ctx, [r.id for r in rows], reason="delivered after quiet hours")
    return len(rows)
