import logging
import re
from datetime import date, datetime, timedelta, timezone
from typing import Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger
from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from .context import Context
from .guards import Guards
from .models import put_setting, setting
from .reportpolicy import get_report_policy, set_report_policy
from .scanrun import ScanAlreadyActive, advance_collecting_runs, expire_stale_jobs, request_scan_run

log = logging.getLogger("lablantern.schedule")

SCHEDULE_KEY = "schedule.daily"
DEFAULT = {"enabled": True, "time": "03:00"}
SHORT_KEY = "schedule.short"
# Kurzlauf (PLAN Abschnitt 7): scannt mit den vorhandenen Agentendaten und frischer Datenbank, meldet nur Neues
SHORT_DEFAULT = {"enabled": True, "hours": 12}   # ein Lauf mit Grype und OSV dauert ~45 min
SHORT_HOURS = (2, 3, 4, 6, 8, 12)
_TIME = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")
TIMEZONE_KEY = "system.timezone"
DEFAULT_TZ = "UTC"


def get_timezone(ctx: Context) -> str:
    """Zeitzone des Systems (IANA-Name): gilt für den täglichen Lauf und für alle Zeitangaben in der Oberfläche."""
    with ctx.session_factory() as s:
        return setting(s, TIMEZONE_KEY, DEFAULT_TZ, raw=True)


def set_timezone(ctx: Context, name: str) -> None:
    try:
        ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        raise ValueError(f"Unknown time zone: {name}") from None
    with ctx.session_factory() as s:
        put_setting(s, TIMEZONE_KEY, name, raw=True)
        s.commit()


def get_schedule(ctx: Context) -> dict:
    with ctx.session_factory() as s:
        return {**DEFAULT, **setting(s, SCHEDULE_KEY, {})}


def set_schedule(ctx: Context, enabled: bool, time: str) -> None:
    if not _TIME.match(time):
        raise ValueError("Time must be HH:MM (24 h)")
    with ctx.session_factory() as s:
        put_setting(s, SCHEDULE_KEY, {"enabled": enabled, "time": time})
        s.commit()


def get_short_schedule(ctx: Context) -> dict:
    with ctx.session_factory() as s:
        return {**SHORT_DEFAULT, **setting(s, SHORT_KEY, {})}


def set_short_schedule(ctx: Context, enabled: bool, hours: int) -> None:
    if hours not in SHORT_HOURS:
        raise ValueError(f"Interval must be one of {', '.join(map(str, SHORT_HOURS))} hours")
    with ctx.session_factory() as s:
        put_setting(s, SHORT_KEY, {"enabled": enabled, "hours": hours})
        s.commit()


def short_hours_of_day(ctx: Context) -> list[int]:
    """Stunden der Kurzläufe: ab der Stunde des täglichen Laufs im Abstand `hours`, ohne die tägliche selbst.
    Feste Uhrzeiten statt „alle N h ab Serverstart“: vorhersehbar und als Cron in Healthchecks eintragbar."""
    hours = get_short_schedule(ctx)["hours"]
    daily_h = int(get_schedule(ctx)["time"].split(":")[0])
    return sorted((daily_h + k * hours) % 24 for k in range(1, 24 // hours))


def next_short_iso(ctx: Context) -> str | None:
    short = get_short_schedule(ctx)
    if not short["enabled"]:
        return None
    minute = int(get_schedule(ctx)["time"].split(":")[1])
    tz = ZoneInfo(get_timezone(ctx))
    now = datetime.fromtimestamp(ctx.clock(), tz=tz)
    for day in (0, 1):
        for h in short_hours_of_day(ctx):
            cand = (now + timedelta(days=day)).replace(hour=h, minute=minute, second=0, microsecond=0)
            if cand > now:
                return cand.astimezone(timezone.utc).isoformat()
    return None


def start_side_passes(ctx: Context) -> None:
    """Zum vollständigen Lauf gehören auch Produktstände und KI-Frühwarnung: beide im Hintergrund anstoßen,
    damit ihr Ergebnis im Report des Laufs steht (sie sind nach Minuten fertig, der Scan dauert länger)."""
    import threading

    from .earlywarning import run_pass
    from .products import refresh_versions

    for name, fn in (("versions", refresh_versions),
                     ("earlywarning", lambda c: run_pass(c, from_daily_run=True))):
        threading.Thread(target=_safe, args=(fn, ctx, name), daemon=True, name=name).start()


def _safe(fn, ctx: Context, name: str) -> None:
    try:
        fn(ctx)
    except Exception:
        log.exception("%s pass failed", name)


def run_short_job(ctx: Context) -> None:
    """Überspringt, wenn gerade ein Lauf aktiv ist oder der letzte erst vor kurzem begann (z. B. der tägliche)."""
    from sqlalchemy import select

    from .models import ScanRun
    from .scanrun import enqueue_scan_run

    hours = get_short_schedule(ctx)["hours"]
    with ctx.session_factory() as s:
        last = s.scalar(select(ScanRun.started_at).order_by(ScanRun.started_at.desc()).limit(1))
    if last is not None and (datetime.now(timezone.utc) - last).total_seconds() < hours * 3600 / 2:
        log.info("Short run skipped: last run started %s", last.isoformat())
        return
    try:
        run = enqueue_scan_run(ctx, "short")
        log.info("Short run queued (run #%d)", run.id)
    except ScanAlreadyActive:
        log.info("Short run skipped: a scan is already running")


def _versions(ctx: Context) -> None:
    from .products import refresh_versions

    try:
        refresh_versions(ctx)
    except Exception:
        log.exception("Version check failed")


def _coverage_check(ctx: Context) -> None:
    from .earlywarning import miss_due, run_miss_check

    try:
        with ctx.session_factory() as s:
            if not miss_due(s):
                return
        run_miss_check(ctx)
    except Exception:
        log.exception("Early warning coverage check failed")


def early_warning_times(ctx: Context) -> list[str]:
    from .earlywarning import ai_config

    with ctx.session_factory() as s:
        return ai_config(s)["pass_times"]


def last_early_warning_slot(ctx: Context) -> float | None:
    """Letzte geplante Feed-Prüfung vor jetzt (eingestellte Uhrzeiten und der vollständige Lauf), als Zeitstempel."""
    times = list(early_warning_times(ctx))
    sched = get_schedule(ctx)
    if sched["enabled"]:
        times.append(sched["time"])
    tz = ZoneInfo(get_timezone(ctx))
    now = datetime.fromtimestamp(ctx.clock(), tz=tz)
    slots = [(now - timedelta(days=day)).replace(hour=int(t[:2]), minute=int(t[3:]), second=0, microsecond=0)
             for t in times for day in (0, 1)]
    past = [x for x in slots if x <= now]
    return max(past).timestamp() if past else None


def _early_warnings(ctx: Context) -> None:
    from .earlywarning import pass_due, run_pass

    try:
        with ctx.session_factory() as s:
            if not pass_due(s):
                return
        run_pass(ctx)
    except Exception:
        log.exception("Early warning pass failed")


def _early_warnings_catchup(ctx: Context) -> None:
    """Nach einem Neustart: lag eine Feed-Prüfung in der Zeit, in der der Server nicht lief, jetzt nachholen."""
    from .earlywarning import STATE_KEY, run_pass

    try:
        with ctx.session_factory() as s:
            last = (setting(s, STATE_KEY) or {}).get("at") or 0
        slot = last_early_warning_slot(ctx)
        if slot is not None and last < slot:   # seit der letzten geplanten Prüfung lief keine
            run_pass(ctx)
    except Exception:
        log.exception("Early warning pass failed")


def next_run_iso(ctx: Context) -> str | None:
    sched = get_schedule(ctx)
    if not sched["enabled"]:
        return None
    tz = ZoneInfo(get_timezone(ctx))
    now = datetime.fromtimestamp(ctx.clock(), tz=tz)
    hour, minute = map(int, sched["time"].split(":"))
    nxt = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if nxt <= now:
        nxt += timedelta(days=1)   # Wanduhr-Arithmetik: bleibt bei Sommerzeitwechsel auf HH:MM
    return nxt.astimezone(timezone.utc).isoformat()


def run_daily_job(ctx: Context) -> None:
    try:
        run = request_scan_run(ctx, "scheduled")
        log.info("Daily scan queued (run #%d)", run.id)
    except ScanAlreadyActive:
        log.warning("Daily scan skipped: a scan is already running")
        return
    start_side_passes(ctx)


def next_briefing_iso(ctx: Context) -> str | None:
    from .briefing import get_notify_policy
    npol = get_notify_policy(ctx)
    if not npol["digest_enabled"]:
        return None
    tz = ZoneInfo(get_timezone(ctx))
    now = datetime.fromtimestamp(ctx.clock(), tz=tz)
    hour, minute = map(int, npol["digest_time"].split(":"))
    nxt = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if nxt <= now:
        nxt += timedelta(days=1)
    return nxt.astimezone(timezone.utc).isoformat()


def _daily_briefing(ctx: Context) -> None:
    from .briefing import send_daily_briefing

    try:
        send_daily_briefing(ctx)
    except Exception:
        log.exception("Daily briefing failed")


def _maintenance(ctx: Context) -> None:
    try:
        advance_collecting_runs(ctx)
        expire_stale_jobs(ctx)
        from .briefing import flush_quiet_events
        flush_quiet_events(ctx)
        from sqlalchemy import delete
        from .models import EnrollmentToken, SessionRow
        now = ctx.clock()
        with ctx.session_factory() as s:
            r1 = s.execute(delete(SessionRow).where(SessionRow.expires_at < now))
            r2 = s.execute(delete(EnrollmentToken).where(EnrollmentToken.expires_at < now))
            if r1.rowcount or r2.rowcount:
                s.commit()
    except Exception:
        log.exception("Maintenance run failed")


def _release_sync(ctx: Context) -> None:
    from .releases import check_releases

    try:
        status = check_releases(ctx)
        if not status["ok"]:
            log.info("Agent release sync skipped: %s", status["error"])
    except Exception:
        log.exception("Agent release sync failed")


def apply_schedule(scheduler: BackgroundScheduler, ctx: Context) -> None:
    sched = get_schedule(ctx)
    for job in scheduler.get_jobs():
        if job.id in ("daily-scan", "short-scan", "daily-briefing") or job.id.startswith("early-warnings-"):
            scheduler.remove_job(job.id)
    # Morgen-Briefing zur eingestellten Uhrzeit
    from .briefing import get_notify_policy
    npol = get_notify_policy(ctx)
    if npol["digest_enabled"]:
        bh, bm = map(int, npol["digest_time"].split(":"))
        scheduler.add_job(_daily_briefing, CronTrigger(hour=bh, minute=bm, timezone=ZoneInfo(get_timezone(ctx))),
                          args=[ctx], id="daily-briefing", max_instances=1, coalesce=True, misfire_grace_time=3600)
    # KI-Frühwarnung zu den eingestellten Uhrzeiten; der vollständige Lauf stößt seine eigene an
    for i, t in enumerate(early_warning_times(ctx)):
        scheduler.add_job(_early_warnings, CronTrigger(hour=int(t[:2]), minute=int(t[3:]), timezone=ZoneInfo(get_timezone(ctx))),
                          args=[ctx], id=f"early-warnings-{i}", max_instances=1, coalesce=True, misfire_grace_time=3600)
    from .watchdog import get_config as watchdog_config
    hb_job = scheduler.get_job("watchdog-heartbeat")
    if hb_job:
        # Preserve an existing near-future startup delay when rescheduling at boot
        prev_next = hb_job.next_run_time
        scheduler.reschedule_job("watchdog-heartbeat", trigger="interval", minutes=watchdog_config(ctx)["heartbeat_minutes"])
        if prev_next is not None and prev_next < datetime.now(timezone.utc) + timedelta(seconds=30):
            hb_job.modify(next_run_time=prev_next)
    hour, minute = map(int, sched["time"].split(":"))
    short = get_short_schedule(ctx)
    if short["enabled"]:
        scheduler.add_job(run_short_job, CronTrigger(hour=",".join(map(str, short_hours_of_day(ctx))), minute=minute,
                                                     timezone=ZoneInfo(get_timezone(ctx))),
                          args=[ctx], id="short-scan", max_instances=1, coalesce=True, misfire_grace_time=1800)
    if not sched["enabled"]:
        return
    scheduler.add_job(run_daily_job, CronTrigger(hour=hour, minute=minute, timezone=ZoneInfo(get_timezone(ctx))),
                      args=[ctx], id="daily-scan", max_instances=1, misfire_grace_time=3600,
                      coalesce=True)


def _heartbeat(ctx: Context) -> None:
    from .watchdog import heartbeat

    try:
        heartbeat(ctx)
    except Exception:
        log.exception("Watchdog heartbeat failed")


def build_scheduler(ctx: Context) -> BackgroundScheduler:
    scheduler = BackgroundScheduler(timezone="UTC")
    scheduler.add_job(_maintenance, "interval", seconds=60, args=[ctx], id="maintenance",
                      max_instances=1, coalesce=True)
    # agent-sign läuft bei jedem `docker compose up`; ein neues Release ist so binnen einer Minute ausgeliefert
    scheduler.add_job(_release_sync, "interval", minutes=1, args=[ctx], id="release-sync",
                      max_instances=1, coalesce=True,
                      next_run_time=datetime.now(timezone.utc) + timedelta(seconds=30))
    # Herzschlag an den Offsite-Wächter (tut nichts, solange keine Ping-URL hinterlegt ist)
    scheduler.add_job(_heartbeat, "interval", minutes=5, args=[ctx], id="watchdog-heartbeat",
                      max_instances=1, coalesce=True, next_run_time=datetime.now(timezone.utc) + timedelta(seconds=20))
    # Produktstände (Registry, EOL, NPM) wie früher image-check alle 6 h; der erste Durchgang kurz nach dem Start
    from .products import INTERVAL_HOURS
    scheduler.add_job(_versions, "interval", hours=INTERVAL_HOURS, args=[ctx], id="versions",
                      max_instances=1, coalesce=True, next_run_time=datetime.now(timezone.utc) + timedelta(minutes=2))
    # KI-Frühwarnung: die Uhrzeiten setzt apply_schedule; hier nur das Nachholen einer verpassten nach dem Start
    # (ohne KI-Anbieter wird alles `unklar`, nie still übergangen)
    scheduler.add_job(_early_warnings_catchup, "date", args=[ctx], id="early-warnings-catchup",
                      run_date=datetime.now(timezone.utc) + timedelta(minutes=5))
    # Wöchentliche Abdeckungsprüfung (KEV, GitHub-Advisories); der Takt prüft nur, ob sie fällig ist
    scheduler.add_job(_coverage_check, "interval", hours=6, args=[ctx], id="coverage-check",
                      max_instances=1, coalesce=True, next_run_time=datetime.now(timezone.utc) + timedelta(minutes=30))
    apply_schedule(scheduler, ctx)
    return scheduler


class ScheduleIn(BaseModel):
    enabled: bool
    time: str


class ShortScheduleIn(BaseModel):
    enabled: bool
    hours: int


class ReportPolicyIn(BaseModel):
    frequency: Literal["daily", "weekly", "on_change"] = "daily"
    weekday: int = Field(default=0, ge=0, le=6)   # 0 = Montag
    paused_until: date | None = None


class TimezoneIn(BaseModel):
    timezone: str


class NotificationPolicyIn(BaseModel):
    base_url: str = Field(default="", max_length=300)
    digest_enabled: bool = True
    digest_time: str = "08:00"
    digest_skip_empty: bool = True
    quiet_enabled: bool = False
    quiet_start: str = "22:00"
    quiet_end: str = "07:30"
    alert_on_known_critical: bool = False
    short_run_threshold: Literal["critical", "critical_with_fix", "high"] = "critical"
    early_warning_immediate: Literal["exploited", "affected_high", "high", "all"] = "affected_high"
    outage_cooldown_minutes: int = Field(default=10, ge=0, le=1440)


def build_schedule_router(ctx: Context, guards: Guards) -> APIRouter:
    from fastapi import HTTPException

    router = APIRouter(prefix="/settings")

    @router.get("/schedule", dependencies=[Depends(guards.require_session)])
    def read():
        return {**get_schedule(ctx), "timezone": get_timezone(ctx), "next_run": next_run_iso(ctx)}

    @router.put("/schedule")
    def write(body: ScheduleIn, found=Depends(guards.require_admin)):
        try:
            set_schedule(ctx, body.enabled, body.time)
        except ValueError as e:
            raise HTTPException(422, str(e)) from None
        with ctx.session_factory() as s:
            ctx.audit(s, found[0].username, "settings.schedule",
                      f"daily run {'on' if body.enabled else 'off'}, {body.time} {get_timezone(ctx)}")
            s.commit()
        if ctx.on_schedule_change:
            ctx.on_schedule_change()
        return {"ok": True}

    @router.get("/short-schedule", dependencies=[Depends(guards.require_session)])
    def read_short():
        from .scanrun import REPORT_INTERVAL
        # agent_report_minutes: so oft melden die Agenten von sich aus (der Kurzlauf scannt höchstens so alte Daten)
        return {**get_short_schedule(ctx), "choices": list(SHORT_HOURS), "hours_of_day": short_hours_of_day(ctx),
                "next_run": next_short_iso(ctx), "agent_report_minutes": REPORT_INTERVAL // 60}

    @router.put("/short-schedule")
    def write_short(body: ShortScheduleIn, found=Depends(guards.require_admin)):
        try:
            set_short_schedule(ctx, body.enabled, body.hours)
        except ValueError as e:
            raise HTTPException(422, str(e)) from None
        with ctx.session_factory() as s:
            ctx.audit(s, found[0].username, "settings.short_schedule",
                      f"short run {'on' if body.enabled else 'off'}, every {body.hours} h")
            s.commit()
        if ctx.on_schedule_change:
            ctx.on_schedule_change()
        return {"ok": True}

    @router.get("/report-policy", dependencies=[Depends(guards.require_session)])
    def read_report_policy():
        p = get_report_policy(ctx)
        return {k: p[k] for k in ("frequency", "weekday", "paused_until", "last_regular_sent")}

    @router.put("/report-policy")
    def write_report_policy(body: ReportPolicyIn, found=Depends(guards.require_admin)):
        until = body.paused_until.isoformat() if body.paused_until else None
        set_report_policy(ctx, {"frequency": body.frequency, "weekday": body.weekday, "paused_until": until})
        with ctx.session_factory() as s:
            ctx.audit(s, found[0].username, "settings.report_policy",
                      f"report {body.frequency}" + (f" on weekday {body.weekday}" if body.frequency == "weekly" else "")
                      + (f", paused until {until}" if until else ""))
            s.commit()
        return {"ok": True}

    @router.get("/notification-policy", dependencies=[Depends(guards.require_session)])
    def read_notification_policy():
        from .briefing import LAST_BRIEFING_KEY, get_notify_policy, pending_counts
        with ctx.session_factory() as s:
            last = setting(s, LAST_BRIEFING_KEY, raw=True)
        return {**get_notify_policy(ctx), "next_briefing": next_briefing_iso(ctx),
                "pending": pending_counts(ctx), "last_briefing": last}

    @router.put("/notification-policy")
    def write_notification_policy(body: NotificationPolicyIn, found=Depends(guards.require_admin)):
        from .briefing import set_notify_policy
        try:
            merged = set_notify_policy(ctx, body.model_dump())
        except ValueError as e:
            raise HTTPException(422, str(e)) from None
        with ctx.session_factory() as s:
            detail = (f"briefing {'on ' + merged['digest_time'] if merged['digest_enabled'] else 'off'}, "
                      f"quiet {'on ' + merged['quiet_start'] + '-' + merged['quiet_end'] if merged['quiet_enabled'] else 'off'}, "
                      f"short={merged['short_run_threshold']}, ew={merged['early_warning_immediate']}, "
                      f"cooldown={merged['outage_cooldown_minutes']}m")
            ctx.audit(s, found[0].username, "settings.notification_policy", detail)
            s.commit()
        if ctx.on_schedule_change:
            ctx.on_schedule_change()
        return {"ok": True, "policy": merged, "next_briefing": next_briefing_iso(ctx)}

    @router.get("/timezone", dependencies=[Depends(guards.require_session)])
    def read_timezone():
        return {"timezone": get_timezone(ctx)}

    @router.put("/timezone")
    def write_timezone(body: TimezoneIn, found=Depends(guards.require_admin)):
        try:
            set_timezone(ctx, body.timezone)
        except ValueError as e:
            raise HTTPException(422, str(e)) from None
        with ctx.session_factory() as s:
            ctx.audit(s, found[0].username, "settings.timezone", f"time zone {body.timezone}")
            s.commit()
        if ctx.on_schedule_change:
            ctx.on_schedule_change()
        return {"ok": True}

    return router
