from datetime import datetime, timedelta, timezone

import pytest

from app import notify as notify_mod
from app.briefing import (
    compose_briefing,
    flush_quiet_events,
    get_notify_policy,
    hold_for_quiet,
    in_quiet_hours,
    list_events,
    pending_counts,
    queue_for_briefing,
    scan_run_is_urgent,
    send_daily_briefing,
    set_notify_policy,
    short_run_is_notable,
)
from app.health import HealthEngine, ProbeResult
from app.models import HealthCheck, HealthMonitor
from app.reportpolicy import report_decision, set_report_policy
from app.scanrun import claim_job, enqueue_scan_run, process_scan_result
from test_scan_flow import Notes, make_system, raw, result


def scheduled_run(ctx, systems):
    enqueue_scan_run(ctx, "scheduled")
    job = claim_job(ctx)
    return process_scan_result(ctx, job["id"], result(systems))


def short_run(ctx, systems):
    enqueue_scan_run(ctx, "short")
    job = claim_job(ctx)
    return process_scan_result(ctx, job["id"], result(systems))


def test_stale_open_critical_respects_report_policy_while_new_critical_escalates(env):
    ctx = env.app.state.ctx
    ctx.notifier = Notes()
    set_notify_policy(ctx, {"digest_enabled": False, "alert_on_known_critical": False})
    set_report_policy(ctx, {"frequency": "on_change"})
    sid = make_system(ctx)

    # First run: NEW critical -> immediate alert
    first = scheduled_run(ctx, [(sid, [raw(kev=True, cvss=9.8, cve="CVE-2026-0001")], None)])
    assert first.notify_status == "sent" and ctx.notifier.kinds == ["alert"]

    # Second run: same critical still open, nothing new -> skipped (no daily re-alert spam)
    second = scheduled_run(ctx, [(sid, [raw(kev=True, cvss=9.8, cve="CVE-2026-0001")], None)])
    assert second.notify_status == "skip: no change" and len(ctx.notifier.sent) == 1

    # Opt-in legacy mode: alert_on_known_critical=True re-alerts every day
    set_notify_policy(ctx, {"alert_on_known_critical": True})
    third = scheduled_run(ctx, [(sid, [raw(kev=True, cvss=9.8, cve="CVE-2026-0001")], None)])
    assert third.notify_status == "sent" and ctx.notifier.kinds[-1] == "alert"


def test_short_run_thresholds():
    base = {"status": "success", "canary_ok": True, "db_ok": True, "system_errors": [], "new_findings": []}
    high_only = {**base, "new_findings": [{"severity": "hoch", "fixed_version": "1.2"}]}
    crit_nofix = {**base, "new_findings": [{"severity": "kritisch", "fixed_version": "", "kev": False}]}
    crit_fix = {**base, "new_findings": [{"severity": "kritisch", "fixed_version": "2.0", "kev": False}]}
    assert not short_run_is_notable(high_only, threshold="critical")
    assert short_run_is_notable(high_only, threshold="high")
    assert short_run_is_notable(crit_nofix, threshold="critical")
    assert not short_run_is_notable(crit_nofix, threshold="critical_with_fix")
    assert short_run_is_notable(crit_fix, threshold="critical_with_fix")


def test_morning_briefing_bundles_short_run_daily_report_and_warnings_into_one_mail(env):
    ctx = env.app.state.ctx
    ctx.notifier = Notes()
    set_notify_policy(ctx, {"digest_enabled": True, "digest_time": "08:00", "base_url": "https://lablantern.example.org"})
    sid = make_system(ctx)

    # Short run finds a new high vulnerability (with fix) -> queued for morning briefing instead of interrupting
    r1 = short_run(ctx, [(sid, [raw(cve="CVE-2026-1111", cvss=9.2, fixed="2.1.0")], None)])
    assert r1.notify_status == "queued for briefing (08:00)" and ctx.notifier.sent == []

    # Daily scan resolves nothing new -> queued for morning briefing
    r2 = scheduled_run(ctx, [(sid, [raw(cve="CVE-2026-1111", cvss=9.2, fixed="2.1.0")], None)])
    assert r2.notify_status == "queued for briefing (08:00)" and ctx.notifier.sent == []

    # Medium early warning queued too
    queue_for_briefing(ctx, "early_warning", "Router firmware advisory", "host-a affected", {
        "items": [{"title": "Router firmware advisory", "link": "https://vendor.example.org/adv", "status": "betroffen",
                   "exploited": False, "severity": "mittel", "detail": "router on host-a: 1.0",
                   "actions": [{"system": "host-a", "text": "Update to 1.1", "command": "apt upgrade"}],
                   "mitigations": []}]
    })
    assert pending_counts(ctx)["queued"] == 3

    # Morning briefing delivers ONE unified email with deep links and marks queue as batched
    res = send_daily_briefing(ctx)
    assert res["sent"] is True and res["bundled"] == 3
    assert len(ctx.notifier.sent) == 1 and ctx.notifier.kinds == ["report"]
    title, body = ctx.notifier.sent[0]
    html = ctx.notifier.html[0]
    assert "Morning briefing" in title and "1 new high" in title and "1 advisory" in title
    assert "CVE-2026-1111" in body and "Router firmware advisory" in body
    assert "Action needed · fix available" in html
    assert "https://lablantern.example.org/funde" in html
    assert "https://lablantern.example.org/einstellungen?tab=alerts" in html
    assert pending_counts(ctx)["total"] == 0


def test_briefing_skips_quiet_day_when_skip_empty_enabled(env):
    ctx = env.app.state.ctx
    ctx.notifier = Notes()
    set_notify_policy(ctx, {"digest_enabled": True, "digest_skip_empty": True})
    sid = make_system(ctx)
    scheduled_run(ctx, [(sid, [], None)])
    res = send_daily_briefing(ctx)
    assert res["sent"] is False and res["reason"] == "nothing new"
    assert ctx.notifier.sent == []
    events = list_events(ctx)
    assert any(e["status"] == "suppressed" and "nothing new" in e["reason"] for e in events)


def test_quiet_hours_overnight_and_flush(env):
    ctx = env.app.state.ctx
    ctx.notifier = Notes()
    pol = {"quiet_enabled": True, "quiet_start": "22:00", "quiet_end": "07:30"}
    assert in_quiet_hours(pol, datetime(2026, 11, 2, 23, 15, tzinfo=timezone.utc)) is True
    assert in_quiet_hours(pol, datetime(2026, 11, 3, 6, 45, tzinfo=timezone.utc)) is True
    assert in_quiet_hours(pol, datetime(2026, 11, 3, 7, 30, tzinfo=timezone.utc)) is False
    assert in_quiet_hours(pol, datetime(2026, 11, 3, 14, 0, tzinfo=timezone.utc)) is False

    # Set clock to 10:00 UTC (outside quiet hours, >90m past 08:00 digest)
    env.clock.t = datetime(2026, 11, 3, 10, 0, tzinfo=timezone.utc).timestamp()
    set_notify_policy(ctx, {**pol, "digest_enabled": False})
    hold_for_quiet(ctx, "service", "LabLantern: early warning has a problem", "- Feed unreachable", {})
    assert pending_counts(ctx)["quiet"] == 1
    assert flush_quiet_events(ctx) == 1
    assert len(ctx.notifier.sent) == 1 and ctx.notifier.kinds == ["service"]
    assert pending_counts(ctx)["quiet"] == 0


def test_outage_flapping_cooldown_suppresses_rapid_repeats(env):
    ctx = env.app.state.ctx
    ctx.notifier = Notes()
    set_notify_policy(ctx, {"outage_cooldown_minutes": 10})
    with ctx.session_factory() as s:
        m = HealthMonitor(name="host-a", slug="host-a", host="192.0.2.10", critical=True, state="up")
        s.add(m)
        s.flush()
        s.add(HealthCheck(monitor_id=m.id, kind="ping", interval_s=30, retry_s=10, timeout_s=2, fails_down=1))
        s.commit()

    class SyncExec:
        def submit(self, fn, *a, **k):
            fn(*a, **k)

    engine = HealthEngine(ctx, executor=SyncExec())
    # First outage + recovery: both sent
    engine._alert([(m, "up", "down")])
    engine._alert([(m, "down", "up")])
    assert len(ctx.notifier.sent) == 2

    # Second outage 2 minutes later (inside 10 min cooldown): both down & matching recovery suppressed
    env.clock.advance(120)
    engine._alert([(m, "up", "down")])
    engine._alert([(m, "down", "up")])
    assert len(ctx.notifier.sent) == 2
    assert any(e["status"] == "suppressed" and "flapping cooldown" in e["reason"] for e in list_events(ctx))

    # After 10+ minutes: alerts resume
    env.clock.advance(601)
    engine._alert([(m, "up", "down")])
    assert len(ctx.notifier.sent) == 3


def test_ntfy_gets_click_url_and_compact_push_strips_ascii_wall(env, monkeypatch):
    ctx = env.app.state.ctx
    set_notify_policy(ctx, {"base_url": "https://lablantern.example.org"})
    notify_mod.save_channels(ctx, [{"name": "Phone", "url": "ntfys://ntfy.sh/topic"}])
    seen_urls = []
    monkeypatch.setattr(notify_mod, "send_notification", lambda urls, *a, **k: seen_urls.append(urls) or (True, None))
    notify_mod.notify_via_apprise(ctx, "Alert", "Body", kind="alert")
    assert seen_urls == [["ntfys://ntfy.sh/topic?priority=high&click=https%3A%2F%2Flablantern.example.org%2Ffunde"]]

    long_report = "\n".join([
        "lablantern run #1 (scheduled) – status: success",
        "=" * 60,
        "Canary test: green – ok",
        "Scanner database: fresh",
        "Open findings by severity:",
        "  critical: 1   high: 2   medium: 0   info: 0",
    ])
    compact = notify_mod.compact_push_body(long_report)
    assert "====" not in compact and "Canary test: green" not in compact and "critical: 1" in compact


def test_notification_policy_preview_send_and_log_endpoints(admin):
    env, client, h = admin
    ctx = env.app.state.ctx
    ctx.notifier = Notes()

    got = client.get("/api/settings/notification-policy").json()
    assert got["digest_enabled"] is True and got["digest_time"] == "08:00" and got["short_run_threshold"] == "critical"

    # Rejects invalid URL / time
    assert client.put("/api/settings/notification-policy", json={"base_url": "javascript:alert(1)"}, headers=h).status_code == 422
    assert client.put("/api/settings/notification-policy", json={"digest_time": "25:99"}, headers=h).status_code == 422

    # Valid update
    r = client.put("/api/settings/notification-policy", json={
        "base_url": "https://lablantern.example.org/",
        "digest_enabled": True, "digest_time": "07:45", "digest_skip_empty": False,
        "quiet_enabled": True, "quiet_start": "22:30", "quiet_end": "07:00",
        "alert_on_known_critical": False, "short_run_threshold": "critical_with_fix",
        "early_warning_immediate": "exploited", "outage_cooldown_minutes": 15,
    }, headers=h)
    assert r.status_code == 200 and r.json()["policy"]["base_url"] == "https://lablantern.example.org"

    # Preview endpoint works even with empty queue
    prev = client.get("/api/integrations/notifications/briefing-preview").json()
    assert "Morning briefing" in prev["subject"] and "https://lablantern.example.org/" in prev["html"]

    # Manual send briefing endpoint
    sent = client.post("/api/integrations/notifications/briefing-send", headers=h).json()
    assert sent["ok"] is True and len(ctx.notifier.sent) == 1

    # Config document round-trip includes notification_policy
    doc = client.get("/api/settings/config").json()
    assert doc["notification_policy"]["digest_time"] == "07:45"
    assert doc["notification_policy"]["outage_cooldown_minutes"] == 15

    # Log endpoint returns recorded events
    log_res = client.get("/api/integrations/notifications/log").json()
    assert "events" in log_res and "pending" in log_res


def test_daily_side_pass_defers_non_exploited_advisories_but_alerts_exploited(env):
    from app import earlywarning as ew
    from test_earlywarning import Claude, TAILWORM, TAILWORM_FACTS, pi_host, use

    ctx = env.app.state.ctx
    ctx.notifier = Notes()
    set_notify_policy(ctx, {"digest_enabled": True, "early_warning_immediate": "affected_high"})
    make_system(ctx, name="host-a")
    # Put tailscale in manual watched products so prefilter matches without pi_host fixture
    from app.models import put_setting
    with ctx.session_factory() as s:
        put_setting(s, ew.PRODUCTS_KEY, [{"name": "Tailscale", "version": "1.104.2"}])
        s.commit()

    # Non-exploited advisory during daily run side-pass -> queued for morning briefing, NOT double-emailed at 03:00
    use(ctx, Claude(tool_input={**TAILWORM_FACTS, "exploited": "no"}))
    state = ew.run_pass(ctx, fetch=lambda url: ew.parse_feed(TAILWORM), from_daily_run=True)
    assert state["notified"] == 0 and ctx.notifier.sent == []
    assert pending_counts(ctx)["queued"] == 1

    # Actively exploited advisory during daily run side-pass -> interrupts immediately!
    use(ctx, Claude(tool_input={**TAILWORM_FACTS, "exploited": "yes"}))
    feed2 = TAILWORM.replace(b"thn-1", b"thn-exploited").replace(b"Tailworm: 11 Tailscale Flaws", b"Active Tailscale 0-day")
    state2 = ew.run_pass(ctx, fetch=lambda url: ew.parse_feed(feed2), from_daily_run=True)
    assert state2["notified"] == 1 and len(ctx.notifier.sent) == 1

