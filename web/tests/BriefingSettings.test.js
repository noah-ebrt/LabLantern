import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import BriefingSettings from '../src/components/BriefingSettings.vue'
import NotificationLog from '../src/components/NotificationLog.vue'
import { setCsrf } from '../src/api.js'

let calls, policy, logData

beforeEach(() => {
  setCsrf('tok')
  calls = []
  policy = {
    base_url: '',
    digest_enabled: true,
    digest_time: '08:00',
    digest_skip_empty: true,
    quiet_enabled: false,
    quiet_start: '22:00',
    quiet_end: '07:30',
    alert_on_known_critical: false,
    short_run_threshold: 'critical',
    early_warning_immediate: 'affected_high',
    outage_cooldown_minutes: 10,
    next_briefing: '2026-11-03T08:00:00+00:00',
    pending: { queued: 2, quiet: 0, total: 2 },
  }
  logData = {
    pending: { queued: 1, quiet: 0, total: 1 },
    events: [
      { id: 2, ts: 1793692800, kind: 'alert', status: 'sent', title: 'New critical', summary: '', reason: '', channels: ['Mail'] },
      { id: 1, ts: 1793692000, kind: 'report', status: 'queued', title: 'Daily scan #4', summary: '', reason: 'queued for briefing (08:00)', channels: [] },
    ],
  }
  vi.stubGlobal('fetch', vi.fn(async (url, init = {}) => {
    const method = init.method || 'GET'
    calls.push({ url, method, body: init.body ? JSON.parse(init.body) : null })
    const json = (b, s = 200) => new Response(JSON.stringify(b), { status: s, headers: { 'content-type': 'application/json' } })
    if (url === '/api/settings/notification-policy' && method === 'GET') return json(policy)
    if (url === '/api/settings/notification-policy' && method === 'PUT') return json({ ok: true, policy: { ...policy, ...JSON.parse(init.body) } })
    if (url === '/api/integrations/notifications/briefing-preview') return json({ subject: 'LabLantern · Morning briefing: 2 queued', html: '<h1>Morning briefing</h1>', queued_count: 2 })
    if (url === '/api/integrations/notifications/briefing-send' && method === 'POST') return json({ ok: true, bundled: 2 })
    if (url.startsWith('/api/integrations/notifications/log')) return json(logData)
    return json({}, 404)
  }))
})

afterEach(() => {
  vi.unstubAllGlobals()
  setCsrf(null)
})

describe('BriefingSettings', () => {
  it('loads delivery settings, shows queued badge, and saves updates', async () => {
    const w = mount(BriefingSettings)
    await flushPromises()
    expect(w.text()).toContain('Briefing at 08:00 · 2 queued')
    await w.get('input[name=digest_time]').setValue('07:30')
    await w.get('input[name=quiet_enabled]').setValue(true)
    await w.get('input[name=base_url]').setValue('https://lablantern.example.org')
    await w.get('select[name=short_run_threshold]').setValue('critical_with_fix')
    await w.find('form').trigger('submit')
    await flushPromises()
    const put = calls.find((c) => c.method === 'PUT')
    expect(put.body).toMatchObject({
      digest_time: '07:30',
      quiet_enabled: true,
      base_url: 'https://lablantern.example.org',
      short_run_threshold: 'critical_with_fix',
    })
  })

  it('opens briefing preview modal and can send briefing immediately', async () => {
    const w = mount(BriefingSettings)
    await flushPromises()
    await w.get('button[data-test=preview-briefing]').trigger('click')
    await flushPromises()
    expect(w.text()).toContain('LabLantern · Morning briefing: 2 queued')
    expect(w.find('iframe.preview-frame').attributes('srcdoc')).toContain('Morning briefing')
    await w.get('button[data-test=send-briefing]').trigger('click')
    await flushPromises()
    expect(calls.some((c) => c.url === '/api/integrations/notifications/briefing-send' && c.method === 'POST')).toBe(true)
  })
})

describe('NotificationLog', () => {
  it('renders recent events and filters by status', async () => {
    const w = mount(NotificationLog)
    await flushPromises()
    expect(w.findAll('.log-row')).toHaveLength(2)
    expect(w.text()).toContain('New critical')
    expect(w.text()).toContain('Daily scan #4')
    await w.get('button[data-test=log-filter-queued]').trigger('click')
    expect(w.findAll('.log-row')).toHaveLength(1)
    expect(w.text()).toContain('Daily scan #4')
  })
})
