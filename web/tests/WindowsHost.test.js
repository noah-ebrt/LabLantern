import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import HostDetailModal from '../src/components/HostDetailModal.vue'
import { setCsrf } from '../src/api.js'

let host
const json = (b, s = 200) => new Response(JSON.stringify(b), { status: s, headers: { 'content-type': 'application/json' } })
const HOST = { id: 9, name: 'host-w', host_type: 'windows', status: 'active', online: true, agent_version: '0.21.0',
  containers_expected: { expected: [], missing: [], unknown: [] }, exposed_containers: [],
  inventory: { os_name: 'Windows 11 Pro 24H2', kernel: '10.0.26100.2314', arch: 'amd64', containers: [],
    software: [{ name: '7-Zip 24.08 (x64)', version: '24.08', publisher: 'Igor Pavlov' },
      { name: 'Mozilla Firefox (x64 en-US)', version: '131.0.3', publisher: 'Mozilla' }] } }

beforeEach(() => {
  setCsrf('tok')
  host = HOST
  vi.stubGlobal('fetch', vi.fn(async (url) => {
    if (url === '/api/systems/9') return json(host)
    if (url === '/api/systems/9/commands') return json([])
    return json({}, 404)
  }))
})
afterEach(() => { vi.unstubAllGlobals(); setCsrf(null) })

const open = async () => {
  const w = mount(HostDetailModal, { props: { systemId: 9 },
    global: { stubs: { RouterLink: true, HostCoverage: true, EarlyWarningWatch: true, Modal: { template: '<div><slot /></div>' } } } })
  await flushPromises()
  return w
}

describe('windows host details', () => {
  it('lists the installed programs and leaves out the container section', async () => {
    const w = await open()
    const programs = w.get('[data-test=software]')
    expect(programs.get('summary').text()).toBe('Installed programs (2)')
    expect(programs.findAll('tbody tr').map((tr) => tr.findAll('td').map((td) => td.text()))).toEqual(
      [['7-Zip 24.08 (x64)', '24.08', 'Igor Pavlov'], ['Mozilla Firefox (x64 en-US)', '131.0.3', 'Mozilla']])
    expect(w.text()).not.toContain('Containers (')
    expect(w.text()).not.toContain('No Docker containers reported')
  })

  it('keeps the container section for a Linux host and shows no program list', async () => {
    host = { ...HOST, host_type: 'linux' }
    const w = await open()
    expect(w.text()).toContain('Containers (0)')
    expect(w.find('[data-test=software]').exists()).toBe(false)
  })
})

describe('hardware, stats and copy', () => {
  const HW_HOST = { ...HOST, host_type: 'linux', inventory: { ...HOST.inventory, software: undefined,
    hardware: { vendor: 'Example Corp', model: 'Mini PC 1', bios_vendor: 'Example BIOS', bios_version: '1.07', bios_date: '2020-01-10',
      cpu: 'Example CPU', cpu_threads: 8, memory_bytes: 8 * 2 ** 30, gpus: [{ name: 'Intel 8086:46D1', driver: 'i915' }],
      cpu_flaws: { meltdown: 'Not affected', gather_data_sampling: 'Vulnerable: No microcode' },
      updates: [{ name: 'System Firmware', kind: 'Firmware', current: '1.07', available: '1.09' }], updates_source: 'fwupd' },
    stats: { boot_time: Date.now() / 1000 - 3 * 86400, load_avg: [0.1, 0.25, 0.5], memory_available: 6 * 2 ** 30,
      disk_total: 100e9, disk_free: 60e9, last_login: { user: 'user', origin: '192.0.2.10', method: 'ssh', auth: 'publickey', at: Date.now() / 1000 - 7200 } } } }

  it('shows the basic stats, the hardware and the reboot button next to the queries', async () => {
    host = HW_HOST
    const w = await open()
    const vitals = Object.fromEntries(w.findAll('[data-test=stats] > div').map((d) => [d.get('dt').text(), d.get('dd').text()]))
    expect(vitals).toEqual({ Uptime: '3 d', 'Load 1 · 5 · 15 min': '0.10 · 0.25 · 0.50', 'Memory used': '2.0 GiB of 8.0 GiB',
      'Disk used': '40 % · 60 GB free', 'Last remote login': 'user from 192.0.2.10 · ssh/publickey · 2 h ago' })
    const spec = w.get('[data-test=hardware]')
    const rows = Object.fromEntries(spec.findAll('dt').map((dt, i) => [dt.text(), spec.findAll('dd')[i].text()]))
    expect(rows.Machine).toBe('Example Corp Mini PC 1')
    expect(rows.BIOS).toMatch(/^Example BIOS 1\.07\s*· 2020-01-10\s*over 2 years old$/)
    expect(rows.CPU).toBe('Example CPU · 8 threads')
    expect(rows.Memory).toBe('8.0 GiB')
    expect(rows.GPU).toBe('Intel 8086:46D1 · i915')
    expect(rows['Offered updates']).toBe('System Firmware 1.07 → 1.09')
    expect(rows['CPU flaws']).toContain('gather_data_sampling Vulnerable: No microcode')
    const firstBar = w.findAll('.cmd-bar')[0].text()
    expect(firstBar).toContain('Open ports')
    expect(firstBar).toContain('Reboot host…')
  })

  it('names the vendor once and folds older actions', async () => {
    host = { ...HW_HOST, inventory: { ...HW_HOST.inventory, hardware: { ...HW_HOST.inventory.hardware, vendor: 'HP', model: 'HP EliteDesk 800 G4' } } }
    const cmds = [1, 2, 3, 4, 5].map((id) => ({ id, type: 'report_now', status: 'done', created_by: 'admin', created_at: 1764990000 + id }))
    const base = fetch.getMockImplementation()
    fetch.mockImplementation(async (url) => (url === '/api/systems/9/commands' ? json(cmds) : base(url)))
    const w = await open()
    expect(w.get('[data-test=hardware] dd').text()).toBe('HP EliteDesk 800 G4')
    expect(w.findAll('.cmd-entry')).toHaveLength(3)
    await w.get('[data-test=older-actions]').trigger('click')
    expect(w.findAll('.cmd-entry')).toHaveLength(5)
  })

  it('copies host, coverage and open findings as one JSON document', async () => {
    host = HW_HOST
    const writeText = vi.fn(async () => {})
    vi.stubGlobal('navigator', { clipboard: { writeText } })
    const base = fetch.getMockImplementation()
    fetch.mockImplementation(async (url) => {
      if (url === '/api/systems/9/coverage') return json({ checks: { cpu: { status: 'fund' } } })
      if (url === '/api/findings?system_id=9&limit=1000') return json([{ id: 1, cve_id: 'CVE-2026-0001' }])
      return base(url)
    })
    const w = await open()
    await w.get('[data-test=copy-json]').trigger('click')
    await flushPromises()
    const copied = JSON.parse(writeText.mock.calls[0][0])
    expect(copied.system.inventory.hardware.cpu).toBe('Example CPU')
    expect(copied.coverage.checks.cpu.status).toBe('fund')
    expect(copied.open_findings).toEqual([{ id: 1, cve_id: 'CVE-2026-0001' }])
    expect(copied.open_findings_note).toBeUndefined()
    expect(w.text()).toContain('Copied to the clipboard.')
  })

  it('says so when copying fails instead of pretending', async () => {
    host = HW_HOST
    vi.stubGlobal('navigator', { clipboard: { writeText: vi.fn(async () => { throw new Error('denied') }) } })
    const w = await open()
    await w.get('[data-test=copy-json]').trigger('click')
    await flushPromises()
    expect(w.text()).toContain('Copy failed')
  })
})
