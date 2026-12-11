<script setup>
import { computed, onMounted, ref } from 'vue'
import { api } from '../api.js'
import { signedCommand } from '../commands.js'
import { ACTION_LABELS } from '../labels.js'
import { useLive } from '../live.js'
import { diskLabel, fmtBytes } from '../storage.js'
import { fmtClockSec, hoursSince, timeAgo } from '../time.js'
import EarlyWarningWatch from './EarlyWarningWatch.vue'
import HostCoverage from './HostCoverage.vue'
import Modal from './Modal.vue'
import StorageView from './StorageView.vue'

// Host-Popup (Inventar, Befehle, Neustart/Update); genutzt von Systeme und Übersicht
const props = defineProps({ systemId: { type: Number, required: true } })
const emit = defineEmits(['close', 'changed'])

const system = ref(null)
// Windows-Agent: meldet und aktualisiert sich nur, kennt weder Neustart noch Abfragen
const windows = computed(() => system.value?.host_type === 'windows')
const update = ref(null)
const loading = ref(true)
const error = ref('')

// Befehle an den Agenten (feste Liste; der Agent prüft sie selbst noch einmal)
const QUERIES = [
  { id: 'uptime', label: 'Uptime' },
  { id: 'disk_usage', label: 'Disk usage' },
  { id: 'failed_units', label: 'Failed services' },
  { id: 'listening_ports', label: 'Open ports' },
]
const commands = ref([])
const cmdError = ref('')
const scanMsg = ref('')
const scanningHost = ref(false)
const copyState = ref('')
const FINDINGS_MAX = 1000

const RECENT_SHOWN = 3   // ältere Befehle erst auf Wunsch: Das Protokoll schob sonst Hardware und Container aus dem Blick
const allCommands = ref(false)
const shownCommands = computed(() => (allCommands.value ? commands.value : commands.value.slice(0, RECENT_SHOWN)))
const active = computed(() => system.value?.status === 'active' && system.value.host_type !== 'collector')

const hw = computed(() => system.value?.inventory?.hardware)
const stats = computed(() => system.value?.inventory?.stats)
const uptime = (bootTime) => { const h = hoursSince(bootTime); return h < 48 ? `${Math.floor(h)} h` : `${Math.floor(h / 24)} d` }
// Arbeitsspeicher binär und mit einer Stelle: Linux meldet nutzbaren Speicher, 16 GiB verbaut zeigen sich als 15.5 GiB
const ram = (bytes) => `${(bytes / 2 ** 30).toFixed(1)} GiB`
const memoryUsed = computed(() => (hw.value?.memory_bytes && stats.value?.memory_available ? hw.value.memory_bytes - stats.value.memory_available : null))
const diskUsed = computed(() => (stats.value?.disk_total ? Math.round((1 - stats.value.disk_free / stats.value.disk_total) * 100) : null))
// "HP" und "HP EliteDesk 800" nicht doppelt nennen
const machine = computed(() => {
  const { vendor = '', model = '' } = hw.value || {}
  return vendor && model.toLowerCase().startsWith(vendor.toLowerCase()) ? model : [vendor, model].filter(Boolean).join(' ')
})
// Nur ein Hinweis: Ob es ein neueres BIOS gibt, weiß der Hersteller (Ausbau B), nicht die Plattform
const biosOld = computed(() => !!hw.value?.bios_date && !hw.value.virtual && hoursSince(hw.value.bios_date) > 2 * 8766)
const versions = ref(null)       // Zeile je Image aus /api/versions (Registry-Abgleich)
const containerMsg = ref('')

// Soll/Ist und Internet-Erreichbarkeit je Container
const diff = computed(() => system.value?.containers_expected || { missing: [], unknown: [], expected: [] })
const exposed = computed(() => new Set(system.value?.exposed_containers || []))
// Von NPM bzw. der FRITZ!Box erkannt: gilt ohne Haken, von Hand nicht abwählbar
const autoExposed = computed(() => system.value?.exposed_auto || {})
const viaTexts = (name) => system.value?.exposed_via?.[name] || autoExposed.value[name] || []
function containerState(c) {
  if (diff.value.unknown.includes(c.name)) return { cls: 'warning', text: 'unexpected' }
  if (c.state !== 'running') return { cls: 'neutral', text: c.state }
  return { cls: 'ok', text: 'running' }
}
// Digests kürzen (der volle Wert steht im Tooltip), sonst schiebt ein sha256 die Tabelle aus dem Dialog
const shortImage = (img) => (img || '').replace(/(sha256:[0-9a-f]{12})[0-9a-f]{52}/, '$1…')
const versionOf = (c) => versions.value?.rows?.find((r) => r.containers.includes(c.name))
const VERSION_BADGE = { current: 'ok', outdated: 'danger', 'newer-version': 'warning', unknown: 'danger', pending: 'neutral', local: 'neutral' }
const VERSION_TEXT = { current: 'current', outdated: 'outdated', 'newer-version': 'newer version', unknown: 'not checkable', pending: 'queued', local: 'built locally' }

async function rescanHost() {
  scanningHost.value = true
  cmdError.value = ''
  scanMsg.value = ''
  try {
    const run = await api.post(`/api/systems/${props.systemId}/scan`, { fresh: true })
    scanMsg.value = `Rescan #${run.id} started (${run.status}).`
  } catch (e) {
    cmdError.value = e.message
  } finally {
    scanningHost.value = false
  }
}

async function acceptContainers() {
  if (!confirm('Use the containers running right now as the expected state of this host?')) return
  containerMsg.value = ''
  try {
    await api.post(`/api/systems/${props.systemId}/containers/expected`)
    await refresh()
  } catch (e) {
    containerMsg.value = e.message
  }
}

async function toggleExposed(name) {
  const next = new Set(exposed.value)
  next.has(name) ? next.delete(name) : next.add(name)
  containerMsg.value = ''
  try {
    await api.put(`/api/systems/${props.systemId}/exposed`, { containers: [...next] })
    await refresh()
  } catch (e) {
    containerMsg.value = e.message
  }
}

function commandLabel(c) {
  if (c.type === 'report_now') return 'Report now'
  if (c.type === 'reboot') return 'Reboot'
  if (c.type === 'update_agent') return `Update agent to v${c.params?.version}`
  return QUERIES.find((q) => q.id === c.params?.name)?.label || c.params?.name
}

const busy = (s) => !!s?.pending_action
const busyLabel = (s) => ACTION_LABELS[s?.pending_action] || ''

// Neue Ergebnisse kommen per Live-Update (Thema "commands"), kein Nachfragen im Takt
async function loadCommands() {
  try {
    commands.value = await api.get(`/api/systems/${props.systemId}/commands`)
  } catch (e) {
    cmdError.value = e.message
  }
}

async function refresh() {
  try {
    system.value = await api.get(`/api/systems/${props.systemId}`)
  } catch (e) {
    if (e.status === 404) emit('close')   // System wurde gelöscht
    else error.value = e.message
  }
}

// Alles, was LabLantern über den Host weiß, in einem Stück: Inventar, Abdeckung, Versionen, Befehle, offene Funde
async function copyJson() {
  try {
    const [coverage, findings] = await Promise.all([api.get(`/api/systems/${props.systemId}/coverage`),
      api.get(`/api/findings?system_id=${props.systemId}&limit=${FINDINGS_MAX}`)])
    const data = { system: system.value, coverage, versions: versions.value, recent_actions: commands.value, open_findings: findings,
      ...(findings.length === FINDINGS_MAX ? { open_findings_note: `only the ${FINDINGS_MAX} most severe` } : {}) }
    await navigator.clipboard.writeText(JSON.stringify(data, null, 2))
    copyState.value = 'Copied to the clipboard.'
  } catch (e) {
    copyState.value = `Copy failed: ${e.message}`
  }
}

async function sendCommand(type, query = null) {
  cmdError.value = ''
  try {
    await api.post(`/api/systems/${props.systemId}/commands`, query ? { type, query } : { type })
    await loadCommands()
  } catch (e) {
    cmdError.value = e.message
  }
}

// Neustart und Update: der Server bereitet den Befehl vor, der Passkey signiert genau diesen, der Agent prüft selbst
async function sendSigned(type) {
  if (type === 'reboot' && !confirm(`Reboot ${system.value.name} in 30 seconds?`)) return
  cmdError.value = ''
  try {
    await signedCommand(props.systemId, type)
    await Promise.all([loadCommands(), refresh()])
    emit('changed')
  } catch (e) {
    cmdError.value = e.message
  }
}

onMounted(async () => {
  try {
    const [, , upd, v] = await Promise.all([
      refresh(),
      loadCommands(),
      api.get('/api/systems/agent-update').catch(() => null),
      api.get('/api/versions').catch(() => null),
    ])
    update.value = upd
    versions.value = v?.systems?.[String(props.systemId)] || null
  } finally {
    loading.value = false
  }
})
useLive(['systems'], refresh)
useLive(['commands'], loadCommands)
</script>

<template>
  <Modal size="lg" :label="system ? `Host ${system.name}` : 'Host'" @close="emit('close')">
    <div v-if="loading" class="empty">Loading system data…</div>
    <p v-else-if="error" class="message error" role="alert">{{ error }}</p>
    <div v-else-if="system">
      <header class="host-head">
        <div>
          <h2>System inventory: {{ system.name }}</h2>
          <p class="subtitle">{{ system.inventory?.os_name }} · {{ windows ? 'Build' : 'Kernel' }} {{ system.inventory?.kernel }} ({{ system.inventory?.arch }})</p>
          <p class="subtext">Problems also appear as <RouterLink :to="{ path: '/funde', query: { q: system.name } }" @click="emit('close')">findings</RouterLink>.</p>
        </div>
        <div class="head-tools">
          <span v-if="copyState" class="subtext" role="status">{{ copyState }}</span>
          <a v-if="!windows && system.sbom_updated_at" :href="`/api/systems/${systemId}/sbom`" class="btn-sm" data-test="download-sbom" download>Download SBOM</a>
          <button type="button" class="btn-sm" data-test="copy-json" @click="copyJson">Copy as JSON</button>
        </div>
      </header>

      <dl v-if="stats" class="vitals" data-test="stats">
        <div v-if="stats.boot_time"><dt>Uptime</dt><dd>{{ uptime(stats.boot_time) }}</dd></div>
        <div v-if="stats.load_avg?.length"><dt title="Load average over 1, 5 and 15 minutes">Load 1 · 5 · 15 min</dt><dd>{{ stats.load_avg.map((v) => v.toFixed(2)).join(' · ') }}</dd></div>
        <div v-if="memoryUsed != null"><dt>Memory used</dt><dd>{{ ram(memoryUsed) }} <span class="of">of {{ ram(hw.memory_bytes) }}</span></dd></div>
        <div v-if="diskUsed != null"><dt :title="windows ? 'System drive' : 'Root file system'">Disk used</dt>
          <dd :class="{ full: diskUsed >= 90 }">{{ diskUsed }} % <span class="of">· {{ fmtBytes(stats.disk_free) }} free</span></dd></div>
        <div class="login"><dt>Last remote login</dt>
          <dd v-if="stats.last_login">{{ stats.last_login.user }} <span class="of">from</span> <span class="mono">{{ stats.last_login.origin }}</span><span class="of"> · {{ stats.last_login.method }}{{ stats.last_login.auth ? `/${stats.last_login.auth}` : '' }} · {{ timeAgo(stats.last_login.at) }}</span></dd>
          <dd v-else class="of">none found</dd></div>
      </dl>

      <section v-if="active" class="host-section">
        <div class="section-head">
          <h3>Actions</h3>
          <span :class="['badge', system.online ? 'ok' : 'neutral']" :title="system.online ? 'Answers within seconds' : ''">{{ system.online ? 'Agent connected' : 'Agent not connected' }}</span>
        </div>
        <div class="cmd-bar">
          <button class="btn-sm primary" :disabled="scanningHost" data-test="rescan-host" @click="rescanHost">{{ scanningHost ? 'Starting…' : 'Rescan host' }}</button>
          <button class="btn-sm" @click="sendCommand('report_now')">Report now</button>
          <button v-for="q in windows ? [] : QUERIES" :key="q.id" class="btn-sm secondary" @click="sendCommand('query', q.id)">{{ q.label }}</button>
          <button v-if="!windows" class="btn-sm btn-revoke" :disabled="busy(system)" title="Requires a passkey touch" @click="sendSigned('reboot')">{{ system.pending_action === 'reboot' ? 'Rebooting…' : 'Reboot host…' }}</button>
          <button v-if="system.agent_outdated" class="btn-sm" :disabled="busy(system)" title="Requires a passkey touch" @click="sendSigned('update_agent')">{{ system.pending_action === 'update_agent' ? 'Updating…' : `Update agent to v${update?.version}` }}</button>
        </div>
        <p v-if="scanMsg" class="text-success" role="status">{{ scanMsg }}</p>
        <p v-if="busy(system)" class="subtext">{{ busyLabel(system) }} Other actions unlock when the agent reports back.</p>
        <p v-if="!system.online" class="subtext">Agent not connected right now (needs v0.7 or newer): commands expire after 5 minutes.</p>
        <p v-if="windows" class="subtext">The Windows agent only reports and updates itself: no reboot and no queries from here. An update needs a passkey touch, and the agent only accepts a release signed with this installation's key.</p>
        <p v-else class="subtext">Reboot and update need a passkey touch; the agent verifies it itself.</p>
        <p v-if="cmdError" class="text-danger">{{ cmdError }}</p>
      </section>

      <div class="host-section"><HostCoverage :system-id="systemId" /></div>

      <section v-if="commands.length && active" class="host-section">
        <h3>Recent actions</h3>
        <div v-for="c in shownCommands" :key="c.id" class="cmd-entry">
          <div class="status-line">
            <strong>{{ commandLabel(c) }}</strong>
            <span :class="['badge', c.status === 'done' ? 'ok' : ['failed', 'rejected', 'expired'].includes(c.status) ? 'danger' : '']">{{ c.status }}</span>
            <span class="meta">{{ c.created_by }} · {{ fmtClockSec(c.created_at) }}</span>
          </div>
          <pre v-if="c.output" class="cmd">{{ c.output }}</pre>
        </div>
        <button v-if="commands.length > RECENT_SHOWN" type="button" class="btn-sm" data-test="older-actions" @click="allCommands = !allCommands">
          {{ allCommands ? 'Show fewer' : `Show ${commands.length - RECENT_SHOWN} older` }}</button>
      </section>

      <section v-if="hw || system.inventory?.storage" class="host-section">
        <h3>Hardware</h3>
        <dl class="spec" data-test="hardware">
          <template v-if="hw">
            <dt>Machine</dt>
            <dd><span class="status-line">{{ machine || '–' }} <span v-if="hw.virtual" class="badge neutral">virtual</span></span></dd>
            <dt>BIOS</dt>
            <dd><span class="status-line">{{ [hw.bios_vendor, hw.bios_version].filter(Boolean).join(' ') || '–' }}
              <span v-if="hw.bios_date" class="of">· {{ hw.bios_date }}</span>
              <span v-if="biosOld" class="badge warning" title="Firmware updates close security holes; look on the vendor's support page for a newer version">over 2 years old</span></span></dd>
            <dt>CPU</dt>
            <dd>{{ hw.cpu || '–' }} <span v-if="hw.cpu_threads" class="of">· {{ hw.cpu_threads }} threads</span></dd>
            <dt>Memory</dt>
            <dd>{{ hw.memory_bytes ? ram(hw.memory_bytes) : '–' }}</dd>
            <template v-for="(g, i) in hw.gpus || []" :key="`gpu-${i}`">
              <dt>GPU</dt>
              <dd>{{ g.name }} <span class="of">{{ [g.driver, g.driver_version && `driver ${g.driver_version}`, g.driver_date].filter(Boolean).map((t) => `· ${t}`).join(' ') }}</span></dd>
            </template>
            <template v-if="hw.updates?.length">
              <dt>Offered updates</dt>
              <dd><ul class="plain"><li v-for="u in hw.updates" :key="u.name">{{ u.name }} <span v-if="u.available" class="mono">{{ u.current }} → {{ u.available }}</span></li></ul></dd>
            </template>
            <template v-if="Object.keys(hw.cpu_flaws || {}).length">
              <dt>CPU flaws</dt>
              <dd><details><summary>{{ Object.keys(hw.cpu_flaws).length }} reported by the kernel</summary>
                <ul class="plain flaws"><li v-for="(state, name) in hw.cpu_flaws" :key="name" :class="{ vulnerable: /^vulnerable/i.test(state) }">
                  <span class="mono">{{ name }}</span> <span class="of">{{ state }}</span></li></ul></details></dd>
            </template>
          </template>
          <template v-if="system.inventory?.storage">
            <dt>Storage</dt>
            <dd v-if="system.inventory.storage.pools?.length"><StorageView :storage="system.inventory.storage" /></dd>
            <dd v-else><ul class="plain"><li v-for="d in system.inventory.storage.disks" :key="d.name">{{ diskLabel(d) }}</li></ul></dd>
          </template>
        </dl>
        <p v-if="hw?.error" class="text-danger">Hardware not fully readable: {{ hw.error }}</p>
      </section>

      <details v-if="windows && system.inventory?.software?.length" class="software host-section" data-test="software">
        <summary>Installed programs ({{ system.inventory.software.length }})</summary>
        <p class="subtext">Programs installed for all users. The well-known ones are watched by the early warning below; no vulnerability database covers Windows programs.</p>
        <div class="table-wrap">
          <table class="data-table">
            <thead><tr><th>Program</th><th>Version</th><th>Publisher</th></tr></thead>
            <tbody>
              <tr v-for="a in system.inventory.software" :key="`${a.name}|${a.version}`">
                <td>{{ a.name }}</td><td class="mono">{{ a.version }}</td><td>{{ a.publisher }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </details>

      <section v-if="!windows" class="host-section">
      <h3>Containers ({{ system.inventory?.containers?.length || 0 }})</h3>
      <div class="cmd-bar">
        <span v-if="diff.missing.length" class="badge danger">missing: {{ diff.missing.join(', ') }}</span>
        <span v-if="diff.unknown.length" class="badge warning">unexpected: {{ diff.unknown.join(', ') }}</span>
        <span v-if="!diff.missing.length && !diff.unknown.length" class="subtext">All {{ diff.expected.length }} expected containers are running.</span>
        <button v-if="diff.missing.length || diff.unknown.length" class="btn-sm" @click="acceptContainers">Accept running containers as expected</button>
        <label class="chk" :title="viaTexts('(host)').join(' · ') || 'Services of the host itself (not in a container) are reachable from the internet'">
          <input type="checkbox" :checked="exposed.has('(host)') || !!autoExposed['(host)']" :disabled="!!autoExposed['(host)']" @change="toggleExposed('(host)')" />Host internet-exposed
          <span v-if="autoExposed['(host)']" class="via">{{ viaTexts('(host)').join(' · ') }}</span>
        </label>
      </div>
      <p v-if="containerMsg" class="text-danger">{{ containerMsg }}</p>
      <div v-if="system.inventory?.containers?.length" class="table-wrap">
        <table class="data-table containers">
          <thead>
            <tr>
              <th>Name</th>
              <th>Image</th>
              <th>Status</th>
              <th title="Registry check every 6 hours">Version</th>
              <th title="Raises severities (CVSS 7+ with fix: high, 9+: critical). Detected from NPM and the FRITZ!Box; tick by hand what they cannot see">Internet</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="c in system.inventory.containers" :key="c.id">
              <td class="strong name">
                {{ c.name }}
                <span v-if="c.runtime === 'podman'" class="badge neutral" title="Container runs under Podman">podman</span>
                <span v-if="c.docker_socket" class="badge danger" title="Container mounts docker.sock / podman.sock">docker.sock</span>
                <span v-if="c.privileged" class="badge warning" title="Container runs in --privileged mode">privileged</span>
                <span v-if="c.network_mode === 'host'" class="badge neutral" title="Shares host network namespace">host-net</span>
              </td>
              <td class="img">
                <code :title="c.image">{{ shortImage(c.image) }}</code>
                <a v-if="c.image_id" :href="`/api/systems/${systemId}/images/${encodeURIComponent(c.image_id)}/sbom`" class="subtext sbom-link" title="Download CycloneDX SBOM for this image" download>SBOM</a>
              </td>
              <td class="st"><span :class="['badge', containerState(c).cls]">{{ containerState(c).text }}</span></td>
              <td class="ver">
                <template v-if="versionOf(c)">
                  <span :class="['badge', VERSION_BADGE[versionOf(c).status]]" :title="versionOf(c).detail">{{ VERSION_TEXT[versionOf(c).status] }}</span>
                  <span class="subtext mono">{{ versionOf(c).running }}{{ versionOf(c).newer && versionOf(c).newer !== versionOf(c).running ? ` → ${versionOf(c).newer}` : '' }}</span>
                </template>
                <span v-else class="subtext">{{ c.state === 'running' ? 'not checked yet' : '–' }}</span>
              </td>
              <td class="net" :title="viaTexts(c.name).join(' · ')">
                <input type="checkbox" :checked="exposed.has(c.name) || !!autoExposed[c.name]" :disabled="!!autoExposed[c.name]"
                       :aria-label="`${c.name} reachable from the internet`" @change="toggleExposed(c.name)" />
                <span v-if="autoExposed[c.name]" class="via">{{ viaTexts(c.name).join(' · ') }}</span>
              </td>
            </tr>
            <tr v-for="name in diff.missing" :key="`missing-${name}`">
              <td class="strong">{{ name }}</td>
              <td class="subtext">expected, not running</td>
              <td><span class="badge danger">missing</span></td>
              <td /><td />
            </tr>
          </tbody>
        </table>
      </div>
      <p v-else class="empty">No Docker containers reported.</p>
      </section>

      <section v-if="!windows && system.inventory?.posture" class="host-section" data-test="posture">
        <h3>Security posture</h3>
        <dl class="spec">
          <dt>Firewall</dt>
          <dd>
            <span :class="['badge', system.inventory.posture.firewall === 'on' ? 'ok' : system.inventory.posture.firewall === 'off' ? 'warning' : 'neutral']">
              {{ system.inventory.posture.firewall || 'unknown' }}
            </span>
            <span v-if="system.inventory.posture.firewall_tool" class="of"> · {{ system.inventory.posture.firewall_tool }}</span>
          </dd>
          <dt v-if="system.inventory.posture.ssh_permit_root">SSH root login</dt>
          <dd v-if="system.inventory.posture.ssh_permit_root">
            <span :class="['badge', system.inventory.posture.ssh_permit_root === 'yes' ? 'warning' : 'ok']">{{ system.inventory.posture.ssh_permit_root }}</span>
          </dd>
          <dt v-if="system.inventory.posture.ssh_password_auth">SSH password auth</dt>
          <dd v-if="system.inventory.posture.ssh_password_auth">
            <span :class="['badge', system.inventory.posture.ssh_password_auth === 'yes' ? 'neutral' : 'ok']">{{ system.inventory.posture.ssh_password_auth }}</span>
          </dd>
          <dt>Automatic updates</dt>
          <dd>
            <span :class="['badge', system.inventory.posture.auto_updates === 'on' ? 'ok' : 'neutral']">{{ system.inventory.posture.auto_updates || 'unknown' }}</span>
          </dd>
        </dl>
      </section>

      <div class="host-section"><EarlyWarningWatch :system-id="systemId" /></div>
    </div>
    <template #actions>
      <slot name="actions" />
    </template>
  </Modal>
</template>

<style scoped>
.host-head { display: flex; flex-wrap: wrap; align-items: flex-start; justify-content: space-between; gap: 0.75rem 1rem; }
.head-tools { display: flex; align-items: center; gap: 0.75rem; }
.head-tools .subtext { margin: 0; }
/* Abschnitte: Haarlinie, oben mehr Luft als unter der Überschrift */
.host-section { margin-top: 1.5rem; border-top: 1px solid var(--line); }
.section-head { display: flex; align-items: center; justify-content: space-between; gap: 0.75rem; margin: 1.25rem 0 0.75rem; }
.section-head h3 { margin: 0; }
.cmd-bar + .subtext, .subtext + .subtext { margin-top: 0.5rem; }
/* Kennzahlen: ein eingelassenes Band, kleine Beschriftung über dem Wert */
.vitals { display: flex; flex-wrap: wrap; gap: 0.75rem 2rem; margin: 1.25rem 0 0; padding: 0.75rem 1rem;
          background: var(--ground); border: 1px solid var(--line); border-radius: var(--radius-sm); }
.vitals dt { font-size: 0.6875rem; font-weight: 600; letter-spacing: 0.08em; text-transform: uppercase; color: var(--muted); }
.vitals dd { margin: 0.25rem 0 0; font-size: 0.875rem; color: var(--text); white-space: nowrap; }
.vitals .login { min-width: 0; }
.vitals .login dd { white-space: normal; overflow-wrap: anywhere; }
.vitals .full { color: var(--warn); }
.of { color: var(--muted); }
.meta { font-size: 0.75rem; color: var(--muted); }
/* Hardware: Schlüssel und Wert je Zeile, Trennlinien wie die Abdeckung */
.spec { display: grid; grid-template-columns: 9rem minmax(0, 1fr); margin: 0; font-size: 0.875rem; }
.spec dt, .spec dd { padding: 0.5rem 0; border-bottom: 1px solid var(--line); }
.spec dt { color: var(--muted); font-size: 0.8125rem; }
.spec dd { margin: 0; color: var(--text); min-width: 0; overflow-wrap: anywhere; }
.spec > dt:last-of-type, .spec > dd:last-of-type { border-bottom: none; }
.spec summary { cursor: pointer; }
.plain { list-style: none; margin: 0; padding: 0; }
.plain li + li { margin-top: 0.25rem; }
.flaws { margin-top: 0.5rem; }
.flaws .vulnerable .of { color: var(--warn); }
@media (max-width: 640px) {
  .spec { grid-template-columns: 6.5rem minmax(0, 1fr); }
}
.software summary { cursor: pointer; font-weight: 600; padding-top: 1.25rem; }
.cmd-bar { display: flex; flex-wrap: wrap; align-items: center; gap: 0.5rem; margin: 0 0 0.5rem; }
.cmd-entry { margin: 0 0 1rem; }
.cmd-bar .badge { align-self: center; }
.chk { display: inline-flex; flex-direction: row; align-items: center; margin-left: 0.25rem; gap: 0.25rem; font-size: 0.8125rem; color: var(--muted); }
.chk input, td input[type=checkbox] { width: auto; margin: 0; }
.net, .name, .ver .badge { white-space: nowrap; }
.img code { white-space: nowrap; }
/* Schmal: jede Zeile ein Eintrag – Name und Status oben, Image darunter, Version und Internet unten */
@media (max-width: 640px) {
  .containers thead { display: none; }
  .containers tr { display: grid; grid-template-columns: minmax(0, 1fr) auto; grid-template-areas: "name st" "img img" "ver net";
                   gap: 0.25rem 0.75rem; align-items: center; padding: 0.75rem 0; border-bottom: 1px solid var(--line); }
  .containers tbody tr:last-child { border-bottom: none; }
  .containers td { display: block; padding: 0; border: none; }
  .containers td:nth-child(1) { grid-area: name; white-space: normal; }
  .containers td:nth-child(2) { grid-area: img; }
  .containers td:nth-child(3) { grid-area: st; }
  .containers td:nth-child(4) { grid-area: ver; }
  .containers td:nth-child(5) { grid-area: net; justify-self: end; }
  .containers td:nth-child(5):not(:empty)::before { content: 'Internet'; margin-right: 0.5rem; font-size: 0.75rem; color: var(--muted); }
  .img code { white-space: normal; word-break: break-all; }
}
.via { margin-left: 0.25rem; font-size: 0.6875rem; color: var(--muted); }
</style>
