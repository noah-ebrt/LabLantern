<script setup>
import { label, fmtNum as fmt, nvdUrl } from '../labels.js'
import { isoDay } from '../time.js'
import { useClipboard } from '../composables/useClipboard.js'
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api } from '../api.js'
import { useLive } from '../live.js'
import Icon from '../components/Icon.vue'
import Modal from '../components/Modal.vue'
import FindingsByHost from '../components/FindingsByHost.vue'

const route = useRoute()
const router = useRouter()
const PAGE = 100
const SEVERITIES = [['', 'All'], ['kritisch', 'Critical'], ['hoch', 'High'], ['mittel', 'Medium'], ['info', 'Info']]
const total = ref(0)
const offset = ref(0)
const counts = ref(null)

const findings = ref([])
const loading = ref(false)
const error = ref('')

const filterSeverity = ref(route.query.severity || '')
const filterStatus = ref(route.query.status || 'open')
const filterSource = ref(route.query.source || '')
const onlyKev = ref(route.query.kev === 'true')
const onlyExposed = ref(route.query.exposed === 'true')
const onlyFix = ref(route.query.has_fix === 'true')
// Fix jetzt einspielbar: Host-Paketupdate oder neueres Image (Übersicht „Fixable now“)
const onlyFixable = ref(route.query.fixable === 'true')
// EPSS threshold & sort
const minEpss = ref(route.query.min_epss || '')
const sortBy = ref(route.query.sort || 'severity')
const EPSS_OPTIONS = [['', 'Any EPSS'], ['0.1', 'EPSS ≥ 10%'], ['0.5', 'EPSS ≥ 50%'], ['0.7', 'EPSS ≥ 70%']]
const SORT_OPTIONS = [['severity', 'Sort: Most urgent'], ['epss', 'Sort: Highest EPSS'], ['cvss', 'Sort: Highest CVSS'], ['newest', 'Sort: Newest']]
// Aus „What to do“ auf der Übersicht: Funde eines Hosts (ohne eigenes Auswahlfeld, bleibt bis zum nächsten Filter)
const systemId = ref(route.query.system_id || '')
const filterTarget = ref(route.query.target || '')
// Ansicht: „By host“ (Standard: Zahlen je Host, dann Gruppen eines Hosts) oder die Liste aller Funde;
// die Liste nur auf Wunsch oder wenn ein Link auf einen Host/ein Ziel zeigt
const mode = ref(route.query.view === 'list' || route.query.system_id || route.query.target ? 'list' : 'hosts')
const hostId = ref(route.query.host || '')
const byHost = ref(null)
function currentParams() {
  const p = { status: filterStatus.value }
  if (filterSeverity.value) p.severity = filterSeverity.value
  if (query.value) p.q = query.value
  if (filterSource.value) p.source = filterSource.value
  if (onlyKev.value) p.kev = 'true'
  if (onlyExposed.value) p.exposed = 'true'
  if (onlyFix.value) p.has_fix = 'true'
  if (onlyFixable.value) p.fixable = 'true'
  if (minEpss.value) p.min_epss = minEpss.value
  return p
}
const SOURCES = [['', 'All sources'], ['scanner', 'Scanners (Grype/OSV)'], ['osv', 'OSV only'], ['both', 'Both scanners'],
  ['products', 'Versions & EOL'], ['posture', 'Security posture'], ['appliances', 'Devices via API'], ['npm', 'TLS certificates'], ['ai', 'AI early warning']]
const SOURCE_LABELS = { grype: 'Grype', osv: 'OSV only', both: 'Grype + OSV', registry: 'Registry', eol: 'endoflife.date', npm: 'NPM certificate', posture: 'Posture', ai: 'AI', truenas: 'TrueNAS', homeassistant: 'Home Assistant', proxmox: 'Proxmox VE', synology: 'Synology DSM', opnsense: 'OPNsense', pihole: 'Pi-hole', adguard: 'AdGuard Home' }
// Eigene Funde haben keine NVD-Seite: Registry/EOL/Frühwarnung verlinken nicht auf NVD
const nvdLink = (f) => (f.cve_id.startsWith('CVE-') ? nvdUrl(f.cve_id) : null)
const query = ref(route.query.q || '')
const hostParams = ref(currentParams())

// Empfohlene Maßnahme je Fund (vom Server, feste Regeln): aufklappbar unter der Zeile
const openAction = ref(null)
const { copied, copy: copyClip } = useClipboard(1600)
const copyCommand = (f) => copyClip(f.action.command, f.id)

// Snooze: zurückstellen bis zu einem Datum (max. 180 Tage), mit Grund; endet von selbst bei KEV, höherer Einstufung, Fix
const showSnoozeModal = ref(false)
const selectedFinding = ref(null)
const snoozeGroupTarget = ref(null)   // { systemId, systemName, target, title, count, kind } oder null
const snoozeBulkIds = ref([])         // ausgewählte Finding-IDs aus der Liste
const selectedIds = ref([])
const snoozeReason = ref('')
const snoozeScope = ref('occurrence')
const snoozeUntil = ref('')
const snoozeError = ref('')
const snoozeSaving = ref(false)
let loadSeq = 0

const openOnPage = computed(() => findings.value.filter((f) => f.status === 'open'))
const allSelected = computed(() => openOnPage.value.length > 0 && openOnPage.value.every((f) => selectedIds.value.includes(f.id)))
function toggleSelectAll() {
  selectedIds.value = allSelected.value ? [] : openOnPage.value.map((f) => f.id)
}
function toggleSelect(id) {
  selectedIds.value = selectedIds.value.includes(id)
    ? selectedIds.value.filter((x) => x !== id)
    : [...selectedIds.value, id]
}
function exportUrl(format) {
  const params = new URLSearchParams({ ...currentParams(), format })
  if (systemId.value) params.set('system_id', systemId.value)
  if (filterTarget.value) params.set('target', filterTarget.value)
  return `/api/findings/export?${params}`
}

async function loadCounts() {
  try { counts.value = (await api.get('/api/overview')).findings } catch { /* Zähler sind optional */ }
}

async function loadFindings() {
  const seq = ++loadSeq
  loading.value = true
  error.value = ''
  try {
    const params = new URLSearchParams({ ...currentParams(), limit: PAGE, offset: offset.value })
    if (sortBy.value && sortBy.value !== 'severity') params.set('sort', sortBy.value)
    if (systemId.value) params.set('system_id', systemId.value)
    if (filterTarget.value) params.set('target', filterTarget.value)
    const res = await api.page(`/api/findings?${params}`)
    if (seq !== loadSeq) return
    findings.value = res.items
    total.value = res.total
    selectedIds.value = []
  } catch (e) {
    if (seq === loadSeq) error.value = e.message
  } finally {
    if (seq === loadSeq) loading.value = false
  }
}

function openSnooze(finding) {
  selectedFinding.value = finding
  snoozeGroupTarget.value = null
  snoozeBulkIds.value = []
  snoozeReason.value = ''
  snoozeScope.value = 'occurrence'
  snoozeUntil.value = isoDay(30)
  snoozeError.value = ''
  showSnoozeModal.value = true
}

function openBulkSnooze() {
  if (!selectedIds.value.length) return
  selectedFinding.value = null
  snoozeGroupTarget.value = null
  snoozeBulkIds.value = [...selectedIds.value]
  snoozeReason.value = ''
  snoozeScope.value = 'occurrence'
  snoozeUntil.value = isoDay(30)
  snoozeError.value = ''
  showSnoozeModal.value = true
}

function openGroupSnooze(group) {
  selectedFinding.value = null
  snoozeGroupTarget.value = group
  snoozeBulkIds.value = []
  snoozeReason.value = ''
  snoozeScope.value = 'occurrence'
  snoozeUntil.value = isoDay(30)
  snoozeError.value = ''
  showSnoozeModal.value = true
}

async function submitSnooze() {
  if (!snoozeReason.value || snoozeReason.value.length < 3) {
    snoozeError.value = 'Please give a meaningful reason.'
    return
  }
  snoozeSaving.value = true
  snoozeError.value = ''
  try {
    if (selectedFinding.value) {
      await api.post(`/api/findings/${selectedFinding.value.id}/snooze`, {
        scope: snoozeScope.value,
        until: snoozeUntil.value,
        reason: snoozeReason.value,
      })
    } else if (snoozeBulkIds.value.length) {
      await api.post('/api/findings/snooze-bulk', {
        finding_ids: snoozeBulkIds.value,
        scope: snoozeScope.value,
        until: snoozeUntil.value,
        reason: snoozeReason.value,
      })
      selectedIds.value = []
    } else if (snoozeGroupTarget.value) {
      const payload = {
        system_id: snoozeGroupTarget.value.systemId,
        target: snoozeGroupTarget.value.target,
        scope: snoozeScope.value,
        until: snoozeUntil.value,
        reason: snoozeReason.value,
      }
      if (filterSeverity.value) payload.severity = filterSeverity.value
      if (onlyFix.value) payload.has_fix = true
      await api.post('/api/findings/snooze-bulk', payload)
    }
    showSnoozeModal.value = false
    if (mode.value === 'hosts') {
      byHost.value?.load()
      await loadCounts()
    } else {
      await Promise.all([loadFindings(), loadCounts()])
    }
  } catch (e) {
    snoozeError.value = e.message
  } finally {
    snoozeSaving.value = false
  }
}

function sevBadge(sev) {
  return `badge-sev ${sev}`
}

function syncRoute() {
  router.replace({ query: {
    ...(filterSeverity.value && { severity: filterSeverity.value }),
    ...(filterStatus.value && filterStatus.value !== 'open' && { status: filterStatus.value }),
    ...(query.value && { q: query.value }),
    ...(filterSource.value && { source: filterSource.value }),
    ...(onlyKev.value && { kev: 'true' }),
    ...(onlyExposed.value && { exposed: 'true' }),
    ...(onlyFix.value && { has_fix: 'true' }),
    ...(onlyFixable.value && { fixable: 'true' }),
    ...(minEpss.value && { min_epss: minEpss.value }),
    ...(sortBy.value && sortBy.value !== 'severity' && { sort: sortBy.value }),
    ...(mode.value === 'list' && { view: 'list' }),
    ...(mode.value === 'hosts' && hostId.value && { host: hostId.value }),
    ...(mode.value === 'list' && systemId.value && { system_id: systemId.value }),
    ...(mode.value === 'list' && filterTarget.value && { target: filterTarget.value }),
  } })
}

function applyFilters() {
  offset.value = 0
  systemId.value = ''
  filterTarget.value = ''
  syncRoute()
  if (mode.value === 'hosts') hostParams.value = currentParams()
  else loadFindings()
}

function setMode(m) {
  mode.value = m
  hostId.value = ''
  systemId.value = ''
  filterTarget.value = ''
  offset.value = 0
  syncRoute()
  if (m === 'hosts') hostParams.value = currentParams()
  else loadFindings()
}

function openHost(id) {
  hostId.value = String(id)
  syncRoute()
}

// Aus einer Gruppe: alle Funde dieses Ziels in der Liste
function showFindings({ systemId: sid, target }) {
  mode.value = 'list'
  hostId.value = ''
  systemId.value = String(sid)
  filterTarget.value = target
  offset.value = 0
  syncRoute()
  loadFindings()
}

function setSeverity(v) {
  filterSeverity.value = v
  applyFilters()
}

function page(dir) {
  offset.value = Math.max(0, offset.value + dir * PAGE)
  loadFindings()
}

// Suche aus der Kopfleiste
watch(() => route.query.q, (q) => {
  if ((q || '') !== query.value) {
    query.value = q || ''
    offset.value = 0
    if (mode.value === 'hosts') hostParams.value = currentParams()
    else loadFindings()
  }
})

const targetLabel = (t) => (t === 'host' ? 'Host packages' : t.replace(/^image:/, ''))

useLive(['findings'], () => {
  loadCounts()
  if (mode.value === 'hosts') byHost.value?.load()
  else loadFindings()
}, 1500)

onMounted(() => {
  if (mode.value === 'list') loadFindings()
  loadCounts()
})
</script>

<template>
  <div class="header-row">
    <div>
      <h1>Findings</h1>
      <p class="subtitle">Vulnerabilities in host packages and container images, most urgent first</p>
    </div>
    <div class="header-actions">
      <div class="export-bar" aria-label="Export findings">
        <a :href="exportUrl('csv')" class="btn-sm" data-test="export-csv" download>CSV</a>
        <a :href="exportUrl('json')" class="btn-sm" data-test="export-json" download>JSON</a>
        <a :href="exportUrl('sarif')" class="btn-sm" data-test="export-sarif" download>SARIF</a>
      </div>
      <div class="seg" role="tablist" aria-label="View">
        <button role="tab" :aria-selected="mode === 'hosts'" :class="['seg-btn', { active: mode === 'hosts' }]" data-test="view-hosts" @click="setMode('hosts')">By host</button>
        <button role="tab" :aria-selected="mode === 'list'" :class="['seg-btn', { active: mode === 'list' }]" data-test="view-list" @click="setMode('list')">List</button>
      </div>
    </div>
  </div>

  <p v-if="error" class="message error" role="alert">{{ error }}</p>

  <section class="card">
    <div class="toolbar">
      <div class="seg" role="tablist" aria-label="Severity">
        <button v-for="[v, l] in SEVERITIES" :key="v" role="tab" :aria-selected="filterSeverity === v"
                :class="['seg-btn', v, { active: filterSeverity === v }]" @click="setSeverity(v)">
          <i v-if="v" class="dot" />{{ l }}<span v-if="counts && v" class="count">{{ fmt(counts[v]) }}</span>
        </button>
      </div>
      <form class="filter-search" role="search" @submit.prevent="applyFilters">
        <Icon name="search" />
        <input v-model="query" type="search" placeholder="Filter by CVE, package, image or host" aria-label="Filter findings" @search="applyFilters" />
      </form>
      <select v-model="filterStatus" aria-label="Status" @change="applyFilters">
        <option value="open">Open</option>
        <option value="accepted">Snoozed</option>
        <option value="all">All</option>
      </select>
      <select v-model="filterSource" aria-label="Source" @change="applyFilters">
        <option v-for="[v, l] in SOURCES" :key="v" :value="v">{{ l }}</option>
      </select>
      <select v-model="minEpss" aria-label="Minimum EPSS" data-test="filter-epss" @change="applyFilters">
        <option v-for="[v, l] in EPSS_OPTIONS" :key="v" :value="v">{{ l }}</option>
      </select>
      <select v-if="mode === 'list'" v-model="sortBy" aria-label="Sort findings" data-test="sort-findings" @change="applyFilters">
        <option v-for="[v, l] in SORT_OPTIONS" :key="v" :value="v">{{ l }}</option>
      </select>
      <label class="chk"><input v-model="onlyKev" type="checkbox" @change="applyFilters" />KEV</label>
      <label class="chk"><input v-model="onlyExposed" type="checkbox" @change="applyFilters" />Internet-exposed</label>
      <label class="chk"><input v-model="onlyFix" type="checkbox" @change="applyFilters" />Fix available</label>
      <label class="chk" title="An update fixes it now: host package update or a newer image for the tag"><input v-model="onlyFixable" type="checkbox" @change="applyFilters" />Fixable now</label>
    </div>

    <template v-if="mode === 'hosts'">
      <button v-if="hostId" class="btn-sm back" @click="openHost('')">← All hosts</button>
      <FindingsByHost ref="byHost" :params="hostParams" :host-id="hostId" @open-host="openHost" @show-findings="showFindings" @snooze-group="openGroupSnooze" />
    </template>
    <template v-else>
    <p v-if="filterTarget" class="subtext scope">Only {{ targetLabel(filterTarget) }} on this host. <button class="btn-sm" @click="applyFilters">Show all</button></p>
    <div v-if="selectedIds.length" class="bulk-bar" data-test="bulk-bar">
      <span>{{ selectedIds.length }} selected</span>
      <button class="btn-sm primary" data-test="bulk-snooze" @click="openBulkSnooze">Snooze selected</button>
      <button class="btn-sm" @click="selectedIds = []">Clear</button>
    </div>
    <div v-if="loading && !findings.length" class="empty">Loading findings…</div>
    <div v-else-if="findings.length" class="table-wrap" :class="{ stale: loading }">
      <table class="data-table">
        <thead>
          <tr>
            <th class="sel-col">
              <input v-if="openOnPage.length" type="checkbox" :checked="allSelected" aria-label="Select all open findings on page" @change="toggleSelectAll" />
            </th>
            <th>Severity</th>
            <th>CVE</th>
            <th>Component</th>
            <th>Where</th>
            <th class="num" title="CVSS base score, below: EPSS exploit probability">Score</th>
            <th>Fix</th>
            <th>Status</th>
            <th><span class="sr-only">Action</span></th>
          </tr>
        </thead>
        <tbody>
          <template v-for="f in findings" :key="f.id">
          <tr :class="{ expanded: openAction === f.id }">
            <td class="sel-col">
              <input v-if="f.status === 'open'" type="checkbox" :checked="selectedIds.includes(f.id)"
                     :aria-label="`Select ${f.cve_id}`" @change="toggleSelect(f.id)" />
            </td>
            <td>
              <span :class="sevBadge(f.severity)">{{ label(f.severity) }}</span>
              <span v-if="f.kev" class="badge-kev" title="Known exploited (CISA KEV)">KEV</span>
              <span v-if="f.internet_exposed" class="badge-kev exposed" title="Reachable from the internet (NPM or marked by hand)">NET</span>
            </td>
            <td>
              <a v-if="nvdLink(f)" class="cve" :href="nvdLink(f)" target="_blank" rel="noopener">
                {{ f.cve_id }}<Icon name="external" :size="12" />
              </a>
              <span v-else class="cve mono" :title="f.title">{{ f.cve_id }}</span>
              <span class="subtext">{{ SOURCE_LABELS[f.source] || f.source }}</span>
            </td>
            <td>
              <span class="strong truncate comp" :title="f.component">{{ f.component }}</span>
              <span class="subtext mono">{{ f.installed_version }}</span>
            </td>
            <td>
              <span class="strong">{{ f.system_name }}</span>
              <span class="subtext truncate" :title="targetLabel(f.target)">{{ targetLabel(f.target) }}</span>
            </td>
            <td class="num">
              {{ f.cvss_score > 0 ? f.cvss_score.toFixed(1) : '–' }}
              <span :class="['subtext', { 'epss-high': f.epss_score >= 0.5 }]">{{ (f.epss_score * 100).toFixed(1) }}%</span>
            </td>
            <td>
              <span v-if="f.fixed_version" class="mono text-success truncate fix" :title="f.fixed_version">{{ f.fixed_version }}</span>
              <span v-else class="text-muted">none yet</span>
            </td>
            <td>
              <span v-if="f.status === 'accepted'" class="badge accepted" :title="`Until ${f.accepted_until?.slice(0, 10)}: ${f.accepted_reason}`">Snoozed</span>
              <span v-else class="badge open">Open</span>
            </td>
            <td class="row-action">
              <button v-if="f.action" class="btn-sm" :aria-expanded="openAction === f.id" @click="openAction = openAction === f.id ? null : f.id">How to fix</button>
              <button v-if="f.status === 'open'" class="btn-sm" data-test="snooze" @click="openSnooze(f)">Snooze</button>
              <span v-else class="subtext">until {{ f.accepted_until?.slice(0, 10) }}</span>
            </td>
          </tr>
          <tr v-if="openAction === f.id" class="action-row">
            <td colspan="9">
              <p class="action-text">{{ f.action.text }}</p>
              <span v-if="f.action.command" class="action-cmd">
                <code class="mono">{{ f.action.command }}</code>
                <button class="btn-sm" @click="copyCommand(f)"><Icon :name="copied === f.id ? 'check' : 'copy'" :size="13" />{{ copied === f.id ? 'Copied' : 'Copy' }}</button>
              </span>
              <span v-if="f.action.command" class="subtext">Run it on {{ f.system_name }}. General advice: check it fits your setup before running it.</span>
            </td>
          </tr>
          </template>
        </tbody>
      </table>
    </div>
    <div v-else class="empty">No findings match these filters.</div>

    <footer v-if="total > 0" class="pager">
      <span>{{ fmt(offset + 1) }}–{{ fmt(Math.min(offset + findings.length, total)) }} of {{ fmt(total) }}</span>
      <div class="actions">
        <button class="btn-sm" :disabled="offset === 0 || loading" @click="page(-1)">Previous</button>
        <button class="btn-sm" :disabled="offset + PAGE >= total || loading" @click="page(1)">Next</button>
      </div>
    </footer>
    </template>
  </section>

  <!-- Snooze -->
  <Modal v-if="showSnoozeModal" label="Snooze finding" :footer="false" @close="showSnoozeModal = false">
    <h2 v-if="selectedFinding">Snooze {{ selectedFinding.cve_id }}</h2>
    <h2 v-else-if="snoozeBulkIds.length">Snooze {{ snoozeBulkIds.length }} selected findings</h2>
    <h2 v-else-if="snoozeGroupTarget">Snooze {{ snoozeGroupTarget.title }}</h2>
    <p v-if="selectedFinding" class="subtitle">System: {{ selectedFinding.system_name }} · Component: {{ selectedFinding.component }}</p>
    <p v-else-if="snoozeGroupTarget" class="subtitle">System: {{ snoozeGroupTarget.systemName }} · {{ fmt(snoozeGroupTarget.count) }} open findings</p>
    <p v-else class="subtitle">Applies to all selected open findings.</p>

    <p v-if="snoozeError" class="message error">{{ snoozeError }}</p>

    <form class="snooze" @submit.prevent="submitSnooze">
      <fieldset>
        <legend>Applies to</legend>
        <label class="radio"><input v-model="snoozeScope" type="radio" name="snooze_scope" value="occurrence" />
          <template v-if="selectedFinding">only this occurrence ({{ selectedFinding.system_name }}{{ selectedFinding.target !== 'host' ? ', this image in any version' : '' }})</template>
          <template v-else>only these hosts / images</template>
        </label>
        <label class="radio"><input v-model="snoozeScope" type="radio" name="snooze_scope" value="everywhere" />
          <template v-if="selectedFinding">everywhere: this CVE in {{ selectedFinding.component }} on all systems, also new ones</template>
          <template v-else>everywhere: these CVEs and components on all systems, also new ones</template>
        </label>
      </fieldset>

      <label>
        Until (max. 180 days):
        <input v-model="snoozeUntil" type="date" name="snooze_until" required :min="isoDay(1)" :max="isoDay(180)" />
      </label>

      <label>
        Required reason (why can this wait?):
        <textarea v-model="snoozeReason" name="snooze_reason" rows="3" required placeholder="e.g. service only reachable in an isolated VLAN; patch planned for next maintenance window." />
      </label>

      <p class="subtext">The finding stays in every report under "Snoozed" and no longer raises the alert level. It comes back by itself on that date, or earlier if the CVE lands on the KEV list, its rating goes up, or a fix appears.</p>

      <div class="modal-actions">
        <button type="button" class="secondary" @click="showSnoozeModal = false">Cancel</button>
        <button type="submit" class="primary" :disabled="snoozeSaving">
          {{ snoozeSaving ? 'Saving…' : 'Snooze' }}
        </button>
      </div>
    </form>
  </Modal>
</template>

<style scoped>
.snooze fieldset { border: 0; padding: 0; margin: 0 0 1rem; }
.snooze legend { font-size: 0.8125rem; margin-bottom: 0.25rem; }
.snooze .radio { display: flex; gap: 0.5rem; align-items: baseline; font-size: 0.875rem; margin-bottom: 0.25rem; }
.snooze .radio input { width: auto; }
.toolbar { display: flex; gap: 0.75rem; align-items: center; flex-wrap: wrap; margin-bottom: 1rem; }
.toolbar select { width: auto; }
.chk { display: inline-flex; align-items: center; gap: 0.25rem; font-size: 0.8125rem; color: var(--muted); white-space: nowrap; }
.chk input { width: auto; margin: 0; }
.badge-kev.exposed { color: var(--high); }
.epss-high { color: var(--crit); font-weight: 600; }
.filter-search {
  flex: 1; min-width: 220px; display: flex; flex-direction: row; align-items: center; gap: 0.5rem;
  padding: 0 0.75rem; border: 1px solid var(--line-strong); border-radius: var(--radius-pill); background: var(--surface); color: var(--muted);
  transition: all 0.15s;
}
.filter-search:focus-within { border-color: var(--text-2); background: var(--surface-2); box-shadow: 0 0 0 3px rgba(255, 255, 255, 0.05); }
.filter-search input { flex: 1; border: none; background: none; padding: 0; min-height: 36px; color: var(--text); font-size: 0.8125rem; }
.filter-search input:focus-visible { outline: none; }
.cve { display: inline-flex; align-items: center; gap: 0.25rem; font: 500 0.8125rem var(--mono); color: var(--text); text-decoration: none; white-space: nowrap; }
.cve svg { color: var(--muted); }
.cve:hover { text-decoration: underline; }
.num { text-align: right; font-family: var(--mono); font-size: 0.8125rem; white-space: nowrap; }
.row-action { text-align: right; white-space: nowrap; }
.row-action .btn-sm + .btn-sm { margin-left: 0.25rem; }
tr.expanded td { border-bottom-color: transparent; }
.action-row td { padding-top: 0; background: var(--surface-2); }
.action-text { margin: 0.5rem 0 0.5rem; font-size: 0.875rem; color: var(--text-2); max-width: 100ch; line-height: 1.5; white-space: normal; }
.action-cmd { display: flex; align-items: center; gap: 0.25rem; max-width: 80ch; margin-bottom: 0.25rem; padding: 0.25rem 0.25rem 0.25rem 0.5rem;
  border: 1px solid var(--line); border-radius: var(--radius-sm); background: var(--surface); }
.action-cmd code { flex: 1; min-width: 0; overflow-x: auto; white-space: nowrap; font-size: 0.75rem; color: var(--text); }
.comp { max-width: 32ch; }
.fix { max-width: 18ch; }
td .truncate { max-width: 28ch; }
.stale { opacity: 0.55; transition: opacity 0.2s; }
.pager { display: flex; justify-content: space-between; align-items: center; gap: 1rem; padding-top: 1rem; margin-top: 0.5rem; border-top: 1px solid var(--line); color: var(--muted); font-size: 0.8125rem; }
.back { margin-bottom: 0.75rem; }
.scope { margin: 0 0 0.75rem; }
.header-actions { display: flex; align-items: center; gap: 0.5rem; flex-wrap: wrap; }
.export-bar { display: inline-flex; gap: 0.25rem; }
.export-bar a { text-decoration: none; }
.bulk-bar { display: flex; align-items: center; gap: 0.5rem; padding: 0.5rem 0.75rem; margin-bottom: 0.75rem; border: 1px solid var(--line-strong); border-radius: var(--radius-sm); background: var(--surface-2); font-size: 0.8125rem; }
.sel-col { width: 28px; text-align: center; }
.sel-col input { width: auto; margin: 0; }
</style>
