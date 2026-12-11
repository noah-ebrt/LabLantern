<script setup>
import { computed, onMounted, ref } from 'vue'
import { api } from '../api.js'
import { useLive } from '../live.js'
import { fmtStamp } from '../time.js'
import Icon from './Icon.vue'
import SettingsCard from './SettingsCard.vue'

const events = ref([])
const pending = ref({ queued: 0, quiet: 0, total: 0 })
const filter = ref('all')
const loading = ref(false)

const KIND_LABELS = {
  report: 'Report',
  scan_delta: 'Short run',
  alert: 'Alert',
  outage: 'Outage',
  early_warning: 'Early warning',
  service: 'Service',
  coverage: 'Coverage',
  briefing: 'Briefing',
}

const STATUS_META = {
  sent: { label: 'Sent', tone: 'ok' },
  queued: { label: 'Queued', tone: 'neutral' },
  quiet: { label: 'Quiet hours', tone: 'warning' },
  batched: { label: 'In briefing', tone: 'neutral' },
  suppressed: { label: 'Skipped', tone: 'neutral' },
  failed: { label: 'Failed', tone: 'danger' },
}

async function load() {
  loading.value = true
  try {
    const res = await api.get('/api/integrations/notifications/log?limit=50')
    events.value = res.events || []
    pending.value = res.pending || { queued: 0, quiet: 0, total: 0 }
  } catch {
    /* keep previous entries */
  } finally {
    loading.value = false
  }
}

const visible = computed(() => {
  if (filter.value === 'all') return events.value
  if (filter.value === 'queued') return events.value.filter((e) => e.status === 'queued' || e.status === 'quiet')
  if (filter.value === 'suppressed') return events.value.filter((e) => e.status === 'suppressed' || e.status === 'batched')
  return events.value.filter((e) => e.status === filter.value)
})

const status = computed(() => {
  if (pending.value.total) return { tone: 'neutral', text: `${pending.value.total} pending` }
  return events.value.length ? { tone: 'neutral', text: `${events.value.length} recent` } : null
})

onMounted(load)
useLive(['settings'], load, 3000)
</script>

<template>
  <SettingsCard icon="activity" title="Notification log"
                subtitle="What was sent, queued for the morning briefing, held during quiet hours, or skipped"
                :status="status">
    <template #actions>
      <div class="seg" role="tablist" aria-label="Filter notification log">
        <button v-for="tab in [['all', 'All'], ['sent', 'Sent'], ['queued', 'Pending'], ['suppressed', 'Skipped'], ['failed', 'Failed']]"
                :key="tab[0]" type="button" role="tab" :aria-selected="filter === tab[0]"
                :class="['seg-btn', { active: filter === tab[0] }]" :data-test="`log-filter-${tab[0]}`"
                @click="filter = tab[0]">{{ tab[1] }}</button>
      </div>
      <button type="button" class="btn-sm" :disabled="loading" @click="load">
        <Icon name="refresh" :size="14" />Refresh
      </button>
    </template>

    <div v-if="!visible.length" class="empty-log">
      {{ events.length ? 'No entries match this filter.' : 'No notifications recorded yet.' }}
    </div>
    <ul v-else class="log-list" data-test="notification-log">
      <li v-for="ev in visible" :key="ev.id" class="log-row">
        <div class="log-main">
          <div class="log-top">
            <span :class="['badge', STATUS_META[ev.status]?.tone || 'neutral']">{{ STATUS_META[ev.status]?.label || ev.status }}</span>
            <span class="kind-pill">{{ KIND_LABELS[ev.kind] || ev.kind }}</span>
            <span class="log-title">{{ ev.title }}</span>
          </div>
          <div v-if="ev.reason || ev.channels.length || ev.summary" class="log-meta">
            <span v-if="ev.channels.length">→ {{ ev.channels.join(', ') }}</span>
            <span v-if="ev.reason">{{ ev.reason }}</span>
            <span v-if="!ev.reason && ev.summary" class="log-summary">{{ ev.summary }}</span>
          </div>
        </div>
        <span class="log-time mono">{{ fmtStamp(ev.ts) }}</span>
      </li>
    </ul>
  </SettingsCard>
</template>

<style scoped>
.empty-log { padding: 1rem; border: 1px solid var(--line); border-radius: var(--radius-sm); background: var(--ground); font-size: 0.8125rem; color: var(--muted); }
.log-list { list-style: none; margin: 0; padding: 0; border: 1px solid var(--line); border-radius: var(--radius-sm); background: var(--ground); overflow: hidden; }
.log-row { display: flex; align-items: flex-start; justify-content: space-between; gap: 1rem; padding: 0.65rem 0.9rem; border-top: 1px solid var(--line); }
.log-row:first-child { border-top: 0; }
.log-main { min-width: 0; flex: 1; display: flex; flex-direction: column; gap: 0.25rem; }
.log-top { display: flex; align-items: center; gap: 0.45rem; flex-wrap: wrap; }
.kind-pill { font-size: 0.7rem; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
.log-title { font-size: 0.875rem; font-weight: 500; color: var(--text); word-break: break-word; }
.log-meta { display: flex; flex-wrap: wrap; gap: 0.25rem 0.75rem; font-size: 0.78rem; color: var(--muted); }
.log-summary { overflow: hidden; text-overflow: ellipsis; max-width: 65ch; white-space: nowrap; }
.log-time { font-size: 0.75rem; color: var(--muted); white-space: nowrap; flex: none; padding-top: 0.15rem; }
@media (max-width: 600px) { .log-row { flex-direction: column; gap: 0.3rem; } }
</style>
