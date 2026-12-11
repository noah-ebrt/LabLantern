<script setup>
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api } from '../api.js'
import { useLive } from '../live.js'
import HealthApiSettings from '../components/HealthApiSettings.vue'
import HealthMonitorsSettings from '../components/HealthMonitorsSettings.vue'
import HealthStatus from '../components/HealthStatus.vue'
import PageHeader from '../components/PageHeader.vue'
import PageTabs from '../components/PageTabs.vue'

// Gesundheit: Erreichbarkeit aller Hosts (Agenten automatisch, weitere von Hand) mit Verlauf, Einstellungen und API
const router = useRouter()
const data = ref(null)
const options = ref(null)
const error = ref('')
const refresh = ref(0)

async function load(withOptions = false) {
  try {
    if (withOptions || !options.value) {
      const [d, o] = await Promise.all([api.get('/api/health/overview'), api.get('/api/health/options')])
      data.value = d
      options.value = o
    } else {
      data.value = await api.get('/api/health/overview')
    }
    refresh.value++
    error.value = ''
  } catch (e) {
    error.value = e.message
  }
}

// Nur auf Meldung des Servers neu laden, kein Abfragetakt: „health“ bei jedem Zustandswechsel und wenn die
// Prüfungen stehen bleiben, „health-metrics“ höchstens alle 15 s mit neuen Messwerten (Latenz, Alter)
useLive(['health', 'health-metrics', 'systems', 'settings'], () => load(false))
onMounted(() => load(true))

const problems = computed(() => (data.value ? data.value.summary.down + data.value.summary.degraded : null))
const tabs = computed(() => [
  { key: 'status', label: 'Status', icon: 'activity', count: problems.value || null, tone: data.value?.summary.down ? 'danger' : 'warning' },
  { key: 'settings', label: 'Settings', icon: 'settings' },
])
</script>

<template>
  <div class="health-page">
    <PageHeader title="Health" subtitle="Uptime and response times of your hosts and services – everything under Systems is watched automatically" />
    <p v-if="error" class="message error" role="alert">{{ error }}</p>
    <PageTabs v-if="data" :tabs="tabs" label="Health sections">
      <template #status>
        <HealthStatus :data="data" :refresh="refresh" @configure="router.replace({ query: { tab: 'settings' } })" />
      </template>
      <template #settings>
        <HealthMonitorsSettings :monitors="data.monitors" :options="options" @changed="load" />
        <HealthApiSettings />
      </template>
    </PageTabs>
  </div>
</template>

<style scoped>
.health-page { display: flex; flex-direction: column; gap: 1.25rem; }
</style>
