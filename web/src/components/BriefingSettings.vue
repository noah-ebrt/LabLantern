<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { api } from '../api.js'
import { useLive } from '../live.js'
import { fmtWeekdayTime } from '../time.js'
import Icon from './Icon.vue'
import Modal from './Modal.vue'
import SettingsCard from './SettingsCard.vue'
import SettingsEntry from './SettingsEntry.vue'
import SettingsList from './SettingsList.vue'
import ToggleSwitch from './ToggleSwitch.vue'

const form = reactive({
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
})
const nextBriefing = ref(null)
const pending = ref({ queued: 0, quiet: 0, total: 0 })
const saved = ref(null)
const busy = ref(false)
const sending = ref(false)
const message = ref(null)
const preview = ref(null)
const previewLoading = ref(false)

const keys = Object.keys(form)
const isDirty = () => saved.value && keys.some((k) => form[k] !== saved.value[k])

async function load(force = false) {
  if (busy.value) return
  try {
    const res = await api.get('/api/settings/notification-policy')
    nextBriefing.value = res.next_briefing || null
    pending.value = res.pending || { queued: 0, quiet: 0, total: 0 }
    if (force || !isDirty()) {
      for (const k of keys) {
        if (k in res) form[k] = res[k]
      }
      saved.value = { ...form }
    }
  } catch (e) {
    message.value = { kind: 'error', text: e.message }
  }
}

async function save() {
  busy.value = true
  message.value = null
  try {
    const body = { ...form, base_url: form.base_url.trim(), outage_cooldown_minutes: Number(form.outage_cooldown_minutes) }
    const res = await api.put('/api/settings/notification-policy', body)
    if (res.policy) Object.assign(form, res.policy)
    nextBriefing.value = res.next_briefing || null
    saved.value = { ...form }
    message.value = { kind: 'ok', text: 'Delivery settings saved.' }
  } catch (e) {
    message.value = { kind: 'error', text: e.message }
  } finally {
    busy.value = false
  }
}

async function openPreview() {
  previewLoading.value = true
  message.value = null
  try {
    preview.value = await api.get('/api/integrations/notifications/briefing-preview')
  } catch (e) {
    message.value = { kind: 'error', text: e.message }
  } finally {
    previewLoading.value = false
  }
}

async function sendNow() {
  sending.value = true
  message.value = null
  try {
    const res = await api.post('/api/integrations/notifications/briefing-send')
    if (res.ok) {
      message.value = { kind: 'ok', text: res.bundled ? `Briefing sent (${res.bundled} queued item${res.bundled === 1 ? '' : 's'} bundled).` : 'Briefing sent.' }
      preview.value = null
      await load(true)
    } else {
      message.value = { kind: 'error', text: res.error || 'Briefing could not be sent.' }
    }
  } catch (e) {
    message.value = { kind: 'error', text: e.message }
  } finally {
    sending.value = false
  }
}

const status = computed(() => {
  if (!form.digest_enabled) return { tone: 'neutral', text: 'Direct delivery' }
  const q = pending.value.total
  return { tone: 'ok', text: q ? `Briefing at ${form.digest_time} · ${q} queued` : `Briefing at ${form.digest_time}` }
})

onMounted(() => load(true))
useLive(['settings'], () => load(false), 3000)
</script>

<template>
  <SettingsCard icon="mail" title="Morning briefing & calm delivery"
                subtitle="Bundle routine scan updates and advisories into one calm email, while urgent alerts still interrupt immediately"
                :status="status">
    <template #actions>
      <button type="button" data-test="preview-briefing" :disabled="previewLoading" @click="openPreview">
        <Icon name="mail" :size="15" />{{ previewLoading ? 'Loading…' : 'Preview briefing' }}
      </button>
      <button type="button" data-test="send-briefing" :disabled="sending" @click="sendNow">
        <Icon name="play" :size="15" />{{ sending ? 'Sending…' : 'Send now' }}
      </button>
    </template>

    <form class="settings-form" @submit.prevent="save">
      <SettingsList label="Calm delivery rules">
        <SettingsEntry id="set-briefing" icon="mail" title="Morning briefing"
                       :meta="form.digest_enabled
                         ? `Every day at ${form.digest_time}${nextBriefing ? ` · next ${fmtWeekdayTime(nextBriefing)}` : ''}${pending.total ? ` · ${pending.total} waiting` : ''}`
                         : 'Off: scan reports, coverage checks and advisories send as they happen'">
          <template #actions>
            <input v-if="form.digest_enabled" v-model="form.digest_time" name="digest_time"
                   pattern="([01][0-9]|2[0-3]):[0-5][0-9]" required class="mono time-input"
                   aria-label="Morning briefing time (24 h)" />
            <ToggleSwitch v-model="form.digest_enabled" name="digest_enabled" label="Morning briefing" />
          </template>
          <label v-if="form.digest_enabled" class="inline-check">
            <input v-model="form.digest_skip_empty" type="checkbox" name="digest_skip_empty" />
            <span>Stay silent on quiet days when nothing changed</span>
          </label>
          <span class="subtext">Combines the overnight scan delta, medium/review early warnings, resolved items and the coverage check into one email. Manual runs and urgent alerts always go out right away.</span>
        </SettingsEntry>

        <SettingsEntry id="set-quiet" icon="clock" title="Quiet hours"
                       :meta="form.quiet_enabled
                         ? `Hold non-urgent alerts from ${form.quiet_start} to ${form.quiet_end}`
                         : 'Off: alerts can arrive at any hour'">
          <template #actions>
            <template v-if="form.quiet_enabled">
              <input v-model="form.quiet_start" name="quiet_start" pattern="([01][0-9]|2[0-3]):[0-5][0-9]" required
                     class="mono time-input" aria-label="Quiet hours start" />
              <span class="sep-dash">–</span>
              <input v-model="form.quiet_end" name="quiet_end" pattern="([01][0-9]|2[0-3]):[0-5][0-9]" required
                     class="mono time-input" aria-label="Quiet hours end" />
            </template>
            <ToggleSwitch v-model="form.quiet_enabled" name="quiet_enabled" label="Quiet hours" />
          </template>
          <span class="subtext">Host outages, actively exploited advisories, red canary and failed runs always break through. Everything else waits until morning.</span>
        </SettingsEntry>

        <SettingsEntry id="set-urgency" icon="shield" title="What interrupts immediately"
                       meta="Lower-urgency items wait for the morning briefing instead of sending separate emails">
          <div class="grid rule-fields">
            <label>
              <span class="field-label">Short-run alerts</span>
              <select v-model="form.short_run_threshold" name="short_run_threshold">
                <option value="critical">New critical or KEV (recommended)</option>
                <option value="critical_with_fix">New critical with fix or KEV</option>
                <option value="high">Any new critical or high</option>
              </select>
            </label>
            <label>
              <span class="field-label">Immediate early warnings</span>
              <select v-model="form.early_warning_immediate" name="early_warning_immediate">
                <option value="affected_high">Confirmed high &amp; exploited (recommended)</option>
                <option value="exploited">Actively exploited only</option>
                <option value="high">All high (incl. needs review)</option>
                <option value="all">All matching (incl. medium)</option>
              </select>
            </label>
            <label>
              <span class="field-label">Outage flapping cooldown (min)</span>
              <input v-model.number="form.outage_cooldown_minutes" name="outage_cooldown_minutes"
                     type="number" min="0" max="1440" required />
            </label>
          </div>
          <label class="inline-check">
            <input v-model="form.alert_on_known_critical" type="checkbox" name="alert_on_known_critical" />
            <span>Re-alert every day for already-known open critical findings (overrides weekly / on-change cadence)</span>
          </label>
        </SettingsEntry>

        <SettingsEntry id="set-base-url" icon="external" title="Web address for email &amp; push links"
                       :meta="form.base_url ? `Links point to ${form.base_url}` : 'Optional: adds clickable buttons in emails and tap-to-open links in ntfy'">
          <div class="url-field">
            <input v-model="form.base_url" name="base_url" type="url" class="mono" maxlength="300"
                   placeholder="https://lablantern.home.arpa" aria-label="LabLantern external URL" />
          </div>
        </SettingsEntry>
      </SettingsList>

      <div class="actions">
        <button type="submit" class="primary" :disabled="busy">
          <Icon name="check" :size="15" />{{ busy ? 'Saving…' : 'Save delivery settings' }}
        </button>
      </div>
      <p v-if="message" class="message" :class="message.kind" role="status">{{ message.text }}</p>
    </form>

    <Modal v-if="preview" label="Morning briefing preview" size="lg" @close="preview = null">
      <div class="preview-head">
        <h3>Morning briefing preview</h3>
        <p class="subtext mono">{{ preview.subject }}</p>
        <p class="subtext">
          {{ preview.queued_count ? `Showing ${preview.queued_count} queued item${preview.queued_count === 1 ? '' : 's'}.` : 'Queue is currently empty — previewing with your latest scan snapshot.' }}
        </p>
      </div>
      <iframe class="preview-frame" title="Briefing email preview" :srcdoc="preview.html" sandbox="" />
      <template #actions>
        <button type="button" class="primary" :disabled="sending" @click="sendNow">
          <Icon name="play" :size="15" />{{ sending ? 'Sending…' : 'Send this briefing now' }}
        </button>
      </template>
    </Modal>
  </SettingsCard>
</template>

<style scoped>
.time-input { width: 5.5rem; min-height: 30px; padding-top: 0.25rem; padding-bottom: 0.25rem; font-size: 0.8125rem; text-align: center; }
.sep-dash { color: var(--muted); font-size: 0.875rem; }
.rule-fields { grid-template-columns: repeat(auto-fit, minmax(14rem, 1fr)); max-width: 54rem; }
.url-field { max-width: 30rem; }
.inline-check { display: inline-flex; flex-direction: row; align-items: center; gap: 0.5rem; font-size: 0.8125rem; color: var(--text-2); cursor: pointer; }
.inline-check input { width: auto; min-height: auto; margin: 0; }
.preview-head { margin-bottom: 0.75rem; }
.preview-head h3 { margin: 0 0 0.25rem; font-size: 1rem; }
.preview-head p { margin: 0.15rem 0 0; }
.preview-frame { width: 100%; height: min(65vh, 560px); border: 1px solid var(--line); border-radius: var(--radius-sm); background: #0e1015; }
</style>
