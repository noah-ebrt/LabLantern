<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { api } from '../api.js'
import { session, isAdmin } from '../session.js'
import { fmtDateTime } from '../time.js'
import SettingsCard from './SettingsCard.vue'

// --- Password change ---
const pw = reactive({ current_password: '', new_password: '', confirm: '' })
const pwMsg = ref('')
const pwErr = ref('')
const pwBusy = ref(false)

async function changePassword() {
  pwMsg.value = ''
  pwErr.value = ''
  if (pw.new_password !== pw.confirm) {
    pwErr.value = 'New passwords do not match.'
    return
  }
  pwBusy.value = true
  try {
    await api.post('/api/account/password', {
      current_password: pw.current_password,
      new_password: pw.new_password,
    })
    pw.current_password = pw.new_password = pw.confirm = ''
    pwMsg.value = 'Password changed. Other sessions have been signed out.'
    loadSessions()
  } catch (e) {
    pwErr.value = e.message
  } finally {
    pwBusy.value = false
  }
}

// --- TOTP rotation ---
const totpPassword = ref('')
const totpPending = ref(null)
const totpCode = ref('')
const totpMsg = ref('')
const totpErr = ref('')
const totpBusy = ref(false)
const totpQrSrc = computed(() =>
  totpPending.value ? `data:image/svg+xml;charset=utf-8,${encodeURIComponent(totpPending.value.qr_svg)}` : '',
)

async function prepareTotp() {
  totpMsg.value = ''
  totpErr.value = ''
  totpBusy.value = true
  try {
    totpPending.value = await api.post('/api/account/totp/prepare', { current_password: totpPassword.value })
    totpPassword.value = ''
    totpCode.value = ''
  } catch (e) {
    totpErr.value = e.message
  } finally {
    totpBusy.value = false
  }
}

async function confirmTotp() {
  totpMsg.value = ''
  totpErr.value = ''
  totpBusy.value = true
  try {
    await api.post('/api/account/totp/confirm', { totp_code: totpCode.value.trim() })
    totpPending.value = null
    totpCode.value = ''
    totpMsg.value = 'Authenticator app rotated.'
  } catch (e) {
    totpErr.value = e.message
  } finally {
    totpBusy.value = false
  }
}

// --- Active sessions ---
const sessions = ref([])
const sessErr = ref('')
const showAllSessions = ref(false)

async function loadSessions() {
  try {
    const q = showAllSessions.value && isAdmin() ? '?all=true' : ''
    sessions.value = await api.get(`/api/account/sessions${q}`)
    sessErr.value = ''
  } catch (e) {
    sessErr.value = e.message
  }
}

async function revokeSession(id) {
  try {
    await api.delete(`/api/account/sessions/${encodeURIComponent(id)}`)
    await loadSessions()
  } catch (e) {
    sessErr.value = e.message
  }
}

async function revokeOthers() {
  try {
    await api.post('/api/account/sessions/revoke-others')
    await loadSessions()
  } catch (e) {
    sessErr.value = e.message
  }
}

// --- Users & viewer role (admin only) ---
const users = ref([])
const userForm = reactive({ username: '', password: '', role: 'viewer' })
const createdUser = ref(null)
const createdQrSrc = computed(() =>
  createdUser.value ? `data:image/svg+xml;charset=utf-8,${encodeURIComponent(createdUser.value.qr_svg)}` : '',
)
const userErr = ref('')
const userBusy = ref(false)

async function loadUsers() {
  if (!isAdmin()) return
  try {
    users.value = await api.get('/api/users')
    userErr.value = ''
  } catch (e) {
    userErr.value = e.message
  }
}

async function createUser() {
  userErr.value = ''
  userBusy.value = true
  try {
    createdUser.value = await api.post('/api/users', { ...userForm })
    userForm.username = ''
    userForm.password = ''
    userForm.role = 'viewer'
    await loadUsers()
  } catch (e) {
    userErr.value = e.message
  } finally {
    userBusy.value = false
  }
}

async function toggleRole(u) {
  const next = u.role === 'admin' ? 'viewer' : 'admin'
  try {
    await api.patch(`/api/users/${u.id}`, { role: next })
    await loadUsers()
  } catch (e) {
    userErr.value = e.message
  }
}

async function deleteUser(u) {
  if (!confirm(`Delete user "${u.username}"?`)) return
  try {
    await api.delete(`/api/users/${u.id}`)
    await loadUsers()
  } catch (e) {
    userErr.value = e.message
  }
}

// --- Audit log (admin only) ---
const audit = ref([])
const auditTotal = ref(0)
const auditOffset = ref(0)
const auditQuery = ref('')
const auditErr = ref('')
const AUDIT_PAGE = 50

async function loadAudit() {
  if (!isAdmin()) return
  try {
    const p = new URLSearchParams({ limit: AUDIT_PAGE, offset: auditOffset.value })
    if (auditQuery.value.trim()) p.set('q', auditQuery.value.trim())
    const res = await api.page(`/api/audit?${p}`)
    audit.value = res.items
    auditTotal.value = res.total
    auditErr.value = ''
  } catch (e) {
    auditErr.value = e.message
  }
}

function searchAudit() {
  auditOffset.value = 0
  loadAudit()
}

function pageAudit(dir) {
  auditOffset.value = Math.max(0, auditOffset.value + dir * AUDIT_PAGE)
  loadAudit()
}

const fmtTs = (ts) => (ts ? fmtDateTime(new Date(ts * 1000).toISOString()) : '–')

onMounted(() => {
  loadSessions()
  loadUsers()
  loadAudit()
})
</script>

<template>
  <SettingsCard id="set-account" title="Account security" subtitle="Change your password, rotate your authenticator app, and manage active sessions">
    <div class="sec-grid">
      <form class="sec-box" @submit.prevent="changePassword">
        <h3>Change password</h3>
        <label>Current password
          <input v-model="pw.current_password" type="password" autocomplete="current-password" required />
        </label>
        <label>New password (min. 12 characters)
          <input v-model="pw.new_password" type="password" minlength="12" autocomplete="new-password" required />
        </label>
        <label>Confirm new password
          <input v-model="pw.confirm" type="password" minlength="12" autocomplete="new-password" required />
        </label>
        <button type="submit" class="btn-sm primary" :disabled="pwBusy">Update password</button>
        <p v-if="pwMsg" class="text-success" role="status">{{ pwMsg }}</p>
        <p v-if="pwErr" class="text-danger" role="alert">{{ pwErr }}</p>
      </form>

      <div class="sec-box">
        <h3>Rotate authenticator app (TOTP)</h3>
        <form v-if="!totpPending" @submit.prevent="prepareTotp">
          <p class="subtext">Generates a new TOTP secret. Your current code stays valid until you confirm the new one.</p>
          <label>Current password
            <input v-model="totpPassword" type="password" autocomplete="current-password" required />
          </label>
          <button type="submit" class="btn-sm" :disabled="totpBusy">Generate new QR code</button>
        </form>
        <form v-else @submit.prevent="confirmTotp">
          <img :src="totpQrSrc" alt="New TOTP QR code" class="qr" width="160" height="160" />
          <p class="mono secret-line">{{ totpPending.totp_secret }}</p>
          <label>6-digit code from new app
            <input v-model="totpCode" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required />
          </label>
          <div class="row-gap">
            <button type="submit" class="btn-sm primary" :disabled="totpBusy">Confirm rotation</button>
            <button type="button" class="btn-sm" @click="totpPending = null">Cancel</button>
          </div>
        </form>
        <p v-if="totpMsg" class="text-success" role="status">{{ totpMsg }}</p>
        <p v-if="totpErr" class="text-danger" role="alert">{{ totpErr }}</p>
      </div>
    </div>

    <div class="sec-sub">
      <div class="sub-head">
        <h3>Active sessions</h3>
        <div class="row-gap">
          <label v-if="isAdmin()" class="chk"><input v-model="showAllSessions" type="checkbox" @change="loadSessions" />All users</label>
          <button type="button" class="btn-sm" @click="revokeOthers">Sign out other sessions</button>
        </div>
      </div>
      <p v-if="sessErr" class="text-danger">{{ sessErr }}</p>
      <div v-if="sessions.length" class="table-wrap">
        <table class="data-table">
          <thead><tr><th>Session</th><th v-if="showAllSessions">User</th><th>IP</th><th>Started</th><th>Expires</th><th /></tr></thead>
          <tbody>
            <tr v-for="s in sessions" :key="s.id">
              <td class="mono">{{ s.id }} <span v-if="s.current" class="badge ok">current</span></td>
              <td v-if="showAllSessions">{{ s.username }} <span class="subtext">({{ s.role }})</span></td>
              <td class="mono">{{ s.ip || '–' }}</td>
              <td class="subtext">{{ fmtTs(s.created_at) }}</td>
              <td class="subtext">{{ fmtTs(s.expires_at) }}</td>
              <td class="row-action"><button v-if="!s.current" class="btn-sm" @click="revokeSession(s.id)">Revoke</button></td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </SettingsCard>

  <SettingsCard v-if="isAdmin()" id="set-users" title="Users &amp; roles" subtitle="Create read-only viewer accounts (for dashboards or status checks) or additional administrators">
    <p v-if="userErr" class="message error" role="alert">{{ userErr }}</p>
    <div v-if="users.length" class="table-wrap">
      <table class="data-table">
        <thead><tr><th>Username</th><th>Role</th><th>Created</th><th /></tr></thead>
        <tbody>
          <tr v-for="u in users" :key="u.id">
            <td class="strong">{{ u.username }} <span v-if="u.self" class="badge neutral">you</span></td>
            <td><span :class="['badge', u.role === 'admin' ? 'ok' : 'neutral']">{{ u.role === 'admin' ? 'Administrator' : 'Read-only viewer' }}</span></td>
            <td class="subtext">{{ u.created_at ? fmtDateTime(u.created_at) : '–' }}</td>
            <td class="row-action">
              <button v-if="!u.self" class="btn-sm" @click="toggleRole(u)">Make {{ u.role === 'admin' ? 'viewer' : 'admin' }}</button>
              <button v-if="!u.self" class="btn-sm btn-revoke" @click="deleteUser(u)">Delete</button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <form class="add-user" @submit.prevent="createUser">
      <h3>Add user</h3>
      <div class="inline-fields">
        <label>Username<input v-model="userForm.username" required pattern="[A-Za-z0-9._-]+" /></label>
        <label>Password (min. 12)<input v-model="userForm.password" type="password" minlength="12" required /></label>
        <label>Role
          <select v-model="userForm.role">
            <option value="viewer">Read-only viewer</option>
            <option value="admin">Administrator</option>
          </select>
        </label>
        <button type="submit" class="btn-sm primary" :disabled="userBusy">Create user</button>
      </div>
    </form>

    <div v-if="createdUser" class="created-box" data-test="created-user-totp">
      <p><strong>{{ createdUser.username }}</strong> ({{ createdUser.role }}) created. Give them this one-time authenticator setup:</p>
      <img :src="createdQrSrc" alt="User TOTP QR code" class="qr" width="160" height="160" />
      <p class="mono secret-line">{{ createdUser.totp_secret }}</p>
      <button type="button" class="btn-sm" @click="createdUser = null">Done</button>
    </div>
  </SettingsCard>

  <SettingsCard v-if="isAdmin()" id="set-audit" title="Audit log" subtitle="Security-relevant events: logins, commands, snoozes, setting and user changes">
    <form class="audit-bar" @submit.prevent="searchAudit">
      <input v-model="auditQuery" type="search" placeholder="Filter by actor, action or detail…" aria-label="Filter audit log" />
      <button type="submit" class="btn-sm">Filter</button>
      <button type="button" class="btn-sm" @click="loadAudit">Refresh</button>
    </form>
    <p v-if="auditErr" class="message error" role="alert">{{ auditErr }}</p>
    <div v-if="audit.length" class="table-wrap">
      <table class="data-table">
        <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Detail</th></tr></thead>
        <tbody>
          <tr v-for="e in audit" :key="e.id">
            <td class="subtext mono">{{ fmtTs(e.ts) }}</td>
            <td class="strong">{{ e.actor }}</td>
            <td><span class="badge neutral mono">{{ e.action }}</span></td>
            <td class="subtext">{{ e.detail }}</td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-else class="empty">No audit events match.</p>
    <footer v-if="auditTotal > AUDIT_PAGE" class="pager">
      <span>{{ auditOffset + 1 }}–{{ Math.min(auditOffset + audit.length, auditTotal) }} of {{ auditTotal }}</span>
      <div class="row-gap">
        <button class="btn-sm" :disabled="auditOffset === 0" @click="pageAudit(-1)">Previous</button>
        <button class="btn-sm" :disabled="auditOffset + AUDIT_PAGE >= auditTotal" @click="pageAudit(1)">Next</button>
      </div>
    </footer>
  </SettingsCard>
</template>

<style scoped>
.sec-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 1rem; margin-bottom: 1rem; }
.sec-box { padding: 0.75rem; border: 1px solid var(--line); border-radius: var(--radius-sm); background: var(--ground); display: flex; flex-direction: column; gap: 0.5rem; }
.sec-box h3, .sec-sub h3, .add-user h3 { margin: 0 0 0.25rem; font-size: 0.9375rem; }
.sec-sub { margin-top: 0.75rem; }
.sub-head { display: flex; justify-content: space-between; align-items: center; gap: 0.5rem; flex-wrap: wrap; margin-bottom: 0.5rem; }
.row-gap { display: flex; align-items: center; gap: 0.5rem; flex-wrap: wrap; }
.chk { display: inline-flex; align-items: center; gap: 0.25rem; font-size: 0.8125rem; color: var(--muted); }
.chk input { width: auto; margin: 0; }
.inline-fields { display: flex; flex-wrap: wrap; gap: 0.5rem; align-items: flex-end; }
.inline-fields label { flex: 1 1 160px; }
.add-user { margin-top: 1rem; }
.created-box { margin-top: 0.75rem; padding: 0.75rem; border: 1px solid var(--line-strong); border-radius: var(--radius-sm); background: var(--surface-2); }
.audit-bar { display: flex; gap: 0.5rem; margin-bottom: 0.75rem; }
.audit-bar input { flex: 1; }
.pager { display: flex; justify-content: space-between; align-items: center; padding-top: 0.75rem; font-size: 0.8125rem; color: var(--muted); }
.row-action { text-align: right; white-space: nowrap; }
.row-action .btn-sm + .btn-sm { margin-left: 0.25rem; }
.qr { background: #fff; padding: 6px; border-radius: 6px; display: block; margin: 0.5rem 0; }
.secret-line { font-size: 0.8125rem; word-break: break-all; }
</style>
