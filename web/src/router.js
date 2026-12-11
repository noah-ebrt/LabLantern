import { createRouter, createWebHistory } from 'vue-router'
import { setUnauthorizedHandler } from './api.js'
import { routeFor } from './guard.js'
import { clearSession, refreshSession, session } from './session.js'
import LoginView from './views/LoginView.vue'
import OverviewView from './views/OverviewView.vue'
import SettingsView from './views/SettingsView.vue'
import SetupView from './views/SetupView.vue'
import SystemsView from './views/SystemsView.vue'
import FindingsView from './views/FindingsView.vue'
import RunsView from './views/RunsView.vue'
import HistoryView from './views/HistoryView.vue'
import EarlyWarningsView from './views/EarlyWarningsView.vue'
import HealthView from './views/HealthView.vue'

export const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/', component: OverviewView },
    { path: '/systeme', component: SystemsView },
    { path: '/funde', component: FindingsView },
    { path: '/laeufe', component: RunsView },
    { path: '/verlauf', component: HistoryView },
    { path: '/fruehwarnungen', component: EarlyWarningsView },
    { path: '/gesundheit', component: HealthView },
    { path: '/einstellungen', component: SettingsView },
    { path: '/login', component: LoginView },
    { path: '/einrichtung', component: SetupView },
    { path: '/:rest(.*)*', redirect: '/' },
  ],
})

setUnauthorizedHandler(() => {
  if (!session.authenticated) return
  clearSession()
  if (router.currentRoute.value.path !== '/login') router.push('/login')
})

router.beforeEach(async (to) => {
  if (!session.loaded) {
    try {
      await refreshSession()
    } catch {
      /* server unreachable / transient 502: fall through to login so the UI does not blank */
      clearSession()
      return to.path === '/login' ? true : '/login'
    }
  }
  return routeFor(session, to.path) ?? true
})
