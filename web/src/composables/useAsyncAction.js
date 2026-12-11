import { ref } from 'vue'

// Uniform busy/message/error runner for settings and detail actions.
export function useAsyncAction() {
  const busy = ref(false)
  const message = ref('')
  const ok = ref(true)

  async function run(fn, { success = '', reset = true } = {}) {
    if (busy.value) return undefined
    busy.value = true
    if (reset) message.value = ''
    try {
      const result = await fn()
      ok.value = true
      if (typeof success === 'function') {
        const text = success(result)
        if (text) message.value = text
      } else if (success) {
        message.value = success
      }
      return result
    } catch (e) {
      ok.value = false
      message.value = e?.message || 'Request failed'
      return undefined
    } finally {
      busy.value = false
    }
  }

  return { busy, message, ok, run }
}
