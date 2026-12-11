import { onBeforeUnmount, ref } from 'vue'

// Shared clipboard helper with automatic timer cleanup and per-key copied tracking.
export function useClipboard(resetMs = 2000) {
  const copied = ref(null)
  let timer = null

  async function copy(text, key = true) {
    try {
      await navigator.clipboard?.writeText(text)
    } catch {
      /* clipboard permission denied or unavailable (e.g. non-secure context) */
      return false
    }
    copied.value = key
    clearTimeout(timer)
    timer = setTimeout(() => {
      if (copied.value === key) copied.value = null
    }, resetMs)
    return true
  }

  onBeforeUnmount(() => clearTimeout(timer))

  return { copied, copy }
}
