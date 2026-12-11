<script setup>
import { nextTick, onBeforeUnmount, onMounted, ref } from 'vue'

// Grundgerüst aller Dialoge: Hintergrund, Escape und Klick daneben schließen, Fokus hinein und wieder zurück,
// Aktionen unten rechts mit "Close" am Ende (footer=false, wenn der Dialog eigene Knöpfe hat, z. B. in einem Formular)
defineProps({
  label: { type: String, default: '' },
  size: { type: String, default: '' },        // 'lg' für breite Dialoge
  footer: { type: Boolean, default: true },
})
const emit = defineEmits(['close'])

const FOCUSABLE = 'a[href], button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex="-1"])'
const box = ref(null)
let before = null
let prevOverflow = ''
const onKey = (e) => {
  if (e.key === 'Escape') {
    emit('close')
    return
  }
  if (e.key === 'Tab' && box.value) {
    const items = [...box.value.querySelectorAll(FOCUSABLE)].filter((el) => el.offsetParent !== null)
    if (!items.length) { e.preventDefault(); box.value.focus(); return }
    const first = items[0]
    const last = items[items.length - 1]
    if (e.shiftKey && (document.activeElement === first || document.activeElement === box.value)) {
      e.preventDefault()
      last.focus()
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault()
      first.focus()
    }
  }
}
onMounted(async () => {
  before = document.activeElement
  prevOverflow = document.body.style.overflow
  document.body.style.overflow = 'hidden'
  document.addEventListener('keydown', onKey)
  await nextTick()
  box.value?.focus()
})
onBeforeUnmount(() => {
  document.removeEventListener('keydown', onKey)
  document.body.style.overflow = prevOverflow
  before?.focus?.()
})
</script>

<template>
  <div class="modal-backdrop" @click.self="emit('close')">
    <div ref="box" :class="['modal', size && `modal-${size}`]" role="dialog" aria-modal="true" :aria-label="label" tabindex="-1">
      <slot />
      <div v-if="footer" class="modal-actions">
        <slot name="actions" />
        <button type="button" class="secondary" @click="emit('close')">Close</button>
      </div>
    </div>
  </div>
</template>
