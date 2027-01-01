<script setup lang="ts">
import { nextTick, onMounted, ref } from 'vue'

import {
  changeCurrentPassword,
  logoutCurrentSession,
} from '@/features/settings/settings.api'

const props = defineProps<{
  username?: string
}>()

const currentPassword = ref('')
const newPassword = ref('')
const confirmPassword = ref('')
const busy = ref(false)
const logoutBusy = ref(false)
const message = ref('')
const messageTone = ref<'error' | 'success'>('error')
const currentPasswordInput = ref<HTMLInputElement | null>(null)

function setMessage(text: string, tone: 'error' | 'success' = 'error') {
  message.value = text
  messageTone.value = tone
}

async function submitPasswordChange() {
  if (busy.value || logoutBusy.value) return
  if (newPassword.value !== confirmPassword.value) {
    setMessage('A confirmação da nova senha não confere.')
    return
  }

  busy.value = true
  message.value = ''
  try {
    await changeCurrentPassword(currentPassword.value, newPassword.value)
    setMessage('Senha alterada. Entre novamente usando a nova senha.', 'success')
    await logoutCurrentSession().catch(() => undefined)
    window.setTimeout(() => window.location.replace('/'), 1_500)
  } catch (error) {
    setMessage(error instanceof Error ? error.message : 'Não foi possível alterar a senha.')
  } finally {
    busy.value = false
  }
}

async function leaveSession() {
  if (busy.value || logoutBusy.value) return
  logoutBusy.value = true
  message.value = ''
  try {
    await logoutCurrentSession()
  } catch {
    // A navegação de saída continua válida mesmo se a sessão já tiver expirado.
  } finally {
    window.location.replace('/')
  }
}

onMounted(() => {
  void nextTick(() => currentPasswordInput.value?.focus())
})
</script>

<template>
  <div class="first-login-backdrop">
    <section
      class="first-login-modal"
      role="dialog"
      aria-modal="true"
      aria-labelledby="first-login-title"
      aria-describedby="first-login-description"
      @keydown.esc.prevent
    >
      <header class="first-login-header">
        <div class="first-login-icon" aria-hidden="true">
          <i data-lucide="key-round"></i>
        </div>
        <div>
          <span class="first-login-eyebrow">PRIMEIRO ACESSO</span>
          <h2 id="first-login-title">Defina sua nova senha</h2>
        </div>
      </header>

      <form class="first-login-body" @submit.prevent="submitPasswordChange">
        <p id="first-login-description" class="first-login-description">
          <template v-if="props.username">
            A conta <strong>{{ props.username }}</strong> está usando uma senha temporária.
          </template>
          <template v-else>
            Esta conta está usando uma senha temporária.
          </template>
          Para continuar no SECENTRAL, substitua-a por uma senha exclusiva.
        </p>

        <div class="first-login-field">
          <label for="first-login-current-password">Senha temporária atual</label>
          <input
            id="first-login-current-password"
            ref="currentPasswordInput"
            v-model="currentPassword"
            type="password"
            required
            maxlength="72"
            autocomplete="current-password"
          />
        </div>

        <div class="first-login-field">
          <label for="first-login-new-password">Nova senha</label>
          <input
            id="first-login-new-password"
            v-model="newPassword"
            type="password"
            required
            minlength="12"
            maxlength="72"
            autocomplete="new-password"
          />
          <small>Entre 12 caracteres e 72 bytes, com maiúscula, minúscula, número e símbolo.</small>
        </div>

        <div class="first-login-field">
          <label for="first-login-confirm-password">Confirmar nova senha</label>
          <input
            id="first-login-confirm-password"
            v-model="confirmPassword"
            type="password"
            required
            minlength="12"
            maxlength="72"
            autocomplete="new-password"
          />
        </div>

        <p
          v-if="message"
          :class="['first-login-message', `is-${messageTone}`]"
          aria-live="polite"
        >
          {{ message }}
        </p>

        <footer class="first-login-footer">
          <button
            type="button"
            class="btn btn-ghost"
            :disabled="busy || logoutBusy"
            @click="leaveSession"
          >
            {{ logoutBusy ? 'Saindo…' : 'Sair' }}
          </button>
          <button
            type="submit"
            class="btn btn-primary"
            :disabled="busy || logoutBusy"
          >
            {{ busy ? 'Alterando…' : 'Alterar senha e continuar' }}
          </button>
        </footer>
      </form>
    </section>
  </div>
</template>

<style scoped>
.first-login-backdrop {
  position: fixed;
  inset: 0;
  z-index: 5000;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 20px;
  background: var(--theme-overlay, rgba(0, 0, 0, .68));
  backdrop-filter: blur(8px) saturate(110%);
  -webkit-backdrop-filter: blur(8px) saturate(110%);
  animation: first-login-backdrop-in 220ms cubic-bezier(0.22, 1, 0.36, 1) both;
}

.first-login-modal {
  position: relative;
  width: min(460px, 100%);
  overflow: hidden;
  border: 1px solid var(--theme-line-soft, var(--border1));
  border-radius: var(--radius-lg);
  background:
    linear-gradient(180deg, rgba(255,255,255,.025), transparent 36%),
    var(--acrylic-fill, var(--bg1));
  box-shadow: var(--elevation-8, 0 16px 44px rgba(0,0,0,.34));
  animation: first-login-modal-in 260ms cubic-bezier(0.22, 1, 0.36, 1) both;
}

.first-login-header {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 18px 18px 15px;
  border-bottom: 1px solid var(--theme-line-soft, var(--border0));
}

.first-login-icon {
  display: grid;
  width: 38px;
  height: 38px;
  flex: 0 0 38px;
  place-items: center;
  border: 1px solid color-mix(in srgb, var(--blue3) 32%, transparent);
  border-radius: var(--radius-md);
  background: color-mix(in srgb, var(--blue3) 12%, transparent);
  color: var(--blue4);
}

.first-login-icon :deep(svg) {
  width: 18px;
  height: 18px;
}

.first-login-eyebrow {
  display: block;
  margin-bottom: 3px;
  color: var(--blue4);
  font: 600 9px var(--font-mono);
  letter-spacing: .11em;
}

.first-login-header h2 {
  margin: 0;
  color: var(--text0);
  font-size: 16px;
  font-weight: 600;
}

.first-login-body {
  display: flex;
  flex-direction: column;
  gap: 14px;
  padding: 18px;
}

.first-login-description {
  margin: 0 0 2px;
  color: var(--text2);
  font-size: 11.5px;
  line-height: 1.55;
}

.first-login-description strong {
  color: var(--text0);
}

.first-login-field {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.first-login-field label {
  color: var(--text1);
  font-size: 11px;
  font-weight: 600;
}

.first-login-field input {
  width: 100%;
  height: 36px;
  padding: 0 10px;
  outline: 0;
  border: 1px solid var(--theme-line, var(--border1));
  border-radius: var(--radius-sm);
  background: var(--theme-surface-3, var(--bg3));
  color: var(--theme-text, var(--text1));
  font-size: 12px;
  transition: border-color .15s, box-shadow .15s;
}

.first-login-field input:focus {
  border-color: var(--theme-line-focus, var(--blue3));
  box-shadow: 0 0 0 2px color-mix(in srgb, var(--theme-accent, var(--blue3)) 14%, transparent);
}

.first-login-field small {
  color: var(--text3);
  font-size: 10px;
  line-height: 1.45;
}

.first-login-message {
  margin: 0;
  padding: 9px 10px;
  border: 1px solid color-mix(in srgb, var(--red3) 30%, transparent);
  border-radius: var(--radius-sm);
  background: color-mix(in srgb, var(--red3) 9%, transparent);
  color: var(--red3);
  font-size: 10.5px;
  line-height: 1.45;
}

.first-login-message.is-success {
  border-color: color-mix(in srgb, var(--green3) 30%, transparent);
  background: color-mix(in srgb, var(--green3) 9%, transparent);
  color: var(--green3);
}

.first-login-footer {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
  padding-top: 2px;
}

@media (max-width: 520px) {
  .first-login-backdrop {
    align-items: flex-start;
    padding: 12px;
    padding-top: 8vh;
  }

  .first-login-footer {
    flex-direction: column-reverse;
  }

  .first-login-footer .btn {
    width: 100%;
    justify-content: center;
  }
}

@keyframes first-login-backdrop-in {
  from { opacity: 0; }
  to   { opacity: 1; }
}

@keyframes first-login-modal-in {
  from {
    opacity: 0;
    transform: scale(0.96) translateY(6px);
  }
  to {
    opacity: 1;
    transform: scale(1) translateY(0);
  }
}

@media (prefers-reduced-motion: reduce) {
  .first-login-backdrop,
  .first-login-modal {
    animation: none;
  }
}
</style>
