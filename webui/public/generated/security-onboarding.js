(() => {
  'use strict';

  const nativeFetch = window.fetch.bind(window);
  const GATE_ID = 'secentral-first-login-gate';
  const NATIVE_GATE_SELECTOR = 'meta[name="secentral-native-first-login-gate"]';
  let gateRequested = false;

  const LOWER = 'abcdefghijkmnopqrstuvwxyz';
  const UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const DIGITS = '23456789';
  const SYMBOLS = '!@#$%&*+-_=?';
  const ALL = LOWER + UPPER + DIGITS + SYMBOLS;
  const UINT32_RANGE = 0x100000000;

  function secureIndex(max) {
    if (!window.crypto || typeof window.crypto.getRandomValues !== 'function') {
      throw new Error('Gerador seguro indisponível neste navegador.');
    }
    const limit = Math.floor(UINT32_RANGE / max) * max;
    const sample = new Uint32Array(1);
    do {
      window.crypto.getRandomValues(sample);
    } while (sample[0] >= limit);
    return sample[0] % max;
  }

  function pick(alphabet) {
    return alphabet[secureIndex(alphabet.length)];
  }

  function generateTemporaryPassword(length = 20) {
    const chars = [pick(LOWER), pick(UPPER), pick(DIGITS), pick(SYMBOLS)];
    while (chars.length < length) chars.push(pick(ALL));
    for (let index = chars.length - 1; index > 0; index -= 1) {
      const target = secureIndex(index + 1);
      const current = chars[index];
      chars[index] = chars[target];
      chars[target] = current;
    }
    return chars.join('');
  }

  function setGateMessage(gate, text, success = false) {
    const message = gate.querySelector('.sec-onboarding-message');
    if (!message) return;
    message.textContent = text;
    message.classList.toggle('success', success);
    message.classList.toggle('show', Boolean(text));
  }

  function setGateBusy(gate, busy) {
    gate.querySelectorAll('button,input').forEach((element) => {
      element.disabled = busy;
    });
    const submit = gate.querySelector('[data-sec-submit]');
    if (submit) submit.textContent = busy ? 'Alterando…' : 'Alterar senha e continuar';
  }

  function buildGate(username = '') {
    if (document.querySelector(NATIVE_GATE_SELECTOR)) return;
    if (document.getElementById(GATE_ID) || document.querySelector('.first-login-backdrop')) return;
    const gate = document.createElement('div');
    gate.id = GATE_ID;
    gate.innerHTML = `
      <section class="sec-onboarding-modal" role="dialog" aria-modal="true" aria-labelledby="sec-onboarding-title" aria-describedby="sec-onboarding-description">
        <header class="sec-onboarding-header">
          <div class="sec-onboarding-icon" aria-hidden="true">⌁</div>
          <div>
            <span class="sec-onboarding-eyebrow">PRIMEIRO ACESSO</span>
            <h2 id="sec-onboarding-title">Defina sua nova senha</h2>
          </div>
        </header>
        <form>
          <p id="sec-onboarding-description" class="sec-onboarding-description"></p>
          <div class="sec-onboarding-field">
            <label for="sec-current-password">Senha temporária atual</label>
            <input id="sec-current-password" type="password" required autocomplete="current-password">
          </div>
          <div class="sec-onboarding-field">
            <label for="sec-new-password">Nova senha</label>
            <input id="sec-new-password" type="password" required minlength="12" autocomplete="new-password">
            <small>Mínimo de 12 caracteres, com maiúscula, minúscula, número e símbolo.</small>
          </div>
          <div class="sec-onboarding-field">
            <label for="sec-confirm-password">Confirmar nova senha</label>
            <input id="sec-confirm-password" type="password" required minlength="12" autocomplete="new-password">
          </div>
          <p class="sec-onboarding-message" aria-live="polite"></p>
          <footer class="sec-onboarding-footer">
            <button type="button" class="btn btn-ghost" data-sec-logout>Sair</button>
            <button type="submit" class="btn btn-primary" data-sec-submit>Alterar senha e continuar</button>
          </footer>
        </form>
      </section>`;

    const description = gate.querySelector('.sec-onboarding-description');
    if (description) {
      if (username) {
        description.append('A conta ');
        const strong = document.createElement('strong');
        strong.textContent = username;
        description.append(strong, ' está usando uma senha temporária. Para continuar no SECENTRAL, substitua-a por uma senha exclusiva.');
      } else {
        description.textContent = 'Esta conta está usando uma senha temporária. Para continuar no SECENTRAL, substitua-a por uma senha exclusiva.';
      }
    }

    const form = gate.querySelector('form');
    const logout = gate.querySelector('[data-sec-logout]');
    const current = gate.querySelector('#sec-current-password');
    const next = gate.querySelector('#sec-new-password');
    const confirm = gate.querySelector('#sec-confirm-password');

    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      setGateMessage(gate, '');
      if (next.value !== confirm.value) {
        setGateMessage(gate, 'A confirmação da nova senha não confere.');
        return;
      }
      setGateBusy(gate, true);
      try {
        const response = await nativeFetch('/api/settings/session/password', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ currentPassword: current.value, newPassword: next.value }),
        });
        if (!response.ok) {
          const data = await response.json().catch(() => ({}));
          throw new Error(data.error || 'Não foi possível alterar a senha.');
        }
        setGateMessage(gate, 'Senha alterada. Entre novamente usando a nova senha.', true);
        await nativeFetch('/api/auth/logout', { method: 'POST' }).catch(() => undefined);
        window.setTimeout(() => window.location.replace('/'), 450);
      } catch (error) {
        setGateMessage(gate, error instanceof Error ? error.message : 'Não foi possível alterar a senha.');
        setGateBusy(gate, false);
      }
    });

    logout.addEventListener('click', async () => {
      setGateBusy(gate, true);
      await nativeFetch('/api/auth/logout', { method: 'POST' }).catch(() => undefined);
      window.location.replace('/');
    });

    gate.addEventListener('keydown', (event) => {
      if (event.key === 'Escape') event.preventDefault();
    });

    document.body.appendChild(gate);
    current.focus();
  }

  function requestGate(username = '') {
    if (document.querySelector(NATIVE_GATE_SELECTOR)) return;
    if (gateRequested) return;
    gateRequested = true;
    let attempts = 0;
    const timer = window.setInterval(() => {
      attempts += 1;
      if (document.querySelector(NATIVE_GATE_SELECTOR) || document.querySelector('.first-login-backdrop')) {
        window.clearInterval(timer);
        return;
      }
      if (attempts >= 6) {
        window.clearInterval(timer);
        buildGate(username);
      }
    }, 50);
  }

  function enhanceNewUserPassword() {
    const modals = [...document.querySelectorAll('.cfg-modal')];
    for (const modal of modals) {
      const title = modal.querySelector('.cfg-modal-header h3');
      if (!title || title.textContent.trim() !== 'Novo usuário') continue;
      if (modal.querySelector('.cfg-password-actions, .sec-generated-password-actions')) continue;

      const fields = [...modal.querySelectorAll('.cfg-field')];
      const field = fields.find((item) => {
        const label = item.querySelector('label');
        const text = label ? label.textContent.trim().toLowerCase() : '';
        return text === 'senha' || text === 'senha temporária';
      });
      if (!field) continue;
      const input = field.querySelector('input');
      if (!input || input.disabled) continue;

      const actions = document.createElement('div');
      actions.className = 'sec-generated-password-actions';
      const generate = document.createElement('button');
      generate.type = 'button';
      generate.className = 'btn btn-ghost';
      generate.textContent = 'Gerar senha aleatória';
      const reveal = document.createElement('button');
      reveal.type = 'button';
      reveal.className = 'btn btn-ghost';
      reveal.textContent = 'Mostrar senha';
      reveal.hidden = !input.value;
      actions.append(generate, reveal);

      const note = document.createElement('span');
      note.className = 'sec-generated-password-note';
      note.hidden = true;
      note.textContent = 'Senha temporária de 20 caracteres gerada localmente com aleatoriedade criptográfica. Copie-a antes de salvar; ela não será exibida novamente.';

      generate.addEventListener('click', () => {
        try {
          input.value = generateTemporaryPassword();
          input.type = 'text';
          input.dispatchEvent(new Event('input', { bubbles: true }));
          reveal.hidden = false;
          reveal.textContent = 'Ocultar senha';
          note.hidden = false;
          input.focus();
          input.select();
        } catch (error) {
          note.hidden = false;
          note.textContent = error instanceof Error ? error.message : 'Não foi possível gerar a senha temporária.';
        }
      });

      reveal.addEventListener('click', () => {
        const showing = input.type === 'text';
        input.type = showing ? 'password' : 'text';
        reveal.textContent = showing ? 'Mostrar senha' : 'Ocultar senha';
      });

      input.addEventListener('input', () => {
        reveal.hidden = !input.value;
      });

      input.insertAdjacentElement('afterend', actions);
      actions.insertAdjacentElement('afterend', note);
    }
  }

  window.fetch = async (...args) => {
    const response = await nativeFetch(...args);
    if (response.status === 428) requestGate();
    return response;
  };

  async function bootstrap() {
    enhanceNewUserPassword();
    const observer = new MutationObserver(enhanceNewUserPassword);
    observer.observe(document.documentElement, { childList: true, subtree: true });

    try {
      const response = await nativeFetch('/api/settings/session', { headers: { Accept: 'application/json' } });
      if (!response.ok) return;
      const session = await response.json();
      if (session && session.mustChangePassword) requestGate(session.username || '');
    } catch {
      // The Vue shell retains its normal session/error handling on failures.
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bootstrap, { once: true });
  } else {
    void bootstrap();
  }
})();
