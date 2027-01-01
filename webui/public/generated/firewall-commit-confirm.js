(() => {
  'use strict';
  if (document.querySelector('meta[name="secentral-native-firewall-commit-confirm"]')) return;

  const originalFetch = window.fetch.bind(window);
  let active = null;
  let interval = 0;

  function isFirewallMutation(input, init) {
    const request = input instanceof Request ? input : null;
    const url = request ? request.url : String(input || '');
    const method = String((init && init.method) || (request && request.method) || 'GET').toUpperCase();
    let path = '';
    try { path = new URL(url, location.href).pathname; } catch { path = url; }
    if (!/^\/(?:api\/)?firewall\//.test(path.replace(/^\/api\//, '/api/'))) return false;
    if (path.includes('/pending/')) return false;
    return ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method) &&
      (path === '/api/firewall/rules' || /^\/api\/firewall\/rules\//.test(path));
  }

  function ensureStyle() {
    if (document.getElementById('sec-fw-confirm-style')) return;
    const style = document.createElement('style');
    style.id = 'sec-fw-confirm-style';
    style.textContent = `
      .sec-fw-confirm-backdrop{position:fixed;inset:0;z-index:2147483000;background:rgba(3,7,18,.72);display:grid;place-items:center;padding:18px;backdrop-filter:blur(5px)}
      .sec-fw-confirm-dialog{width:min(520px,100%);border:1px solid var(--line-default,rgba(148,163,184,.25));border-radius:14px;background:var(--panel,#111827);color:var(--text0,#f8fafc);box-shadow:0 24px 80px rgba(0,0,0,.42);overflow:hidden}
      .sec-fw-confirm-accent{height:3px;background:var(--amber3,#f59e0b)}
      .sec-fw-confirm-body{padding:20px}.sec-fw-confirm-body h2{margin:0 0 10px;font-size:16px}.sec-fw-confirm-body p{margin:0;color:var(--text2,#cbd5e1);line-height:1.55;font-size:13px}
      .sec-fw-confirm-time{margin-top:16px;font:600 28px/1 var(--font-mono,monospace);font-variant-numeric:tabular-nums}.sec-fw-confirm-note{margin-top:8px;font-size:12px;color:var(--text2,#94a3b8)}
      .sec-fw-confirm-actions{display:flex;justify-content:flex-end;gap:9px;padding:14px 20px;border-top:1px solid var(--line-subtle,rgba(148,163,184,.16))}
      .sec-fw-confirm-actions button{min-height:36px;border-radius:8px;border:1px solid var(--line-default,rgba(148,163,184,.25));padding:7px 13px;cursor:pointer;background:transparent;color:inherit}
      .sec-fw-confirm-keep{background:var(--amber3,#f59e0b)!important;color:#111827!important;border-color:transparent!important;font-weight:650}
      .sec-fw-confirm-actions button:disabled{opacity:.55;cursor:wait}
    `;
    document.head.appendChild(style);
  }

  async function finish(action) {
    if (!active || active.busy) return;
    active.busy = true;
    const { pending, root } = active;
    root.querySelectorAll('button').forEach((button) => { button.disabled = true; });
    const id = encodeURIComponent(pending.id);
    try {
      if (action === 'confirm') {
        const response = await originalFetch(`/api/firewall/pending/${id}/confirm`, { method: 'POST', credentials: 'same-origin' });
        if (!response.ok) throw new Error('A confirmação expirou ou não pôde ser registrada.');
      } else {
        const response = await originalFetch(`/api/firewall/pending/${id}`, { method: 'DELETE', credentials: 'same-origin' });
        if (!response.ok && response.status !== 410) throw new Error('Não foi possível solicitar o rollback imediato.');
      }
    } catch (error) {
      const note = root.querySelector('.sec-fw-confirm-note');
      if (note) note.textContent = error instanceof Error ? error.message : 'Falha ao finalizar alteração.';
      active.busy = false;
      root.querySelectorAll('button').forEach((button) => { button.disabled = false; });
      return;
    }
    window.clearInterval(interval);
    root.remove();
    active = null;
    location.reload();
  }

  function showPending(pending) {
    if (!pending || !pending.id || active) return;
    ensureStyle();
    const root = document.createElement('div');
    root.className = 'sec-fw-confirm-backdrop';
    root.setAttribute('role', 'dialog');
    root.setAttribute('aria-modal', 'true');
    root.innerHTML = `
      <section class="sec-fw-confirm-dialog">
        <div class="sec-fw-confirm-accent"></div>
        <div class="sec-fw-confirm-body">
          <h2>Confirmar alteração do firewall</h2>
          <p>A nova política está ativa apenas em modo temporário. Confirme enquanto o acesso e a rede continuam funcionando. Sem confirmação, o SECENTRAL restaura automaticamente a última política confirmada.</p>
          <div class="sec-fw-confirm-time" aria-live="polite">--</div>
          <div class="sec-fw-confirm-note">Se o acesso ao painel cair, nenhuma ação é necessária: o rollback é executado pelo Net-Daemon.</div>
        </div>
        <div class="sec-fw-confirm-actions">
          <button type="button" class="sec-fw-confirm-revert">Reverter agora</button>
          <button type="button" class="sec-fw-confirm-keep">Manter alteração</button>
        </div>
      </section>`;
    document.body.appendChild(root);
    active = { pending, root, busy: false };
    root.querySelector('.sec-fw-confirm-revert').addEventListener('click', () => void finish('cancel'));
    root.querySelector('.sec-fw-confirm-keep').addEventListener('click', () => void finish('confirm'));
    const update = () => {
      if (!active) return;
      const end = Date.parse(pending.expires_at || '') || (Date.now() + Number(pending.timeout_seconds || 60) * 1000);
      const seconds = Math.max(0, Math.ceil((end - Date.now()) / 1000));
      const time = root.querySelector('.sec-fw-confirm-time');
      if (time) time.textContent = `${seconds}s`;
      if (seconds <= 0 && !active.busy) {
        const note = root.querySelector('.sec-fw-confirm-note');
        if (note) note.textContent = 'Tempo esgotado. Restaurando a política anterior…';
        void finish('cancel');
      }
    };
    update();
    interval = window.setInterval(update, 250);
  }

  window.fetch = async function secFirewallSafeFetch(input, init) {
    const response = await originalFetch(input, init);
    if (!isFirewallMutation(input, init) || !response.ok) return response;
    try {
      const payload = await response.clone().json();
      if (payload && payload.pending) queueMicrotask(() => showPending(payload.pending));
    } catch { /* response body remains untouched for the application */ }
    return response;
  };
})();
