(() => {
  'use strict'

  const form = document.getElementById('login-form')
  const usernameInput = document.getElementById('login-username')
  const passwordInput = document.getElementById('login-password')
  const button = document.getElementById('login-btn')
  const buttonLabel = button?.querySelector('.button-label')
  const errorElement = document.getElementById('login-error')
  const sessionMessage = document.getElementById('session-message')
  const passwordToggle = document.getElementById('toggle-password')
  const capsLock = document.getElementById('caps-lock')

  if (!(form instanceof HTMLFormElement)
      || !(usernameInput instanceof HTMLInputElement)
      || !(passwordInput instanceof HTMLInputElement)
      || !(button instanceof HTMLButtonElement)
      || !(buttonLabel instanceof HTMLElement)
      || !(errorElement instanceof HTMLElement)
      || !(sessionMessage instanceof HTMLElement)
      || !(passwordToggle instanceof HTMLButtonElement)
      || !(capsLock instanceof HTMLElement)) {
    return
  }

  function setError(message) {
    errorElement.textContent = message
    errorElement.hidden = !message
  }

  function setSessionMessage(message, idle = false) {
    sessionMessage.textContent = message
    sessionMessage.hidden = !message
    sessionMessage.classList.toggle('is-idle', idle)
  }

  function setBusy(busy, label = 'Entrar') {
    button.disabled = busy
    button.classList.toggle('is-busy', busy)
    buttonLabel.textContent = busy ? 'Autenticando…' : label
    form.setAttribute('aria-busy', busy ? 'true' : 'false')
  }

  function updateCapsLock(event) {
    capsLock.hidden = !event.getModifierState('CapsLock')
  }

  function loginError(response) {
    if (response.status === 429) {
      const retryAfter = Number(response.headers.get('Retry-After'))
      if (Number.isFinite(retryAfter) && retryAfter > 0) {
        const minutes = Math.max(1, Math.ceil(retryAfter / 60))
        return `Muitas tentativas. Aguarde cerca de ${minutes} min e tente novamente.`
      }
      return 'Muitas tentativas de acesso. Aguarde e tente novamente.'
    }
    if (response.status === 401 || response.status === 422) {
      return 'Usuário ou senha inválidos.'
    }
    return 'Não foi possível autenticar agora. Verifique o serviço do SECENTRAL.'
  }

  passwordToggle.addEventListener('click', () => {
    const showPassword = passwordInput.type === 'password'
    passwordInput.type = showPassword ? 'text' : 'password'
    passwordToggle.setAttribute('aria-pressed', String(showPassword))
    passwordToggle.setAttribute('aria-label', showPassword ? 'Ocultar senha' : 'Mostrar senha')
    passwordInput.focus({ preventScroll: true })
  })

  passwordInput.addEventListener('keydown', updateCapsLock)
  passwordInput.addEventListener('keyup', updateCapsLock)
  passwordInput.addEventListener('blur', () => { capsLock.hidden = true })
  usernameInput.addEventListener('input', () => setError(''))
  passwordInput.addEventListener('input', () => setError(''))

  form.addEventListener('submit', async (event) => {
    event.preventDefault()
    setError('')

    const username = usernameInput.value.trim()
    const password = passwordInput.value
    if (!username) {
      setError('Informe o usuário.')
      usernameInput.focus()
      return
    }
    if (!password) {
      setError('Informe a senha.')
      passwordInput.focus()
      return
    }
    if (new TextEncoder().encode(password).length > 72) {
      setError('A senha excede o limite seguro de 72 bytes.')
      passwordInput.focus()
      return
    }

    setBusy(true)
    try {
      const response = await fetch('/api/auth/login', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password }),
      })
      if (!response.ok) {
        setError(loginError(response))
        passwordInput.value = ''
        passwordInput.focus()
        setBusy(false)
        return
      }
      buttonLabel.textContent = 'Acesso autorizado'
      window.location.replace('/app/')
    } catch {
      setError('Não foi possível alcançar o SECENTRAL. Confirme a conexão e tente novamente.')
      setBusy(false)
    }
  })

  async function restoreRecentSession() {
    const reason = new URLSearchParams(window.location.search).get('reason')
    if (reason === 'idle') {
      setSessionMessage('Sua sessão foi encerrada após período de inatividade. Entre novamente para continuar.', true)
      return
    }
    if (reason === 'logout') {
      setSessionMessage('Sessão encerrada com sucesso.')
      return
    }
    if (reason !== 'session') return

    setSessionMessage('Validando a sessão protegida…')
    form.hidden = true
    try {
      const response = await fetch('/api/auth/refresh', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'X-SECENTRAL-User-Activity': '1' },
      })
      if (response.ok) {
        window.location.replace('/app/')
        return
      }
    } catch {
      // The form below remains the recoverable path when the refresh fails.
    }
    form.hidden = false
    setSessionMessage('A sessão anterior expirou. Entre novamente para continuar.', true)
    usernameInput.focus()
  }

  function fillVersionFooter() {
    const footer = document.getElementById('visual-version')
    if (!footer) return
    try {
      const versionMeta = document.querySelector('meta[name="secentral-version"]')
      const version = versionMeta?.getAttribute('content')
      if (version) footer.textContent = `Console administrativo local · SECENTRAL ${version}`
    } catch {
      // Footer stays with the default text when metadata is unavailable.
    }
  }

  window.addEventListener('pagehide', () => {
    passwordInput.value = ''
  })

  fillVersionFooter()
  void restoreRecentSession()
})()
