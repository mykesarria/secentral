(() => {
  'use strict'
  const aliases = {
    'modern-dark': 'modern-dark', refined: 'modern-dark',
    'modern-light': 'modern-light', light: 'modern-light',
    'classic-dark': 'classic-dark', classic: 'classic-dark', legacy: 'classic-dark', fallback: 'classic-dark',
  }
  let theme = null
  let effects = 'auto'
  try {
    theme = aliases[localStorage.getItem('secentral.theme')]
      || aliases[localStorage.getItem('secentral-theme')]
      || aliases[localStorage.getItem('secentral-visual-mode')]
      || null
    effects = localStorage.getItem('secentral.effects') === 'reduced' ? 'reduced' : 'auto'
  } catch (_) {}

  if (!theme) {
    try {
      theme = matchMedia('(prefers-color-scheme: light)').matches ? 'modern-light' : 'modern-dark'
    } catch (_) {
      theme = 'modern-dark'
    }
  }

  const root = document.documentElement
  root.dataset.theme = theme
  root.dataset.effects = effects
  root.style.colorScheme = theme === 'modern-light' ? 'light' : 'dark'
})()
