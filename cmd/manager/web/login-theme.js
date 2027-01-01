(() => {
  'use strict'

  const aliases = Object.freeze({
    'modern-dark': 'modern-dark',
    refined: 'modern-dark',
    'modern-light': 'modern-light',
    light: 'modern-light',
    'classic-dark': 'classic-dark',
    classic: 'classic-dark',
    legacy: 'classic-dark',
    fallback: 'classic-dark',
  })
  let theme = null
  let effects = 'auto'

  try {
    theme = aliases[window.localStorage.getItem('secentral.theme')]
      || aliases[window.localStorage.getItem('secentral-theme')]
      || aliases[window.localStorage.getItem('secentral-visual-mode')]
      || null
    effects = window.localStorage.getItem('secentral.effects') === 'reduced'
      ? 'reduced'
      : 'auto'
  } catch {
    // Restricted storage falls back to the operating-system preference.
  }

  if (!theme) {
    try {
      theme = window.matchMedia('(prefers-color-scheme: light)').matches
        ? 'modern-light'
        : 'modern-dark'
    } catch {
      theme = 'modern-dark'
    }
  }

  document.documentElement.dataset.theme = theme
  document.documentElement.dataset.effects = effects
  document.documentElement.style.colorScheme = theme === 'modern-light' ? 'light' : 'dark'
})()
