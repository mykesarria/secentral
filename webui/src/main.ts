import { createApp } from 'vue'

import './generated/styles/dashboard.css'

import AppShell from './app/AppShell.vue'
import { applyInitialTheme } from './app/theme'
import './app/theme-contract.css'
import './app/design-system.css'

await applyInitialTheme()
createApp(AppShell).mount('#app')
