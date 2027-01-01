import { defineConfig, devices } from '@playwright/test'

export default defineConfig({
  testDir: './tests/e2e',
  outputDir: './test-results/login',
  fullyParallel: false,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 2 : 0,
  workers: 1,
  reporter: [
    ['line'],
    ['html', { outputFolder: 'playwright-report/login', open: 'never' }],
  ],
  use: {
    baseURL: 'http://127.0.0.1:4177',
    locale: 'pt-BR',
    colorScheme: 'dark',
    screenshot: 'only-on-failure',
    trace: 'on-first-retry',
  },
  projects: [
    {
      name: 'login-desktop',
      use: {
        ...devices['Desktop Chrome'],
        viewport: { width: 1440, height: 900 },
      },
    },
    {
      name: 'login-mobile',
      use: { ...devices['Pixel 7'] },
    },
  ],
  webServer: {
    command: 'node tests/e2e/login-server.cjs',
    url: 'http://127.0.0.1:4177/healthz',
    reuseExistingServer: false,
    timeout: 10_000,
  },
})
