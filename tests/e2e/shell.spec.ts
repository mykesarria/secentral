import { expect, test, type Page, type TestInfo } from '@playwright/test'

function browserFailures(page: Page) {
  const failures: string[] = []
  page.on('pageerror', (error) => failures.push(`pageerror: ${error.message}`))
  page.on('console', (message) => {
    if (message.type() === 'error') {
      const location = message.location()
      const source = location.url
        ? ` (${location.url}:${location.lineNumber + 1}:${location.columnNumber + 1})`
        : ''
      failures.push(`console: ${message.text()}${source}`)
    }
  })
  page.on('requestfailed', (request) => {
    failures.push(`request: ${request.method()} ${request.url()} ${request.failure()?.errorText || ''}`)
  })
  return failures
}

async function prepareShell(page: Page) {
  await page.addInitScript(() => {
    window.localStorage.setItem('secentral.theme', 'modern-dark')
    window.localStorage.setItem('secentral.sidebar.collapsed', 'true')
  })
  await page.goto('/app/')
  await expect(page.locator('#page-dashboard')).toBeVisible()
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'modern-dark')
}

async function attachScreenshot(page: Page, testInfo: TestInfo, name: string) {
  await testInfo.attach(name, {
    body: await page.screenshot({ fullPage: true }),
    contentType: 'image/png',
  })
}

async function openAccountMenu(page: Page) {
  if (await page.evaluate(() => window.matchMedia('(max-width: 900px)').matches)) {
    await page.locator('#shell-navigation-toggle').click()
    await expect(page.locator('#app-sidebar')).toHaveClass(/is-mobile-open/)
  }
  await page.locator('#shell-account-toggle').click()
  await expect(page.locator('#shell-account-popover')).toBeVisible()
}

test.describe('Shell global do SECENTRAL', () => {
  test('Sidebar adaptável preserva o rail de 68 px, expansão e drawer móvel', async ({ page }, testInfo) => {
    const failures = browserFailures(page)
    await prepareShell(page)

    const sidebar = page.locator('#app-sidebar')
    const toggle = page.locator('#shell-navigation-toggle')
    await expect(sidebar.locator('.shell-nav-item')).toHaveCount(11)
    await expect(page.locator('#page-title')).toHaveText('Dashboard')
    await expect(page.locator('.shell-page-description')).toHaveText(
      'Estado operacional e telemetria do endpoint.',
    )
    await expect(page.locator('[data-page="dashboard"]')).toHaveAttribute('aria-current', 'page')
    await expect(sidebar.locator('.shell-nav-item .nav-label')).toHaveText([
      'Dashboard',
      'Firewall',
      'NAT',
      'Conexões',
      'DNS',
      'IDS / IPS',
      'VPN',
      'Rede',
      'Config',
      'Segurança',
      'Auditoria',
    ])

    const mobile = testInfo.project.name.includes('mobile')
    if (mobile) {
      await expect(sidebar).not.toHaveClass(/is-mobile-open/)
      await toggle.click()
      await expect(sidebar).toHaveClass(/is-mobile-open/)
      await expect(toggle).toHaveAttribute('aria-expanded', 'true')
      await expect(sidebar.getByRole('heading', { name: 'Proteção' })).toBeVisible()
      await expect(page.locator('#shell-account-toggle')).toBeVisible()
      await page.locator('#shell-account-toggle').click()
      await expect(page.locator('#shell-account-popover')).toContainText('operador')
      await expect(page.locator('#shell-account-popover')).toContainText('15 min sem atividade')
      await page.keyboard.press('Escape')
      await expect(sidebar).not.toHaveClass(/is-mobile-open/)
    } else {
      expect((await sidebar.boundingBox())?.width).toBe(68)
      await toggle.click()
      await expect(toggle).toHaveAttribute('aria-expanded', 'true')
      await expect(sidebar.getByRole('heading', { name: 'Administração' })).toBeVisible()
      await expect.poll(async () => (await sidebar.boundingBox())?.width || 0)
        .toBeGreaterThanOrEqual(210)
      await expect.poll(async () => (await sidebar.boundingBox())?.width || 0)
        .toBeLessThanOrEqual(214)
      const [sidebarBox, accountBox] = await Promise.all([
        sidebar.boundingBox(),
        page.locator('.shell-sidebar-account').boundingBox(),
      ])
      expect(sidebarBox).not.toBeNull()
      expect(accountBox).not.toBeNull()
      expect(Math.abs(
        (sidebarBox!.y + sidebarBox!.height) - (accountBox!.y + accountBox!.height),
      )).toBeLessThanOrEqual(1)
      await page.locator('#shell-account-toggle').click()
      await expect(page.locator('#shell-account-popover')).toContainText('operador')
      await page.keyboard.press('Escape')
      expect(await page.evaluate(() => localStorage.getItem('secentral.sidebar.collapsed'))).toBe('false')
      await attachScreenshot(page, testInfo, 'shell-sidebar-expanded')

      await page.keyboard.press('Control+b')
      await expect(toggle).toHaveAttribute('aria-expanded', 'false')
      await expect.poll(async () => (await sidebar.boundingBox())?.width || 0).toBe(68)
      expect(await page.evaluate(() => localStorage.getItem('secentral.sidebar.collapsed'))).toBe('true')
    }

    expect(await page.evaluate(
      () => document.documentElement.scrollWidth > document.documentElement.clientWidth,
    )).toBe(false)
    expect(failures).toEqual([])
  })

  test('Topbar consolida sistema, tema e saúde na ordem operacional definida', async ({ page }, testInfo) => {
    const failures = browserFailures(page)
    await prepareShell(page)

    await expect(page.locator('.shell-breadcrumb')).toContainText('Visão geral')
    await expect(page.locator('.shell-page-icon')).toHaveCount(0)
    expect(await page.locator('.shell-topbar-actions').evaluate((container) => (
      Array.from(container.children).map((element) => (
        element.id
        || (element.classList.contains('shell-system-anchor') ? 'shell-system-anchor' : '')
        || (element.classList.contains('shell-health-anchor') ? 'shell-health-anchor' : '')
        || element.className
      ))
    ))).toEqual([
      'shell-theme-toggle',
      'shell-clock',
      'shell-system-anchor',
      'shell-health-anchor',
    ])
    await expect(page.locator('#top-status')).toHaveText('Conectado')

    await page.locator('#shell-system-toggle').click()
    await expect(page.locator('#shell-system-popover')).toBeVisible()
    await expect(page.locator('#shell-system-popover')).toContainText('v0.1.0-dev')
    await expect(page.locator('#shell-system-popover')).toContainText('Gateway')
    await expect(page.locator('#shell-system-popover')).toContainText('secentral-playwright')
    await expect(page.locator('#shell-system-popover')).toContainText('Debian')

    await page.locator('#shell-health-toggle').click()
    await expect(page.locator('#shell-system-popover')).toBeHidden()
    await expect(page.locator('#shell-health-popover')).toBeVisible()
    await expect(page.locator('.shell-health-row')).toHaveCount(6)
    await expect(page.locator('.shell-health-popover')).toContainText('Net-Daemon')
    await expect(page.locator('.shell-health-popover')).toContainText('Operacional')

    await page.locator('#shell-theme-toggle').click()
    await expect(page.locator('#shell-health-popover')).toBeHidden()
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'modern-light')
    expect(await page.evaluate(() => localStorage.getItem('secentral.theme'))).toBe('modern-light')

    await openAccountMenu(page)
    await page.getByRole('button', { name: 'Configurações' }).click()
    await expect(page).toHaveURL(/#\/system$/)
    await expect(page.locator('#page-title')).toHaveText('Config')
    await expect(page.locator('#page-system')).toBeVisible()
    await expect(page.locator('#shell-account-popover')).toBeHidden()

    await attachScreenshot(page, testInfo, 'shell-topbar-controls')
    expect(failures).toEqual([])
  })

  test('encerramento da sessão no perfil da Sidebar usa a rota autenticada e volta ao Login', async ({ page }) => {
    await prepareShell(page)
    const logoutRequest = page.waitForRequest((request) => (
      request.url().endsWith('/api/auth/logout') && request.method() === 'POST'
    ))

    await openAccountMenu(page)
    await page.getByRole('button', { name: 'Encerrar sessão' }).click()
    await logoutRequest
    await expect(page).toHaveURL('http://127.0.0.1:4177/')
    await expect(page.getByRole('heading', { name: 'Entrar no sistema' })).toBeVisible()
  })
})
