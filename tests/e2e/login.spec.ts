import { expect, test, type Page, type TestInfo } from '@playwright/test'

const validCredentials = {
  username: 'operador',
  password: 'SenhaForte!123',
}

function browserFailures(page: Page) {
  const failures: string[] = []
  page.on('pageerror', (error) => failures.push(`pageerror: ${error.message}`))
  page.on('console', (message) => {
    if (message.type() === 'error') failures.push(`console: ${message.text()}`)
  })
  page.on('requestfailed', (request) => {
    failures.push(`request: ${request.method()} ${request.url()} ${request.failure()?.errorText || ''}`)
  })
  return failures
}

async function setTheme(page: Page, theme: 'modern-dark' | 'modern-light' | 'classic-dark') {
  await page.addInitScript((selectedTheme) => {
    window.localStorage.setItem('secentral.theme', selectedTheme)
  }, theme)
}

async function attachScreenshot(page: Page, testInfo: TestInfo, name: string) {
  await testInfo.attach(name, {
    body: await page.screenshot({ fullPage: true }),
    contentType: 'image/png',
  })
}

test.describe('Login do SECENTRAL', () => {
  test('renderiza o Fluent responsivo sem erro no navegador', async ({ page }, testInfo) => {
    const failures = browserFailures(page)
    const theme = testInfo.project.name === 'login-mobile' ? 'modern-light' : 'modern-dark'
    await setTheme(page, theme)

    await page.goto('/')

    await expect(page).toHaveTitle('Entrar · SECENTRAL')
    await expect(page.getByRole('heading', { name: 'Entrar no sistema' })).toBeVisible()
    await expect(page.getByLabel('Usuário')).toHaveAttribute('autocomplete', 'username')
    await expect(page.getByLabel('Senha', { exact: true })).toHaveAttribute('autocomplete', 'current-password')
    await expect(page.locator('html')).toHaveAttribute('data-theme', theme)
    await expect(page.locator('script:not([src])')).toHaveCount(0)
    await expect(page.locator('style')).toHaveCount(0)
    await expect(page.locator('.login-brand')).toBeVisible()
    await expect(page.locator('.login-logo img')).toHaveJSProperty('complete', true)
    expect(await page.locator('.login-logo img').evaluate((image) => (image as HTMLImageElement).naturalWidth))
      .toBeGreaterThan(0)
    const logoVisual = await page.locator('.login-logo').evaluate((element) => {
      const wrapperStyle = window.getComputedStyle(element)
      const image = element.querySelector('img') as HTMLImageElement
      const imageBox = image.getBoundingClientRect()
      return {
        borderWidth: wrapperStyle.borderTopWidth,
        backgroundImage: wrapperStyle.backgroundImage,
        boxShadow: wrapperStyle.boxShadow,
        displayedRatio: imageBox.width / imageBox.height,
        naturalRatio: image.naturalWidth / image.naturalHeight,
      }
    })
    expect(logoVisual.borderWidth).toBe('0px')
    expect(logoVisual.backgroundImage).toBe('none')
    expect(logoVisual.boxShadow).toBe('none')
    expect(Math.abs(logoVisual.displayedRatio - logoVisual.naturalRatio)).toBeLessThan(0.02)
    await expect(page.locator('.login-orb')).toBeVisible()
    await expect(page.locator('.visual-footer')).toHaveText(
      'Console administrativo local - SECENTRAL v0.1.0-dev',
    )

    for (const removedCopy of [
      'PLANO DE CONTROLE LOCAL',
      'Segurança e rede em um só ponto.',
      'Sessão protegida',
      '15 min sem atividade',
      'Operação auditável',
      'Ambiente administrativo restrito',
    ]) {
      await expect(page.getByText(removedCopy, { exact: true })).toHaveCount(0)
    }

    const buttonVisual = await page.locator('#login-btn').evaluate((element) => {
      const style = window.getComputedStyle(element)
      return {
        borderRadius: style.borderRadius,
        height: element.getBoundingClientRect().height,
      }
    })
    expect(buttonVisual.borderRadius).toBe('7px')
    expect(buttonVisual.height).toBeGreaterThanOrEqual(40)
    expect(buttonVisual.height).toBeLessThanOrEqual(42)

    const panelVisual = await page.locator('.login-panel').evaluate((element) => {
      const style = window.getComputedStyle(element)
      return {
        borderWidth: style.borderTopWidth,
        boxShadow: style.boxShadow,
      }
    })
    expect(panelVisual.borderWidth).toBe('1px')
    expect(panelVisual.boxShadow).not.toBe('none')

    const viewport = page.viewportSize()
    expect(viewport).not.toBeNull()
    const hasHorizontalOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth > document.documentElement.clientWidth,
    )
    expect(hasHorizontalOverflow).toBe(false)
    const accessBox = await page.locator('.login-access').boundingBox()
    const visualBox = await page.locator('.login-visual').boundingBox()
    expect(accessBox).not.toBeNull()
    expect(visualBox).not.toBeNull()
    if ((viewport?.width || 0) <= 920) {
      expect(accessBox!.y).toBeLessThan(visualBox!.y)
      expect(visualBox!.height).toBeGreaterThanOrEqual(100)
    } else {
      expect(accessBox!.x).toBeLessThan(visualBox!.x)
      expect(accessBox!.width).toBeLessThan(visualBox!.width)
    }

    await attachScreenshot(page, testInfo, `login-${theme}`)
    expect(failures).toEqual([])
  })

  test('valida campos, limite seguro e controle de exibição da senha', async ({ page }) => {
    await page.goto('/')
    const username = page.getByLabel('Usuário')
    const password = page.getByLabel('Senha', { exact: true })
    const submit = page.getByRole('button', { name: 'Entrar' })

    await submit.click()
    await expect(page.getByRole('alert')).toHaveText('Informe o usuário.')
    await expect(username).toBeFocused()

    await username.fill('operador')
    await submit.click()
    await expect(page.getByRole('alert')).toHaveText('Informe a senha.')
    await expect(password).toBeFocused()

    await password.fill('segredo')
    const toggle = page.locator('#toggle-password')
    await expect(toggle).toHaveAttribute('aria-label', 'Mostrar senha')
    await toggle.click()
    await expect(password).toHaveAttribute('type', 'text')
    await expect(toggle).toHaveAttribute('aria-pressed', 'true')
    await expect(toggle).toHaveAttribute('aria-label', 'Ocultar senha')

    await password.fill('á'.repeat(37))
    await submit.click()
    await expect(page.getByRole('alert')).toHaveText('A senha excede o limite seguro de 72 bytes.')
  })

  test('mantém erro de credencial genérico e não persiste a senha', async ({ page }) => {
    await page.goto('/')
    await page.getByLabel('Usuário').fill(' pessoa-inexistente ')
    await page.getByLabel('Senha', { exact: true }).fill('segredo-incorreto')

    const loginRequest = page.waitForRequest('/api/auth/login')
    await page.getByRole('button', { name: 'Entrar' }).click()
    const request = await loginRequest

    expect(request.postDataJSON()).toEqual({
      username: 'pessoa-inexistente',
      password: 'segredo-incorreto',
    })
    await expect(page.getByRole('alert')).toHaveText('Usuário ou senha inválidos.')
    await expect(page.getByLabel('Senha', { exact: true })).toHaveValue('')
    await expect(page.getByRole('button', { name: 'Entrar' })).toBeEnabled()
    expect(await page.evaluate(() => JSON.stringify({ ...localStorage, ...sessionStorage })))
      .not.toContain('segredo-incorreto')
  })

  test('informa bloqueio temporário usando Retry-After', async ({ page }) => {
    await page.goto('/')
    await page.getByLabel('Usuário').fill('bloqueado')
    await page.getByLabel('Senha', { exact: true }).fill('qualquer-senha')
    await page.getByRole('button', { name: 'Entrar' }).click()
    await expect(page.getByRole('alert')).toHaveText(
      'Muitas tentativas. Aguarde cerca de 2 min e tente novamente.',
    )
  })

  test('autoriza credenciais válidas e entra no aplicativo', async ({ page }) => {
    await page.goto('/')
    await page.getByLabel('Usuário').fill(validCredentials.username)
    await page.getByLabel('Senha', { exact: true }).fill(validCredentials.password)

    await Promise.all([
      page.waitForURL(/\/app\/(?:#\/dashboard)?$/),
      page.getByRole('button', { name: 'Entrar' }).click(),
    ])
    await expect(page).toHaveURL(/\/app\/(?:#\/dashboard)?$/)
  })

  test('explica a expiração por inatividade sem tentar restaurar a sessão', async ({ page }) => {
    let refreshRequests = 0
    await page.route('**/api/auth/refresh', async (route) => {
      refreshRequests += 1
      await route.continue()
    })

    await page.goto('/?reason=idle')

    await expect(page.getByRole('status')).toHaveText(
      'Sua sessão foi encerrada após 15 minutos sem atividade. Entre novamente para continuar.',
    )
    await expect(page.getByRole('button', { name: 'Entrar' })).toBeVisible()
    expect(refreshRequests).toBe(0)
  })

  test('restaura uma sessão recente antes de pedir novas credenciais', async ({ page }) => {
    await page.route('**/api/auth/refresh', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ ok: true, idle_timeout_seconds: 900 }),
      })
    })

    await page.goto('/?reason=session')
    await page.waitForURL(/\/app\/(?:#\/dashboard)?$/)
    await expect(page).toHaveURL(/\/app\/(?:#\/dashboard)?$/)
  })

  test('mantém o formulário recuperável quando a restauração falha', async ({ page }) => {
    await page.goto('/?reason=session')
    await expect(page.getByRole('status')).toHaveText(
      'A sessão anterior não está mais disponível. Entre novamente para continuar.',
    )
    await expect(page.getByRole('button', { name: 'Entrar' })).toBeVisible()
    await expect(page.getByLabel('Usuário')).toBeFocused()
  })
})

test.describe('Inatividade dentro do aplicativo real', () => {
  test.skip(({ browserName }) => browserName !== 'chromium', 'O relógio virtual é validado no Chromium.')

  test('atividade humana renova a janela e evita logout durante o trabalho', async ({ page }) => {
    let activityRequests = 0
    let logoutRequests = 0
    await page.clock.install({ time: new Date('2026-08-28T12:00:00Z') })
    await page.route('**/api/auth/activity', async (route) => {
      activityRequests += 1
      await route.fulfill({ status: 200, contentType: 'application/json', body: '{"active":true}' })
    })
    await page.route('**/api/auth/logout', async (route) => {
      logoutRequests += 1
      await route.fulfill({ status: 200, contentType: 'application/json', body: '{"ok":true}' })
    })

    await page.goto('/app/')
    await expect(page.locator('#page-title')).toHaveText('Dashboard')
    await expect.poll(() => activityRequests).toBeGreaterThanOrEqual(1)

    await page.clock.fastForward(14 * 60 * 1000)
    await page.locator('#shell-navigation-toggle').click()
    await page.clock.fastForward(46 * 1000)
    await page.keyboard.press('Tab')
    await expect.poll(() => activityRequests).toBeGreaterThanOrEqual(2)

    await page.clock.fastForward(14 * 60 * 1000)
    await expect(page).toHaveURL(/\/app\/#\/dashboard$/)
    expect(logoutRequests).toBe(0)
  })

  test('polling de fundo não impede logout após quinze minutos ociosos', async ({ page }) => {
    let logoutRequests = 0
    await page.clock.install({ time: new Date('2026-08-28T12:00:00Z') })
    await page.route('**/api/auth/logout', async (route) => {
      logoutRequests += 1
      await route.fulfill({ status: 200, contentType: 'application/json', body: '{"ok":true}' })
    })

    await page.goto('/app/')
    await expect(page.locator('#page-title')).toHaveText('Dashboard')
    await page.clock.fastForward(15 * 60 * 1000 + 5_000)

    await expect.poll(() => logoutRequests).toBe(1)
    await expect(page).toHaveURL(/\/?reason=idle$/)
  })
})
