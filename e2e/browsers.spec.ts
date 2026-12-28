import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { expect, test } from '@playwright/test'

/**
 * A full Python run under the page's real Content Security Policy. This file
 * runs in Chromium, Firefox and WebKit (see playwright.config.ts): each browser
 * has its own rules for hashes, blob: workers and WebAssembly.
 */
const SOLUTION = readFileSync(new URL('../python/solutions/which_check_fails.py', import.meta.url), 'utf8')
const STARTER = readFileSync(new URL('../python/starters/which_check_fails.py', import.meta.url), 'utf8')

test.describe.configure({ timeout: 240_000 })

test('Python starts under the strict policy and plays whole runs', async ({ page, browserName, browser }) => {
  const outside: string[] = []
  page.on('request', (request) => {
    if (!/^(?:http:\/\/localhost:4671\/|blob:|data:|about:)/.test(request.url())) outside.push(request.url())
  })
  await page.addInitScript(() => {
    const seen: string[] = []
    Object.assign(window, { cspBlocks: seen })
    document.addEventListener('securitypolicyviolation', (event) => {
      seen.push(`${event.effectiveDirective} ${event.blockedURI}`)
    })
  })
  // The runner's frame is made on the first run. Keep its document to check its script.
  await page.goto('./#challenge')
  const policy = (await page.locator('meta[http-equiv="Content-Security-Policy"]').getAttribute('content')) ?? ''
  expect(policy).not.toMatch(/unsafe-inline|'unsafe-eval'/)

  const state = page.locator('#student-state')
  const run = async (source: string): Promise<number> => {
    const previous = (await state.getAttribute('data-run-id')) ?? ''
    await page.locator('#student-code').fill(source)
    await page.locator('#student-trials').fill('10')
    await page.locator('#student-run').click()
    await expect(state).not.toHaveAttribute('data-run-id', previous, { timeout: 120_000 })
    await expect(state).toHaveAttribute('data-state', /^(complete|error)$/, { timeout: 120_000 })
    expect(await state.getAttribute('data-state'), await state.innerText()).toBe('complete')
    await expect(page.locator('#student-completed')).toHaveText('10')
    return Number(await page.locator('#student-wins').textContent())
  }
  expect(await run(STARTER)).toBe(0)
  expect(await run(SOLUTION)).toBe(10)

  // The script that really ran in the frame is the one that the page's policy names.
  const frame = await page.locator('iframe[title="Isolated Python runner"]').getAttribute('srcdoc')
  const script = /<script>([\s\S]*?)<\/script>/.exec(frame ?? '')?.[1] ?? ''
  expect(policy).toContain(`'sha256-${createHash('sha256').update(script, 'utf8').digest('base64')}'`)
  expect(outside).toEqual([])
  expect(await page.evaluate(() => (window as unknown as { cspBlocks: string[] }).cspBlocks)).toEqual([])
  console.log(`Python ran in ${browserName} ${browser.version()}: starter 0 of 10, solution 10 of 10`)
})
