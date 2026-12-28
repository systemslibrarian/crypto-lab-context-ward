import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { createPythonSandboxDocument } from '../node_modules/crypto-lab-hidden-bit/src/student/python/sandbox.ts'

/**
 * The page's Content Security Policy allows two inline scripts, each by the
 * hash of its exact text: the theme pin in index.html, and the script of the
 * sandboxed frame that runs a student's Python. A srcdoc frame inherits the
 * page's policy, so the frame's script has to be listed here.
 */
const page = readFileSync(new URL('../index.html', import.meta.url), 'utf8')
const policy = /http-equiv="Content-Security-Policy" content="([^"]*)"/.exec(page)?.[1] ?? ''
const directives = new Map(
  policy.split(';').map((part) => {
    const [name = '', ...sources] = part.trim().split(/\s+/)
    return [name, sources] as const
  }),
)

/** Every inline script of a document, exactly as the browser hashes it. */
const inlineScripts = (html: string): string[] =>
  [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((match) => match[1] ?? '')
const sourceFor = (script: string): string =>
  `'sha256-${createHash('sha256').update(script, 'utf8').digest('base64')}'`

describe('the Content Security Policy', () => {
  const theme = inlineScripts(page)
  const runner = inlineScripts(createPythonSandboxDocument('00112233445566778899aabbccddeeff'))

  it('allows the theme script and the Python runner by their recomputed hashes, and no other script', () => {
    expect(theme).toHaveLength(1)
    expect(runner).toHaveLength(1)
    expect(directives.get('script-src')).toEqual([
      "'self'",
      sourceFor(theme[0]!),
      sourceFor(runner[0]!),
      "'wasm-unsafe-eval'",
      'blob:',
    ])
  })

  it('gives the runner one script for every session', () => {
    expect(inlineScripts(createPythonSandboxDocument('ffeeddccbbaa99887766554433221100'))).toEqual(runner)
  })

  it('never contains unsafe-inline or unsafe-eval, on the page or in the frame', () => {
    expect(policy).not.toBe('')
    for (const text of [policy, createPythonSandboxDocument('00')]) {
      expect(text).not.toContain("'unsafe-inline'")
      expect(text).not.toContain("'unsafe-eval'")
    }
  })

  it('keeps every other directive closed', () => {
    expect(Object.fromEntries(directives)).toMatchObject({
      'default-src': ["'none'"],
      'worker-src': ["'self'", 'blob:'],
      'style-src': ["'self'"],
      'img-src': ["'self'", 'data:'],
      'connect-src': ["'self'"],
      'base-uri': ["'none'"],
      'form-action': ["'none'"],
    })
    expect(directives.size).toBe(8)
  })
})
