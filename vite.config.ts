// `defineConfig` comes from vitest/config, not vite: the `test` key below is
// vitest's, and vite's own config type does not declare it.
import { defineConfig } from 'vitest/config'
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide'
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit'

export default defineConfig({
  base: '/crypto-lab-context-ward/',
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'context-ward-python-kit.zip', prefix: 'context-ward-python-kit' }),
  ],
  build: { target: 'es2022', assetsInlineLimit: 0 },
  test: { include: ['src/**/*.test.ts'], globals: true },
})
