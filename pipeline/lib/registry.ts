// E6 – Trusted private registry (Verdaccio) helpers.
import { spawn, type ChildProcess } from 'node:child_process'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { OUT, ROOT, sh } from './util.ts'

export const REGISTRY = 'http://localhost:4873'

export async function startRegistry (): Promise<ChildProcess> {
  mkdirSync(join(OUT, 'registry-storage'), { recursive: true })
  const bin = join(ROOT, 'node_modules', '.bin', 'verdaccio')
  const proc = spawn(bin, ['--config', join(ROOT, 'registry', 'config.yaml'), '--listen', '4873'], { stdio: 'ignore' })
  for (let i = 0; i < 60; i++) {
    try { if ((await fetch(`${REGISTRY}/-/ping`)).ok) return proc } catch {}
    await new Promise(r => setTimeout(r, 500))
  }
  proc.kill()
  throw new Error('registry did not start')
}

/** Create the publisher account and return an .npmrc that authenticates as it. */
export async function publisherNpmrc (): Promise<string> {
  const res = await fetch(`${REGISTRY}/-/user/org.couchdb.user:echo-publisher`, {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ name: 'echo-publisher', password: 'demo-only-password' })
  })
  const { token } = await res.json() as { token: string }
  const npmrc = join(OUT, 'publisher.npmrc')
  writeFileSync(npmrc, `registry=${REGISTRY}/\n//localhost:4873/:_authToken=${token}\n`)
  return npmrc
}

export function publish (tgz: string, npmrc: string): void {
  sh('npm', ['publish', tgz, '--userconfig', npmrc, '--registry', `${REGISTRY}/`, '--ignore-scripts', '--silent'])
}

/** Re-pack a tarball with Echo metadata files added under package/.echo/ */
export function addMetadata (tgz: string, pkgDir: string, files: Record<string, unknown>, outFile: string): string {
  const dir = join(pkgDir, '.echo')
  mkdirSync(dir, { recursive: true })
  for (const [name, data] of Object.entries(files)) writeFileSync(join(dir, name), JSON.stringify(data, null, 2) + '\n')
  // pkgDir is ".../package"; tar from its parent so paths stay "package/..."
  sh('tar', ['-czf', outFile, '-C', join(pkgDir, '..'), 'package'])
  return outFile
}
