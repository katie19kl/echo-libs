import { execFileSync, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdirSync, readFileSync, readdirSync, statSync, writeFileSync, existsSync, rmSync } from 'node:fs'
import { join, relative } from 'node:path'

export const ROOT = new URL('../..', import.meta.url).pathname.replace(/\/$/, '')
export const OUT = join(ROOT, 'out')
export const WORK = join(OUT, 'work')

export function sh (cmd: string, args: string[], opts: { cwd?: string, env?: NodeJS.ProcessEnv } = {}): string {
  return execFileSync(cmd, args, { cwd: opts.cwd, env: opts.env ?? process.env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()
}

export function tryRun (cmd: string, args: string[], opts: { cwd?: string } = {}): { ok: boolean, out: string } {
  const r = spawnSync(cmd, args, { cwd: opts.cwd, encoding: 'utf8' })
  return { ok: r.status === 0, out: `${r.stdout ?? ''}${r.stderr ?? ''}`.trim() }
}

export function fresh (dir: string): string {
  rmSync(dir, { recursive: true, force: true })
  mkdirSync(dir, { recursive: true })
  return dir
}

export function sha256 (data: Buffer | string): string {
  return createHash('sha256').update(data).digest('hex')
}

export function sha512Integrity (file: string): string {
  return 'sha512-' + createHash('sha512').update(readFileSync(file)).digest('base64')
}

export function writeJson (file: string, data: unknown): void {
  writeFileSync(file, JSON.stringify(data, null, 2) + '\n')
}

export function readJson<T = any> (file: string): T {
  return JSON.parse(readFileSync(file, 'utf8')) as T
}

/** Recursively list files with their sha256, relative to dir. */
export function fileHashes (dir: string): Map<string, string> {
  const out = new Map<string, string>()
  const walk = (d: string) => {
    for (const name of readdirSync(d)) {
      const p = join(d, name)
      if (statSync(p).isDirectory()) walk(p)
      else out.set(relative(dir, p), sha256(readFileSync(p)))
    }
  }
  if (existsSync(dir)) walk(dir)
  return out
}

/** Unpack an npm tarball into dir (npm tarballs have a top-level "package/" folder). */
export function unpack (tgz: string, dir: string): string {
  fresh(dir)
  sh('tar', ['-xzf', tgz, '-C', dir])
  return join(dir, 'package')
}

let step = 0
export function log (title: string): void {
  step++
  console.log(`\n\x1b[1m[${step}] ${title}\x1b[0m`)
}
export const info = (msg: string) => console.log(`    ${msg}`)
export const ok = (msg: string) => console.log(`    \x1b[32m✔\x1b[0m ${msg}`)
export const warn = (msg: string) => console.log(`    \x1b[33m!\x1b[0m ${msg}`)
export const bad = (msg: string) => console.log(`    \x1b[31m✘\x1b[0m ${msg}`)
