// E3 – Malware screening (static layer + version diff).
// Every finding is a *signal* with a weight; context decides the verdict.
// e.g. reading process.env alone is normal (semver reads NODE_DEBUG); reading env AND sending data out at install time is not.
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileHashes } from '../lib/util.ts'

export type Signal = { layer: string, file: string, detail: string, weight: number }
export type ScreenResult = { verdict: 'pass' | 'review' | 'block', score: number, signals: Signal[] }

const LIFECYCLE = ['preinstall', 'install', 'postinstall', 'prepare']

const RULES: { layer: string, re: RegExp, detail: string, weight: number }[] = [
  { layer: 'static', re: /\beval\s*\(|new\s+Function\s*\(/, detail: 'dynamic code execution (eval / new Function)', weight: 3 },
  { layer: 'static', re: /require\(\s*['"](node:)?child_process['"]\s*\)/, detail: 'spawns processes (child_process)', weight: 3 },
  { layer: 'network', re: /require\(\s*['"](node:)?(https?|net|dns|tls)['"]\s*\)|\bfetch\s*\(/, detail: 'network access', weight: 2 },
  { layer: 'credentials', re: /process\.env\b/, detail: 'reads environment variables', weight: 1 },
  { layer: 'credentials', re: /NPM_TOKEN|AWS_SECRET|GITHUB_TOKEN|\.npmrc|id_rsa/, detail: 'references credentials or secret files', weight: 4 },
  { layer: 'static', re: /[A-Za-z0-9+/]{200,}={0,2}/, detail: 'long encoded payload (base64-like)', weight: 2 },
  { layer: 'static', re: /(\\x[0-9a-f]{2}){20,}/i, detail: 'hex-escaped string (obfuscation)', weight: 3 }
]

export function screenPackage (pkgDir: string, previousDir?: string): ScreenResult {
  const signals: Signal[] = []
  const files = fileHashes(pkgDir)
  const pkg = JSON.parse(readFileSync(join(pkgDir, 'package.json'), 'utf8'))

  // Install/build behavior layer: lifecycle scripts run on the developer's machine at install time.
  const scripts = Object.keys(pkg.scripts ?? {}).filter(s => LIFECYCLE.includes(s))
  for (const s of scripts) signals.push({ layer: 'install-behavior', file: 'package.json', detail: `lifecycle script "${s}": ${pkg.scripts[s]}`, weight: 3 })

  for (const f of files.keys()) {
    if (!/\.(c|m)?js$/.test(f)) continue
    const src = readFileSync(join(pkgDir, f), 'utf8')
    for (const r of RULES) if (r.re.test(src)) signals.push({ layer: r.layer, file: f, detail: r.detail, weight: r.weight })
  }

  // Version-diff layer: what changed since the previous release?
  if (previousDir) {
    const prev = fileHashes(previousDir)
    const prevPkg = JSON.parse(readFileSync(join(previousDir, 'package.json'), 'utf8'))
    const added = [...files.keys()].filter(f => !prev.has(f))
    const newScripts = scripts.filter(s => !prevPkg.scripts?.[s])
    if (newScripts.length) signals.push({ layer: 'version-diff', file: 'package.json', detail: `install script added in this release: ${newScripts.join(', ')}`, weight: 4 })
    for (const f of added.filter(f => /\.(c|m)?js$/.test(f))) signals.push({ layer: 'version-diff', file: f, detail: 'new code file in a patch release', weight: 1 })
  }

  // Context: combinations matter more than single signals.
  const has = (layer: string) => signals.some(s => s.layer === layer)
  let score = signals.reduce((a, s) => a + s.weight, 0)
  if (has('install-behavior') && has('network') && has('credentials')) score += 5 // runs at install, reads env, phones home
  const verdict = score >= 10 ? 'block' : score >= 5 ? 'review' : 'pass'
  return { verdict, score, signals }
}
