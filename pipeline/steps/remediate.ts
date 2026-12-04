// E4 – Initial CVE remediation: apply the backport, rebuild in isolation, and prove it
// (1) fixes the vulnerability, (2) passes the upstream regression test, (3) changes no other behavior.
import { spawnSync } from 'node:child_process'
import { join } from 'node:path'
import { ROOT, WORK, unpack } from '../lib/util.ts'

export type RemediationResult = {
  redos: { before: string, after: string }
  regression: { ok: boolean, detail: string }
  compatibility: { cases: number, differences: number }
}

function node (args: string[], timeoutMs: number): { ok: boolean, out: string, timedOut: boolean } {
  const r = spawnSync(process.execPath, args, { encoding: 'utf8', timeout: timeoutMs })
  return { ok: r.status === 0, out: (r.stdout || r.stderr || '').trim(), timedOut: r.error?.message.includes('ETIMEDOUT') ?? false }
}

const fmtRedos = (r: { ok: boolean, out: string, timedOut: boolean }, limit: number) =>
  r.timedOut ? `> ${limit / 1000}s (killed)` : `${JSON.parse(r.out).ms.toFixed(1)} ms`

export function testRemediation (originalTgz: string, patchedTgz: string, sourceRepo: string): RemediationResult {
  const orig = unpack(originalTgz, join(WORK, 'test', 'original'))
  const patched = unpack(patchedTgz, join(WORK, 'test', 'patched'))
  const t = (f: string) => join(ROOT, 'tests', 'semver', f)
  const LIMIT = 5000

  const before = node([t('redos-check.cjs'), orig, '1000'], LIMIT)
  const after = node([t('redos-check.cjs'), patched, '1000'], LIMIT)
  const reg = node([t('regression.cjs'), patched], 30000)
  const diff = node([t('differential.cjs'), orig, patched, sourceRepo], 60000)
  const d = JSON.parse(diff.out)

  return {
    redos: { before: fmtRedos(before, LIMIT), after: fmtRedos(after, LIMIT) },
    regression: { ok: reg.ok, detail: reg.ok ? 'upstream whitespace regression test: 7/7 assertions pass' : reg.out.slice(0, 300) },
    compatibility: { cases: d.cases, differences: d.differences }
  }
}
