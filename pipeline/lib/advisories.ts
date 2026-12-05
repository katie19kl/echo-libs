// Shared vulnerability matching (OSV format). Used by Echo's Detect step and by the customer-side scanner.
// The demo reads a vendored snapshot from advisories/; in production this is a live OSV / GitHub Advisory feed.
import { readdirSync } from 'node:fs'
import { join } from 'node:path'
import { ROOT, readJson } from './util.ts'

export type Match = { advisory: string, cve: string, severity: string, summary: string }

const parse = (v: string) => v.split('-')[0].split('.').map(Number)
const cmp = (a: string, b: string) => { const x = parse(a), y = parse(b); for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] - y[i]; return 0 }

function inRange (version: string, events: any[]): boolean {
  let hit = false
  for (const e of events) {
    if (e.introduced !== undefined && cmp(version, e.introduced === '0' ? '0.0.0' : e.introduced) >= 0) hit = true
    if (e.fixed !== undefined && cmp(version, e.fixed) >= 0) hit = false
  }
  return hit
}

export function loadAdvisories (dir = join(ROOT, 'advisories')): any[] {
  return readdirSync(dir).filter(f => f.endsWith('.json')).map(f => readJson(join(dir, f)))
}

/** Which known advisories affect this exact npm package version? */
export function matchAdvisories (name: string, version: string, advisories = loadAdvisories()): Match[] {
  const out: Match[] = []
  for (const adv of advisories) {
    for (const a of adv.affected ?? []) {
      if (a.package?.ecosystem !== 'npm' || a.package.name !== name) continue
      if (!a.ranges?.some((r: any) => inRange(version, r.events))) continue
      out.push({ advisory: adv.id, cve: adv.aliases?.[0] ?? adv.id, severity: adv.database_specific?.severity ?? 'UNKNOWN', summary: adv.summary ?? '' })
    }
  }
  return out
}
