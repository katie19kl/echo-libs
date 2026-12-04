// Customer-side check: a minimal OSV-style scanner that also understands Echo's signed metadata.
// A real scanner (osv-scanner, grype) matches name+version only, so a fixed 7.0.0 still looks vulnerable.
// Echo ships a signed VEX statement bound to the package's content digest; the scanner only honors it
// if (1) the signature verifies, (2) the installed contents hash to the digest in the statement.
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { readJson } from './lib/util.ts'
import { ECHO_DIR, contentDigest, verifyDsse } from './lib/attest.ts'

export type Finding = { pkg: string, version: string, advisory: string, cve: string, status: 'vulnerable' | 'fixed (Echo backport, verified)', evidence: string }

const parse = (v: string) => v.split('-')[0].split('.').map(Number)
const cmp = (a: string, b: string) => { const x = parse(a), y = parse(b); for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] - y[i]; return 0 }

function affected (version: string, events: any[]): boolean {
  let hit = false
  for (const e of events) {
    if (e.introduced !== undefined && cmp(version, e.introduced === '0' ? '0.0.0' : e.introduced) >= 0) hit = true
    if (e.fixed !== undefined && cmp(version, e.fixed) >= 0) hit = false
  }
  return hit
}

export function scanInstalled (appDir: string, advisoryDir: string, echoPublicKeyPem: string): Finding[] {
  const advisories = readdirSync(advisoryDir).filter(f => f.endsWith('.json')).map(f => readJson(join(advisoryDir, f)))
  const nm = join(appDir, 'node_modules')
  const findings: Finding[] = []
  for (const name of readdirSync(nm).filter(n => !n.startsWith('.'))) {
    const dir = join(nm, name)
    if (!existsSync(join(dir, 'package.json'))) continue
    const { version } = readJson(join(dir, 'package.json'))
    for (const adv of advisories) {
      for (const a of adv.affected) {
        if (a.package.name !== name || !a.ranges.some((r: any) => affected(version, r.events))) continue
        const cve = adv.aliases?.[0] ?? adv.id
        const f: Finding = { pkg: name, version, advisory: adv.id, cve, status: 'vulnerable', evidence: 'version is in the affected range' }
        const vexFile = join(dir, ECHO_DIR, 'vex.openvex.json')
        const provFile = join(dir, ECHO_DIR, 'provenance.dsse.json')
        if (existsSync(vexFile) && existsSync(provFile)) {
          const vex = JSON.parse(readFileSync(vexFile, 'utf8'))
          const prov = verifyDsse(JSON.parse(readFileSync(provFile, 'utf8')), echoPublicKeyPem)
          const digest = contentDigest(dir)
          const stmt = vex.statements.find((s: any) => s.vulnerability.name === cve || s.vulnerability.aliases?.includes(adv.id))
          const vexDigest = stmt?.products?.[0]?.hashes?.['sha-256']
          const provDigest = prov.statement?.subject?.[0]?.digest?.['echo-content-sha256']
          if (prov.ok && stmt?.status === 'fixed' && vexDigest === digest && provDigest === digest) {
            f.status = 'fixed (Echo backport, verified)'
            f.evidence = `signed provenance OK; VEX status=fixed; content digest ${digest.slice(0, 12)}… matches`
          } else {
            f.evidence = `Echo metadata present but not trusted (signature=${prov.ok}, digest match=${vexDigest === digest && provDigest === digest})`
          }
        }
        findings.push(f)
      }
    }
  }
  return findings
}
