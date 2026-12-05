// Customer-side check: a minimal OSV-style scanner that also understands Echo's signed metadata.
// A real scanner (osv-scanner, grype) matches name+version only, so a fixed 7.0.0 still looks vulnerable.
// Echo ships a signed VEX statement bound to the package's content digest; the scanner only honors it
// if (1) the signature verifies, (2) the installed contents hash to the digest in the statement.
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { readJson } from './lib/util.ts'
import { ECHO_DIR, contentDigest, verifyDsse } from './lib/attest.ts'
import { loadAdvisories, matchAdvisories } from './lib/advisories.ts'

export type Finding = { pkg: string, version: string, advisory: string, cve: string, status: 'vulnerable' | 'fixed (Echo backport, verified)', evidence: string }

export function scanInstalled (appDir: string, advisoryDir: string, echoPublicKeyPem: string): Finding[] {
  const advisories = loadAdvisories(advisoryDir)
  const nm = join(appDir, 'node_modules')
  const findings: Finding[] = []
  for (const name of readdirSync(nm).filter(n => !n.startsWith('.'))) {
    const dir = join(nm, name)
    if (!existsSync(join(dir, 'package.json'))) continue
    const { version } = readJson(join(dir, 'package.json'))
    for (const { cve, advisory } of matchAdvisories(name, version, advisories)) {
      const f: Finding = { pkg: name, version, advisory, cve, status: 'vulnerable', evidence: 'version is in the affected range' }
      const vexFile = join(dir, ECHO_DIR, 'vex.openvex.json')
      const provFile = join(dir, ECHO_DIR, 'provenance.dsse.json')
      if (existsSync(vexFile) && existsSync(provFile)) {
        const vex = JSON.parse(readFileSync(vexFile, 'utf8'))
        const prov = verifyDsse(JSON.parse(readFileSync(provFile, 'utf8')), echoPublicKeyPem)
        const digest = contentDigest(dir)
        const stmt = vex.statements.find((s: any) => s.vulnerability.name === cve || s.vulnerability.aliases?.includes(advisory))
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
  return findings
}
