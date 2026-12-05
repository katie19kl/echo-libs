// Echo npm Registry – prototype pipeline. One command, end to end:
//   Echo side:     intake → fetch → isolated build → verify → screen → patch & test → attest → gate → publish
//   Customer side: scan before → switch registry → install → scan after
import { cpSync, existsSync, readFileSync, rmSync, writeFileSync, appendFileSync } from 'node:fs'
import { join } from 'node:path'
import { OUT, ROOT, WORK, bad, fresh, info, log, ok, readJson, sh, sha256, sha512Integrity, unpack, warn, writeJson } from './lib/util.ts'
import { CATALOG, type Recipe } from './catalog.ts'
import { intake } from './steps/intake.ts'
import { applyPatch, fetchPublished, fetchSource, isolatedBuild, isolationMode } from './steps/build.ts'
import { verifyAgainstPublished, type VerifyResult } from './steps/verify.ts'
import { screenPackage, type ScreenResult } from './steps/screen.ts'
import { testRemediation, type RemediationResult } from './steps/remediate.ts'
import { detect, type Detection } from './steps/detect.ts'
import { contentDigest, loadOrCreateKeys, provenanceStatement, sbom, signDsse, vex, type BuildFacts } from './lib/attest.ts'
import { REGISTRY, addMetadata, publish, publisherNpmrc, startRegistry } from './lib/registry.ts'
import { scanInstalled, type Finding } from './scan.ts'
import { writeReport } from './report.ts'

export type PackageResult = {
  name: string
  version: string
  source: string
  verify: VerifyResult
  screen: ScreenResult
  detections: Detection[]
  remediation?: RemediationResult
  digest?: string
  integrity?: string
  gate: { decision: 'publish' | 'quarantine' | 'block', reasons: string[] }
}

const results: { isolation: string, coverage: any[], packages: PackageResult[], customer: any, startedAt: string } = {
  isolation: '', coverage: [], packages: [], customer: {}, startedAt: new Date().toISOString()
}

async function main () {
  fresh(OUT)
  const keys = loadOrCreateKeys(join(OUT, 'keys'))
  const isolation = isolationMode()
  results.isolation = isolation

  // ── E1: intake ──────────────────────────────────────────────────────────────
  log('Intake: read the customer lockfile and classify dependencies')
  const deps = intake(join(ROOT, 'demo-app', 'package-lock.json'))
  results.coverage = deps
  for (const d of deps) (d.status === 'supported' ? ok : warn)(`${d.name}@${d.version}: ${d.status}${d.reason ? ' – ' + d.reason : ''}`)
  info('Also in the queue: color-helper-demo@1.0.1, a new upstream release to screen before anyone can install it')

  if (isolation === 'none') warn('Network-namespace sandbox not available on this machine: builds run WITHOUT network isolation (reported in provenance).')
  else ok('Builds run inside a network namespace: no network, no secrets, lifecycle scripts disabled')

  // ── Echo side, per package ────────────────────────────────────────────────
  const finalTgz: Record<string, string> = {}
  for (const r of CATALOG) finalTgz[r.name] = await processPackage(r, isolation, keys)

  // ── E6: publish what passed the gate ──────────────────────────────────────
  log('Registry: publish only artifacts that passed the gate')
  const registry = await startRegistry()
  try {
    const npmrc = await publisherNpmrc()
    for (const p of results.packages) {
      if (p.gate.decision === 'publish') { publish(finalTgz[p.name], npmrc); ok(`published ${p.name}@${p.version} → ${REGISTRY}`) }
      else bad(`${p.name}@${p.version} NOT published (${p.gate.decision}): ${p.gate.reasons.join('; ')}`)
    }
    await customerSide(keys.publicPem)
  } finally {
    registry.kill()
  }

  writeJson(join(OUT, 'results.json'), results)
  const report = writeReport(results, join(OUT, 'report.html'))
  log('Done')
  ok(`report: ${report}`)
}

async function processPackage (r: Recipe, isolation: ReturnType<typeof isolationMode>, keys: ReturnType<typeof loadOrCreateKeys>): Promise<string> {
  const id = `${r.name}@${r.version}`
  log(`${id}: fetch source → isolated build → verify against npm`)
  const src = fetchSource(r)
  info(r.source.kind === 'git' ? `source: ${r.source.repo} @ ${r.source.tag} (${src.commit.slice(0, 10)})` : `source: ${r.source.dir}`)
  const published = fetchPublished(r)
  const rebuilt = isolatedBuild(src.dir, `${r.name}-rebuild`, isolation)
  const verify = verifyAgainstPublished(rebuilt, published, r.name)
  ;(verify.trust === 'verified' ? ok : warn)(`trust level: ${verify.trust} – ${verify.identical} files identical. ${verify.note}`)

  log(`${id}: malware screening (static, install behavior, network, credentials, version diff)`)
  const prevDir = r.previous ? join(ROOT, r.previous.dir) : undefined
  const screen = screenPackage(unpack(rebuilt, join(WORK, 'screen', r.name)), prevDir)
  for (const s of screen.signals) info(`signal [${s.layer}] ${s.file}: ${s.detail} (+${s.weight})`)
  ;(screen.verdict === 'pass' ? ok : bad)(`verdict: ${screen.verdict} (score ${screen.score})`)

  log(`${id}: detect known vulnerabilities (OSV advisories) → look up approved backports`)
  const detections = detect(r.name, r.version)
  if (!detections.length) ok('no known vulnerabilities for this version')
  for (const d of detections) (d.patch ? ok : warn)(`${d.cve} (${d.advisory}, ${d.severity}) → ${d.status}`)
  const patches = detections.flatMap(d => d.patch ? [d.patch] : [])

  const result: PackageResult = { name: r.name, version: r.version, source: r.source.kind === 'git' ? `${r.source.repo}#${r.source.tag}` : r.source.dir, verify, screen, detections, gate: { decision: 'publish', reasons: [] } }
  let artifact = rebuilt

  if (patches.length && screen.verdict !== 'block') {
    log(`${id}: backport ${patches.map(p => p.id).join(', ')} → rebuild → test`)
    let patchedSrc = src.dir
    for (const p of patches) { patchedSrc = applyPatch(patchedSrc, p.file, `${r.name}-${p.id}`); ok(`applied ${p.file}`) }
    artifact = isolatedBuild(patchedSrc, `${r.name}-patched`, isolation)
    result.remediation = testRemediation(published ?? rebuilt, artifact, src.dir)
    const t = result.remediation
    ok(`ReDoS input (1,000 spaces): original ${t.redos.before} → patched ${t.redos.after}`)
    ;(t.regression.ok ? ok : bad)(t.regression.detail)
    ;(t.compatibility.differences === 0 ? ok : bad)(`compatibility: ${t.compatibility.cases} upstream fixture cases, ${t.compatibility.differences} behavior differences vs original`)
  }

  // ── Gate ──
  const reasons: string[] = []
  if (verify.trust === 'unverified' && r.source.kind === 'git') reasons.push('source could not be verified against the published artifact')
  if (screen.verdict === 'block') reasons.push(`malware screening blocked it (score ${screen.score})`)
  if (screen.verdict === 'review') reasons.push(`screening needs review (score ${screen.score})`)
  const t = result.remediation
  if (t && (!t.regression.ok || t.compatibility.differences > 0 || t.redos.after.includes('killed'))) reasons.push('remediation tests failed')
  result.gate = { decision: reasons.length === 0 ? 'publish' : screen.verdict === 'block' ? 'block' : 'quarantine', reasons }

  // ── E5: attest (only for what we will publish) ──
  if (result.gate.decision === 'publish') {
    log(`${id}: SBOM + signed provenance + VEX, bound to the content digest`)
    const pkgDir = unpack(artifact, join(WORK, 'attest', r.name))
    const digest = contentDigest(pkgDir)
    const facts: BuildFacts = {
      name: r.name, version: r.version, digest,
      sourceRepo: r.source.kind === 'git' ? r.source.repo : 'local', sourceTag: r.source.kind === 'git' ? r.source.tag : '-', sourceCommit: src.commit,
      patches: patches.map(p => ({ id: p.id, ghsa: p.ghsa, upstreamFix: p.upstreamFix, patchSha256: sha256(readFileSync(join(ROOT, p.file))) })),
      trust: verify.trust, isolation, screening: `${screen.verdict} (score ${screen.score})`
    }
    const files: Record<string, unknown> = { 'sbom.cdx.json': sbom(facts), 'provenance.dsse.json': signDsse(provenanceStatement(facts), keys) }
    if (patches.length) files['vex.openvex.json'] = vex(facts)
    const out = join(OUT, 'artifacts', `${r.name}-${r.version}.tgz`)
    fresh(join(OUT, 'artifacts', r.name)); rmSync(out, { force: true })
    artifact = addMetadata(artifact, pkgDir, files, out)
    result.digest = digest
    result.integrity = sha512Integrity(artifact)
    ok(`content digest sha256:${digest.slice(0, 16)}…  tarball ${result.integrity.slice(0, 24)}…`)
    for (const [f, d] of Object.entries(files)) writeJson(join(OUT, 'artifacts', r.name, f), d)
  }
  results.packages.push(result)
  return artifact
}

async function customerSide (publicPem: string) {
  const app = join(OUT, 'customer-app')
  const adv = join(ROOT, 'advisories')
  const redos = (dir: string) => {
    const r = sh(process.execPath, ['-e', `const t=Date.now();const R=require(${JSON.stringify(join(dir, 'node_modules/semver/classes/range'))});try{new R('1.2.3 '+' '.repeat(1000)+'<')}catch{};console.log(Date.now()-t)`]).trim()
    return `${r} ms`
  }

  log('Customer, BEFORE: install from public npm and scan')
  fresh(app); cpSync(join(ROOT, 'demo-app'), app, { recursive: true })
  const before = readJson(join(app, 'package-lock.json')).packages['node_modules/semver']
  sh('npm', ['ci', '--registry', 'https://registry.npmjs.org/', '--silent', '--ignore-scripts'], { cwd: app })
  const scanBefore = scanInstalled(app, adv, publicPem)
  for (const f of scanBefore) (f.status === 'vulnerable' ? bad : ok)(`${f.pkg}@${f.version} ${f.cve}: ${f.status}`)
  info(`ReDoS check skipped on the vulnerable build here (it takes several seconds); see the Echo-side test above`)

  log('Customer, SWITCH: point npm at the Echo registry (one .npmrc line) and refresh the lockfile')
  writeFileSync(join(app, '.npmrc'), `registry=${REGISTRY}/\n`)
  rmSync(join(app, 'node_modules'), { recursive: true, force: true })
  rmSync(join(app, 'package-lock.json'), { force: true })
  sh('npm', ['install', '--silent', '--ignore-scripts'], { cwd: app })
  const after = readJson(join(app, 'package-lock.json')).packages['node_modules/semver']
  info(`semver version: ${before.version} → ${after.version} (unchanged)`)
  info(`resolved: ${before.resolved} → ${after.resolved}`)
  info(`integrity changed: ${before.integrity !== after.integrity} (expected: different bytes, so the lockfile is refreshed once)`)

  log('Customer, AFTER: scan again and run the app')
  const scanAfter = scanInstalled(app, adv, publicPem)
  for (const f of scanAfter) (f.status === 'vulnerable' ? bad : ok)(`${f.pkg}@${f.version} ${f.cve}: ${f.status} – ${f.evidence}`)
  const redosAfter = redos(app)
  ok(`ReDoS input on the installed package: ${redosAfter}`)
  const appOut = sh('node', ['index.js', '>=1.2.3 <2.0.0 || ^7.0.0'], { cwd: app })
  ok(`app still works: ${appOut}`)

  log('Customer, TAMPER CHECK: modify one byte of the installed package and scan again')
  const victim = join(app, 'node_modules', 'semver', 'index.js')
  const original = readFileSync(victim)
  appendFileSync(victim, '\n// tampered\n')
  const scanTampered = scanInstalled(app, adv, publicPem)
  for (const f of scanTampered) (f.status === 'vulnerable' ? ok : bad)(`after tampering: ${f.status} – ${f.evidence}`)
  writeFileSync(victim, original)

  results.customer = {
    lockfile: { before, after },
    scanBefore, scanAfter, scanTampered,
    redosAfter, appOutput: appOut
  }
}

main().catch(e => { console.error(e); process.exit(1) })
