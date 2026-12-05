// Before/after report for the demo (single self-contained HTML file).
import { writeFileSync } from 'node:fs'

const esc = (s: unknown) => String(s ?? '').replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]!))
const pill = (text: string, tone: 'good' | 'bad' | 'warn' | 'neutral') => `<span class="pill ${tone}">${esc(text)}</span>`

export function writeReport (r: any, file: string): string {
  const semver = r.packages.find((p: any) => p.name === 'semver')
  const blocked = r.packages.find((p: any) => p.name === 'color-helper-demo')
  const before = r.customer.scanBefore?.[0]
  const after = r.customer.scanAfter?.[0]
  const tampered = r.customer.scanTampered?.[0]
  const rem = semver?.remediation

  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Echo npm Registry – prototype run</title>
<style>
:root{--ink:#16181d;--muted:#5b6170;--line:#e4e6eb;--bg:#fafafa;--good:#11703f;--goodbg:#e6f4ec;--bad:#b42318;--badbg:#fdecea;--warn:#8a5a00;--warnbg:#fdf3dc}
*{box-sizing:border-box}body{margin:0;font:15px/1.55 system-ui,-apple-system,Segoe UI,sans-serif;color:var(--ink);background:var(--bg)}
main{max-width:980px;margin:0 auto;padding:40px 24px 80px}h1{font-size:28px;margin:0 0 4px}h2{font-size:19px;margin:40px 0 12px}
.sub{color:var(--muted);margin:0 0 28px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px}
.card{background:#fff;border:1px solid var(--line);border-radius:10px;padding:16px}.big{font-size:26px;font-weight:650;margin:4px 0}
.label{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:9px 12px;border-bottom:1px solid var(--line);vertical-align:top;font-size:14px}th{background:#f3f4f6;font-weight:600}
.pill{display:inline-block;padding:2px 9px;border-radius:99px;font-size:12.5px;font-weight:600}
.good{background:var(--goodbg);color:var(--good)}.bad{background:var(--badbg);color:var(--bad)}.warn{background:var(--warnbg);color:var(--warn)}.neutral{background:#eef0f3;color:var(--muted)}
.flow{display:flex;flex-wrap:wrap;gap:6px;align-items:center;font-size:13px}.flow span{background:#fff;border:1px solid var(--line);border-radius:6px;padding:4px 8px}
code{font:12.5px ui-monospace,SFMono-Regular,Menlo,monospace;background:#f1f2f4;padding:1px 5px;border-radius:4px}
</style></head><body><main>
<h1>Echo npm Registry – prototype run</h1>
<p class="sub">semver@7.0.0 (CVE-2022-25883) rebuilt from source, patched in place, attested, and served to a customer app with one <code>.npmrc</code> line. Run started ${esc(r.startedAt)}.</p>

<div class="flow"><span>lockfile intake</span>→<span>fetch source</span>→<span>isolated build</span>→<span>verify vs npm</span>→<span>malware screen</span>→<span>detect CVEs</span>→<span>backport + test</span>→<span>SBOM · provenance · VEX</span>→<span>gate</span>→<span>private registry</span>→<span>customer install</span></div>

<h2>Outcome</h2>
<div class="grid">
<div class="card"><div class="label">Customer scan before</div><div class="big">${before ? pill(before.status, 'bad') : '–'}</div><div>${esc(before?.cve)} in semver@${esc(before?.version)}</div></div>
<div class="card"><div class="label">Customer scan after</div><div class="big">${after ? pill(after.status === 'vulnerable' ? 'vulnerable' : 'fixed', after.status === 'vulnerable' ? 'bad' : 'good') : '–'}</div><div>same version: semver@${esc(after?.version)}</div></div>
<div class="card"><div class="label">ReDoS input, 1,000 spaces</div><div class="big">${esc(rem?.redos.after)}</div><div>original build: ${esc(rem?.redos.before)}</div></div>
<div class="card"><div class="label">Compatibility</div><div class="big">${esc(rem?.compatibility.differences)} diffs</div><div>across ${esc(rem?.compatibility.cases)} upstream fixture cases</div></div>
</div>

<h2>Gate decisions</h2>
<table><tr><th>Package</th><th>Source trust</th><th>Malware screening</th><th>Remediation</th><th>Decision</th></tr>
${r.packages.map((p: any) => `<tr><td><b>${esc(p.name)}@${esc(p.version)}</b><br><span class="label">${esc(p.source)}</span></td>
<td>${pill(p.verify.trust, p.verify.trust === 'verified' ? 'good' : p.verify.trust === 'partial' ? 'warn' : 'neutral')}<br>${esc(p.verify.note)}</td>
<td>${pill(p.screen.verdict + ' · score ' + p.screen.score, p.screen.verdict === 'pass' ? 'good' : p.screen.verdict === 'review' ? 'warn' : 'bad')}<br>${p.screen.signals.map((s: any) => `${esc(s.layer)}: ${esc(s.detail)} <span class="label">${esc(s.file)}</span>`).join('<br>') || 'no signals'}</td>
<td>${(p.detections ?? []).map((d: any) => `detected ${esc(d.cve)} (${esc(d.severity)})<br>${esc(d.status)}`).join('<br>') || 'no known CVEs'}${p.remediation ? `<br>regression: ${p.remediation.regression.ok ? 'pass' : 'FAIL'}<br>differential: ${p.remediation.compatibility.differences} diffs` : ''}</td>
<td>${pill(p.gate.decision, p.gate.decision === 'publish' ? 'good' : 'bad')}<br>${esc(p.gate.reasons.join('; '))}</td></tr>`).join('')}
</table>
<p class="sub">Signals are weighted; context decides. semver reads <code>process.env.NODE_DEBUG</code> (one low-weight signal, passes). The demo release adds an install script that reads the environment and calls the network (blocked).</p>

<h2>Customer side</h2>
<table><tr><th></th><th>Before</th><th>After</th></tr>
<tr><td>Registry</td><td><code>${esc(r.customer.lockfile?.before.resolved)}</code></td><td><code>${esc(r.customer.lockfile?.after.resolved)}</code></td></tr>
<tr><td>Version</td><td>${esc(r.customer.lockfile?.before.version)}</td><td>${esc(r.customer.lockfile?.after.version)} (no code change)</td></tr>
<tr><td>Lockfile integrity</td><td><code>${esc(r.customer.lockfile?.before.integrity?.slice(0, 30))}…</code></td><td><code>${esc(r.customer.lockfile?.after.integrity?.slice(0, 30))}…</code><br>different bytes → one-time lockfile refresh</td></tr>
<tr><td>Scan</td><td>${before ? pill(before.status, 'bad') : ''}<br>${esc(before?.evidence)}</td><td>${after ? pill(after.status, after.status === 'vulnerable' ? 'bad' : 'good') : ''}<br>${esc(after?.evidence)}</td></tr>
<tr><td>Tamper check</td><td colspan="2">After changing one byte of the installed package: ${tampered ? (tampered.status === 'vulnerable' ? pill('tampering detected → reported vulnerable', 'good') : pill('tampering NOT detected', 'bad')) : ''} ${esc(tampered?.evidence)}<br><span class="label">Expected: the VEX claim no longer matches the contents, so the scanner falls back to "vulnerable".</span></td></tr>
<tr><td>App output</td><td colspan="2"><code>${esc(r.customer.appOutput)}</code></td></tr>
</table>

<h2>Dependency coverage (lockfile intake)</h2>
<table><tr><th>Dependency</th><th>Status</th><th>Note</th></tr>
${r.coverage.map((d: any) => `<tr><td>${esc(d.name)}@${esc(d.version)}</td><td>${pill(d.status, d.status === 'supported' ? 'good' : 'warn')}</td><td>${esc(d.reason ?? 'build recipe available')}</td></tr>`).join('')}
</table>

<h2>Artifact metadata (semver@7.0.0)</h2>
<table>
<tr><td>Content digest</td><td><code>sha256:${esc(semver?.digest)}</code></td></tr>
<tr><td>Tarball integrity</td><td><code>${esc(semver?.integrity)}</code></td></tr>
<tr><td>Build isolation</td><td>${esc(r.isolation === 'none' ? 'not enforced on this machine (reported honestly in provenance)' : 'network namespace: no network, no secrets, scripts disabled')}</td></tr>
<tr><td>Shipped in the package</td><td><code>.echo/sbom.cdx.json</code> (CycloneDX 1.5, with backport pedigree) · <code>.echo/provenance.dsse.json</code> (SLSA v1, signed) · <code>.echo/vex.openvex.json</code> (OpenVEX, status=fixed)</td></tr>
</table>

<h2>What this prototype deliberately skips</h2>
<p>Real Sigstore keyless signing (a local Ed25519 demo key stands in), a hosted OSV feed (an advisory snapshot is vendored), dynamic sandbox analysis, pnpm/Yarn, automated patch generation, and every ecosystem except npm.</p>
</main></body></html>`
  writeFileSync(file, html)
  return file
}
