// Build recipes: what Echo knows how to rebuild, and from where.
// In production this is generated per package/version; here it is hand-written for the demo.

export type Patch = {
  id: string // CVE id
  ghsa: string
  file: string // relative to repo root
  upstreamFix: string
  summary: string
}

export type Recipe = {
  name: string
  version: string
  source:
    | { kind: 'git', repo: string, tag: string }
    | { kind: 'local', dir: string } // demo fixtures only
  previous?: { kind: 'local', dir: string } // for version-diff analysis
  patches: Patch[]
}

export const CATALOG: Recipe[] = [
  {
    name: 'semver',
    version: '7.0.0',
    source: { kind: 'git', repo: 'https://github.com/npm/node-semver.git', tag: 'v7.0.0' },
    patches: [{
      id: 'CVE-2022-25883',
      ghsa: 'GHSA-c2qf-rxjj-qqgw',
      file: 'patches/semver/7.0.0-CVE-2022-25883.patch',
      upstreamFix: 'https://github.com/npm/node-semver/pull/564',
      summary: 'ReDoS in new Range() via untrusted whitespace; backported from 7.5.2'
    }]
  },
  {
    // A demo "upstream release" that turned malicious between 1.0.0 and 1.0.1.
    // It is harmless: it only targets a non-existent host. It exists to show the gate blocking it.
    name: 'color-helper-demo',
    version: '1.0.1',
    source: { kind: 'local', dir: 'fixtures/color-helper-demo/1.0.1' },
    previous: { kind: 'local', dir: 'fixtures/color-helper-demo/1.0.0' },
    patches: []
  }
]

export const findRecipe = (name: string, version: string) =>
  CATALOG.find(r => r.name === name && r.version === version)
