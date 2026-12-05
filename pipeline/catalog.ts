// Build recipes (how to rebuild a package from source) and the library of engineer-approved backports.
// Recipes say nothing about vulnerabilities: those are detected at run time (steps/detect.ts).
// In production both lists are generated and maintained by the platform; here they are hand-written for the demo.

export type Patch = {
  package: string
  version: string
  id: string // CVE id it fixes
  ghsa: string
  file: string // relative to repo root
  upstreamFix: string
  approvedBy: string // human-in-the-loop in the MVP
}

export type Recipe = {
  name: string
  version: string
  source:
    | { kind: 'git', repo: string, tag: string }
    | { kind: 'local', dir: string } // demo fixtures only
  previous?: { kind: 'local', dir: string } // for version-diff analysis
}

export const CATALOG: Recipe[] = [
  {
    name: 'semver',
    version: '7.0.0',
    source: { kind: 'git', repo: 'https://github.com/npm/node-semver.git', tag: 'v7.0.0' }
  },
  {
    // A demo "upstream release" that turned malicious between 1.0.0 and 1.0.1.
    // It is harmless: it only targets a non-existent host. It exists to show the gate blocking it.
    name: 'color-helper-demo',
    version: '1.0.1',
    source: { kind: 'local', dir: 'fixtures/color-helper-demo/1.0.1' },
    previous: { kind: 'local', dir: 'fixtures/color-helper-demo/1.0.0' }
  }
]

/** Backports an engineer has written, tested and approved. Looked up only after a CVE is detected. */
export const APPROVED_PATCHES: Patch[] = [
  {
    package: 'semver',
    version: '7.0.0',
    id: 'CVE-2022-25883',
    ghsa: 'GHSA-c2qf-rxjj-qqgw',
    file: 'patches/semver/7.0.0-CVE-2022-25883.patch',
    upstreamFix: 'https://github.com/npm/node-semver/pull/564',
    approvedBy: 'security-engineer (demo)'
  }
]

export const findRecipe = (name: string, version: string) =>
  CATALOG.find(r => r.name === name && r.version === version)

export const findApprovedPatch = (name: string, version: string, cve: string) =>
  APPROVED_PATCHES.find(p => p.package === name && p.version === version && p.id === cve)
