// E4 – Detect: match the package against known advisories, then look for an engineer-approved backport.
// Detection is automatic; creating the patch is human-in-the-loop in the MVP (automated in Q2).
import { matchAdvisories } from '../lib/advisories.ts'
import { findApprovedPatch, type Patch } from '../catalog.ts'

export type Detection = {
  cve: string
  advisory: string
  severity: string
  status: 'patch available' | 'no approved patch – queued for engineer'
  patch?: Patch
}

export function detect (name: string, version: string): Detection[] {
  return matchAdvisories(name, version).map(m => {
    const patch = findApprovedPatch(name, version, m.cve)
    return patch
      ? { cve: m.cve, advisory: m.advisory, severity: m.severity, status: 'patch available', patch }
      : { cve: m.cve, advisory: m.advisory, severity: m.severity, status: 'no approved patch – queued for engineer' }
  })
}
