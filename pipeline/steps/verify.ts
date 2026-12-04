// E2 – Verify the source-to-artifact relationship where verifiable; otherwise assign an explicit trust level.
// A diff is a signal, not a verdict: transpiled, minified or generated files are expected in many packages.
import { join } from 'node:path'
import { WORK, fileHashes, unpack } from '../lib/util.ts'

export type TrustLevel = 'verified' | 'partial' | 'unverified'

export type VerifyResult = {
  trust: TrustLevel
  identical: number
  differing: string[]
  onlyInPublished: string[]
  onlyInRebuild: string[]
  note: string
}

export function verifyAgainstPublished (rebuilt: string, published: string | null, label: string): VerifyResult {
  if (!published) {
    return { trust: 'unverified', identical: 0, differing: [], onlyInPublished: [], onlyInRebuild: [], note: 'No published artifact to compare against (local source only).' }
  }
  const a = fileHashes(unpack(rebuilt, join(WORK, 'verify', label, 'rebuilt')))
  const b = fileHashes(unpack(published, join(WORK, 'verify', label, 'published')))
  let identical = 0
  const differing: string[] = []
  for (const [f, h] of a) {
    if (!b.has(f)) continue
    if (b.get(f) === h) identical++
    else differing.push(f)
  }
  const onlyInPublished = [...b.keys()].filter(f => !a.has(f))
  const onlyInRebuild = [...a.keys()].filter(f => !b.has(f))

  // Code files that exist only in the published tarball are the classic tampering signal
  // (code shipped to npm that is not in the source repo).
  const codeOnlyInPublished = onlyInPublished.filter(f => /\.(c|m)?js$/.test(f))
  const codeDiffers = differing.filter(f => /\.(c|m)?js$/.test(f))

  let trust: TrustLevel = 'verified'
  let note = 'Rebuilt from source; every published file matches the rebuild byte-for-byte.'
  if (codeOnlyInPublished.length || codeDiffers.length) {
    trust = 'unverified'
    note = 'Published code does not match the source rebuild. Not necessarily malware (could be a build step we do not reproduce), but it cannot be labeled Verified.'
  } else if (differing.length || onlyInPublished.length || onlyInRebuild.length) {
    trust = 'partial'
    const files = [...differing, ...onlyInPublished, ...onlyInRebuild].join(', ')
    note = `All code matches byte-for-byte; only non-code files differ (${files}) – typically packaging differences between npm versions.`
  }
  return { trust, identical, differing, onlyInPublished, onlyInRebuild, note }
}
