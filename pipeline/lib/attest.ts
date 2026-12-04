// E5 – SBOM, provenance and security metadata, all bound to an immutable digest of the package contents.
// Signing uses an Ed25519 demo key + DSSE envelope. In production this would be Sigstore keyless signing
// (Fulcio certificate + Rekor transparency log) from the build system's identity.
import { generateKeyPairSync, sign, verify, createPublicKey, createPrivateKey, type KeyObject } from 'node:crypto'
import { existsSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { fileHashes, sha256 } from './util.ts'

export const ECHO_DIR = '.echo'

/** Digest over the package's files (excluding Echo's own metadata). Same contents → same digest. */
export function contentDigest (pkgDir: string): string {
  const lines = [...fileHashes(pkgDir)]
    .filter(([f]) => !f.startsWith(ECHO_DIR + '/'))
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([f, h]) => `${h}  ${f}`)
  return sha256(lines.join('\n'))
}

export function loadOrCreateKeys (dir: string): { privateKey: KeyObject, publicPem: string, keyid: string } {
  mkdirSync(dir, { recursive: true })
  const privPath = join(dir, 'echo-demo.key')
  const pubPath = join(dir, 'echo-demo.pub')
  if (!existsSync(privPath)) {
    const { privateKey, publicKey } = generateKeyPairSync('ed25519')
    writeFileSync(privPath, privateKey.export({ type: 'pkcs8', format: 'pem' }))
    writeFileSync(pubPath, publicKey.export({ type: 'spki', format: 'pem' }))
  }
  const publicPem = readFileSync(pubPath, 'utf8')
  return { privateKey: createPrivateKey(readFileSync(privPath)), publicPem, keyid: 'echo-demo:' + sha256(publicPem).slice(0, 16) }
}

const PAYLOAD_TYPE = 'application/vnd.in-toto+json'
const pae = (type: string, body: Buffer) =>
  Buffer.concat([Buffer.from(`DSSEv1 ${type.length} ${type} ${body.length} `), body])

export function signDsse (statement: object, key: { privateKey: KeyObject, keyid: string }) {
  const body = Buffer.from(JSON.stringify(statement))
  const sig = sign(null, pae(PAYLOAD_TYPE, body), key.privateKey)
  return { payloadType: PAYLOAD_TYPE, payload: body.toString('base64'), signatures: [{ keyid: key.keyid, sig: sig.toString('base64') }] }
}

export function verifyDsse (envelope: any, publicPem: string): { ok: boolean, statement?: any } {
  const body = Buffer.from(envelope.payload, 'base64')
  const ok = envelope.signatures.some((s: any) =>
    verify(null, pae(envelope.payloadType, body), createPublicKey(publicPem), Buffer.from(s.sig, 'base64')))
  return ok ? { ok, statement: JSON.parse(body.toString()) } : { ok: false }
}

export type BuildFacts = {
  name: string
  version: string
  digest: string
  sourceRepo: string
  sourceTag: string
  sourceCommit: string
  patches: { id: string, ghsa: string, upstreamFix: string, patchSha256: string }[]
  trust: string
  isolation: string
  screening: string
}

export function provenanceStatement (f: BuildFacts) {
  return {
    _type: 'https://in-toto.io/Statement/v1',
    subject: [{ name: `pkg:npm/${f.name}@${f.version}`, digest: { 'echo-content-sha256': f.digest } }],
    predicateType: 'https://slsa.dev/provenance/v1',
    predicate: {
      buildDefinition: {
        buildType: 'https://echo.example/npm-rebuild/v0',
        externalParameters: { source: { repo: f.sourceRepo, tag: f.sourceTag }, patches: f.patches },
        internalParameters: { lifecycleScripts: 'disabled', network: f.isolation, secrets: 'none' },
        resolvedDependencies: [{ uri: `git+${f.sourceRepo}@refs/tags/${f.sourceTag}`, digest: { gitCommit: f.sourceCommit } }]
      },
      runDetails: {
        builder: { id: 'https://echo.example/builders/npm-prototype' },
        metadata: { finishedOn: new Date().toISOString() }
      }
    }
  }
}

export function sbom (f: BuildFacts) {
  const purl = `pkg:npm/${f.name}@${f.version}`
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: { components: [{ type: 'application', name: 'echo-npm-prototype', version: '0.1.0' }] },
      component: {
        type: 'library',
        'bom-ref': purl,
        name: f.name,
        version: f.version,
        purl,
        hashes: [{ alg: 'SHA-256', content: f.digest }],
        externalReferences: [{ type: 'vcs', url: f.sourceRepo, comment: `tag ${f.sourceTag} @ ${f.sourceCommit}` }],
        pedigree: f.patches.length
          ? { patches: f.patches.map(p => ({ type: 'backport', resolves: [{ type: 'security', id: p.id, references: [p.ghsa, p.upstreamFix] }] })) }
          : undefined,
        properties: [
          { name: 'echo:trust-level', value: f.trust },
          { name: 'echo:build-isolation', value: f.isolation },
          { name: 'echo:screening', value: f.screening }
        ]
      }
    },
    components: []
  }
}

/** VEX is used only for what it is: a statement that THIS artifact (by digest) is fixed, because we patched it. */
export function vex (f: BuildFacts) {
  const purl = `pkg:npm/${f.name}@${f.version}`
  return {
    '@context': 'https://openvex.dev/ns/v0.2.0',
    '@id': `https://echo.example/vex/${f.name}-${f.version}-${f.digest.slice(0, 12)}`,
    author: 'Echo (prototype)',
    timestamp: new Date().toISOString(),
    version: 1,
    statements: f.patches.map(p => ({
      vulnerability: { name: p.id, aliases: [p.ghsa] },
      products: [{ '@id': purl, identifiers: { purl }, hashes: { 'sha-256': f.digest } }],
      status: 'fixed',
      status_notes: `Fix backported from upstream (${p.upstreamFix}) into ${f.version}; verified by regression and differential tests.`
    }))
  }
}
