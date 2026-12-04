// E2 – Source acquisition and isolated builds.
// Flow: resolve → fetch & verify sources → immutable cache → build with network disabled → verify artifact.
import { cpSync, existsSync, readdirSync, renameSync } from 'node:fs'
import { join } from 'node:path'
import { ROOT, WORK, fresh, sh, tryRun } from '../lib/util.ts'
import type { Recipe } from '../catalog.ts'

/** Fetch the source for a recipe into the immutable cache. Returns the cached source dir and the commit it came from. */
export function fetchSource (r: Recipe): { dir: string, commit: string } {
  const cache = join(WORK, 'cache', `${r.name}@${r.version}`)
  if (r.source.kind === 'git') {
    fresh(cache)
    sh('git', ['-c', 'advice.detachedHead=false', 'clone', '--quiet', '--depth', '1', '--branch', r.source.tag, r.source.repo, cache])
    const commit = sh('git', ['rev-parse', 'HEAD'], { cwd: cache })
    return { dir: cache, commit }
  }
  fresh(cache)
  cpSync(join(ROOT, r.source.dir), cache, { recursive: true })
  return { dir: cache, commit: 'local-fixture' }
}

/** Download the tarball the public registry serves today, to compare against our rebuild. */
export function fetchPublished (r: Recipe): string | null {
  if (r.source.kind !== 'git') return null
  const dir = fresh(join(WORK, 'published', r.name))
  sh('npm', ['pack', `${r.name}@${r.version}`, '--silent', '--pack-destination', dir])
  return join(dir, readdirSync(dir)[0])
}

export type Isolation = 'network-namespace' | 'none'

/** Is a network-less sandbox available on this machine? (Linux user/network namespaces.) */
export function isolationMode (): Isolation {
  const probe = tryRun('unshare', ['-rn', 'true'])
  if (probe.ok) return 'network-namespace'
  return 'none'
}

/**
 * Build a package tarball from a source dir with no network access and no lifecycle scripts.
 * The source is copied to a throwaway build dir first, so builds never share state.
 */
export function isolatedBuild (srcDir: string, label: string, mode: Isolation): string {
  const buildDir = fresh(join(WORK, 'build', label))
  cpSync(srcDir, join(buildDir, 'src'), { recursive: true, filter: p => !p.includes('/.git') })
  const outDir = fresh(join(buildDir, 'out'))
  const env = { HOME: buildDir, PATH: process.env.PATH, npm_config_cache: join(buildDir, '.npm'), npm_config_offline: 'true' } // no tokens, no secrets
  const npmArgs = ['pack', '--ignore-scripts', '--silent', '--pack-destination', outDir]
  if (mode === 'network-namespace') {
    sh('unshare', ['-rn', 'npm', ...npmArgs], { cwd: join(buildDir, 'src'), env })
  } else {
    sh('npm', npmArgs, { cwd: join(buildDir, 'src'), env })
  }
  const file = readdirSync(outDir).find(f => f.endsWith('.tgz'))!
  const dest = join(buildDir, `${label}.tgz`)
  renameSync(join(outDir, file), dest)
  if (!existsSync(dest)) throw new Error('build produced no artifact')
  return dest
}

/** Apply a backport patch to a copy of the source. */
export function applyPatch (srcDir: string, patchFile: string, label: string): string {
  const dir = fresh(join(WORK, 'patched', label))
  cpSync(srcDir, dir, { recursive: true })
  sh('git', ['apply', '--whitespace=nowarn', join(ROOT, patchFile)], { cwd: dir })
  return dir
}
