// E1 – Dependency intake: read a package-lock.json and classify every dependency.
import { readJson } from '../lib/util.ts'
import { findRecipe } from '../catalog.ts'

export type Dep = { name: string, version: string, resolved?: string, integrity?: string, status: 'supported' | 'unsupported', reason?: string }

export function intake (lockfile: string): Dep[] {
  const lock = readJson(lockfile)
  const deps: Dep[] = []
  for (const [path, meta] of Object.entries<any>(lock.packages ?? {})) {
    if (path === '') continue
    const name = path.split('node_modules/').pop()!
    const dep: Dep = { name, version: meta.version, resolved: meta.resolved, integrity: meta.integrity, status: 'unsupported' }
    if (meta.link || !meta.resolved?.startsWith('http')) dep.reason = 'local/Git dependency (deferred from MVP)'
    else if (meta.hasInstallScript && !findRecipe(name, meta.version)) dep.reason = 'has install script / possible native addon'
    else if (!findRecipe(name, meta.version)) dep.reason = 'no build recipe yet → fallback policy'
    else dep.status = 'supported'
    deps.push(dep)
  }
  return deps
}
