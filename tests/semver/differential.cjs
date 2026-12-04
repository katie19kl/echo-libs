// Compatibility check: run the package's own test fixtures through the ORIGINAL and the PATCHED build
// and compare every result. Any difference is a potential breaking change for customers.
// Usage: node differential.cjs <originalPkgDir> <patchedPkgDir> <sourceRepoDir>
const path = require('node:path')
const [orig, patched, repo] = process.argv.slice(2).map(p => path.resolve(p))
const load = dir => require(dir)
const A = load(orig)
const B = load(patched)
const fx = name => require(path.join(repo, 'test/fixtures', name))

const suites = {
  'range-include.js': (s, [range, ver, opts]) => s.satisfies(ver, range, opts),
  'range-exclude.js': (s, [range, ver, opts]) => s.satisfies(ver, range, opts),
  'range-parse.js': (s, [range, , opts]) => s.validRange(range, opts),
  'comparisons.js': (s, [v0, v1, loose]) => [s.gt(v0, v1, loose), s.lt(v0, v1, loose), s.eq(v0, v1, loose)],
  'equality.js': (s, [v0, v1, loose]) => s.eq(v0, v1, loose),
  'invalid-versions.js': (s, [v, , opts]) => s.valid(v, opts),
  'increments.js': (s, [v, release, , opts, id]) => s.inc(v, release, opts, id),
  'range-intersection.js': (s, [r0, r1, , opts]) => { try { return s.intersects(r0, r1, opts) } catch (e) { return 'throws' } },
  'version-gt-range.js': (s, [range, ver, opts]) => s.gtr(ver, range, opts),
  'version-lt-range.js': (s, [range, ver, opts]) => s.ltr(ver, range, opts)
}

const safe = fn => { try { return JSON.stringify(fn()) } catch (e) { return 'throws:' + e.constructor.name } }
let cases = 0
const diffs = []
for (const [file, run] of Object.entries(suites)) {
  let list
  try { list = fx(file) } catch { continue }
  for (const c of list) {
    cases++
    const a = safe(() => run(A, c))
    const b = safe(() => run(B, c))
    if (a !== b) diffs.push({ file, case: c, original: a, patched: b })
  }
}
console.log(JSON.stringify({ cases, differences: diffs.length, diffs: diffs.slice(0, 20) }))
