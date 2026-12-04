// Regression test for CVE-2022-25883, adapted from upstream test/integration/whitespace.js (npm/node-semver#564)
// to plain node:assert so it runs without the package's dev dependencies.
// Usage: node regression.cjs <pkgDir>
const assert = require('node:assert/strict')
const path = require('node:path')
const dir = path.resolve(process.argv[2])
const Range = require(path.join(dir, 'classes/range'))
const SemVer = require(path.join(dir, 'classes/semver'))
const Comparator = require(path.join(dir, 'classes/comparator'))
const validRange = require(path.join(dir, 'ranges/valid'))
const minVersion = require(path.join(dir, 'ranges/min-version'))
const minSatisfying = require(path.join(dir, 'ranges/min-satisfying'))
const maxSatisfying = require(path.join(dir, 'ranges/max-satisfying'))

const s = (n = 500000) => ' '.repeat(n)
const r = `1.2.3 ${s()} <1.3.0`

assert.equal(new Range(r).range, '1.2.3 <1.3.0')
assert.equal(validRange(r), '1.2.3 <1.3.0')
assert.equal(minVersion(r).version, '1.2.3')
assert.equal(minSatisfying(['1.2.3'], r), '1.2.3')
assert.equal(maxSatisfying(['1.2.3'], r), '1.2.3')
assert.equal(new SemVer(`${s(125)}1.2.3${s(125)}`).version, '1.2.3')
assert.equal(new Comparator(`${s()}<${s()}1.2.3${s()}`).value, '<1.2.3')
console.log(JSON.stringify({ passed: 7 }))
