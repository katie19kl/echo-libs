// Time new Range() on a crafted input (CVE-2022-25883). Usage: node redos-check.cjs <pkgDir> <spaces>
const Range = require(require('path').resolve(process.argv[2], 'classes/range'))
const n = Number(process.argv[3] || 1000)
const input = '1.2.3 ' + ' '.repeat(n) + '<'
const t = process.hrtime.bigint()
try { new Range(input) } catch {}
console.log(JSON.stringify({ spaces: n, ms: Number(process.hrtime.bigint() - t) / 1e6 }))
