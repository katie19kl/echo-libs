// The customer's code path: it validates version ranges that come from user input (e.g. an API field).
const semver = require('semver')
const range = process.argv[2] ?? '^7.0.0'
console.log(JSON.stringify({ range: semver.validRange(range), satisfies: semver.satisfies('7.1.0', range) }))
