# Echo npm Registry – prototype

A working, end-to-end prototype of the first roadmap item (**Q1 – Prove the foundation: Echo npm Registry MVP**).

It takes a real vulnerable package that a customer can't easily upgrade — **`semver@7.0.0`, CVE-2022-25883 (ReDoS)** —
rebuilds it from source in a network-isolated build, verifies it against what npm serves, screens it for malware,
backports the upstream fix **into the same version**, proves the fix with tests, attaches signed metadata, and serves it
from a private registry. The customer changes one `.npmrc` line and nothing else.

It also shows the gate saying **no**: a demo "compromised patch release" is caught by screening and never published.

```bash
make demo          # Node ≥ 22.18, Linux (for network-isolated builds), ~1 minute
open out/report.html
```

## What you see

| Step | Epic | What happens | Result in the demo |
|---|---|---|---|
| Intake | E1 | Read the customer's `package-lock.json`, classify every dependency | `semver@7.0.0` supported |
| Fetch | E2 | Clone the source at the release tag into an immutable cache | `npm/node-semver@v7.0.0` |
| Isolated build | E2 | `npm pack` inside a network namespace: no network, no secrets, scripts disabled | ✔ |
| Verify | E2 | Compare the rebuild with the tarball npm serves, file by file → explicit **trust level** | all 47 code files identical (`partial`: npm's tarball also has `CHANGELOG.md`) |
| Screen | E3 | Static, install-behavior, network, credential and version-diff signals, weighted in context | semver: pass · demo release: **block** |
| Detect | E4 | Match the package against known advisories (OSV), then look up an engineer-approved backport; none → queued for an engineer | CVE-2022-25883 (HIGH) → patch available |
| Backport + test | E4 | Apply the fix to 7.0.0, rebuild, run the upstream regression test and a differential test | ReDoS: **>5 s → ~2 ms**; 604 fixture cases, **0** behavior changes |
| Attest | E5 | CycloneDX SBOM, SLSA provenance (signed, DSSE), OpenVEX `fixed` — all bound to the content digest | shipped in `package/.echo/` |
| Gate + registry | E6 | Publish only what passed; everything else follows the fallback policy | semver published · demo release blocked |
| Customer | E7 | Scan → switch registry → install → scan again → tamper check | vulnerable → **fixed (verified)**; tampering detected |

## Design decisions worth calling out

**Same version, not a new one.** The patched package is still `semver@7.0.0`, so no `package.json` changes.
Its bytes differ, so the lockfile's `integrity` changes once — that refresh is expected, not hidden.

**Why VEX, and when it's allowed.** Scanners match on name + version, so a fixed `7.0.0` still looks vulnerable.
The package ships a signed OpenVEX statement saying `fixed` for *this* content digest. The scanner honors it only if
the signature verifies **and** the installed files hash to that digest — change one byte and it falls back to "vulnerable".
VEX is never used to hide an unpatched package.

**A diff is a signal, not a verdict.** Source-vs-published differences are reported as a trust level
(`verified` / `partial` / `unverified`). Screening signals are weighted: semver reads `process.env.NODE_DEBUG` (one
low-weight signal, passes); the demo release adds an install script that reads the environment and calls the network (blocked).

**Isolation is reported honestly.** If network namespaces aren't available, the build still runs and the provenance says so.

## Layout

```
pipeline/            TypeScript, run directly by Node (no build step)
  run.ts             orchestrator (Echo side + customer side)
  catalog.ts         build recipes (source, tag) + library of engineer-approved backports
  steps/             intake · build · verify · screen · detect · remediate
  lib/               advisories (OSV matching) · attest (SBOM, provenance, VEX, signing) · registry (Verdaccio) · util
  scan.ts            customer-side scanner that understands signed Echo metadata
  report.ts          HTML report
patches/semver/      the backport (upstream fix npm/node-semver#564 adapted to 7.0.0)
tests/semver/        ReDoS timing, upstream regression test, differential compatibility test
advisories/          OSV advisory snapshot (offline runs)
fixtures/            harmless demo "compromised release" for the screening gate
demo-app/            the customer app pinned to semver 7.0.0
registry/            Verdaccio config (fallback policy)
```

## Deliberately out of scope

Real Sigstore keyless signing (a local Ed25519 demo key stands in), a hosted OSV feed (an advisory snapshot is vendored),
dynamic sandbox analysis, pnpm/Yarn, automated patch generation, and ecosystems other than npm. These map to the Q2 and
H2 roadmap epics.
