# WARDEN 0.43.5 document editing candidate (2026-12-15)

Use the [16 December candidate](../warden-release-0.43.5-2026-12-16/README.md): 0.43.5 is cut from `main`, which now also carries the agent-skills work, so the build digest changed again.

Supersedes the [14 December candidate](../warden-release-0.43.5-2026-12-14/README.md). Build digest `74dcf870…`
(tarball and `dist/` of commit `ad22e6e3c` agree; checked 2026-12-15 20:0xZ).

## Why `npm publish` from `warden/` was blocked (2026-12-15)

`prepublishOnly` ends in `check-quality-gate.mjs`, which read only `latest.json`, the receipt of the build that is
live in HISTOR (`18221b00…`). A candidate that has passed MOMUS but is not live yet is published in
`candidate.json`, and the gate never looked there. At that moment the receipt in `candidate.json` was for the
*superseded* build `227777e0…` (tarball of the 14 December folder), so the current `dist/` (`74dcf870…`) had no
receipt in either file.

| Source | Build digest | Run |
|---|---|---|
| current `dist/` and 15 Dec tarball | `74dcf870…` | none |
| 14 Dec tarball | `227777e0…` | `candidate.json`, 20261214T103201, expires 2026-12-16 03:26Z |
| `latest.json` (live HISTOR) | `18221b00…` | 20261215T032708 |

## What changed

`scripts/check-quality-gate.mjs --accept-candidate` (`npm run check:quality:publish`, now used by
`prepublishOnly` and `scripts/publish_warden.sh`) checks `latest.json` and then `candidate.json` with the same
`checkEvidence`: signature, exact build digest, `zero-regressions-v1`, expiry, all suites at zero. The HISTOR deploy
gate (`scripts/deploy_histor.sh`) still runs the default mode, `latest.json` only. `test/quality-gate.test.ts`
covers it.

## Still needed to publish 0.43.5 (not published)

1. MOMUS candidate run for build `74dcf870…` (`skopos-warden-quality candidate`), so `candidate.json` names it.
   Do not publish the 14 December tarball instead: it lacks the document editing source check this version is
   meant to carry, and 0.43.5 could not be reissued.
2. Owner override of the weekly rule (CHANGELOG dates 0.43.5 2026-12-25; the rhythm check reads that date) and an
   npm login or token on the publishing machine.
3. Then, from `warden/` once `npm run check:quality:publish` passes, either `npm publish` or the tarball:
   `shasum -a 256 -c tarball.sha256 && npm publish aimarket-warden-0.43.5.tgz --access public`, and compare
   `npm view @aimarket/warden@0.43.5 dist.shasum dist.integrity` with `release-metadata.json`.
