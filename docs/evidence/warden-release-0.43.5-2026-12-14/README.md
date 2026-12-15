# WARDEN 0.43.5 release (prepared 2026-12-14)

Use the [15 December candidate](../warden-release-0.43.5-2026-12-15/release-metadata.json) for the next MOMUS run and npm publication. It includes the document editing source check and has a new build digest.

Legacy pins (approved before `toolsHashVersion: 2`) are compared under their own rules, so a server that only gained
a member the pin never covered is reported as needing the format upgrade, not as "Possible rug-pull". See CHANGELOG.

Source commit and hashes: `release-metadata.json`. The tarball was built from `git archive` of that commit
(npm ci, build, typecheck, 2633/2633 tests, red team 0/28 and 0/4, ruleset, doc versions, npm pack); the build
digest of the tree and of the unpacked tarball are both `227777e0…`.

## MOMUS (2026-12-14)

| | |
|---|---|
| Candidate image | `histor-histor:warden-0.43.5-prod` = `sha256:51289c0b…` on the MOMUS host |
| Built FROM | `histor-histor:01411-20261214` = `sha256:0902cd99…` (live HISTOR, the MOMUS live binding); only WARDEN paths differ (`quality/verify.log`) |
| Run | `skopos-warden-quality candidate`, unit `warden-release-quality-0435-prod-20261214`, run `20261214T103201`, exit 0 |
| Result | **passed**, `zero-regressions-v1`. development 8,244 / 362, holdout 24 / 24, candidates 23: 0 missed, 0 false positives, 0 incomplete. Behaviour 72 / 72. Discovery complete. |
| Receipt | `quality/candidate-signed.json`; WARDEN `checkEvidence` accepts it for build `227777e0…` (`quality/checkEvidence.log`). Expires 2026-12-16 03:26Z. |
| Authorize / live | Not run. HISTOR keeps its vendored WARDEN; `latest.json` (live) still names build `18221b00…`. |

## npm: NOT PUBLISHED

Needs the owner: the weekly rule allows 0.43.5 from 2026-12-25 (override as for 0.43.4, or wait and re-run MOMUS),
and an `npm login` on the publishing machine. Then publish the checked tarball, as for 0.43.2–0.43.4
(`publish_warden.sh` reads `latest.json`, which names the live build, so it is not used):

    cd aicom/warden/docs/evidence/warden-release-0.43.5-2026-12-14
    shasum -a 256 -c tarball.sha256
    npm publish aimarket-warden-0.43.5.tgz --access public
    npm view @aimarket/warden@0.43.5 dist.shasum dist.integrity

The two values must equal `npmShasum` and `integrity` in `release-metadata.json`.
