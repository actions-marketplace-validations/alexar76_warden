# WARDEN 0.41.1 release

Open WebUI turnkey/docs pin bump and related fixes. Source tip `19851f064`.

| Artifact | Value |
| --- | --- |
| npm package | `aimarket-warden-0.41.1.tgz` |
| SHA-256 | `8f48d9570d61cf5c69467edc2a5288adb59766cd1c6db038bf66b6e9718a32da` |
| npm shasum | `ce24bd30378d87fb9191d0608569c57e898a6c38` |
| Integrity | `sha512-JKkQZcPpAeAeNuFrRxzBmgP6/EIsVfDiaZuEoNFXPN9Db+Zr9xBvCs/6ejez/r1m3O9vxX1vV6ePtfVGAi790w==` |
| Build digest (`dist/*.js`, what MOMUS signs) | `602fe38fe05a6bd8ce2580cbb77285414a074f0d65885c9ad2373f94d5a33070` |
| Source commit | `19851f064009918c615db2103e66c6e13cf80b72` |

Tests: 2303 passed (builder report).

## MOMUS (2026-12-01)

| | |
|---|---|
| Candidate image | `histor-histor:warden-0.41.1-prod` = `sha256:861199920fcee041175b2dfc5cc3a5b45085d108486962eeaa9c6aa96a4594d1` |
| Built FROM | `histor-histor:declared-readers-20261128` = `sha256:f721b514…` (live MOMUS binding) |
| Run | `skopos-warden-quality candidate` unit `warden-release-quality-0411-prod-20261201`, run `20261201T071422` |
| Result | **passed**, policy `zero-regressions-v1`. development 8,244 / 362, holdout 24 / 24, candidates 25: 0 missed, 0 false positives, 0 incomplete. Behaviour 72 / 72. Discovery complete (round 77). |
| Receipt | `quality/candidate-signed.json` (from admin-vps `public/candidate.json`); WARDEN `checkEvidence` accepts it for build `602fe38f…` (`quality/checkEvidence.log`) |
| Attestation for this npm build | **Complete at candidate.** Signed receipt bound to digest `602fe38f…` / image `sha256:86119992…`, run `20261201T071422`. |
| Authorize / live | **Not required for this npm attestation.** `skopos-warden-quality authorize` + `live` are the HISTOR promotion path (bind production container + refresh `latest.json`). They are orthogonal here. Authorize stays blocked while the prior live receipt (`18221b00…`, run `20261129T032627`) is >48 h stale; clearing that is a separate ops step, not part of attesting 0.41.1. |

## npm (2026-12-01)

| | |
|---|---|
| Published | `@aimarket/warden@0.41.1` (whoami `alexar76`) |
| `dist.shasum` | `ce24bd30378d87fb9191d0608569c57e898a6c38` |
| Registry tarball SHA-256 | matches this folder’s tarball (`8f48d957…`) |
| `latest` | `0.41.1` |
