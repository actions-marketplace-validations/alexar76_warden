# WARDEN 0.42.0 release

Open WebUI MCP identity. Source tip `239abcbea`.

| Artifact | Value |
| --- | --- |
| npm package | `aimarket-warden-0.42.0.tgz` |
| SHA-256 | `a2ea254b4ec2b60f32f3d34c09c706174c275d3a593a8da48c3b3fecde9f4398` |
| npm shasum | `d11af77fddf4526f9319b17d01d84dedec22d9a9` |
| Integrity | `sha512-oyXlLsLNkz1dUrPQvYHs28kaKEBBlcLYS7KPkN2OOmdKOE6e2uCAO/W5tBPLnvhTeN3JhMyHZuJeJWgud6cZ9w==` |
| Build digest (`dist/*.js`, what MOMUS signs) | `fe2f5a3a33de472314c1dcde9db39d1572b5de7f5d8259f09fbd07a6d541722a` |
| Source commit | `239abcbeaefb38c7c37d0dd10e669e6fb32bedaf` |

Tests: 2307 passed (94 files).

## MOMUS (2026-12-01)

| | |
|---|---|
| Candidate image | `histor-histor:warden-0.42.0-prod` = `sha256:8d1424bbffdbcf8506485f7a8b6c1b066b1d9221ebae3351093038cbc3370502` |
| Built FROM | `histor-histor:declared-readers-20261128` = `sha256:f721b514…` (live MOMUS binding) |
| Run | `skopos-warden-quality candidate` unit `warden-release-quality-0420-prod-20261201`, run `20261201T161658` |
| Result | **passed**, policy `zero-regressions-v1`. development 8,244 / 362, holdout 24 / 24, candidates 19: 0 missed, 0 false positives, 0 incomplete. Behaviour 72 / 72. Discovery complete (round 80). |
| Receipt | `quality/candidate-signed.json` (from admin-vps `public/candidate.json`); WARDEN `checkEvidence` accepts it for build `fe2f5a3a…` (`quality/checkEvidence.log`) |
| Attestation for this npm build | **Complete at candidate.** Signed receipt bound to digest `fe2f5a3a…` / image `sha256:8d1424bb…`, run `20261201T161658`. |
| Authorize / live | **Not required for this npm attestation.** `skopos-warden-quality authorize` + `live` are the HISTOR promotion path (bind production container + refresh `latest.json`). They are orthogonal here. |

## npm (2026-12-01)

| | |
|---|---|
| Published | **live** — `@aimarket/warden@0.42.0` on `https://registry.npmjs.org/` as `alexar76` (PUT 202 staged → available ~17:09Z) |
| `dist.shasum` | `d11af77fddf4526f9319b17d01d84dedec22d9a9` (registry matches local tarball) |
| Registry tarball SHA-256 | `a2ea254b4ec2b60f32f3d34c09c706174c275d3a593a8da48c3b3fecde9f4398` (local; npm serves content-addressed tarball) |
| `latest` | `0.42.0` |
