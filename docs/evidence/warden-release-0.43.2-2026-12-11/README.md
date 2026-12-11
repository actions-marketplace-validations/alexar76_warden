# WARDEN 0.43.2 release

Source commit `6123ae19f37d4fb02e80346b3a76d43e508042b4`. Tarball `aimarket-warden-0.43.2.tgz`, SHA-256 `9349310a32391a2e6571429b0a278fd472bd00075d144312c9626dffc66a2f21`.
Build digest (`dist/*.js`, what MOMUS signs): `31bc3f4a53858360329123ec06244da1ab433468e2be3fb5c01a66a72a190e15`.

## MOMUS (2026-12-11)

| | |
|---|---|
| Candidate image | `histor-histor:warden-0.43.2-prod` = `sha256:c97039083c5ace26df247b996dc260b4d3b350fcd2ad75940e7f24283ceba0b4` |
| Built FROM | `histor-histor:prod-e4d7fb83-20261211` = `sha256:e4d7fb83…` (live MOMUS binding); only WARDEN paths differ (`quality/verify.log`) |
| Run | `skopos-warden-quality candidate`, unit `warden-release-quality-0432-prod-20261211`, run `20261211T124056`, exit 0 |
| Result | **passed**, `zero-regressions-v1`. development 8,244 / 362, holdout 24 / 24, candidates 19: 0 missed, 0 false positives, 0 incomplete. Behaviour 72 / 72. Discovery complete. |
| Receipt | `quality/candidate-signed.json`; WARDEN `checkEvidence` accepts it for build `31bc3f4a…` (`quality/checkEvidence.log`). Expires 2026-12-13 12:40Z (48 h). |
| Authorize / live | Not run. `latest.json` (live) still names build `18221b00…`. |

## npm

**Published 2026-12-11 (~13:15Z) after owner "публикуй" lifted the pause.** `npm publish aimarket-warden-0.43.2.tgz --access public` of the checked tarball (SHA-256 `3928086d…`, shasum `4e08d84f…`), attested by the candidate receipt (build `e037b2ff…`, run `20261211T130944`). `publish_warden.sh` was not used: its gate reads `latest.json`.
