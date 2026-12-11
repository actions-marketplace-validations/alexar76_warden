# WARDEN 0.43.3 release

Source commit `efd55a5986e8a931dbedbb81c510e00d4c5456b4`. Tarball `aimarket-warden-0.43.3.tgz`, SHA-256 `5e6179a5d928dc4f178ed47ac04ff53d78166cfa64b077f3f54ab4f86a488211`, npm shasum `732747c858351e3bb50fbebb4ef4ec67a46c0fef`.
Build digest (`dist/*.js`, what MOMUS signs): `e037b2ff132660ed6189bd6b5c0d872b3d1457998124588bf2ea46c9f99f8a8f`, computed from the extracted tarball.

## MOMUS

`dist/*.js` is byte-identical to 0.43.2 (this release changes the Open WebUI filter and docs only), so the build digest is the same and the signed candidate receipt of run `20261211T130944` (image `sha256:318b909e…`, `zero-regressions-v1`, passed, expires 2026-12-13 12:40Z) covers it. On 2026-12-11 `checkEvidence` accepted both `quality/candidate-signed.json` and the live `https://histor.modelmarket.dev/security-quality/candidate.json` for the tarball's digest. No new MOMUS run. `latest.json` (live) still names an older build, so `publish_warden.sh` was not used.

## npm

Published 2026-12-11 20:04Z as `alexar76`: `npm publish aimarket-warden-0.43.3.tgz --access public`; `dist-tags.latest` = 0.43.3.
