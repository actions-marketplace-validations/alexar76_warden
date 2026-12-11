# WARDEN 0.43.0 release

Which definition a call relied on (`wrap --call-record`, alexar76/warden#16 by Staford Titus Selvaraj); `scan` and
`declare` digest the tool list as the server sent it. Source commit `e99f80324`. Release notes:
`scripts/release-notes/v0.43.0/warden.md`.

| Artifact | Value |
| --- | --- |
| npm package | `aimarket-warden-0.43.0.tgz` |
| SHA-256 | `c81a12dd54880e5d9c1ccb1582debcaa608a29e074d928cd36dcf76329b9a7a4` |
| npm shasum | `d0b3c7151364ff18fce2943f4fb9642a44066df4` |
| Integrity | `sha512-bKz7dtTu3iN7lTCxJfwZ+Y2aI26BEXEFX8YE1OJeggt8HNN8zeKmXSydUnOieRIlm71tGLOK8sse1S+RFOkV5A==` |
| Build digest (`dist/*.js`, what MOMUS signs) | `2862ad0fad7feb4f29d087c2f2159e25d64d37efcc74a0023a01cc65e130efa6` (same from the tarball's `package/`) |
| Source commit | `e99f803240820a74a328d2adf6835e499e1d68fc` |
| Entries | 539 |

Built from `git archive e99f80324 warden`: `npm ci`, build, `tsc --noEmit`, 2614 tests passed (100 files), red team 0
of 28 and 0 of 4 (`clean-build-tests.log`), `npm pack`. Installed from the tarball into an empty project, `warden-mcp
scan --project` on `examples/scan-demo/` gives the README's output (`clean-consumer.log`).

MOMUS was not run for this build. `npm run check:quality` therefore answers "This exact WARDEN build has not passed",
as for 0.41.0; publishing the tarball file does not run `prepublishOnly`.

## npm

Not published yet. Publish this file only, after `shasum -a 256 -c tarball.sha256` answers OK:
`npm publish aimarket-warden-0.43.0.tgz --access public`. Check: `npm view @aimarket/warden@0.43.0 dist.shasum` =
`d0b3c7151364ff18fce2943f4fb9642a44066df4`.
