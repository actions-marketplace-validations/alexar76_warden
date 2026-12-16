# WARDEN 0.43.5 release candidate with agent skills (2026-12-16)

Supersedes the [15 December candidate](../warden-release-0.43.5-2026-12-15/README.md): 0.43.5 is cut from `main`,
and `main` now also carries the agent-skills work (`scan` reads skills, keeps them in `warden.lock.json`, prints
notes on their text). Hashes and counts: `release-metadata.json`.

**State: built, checked, and passed by MOMUS as a candidate (receipt valid until 2026-12-18 03:32 UTC). Not
published: that needs the owner.**

This is the second build of the day. The first (commit `f93ce378e`, build digest `ea35ae80…`, tarball sha256
`607a665f…`) also passed MOMUS, and was replaced after a second look at the release found three things: the README
did not say the lock covers skill files, `scan --help` did not mention skills, and the GitHub Action reported
"0 MCP server(s) blocked" when a skill was blocked. The help text is in `dist/`, so the build digest changed and the
candidate was evaluated again. Do not publish the first tarball.

## Build

From `git archive` of commit `e8b417abc` (`warden/`), with the development dependencies of `package-lock.json`
(52 packages, versions compared with the lock): typecheck, build, tests, red team 0 of 28 delivered and 0 of 4 field
regressions, ruleset v25 unchanged, document versions for release, `npm pack`.

| | |
|---|---|
| Tarball | `aimarket-warden-0.43.5.tgz`, 543 files, sha256 `c891fea9…` (`tarball.sha256`) |
| Build digest | `4f02cb19…`, the same for the built tree and for the unpacked tarball |
| Tests | 2655. The first run in the clean tree reported one failure out of 2655; its name was not captured (only the summary was kept). Six further runs of the whole suite in the same tree, two of them straight after a rebuild, all passed 2655 of 2655, so which test is intermittent is not known. |
| No transfer metadata | no `._*` files in the tarball or in the build context |

Checked on the packed build, not only in tests: the shipped `examples/scan-demo` prints what the README shows; a
skill added, locked and then changed is blocked with the changed file named, in the table, Markdown and SARIF;
one-megabyte adversarial inputs take at most 120 ms in the five skill indicators and 260 ms in the static rules.

## MOMUS candidate run (2026-12-16 06:03–06:05 UTC): passed

| | |
|---|---|
| Candidate image | `histor-histor:warden-0.43.5d-prod` = `sha256:1dfc9c11…` on the MOMUS host |
| Built FROM | `histor-histor:01413-20261214` = `sha256:46b56476…` (live HISTOR, the MOMUS live binding); only WARDEN paths differ (`quality/verify.log`: `VERIFY-OK`, build digest `4f02cb19…`) |
| Run | `skopos-warden-quality candidate`, unit `warden-release-quality-0435d-prod-20261216T0603`, run `20261216T060311`, exit 0 |
| Result | **passed**, `zero-regressions-v1`. development 8,244 / 362, holdout 24 / 24, candidates 19: 0 missed, 0 false positives, 0 incomplete. Behaviour 72 / 72. Discovery complete. |
| Receipt | `quality/candidate-signed.json`; WARDEN `checkEvidence` accepts it for build `4f02cb19…` (`quality/checkEvidence.log`), and `node scripts/check-quality-gate.mjs --accept-candidate` in the built tree prints `MOMUS release gate passed: 20261216T060311`. Expires 2026-12-18 03:32 UTC. |
| Authorize / live | Not run. HISTOR keeps its vendored WARDEN; `latest.json` (live) still names build `18221b00…`. |

Earlier runs the same morning, for the first build `ea35ae80…`: `20261216T043308` failed on the provider, not on a
rule (1,494 of 8,606 development cases incomplete, each `classifier answered HTTP 402` from `api.deepseek.com`,
because the account's balance had run out; 0 missed and 0 false positives in what was inspected); after the owner
restored the balance, `20261216T053235` passed with nothing else changed.

## npm: NOT PUBLISHED

Needs the owner: the weekly rule dates 0.43.5 2026-12-25, so an earlier date is an override as for 0.43.4 (after
2026-12-18 03:32 UTC the candidate run has to be repeated), and an `npm login` or a token on the publishing machine.
Then publish the checked tarball:

    cd aicom/warden/docs/evidence/warden-release-0.43.5-2026-12-16
    shasum -a 256 -c tarball.sha256
    npm publish aimarket-warden-0.43.5.tgz --access public
    npm view @aimarket/warden@0.43.5 dist.shasum dist.integrity

The two values must equal `npmShasum` and `integrity` in `release-metadata.json`.

To repeat the candidate run after the receipt expires (`candidate.rc` holds the exit code):

    systemd-run --unit=warden-release-quality-0435d-prod-$(date -u +%Y%m%dT%H%M) /root/warden-0435-4f02-20261216/run_candidate.sh

If the live HISTOR image is no longer `sha256:46b56476…`, rebuild the candidate image FROM the new live one first.

## Left on the MOMUS host

`/root/warden-0435-4f02-20261216` and the image `histor-histor:warden-0.43.5d-prod` are kept for a repeat of the
run. `/root/warden-0435-ea35-20261216` and `histor-histor:warden-0.43.5c-prod` are the first build of the day and
are no longer needed. The 15 December folder `/root/warden-0435-74dc-20261215` and image
`histor-histor:warden-0.43.5b-prod` belong to the superseded candidate of another session, whose image failed its
own verification (184 `dist` files instead of 92). Nothing was removed.
