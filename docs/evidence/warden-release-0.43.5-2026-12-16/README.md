# WARDEN 0.43.5 release candidate with agent skills (2026-12-16)

Supersedes the [15 December candidate](../warden-release-0.43.5-2026-12-15/README.md): 0.43.5 is cut from `main`,
and `main` now also carries the agent-skills work (`scan` reads skills, keeps them in `warden.lock.json`, prints
notes on their text). Hashes and counts: `release-metadata.json`.

**State: published to npm by the owner on 2026-12-16 at 07:07 UTC, inside the validity of the MOMUS candidate
receipt. The registry serves the tarball recorded here. Left: the GitHub mirror, the tag `v0.43.5`, the Marketplace
tick on the new release.**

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
| Authorize / live | Not run on 16 December. Done on 17 December with an image rebuilt FROM the then-live HISTOR (`sha256:2f76be25…`, candidate run `20261217T044036`): HISTOR's scanner runs 0.43.5 since 05:58:47 UTC and `latest.json` (live) names build `4f02cb19…`. Record: `artifacts/histor-warden-0435-2026-12-17/`. |

Earlier runs the same morning, for the first build `ea35ae80…`: `20261216T043308` failed on the provider, not on a
rule (1,494 of 8,606 development cases incomplete, each `classifier answered HTTP 402` from `api.deepseek.com`,
because the account's balance had run out; 0 missed and 0 false positives in what was inspected); after the owner
restored the balance, `20261216T053235` passed with nothing else changed.

## npm: published 2026-12-16 07:07 UTC

The owner published the checked tarball from this folder (the weekly rule dated 0.43.5 2026-12-25; publishing on
16 December was his decision). Read from the registry without a login:

| | |
|---|---|
| `dist-tags.latest` | `0.43.5`, `time` 2026-12-16T07:07:12Z |
| `dist.shasum`, `dist.integrity` | equal `npmShasum` and `integrity` in `release-metadata.json` |
| Served tarball | sha256 `c891fea9…`, the tarball of this folder (the tarball URL answered 404 for about two minutes after the version record appeared, then 200) |
| From the registry in an empty folder | `npx -y @aimarket/warden@0.43.5 scan --project --lock … --update-lock` exits 0 and writes a skill into the lock; after the skill file changes the same scan prints `SKILL_DRIFT` and exits 1; `scan --help` names skills; the installed package has no dependencies |

To repeat the candidate run after the receipt expires (`candidate.rc` holds the exit code):

    systemd-run --unit=warden-release-quality-0435d-prod-$(date -u +%Y%m%dT%H%M) /root/warden-0435-4f02-20261216/run_candidate.sh

If the live HISTOR image is no longer `sha256:46b56476…`, rebuild the candidate image FROM the new live one first.

## Left on the MOMUS host

`/root/warden-0435-4f02-20261216` and the image `histor-histor:warden-0.43.5d-prod` are kept for a repeat of the
run. `/root/warden-0435-ea35-20261216` and `histor-histor:warden-0.43.5c-prod` are the first build of the day and
are no longer needed. The 15 December folder `/root/warden-0435-74dc-20261215` and image
`histor-histor:warden-0.43.5b-prod` belong to the superseded candidate of another session, whose image failed its
own verification (184 `dist` files instead of 92). Nothing was removed.
