# Development lock: vite 8.3.5 → 8.3.8 (2026-12-17)

Owner: «да, обнови vite и прогони тесты». All times are UTC.

## Why

After the mirror of 17 December, GitHub's Dependabot showed one critical alert on the default branch of
`alexar76/warden`. `npm audit` on `package-lock.json` from main names it: `vite` 8.3.0–8.3.6,
[GHSA-p4f5-76q4-ffq7](https://github.com/advisories/GHSA-p4f5-76q4-ffq7), "Network-exposed development server permits
remote code execution". The lock held `vite` 8.3.5.

Who it concerns: `vite` comes in through `vitest`, a development dependency used to run WARDEN's tests. The published
package `@aimarket/warden` has no dependencies and does not ship `package-lock.json`, so nobody who installs WARDEN gets
`vite`. The alert is about people who work on WARDEN's source.

## Change

Only `package-lock.json`. `package.json` is unchanged, and so is the lock's root entry.

| Package (all development-only) | before | after |
|---|---|---|
| `vite` | 8.3.5 | 8.3.8 |
| `rolldown` and its platform bindings | 1.2.15 | 1.2.19 |
| `postcss` | 8.5.31 | 8.5.32 |
| `@oxc-project/types` | 0.155.0 | 0.156.0 |
| `@rolldown/pluginutils` | 1.0.1 | 1.1.2 |

New optional entries, installed only on a wasm32 platform: `@rolldown/binding-wasm32-wasi` 1.2.19 and what it needs
(`@napi-rs/wasm-runtime`, `@emnapi/core`, `@emnapi/runtime`, `@emnapi/wasi-threads`, `@tybys/wasm-util`, `tslib`).

The smallest patched version was taken on purpose. `npm audit fix` would go to `vite` 8.4.4 with `rolldown` 1.5.1;
`vite` 8.3.8 (published 11 November) closes the advisory inside the same minor line and asks for `postcss` ^8.5.32
and `rolldown` ~1.2.18. `postcss` was held at 8.5.32 (26 October) instead of 8.5.35 (11 December). The lock was
produced by `npm install --package-lock-only` with a temporary `overrides` entry for the two versions, which was then
removed from `package.json`. `npm update vite --package-lock-only` failed inside npm 10.9.4 ("Cannot read properties
of null (reading 'edgesOut')").

`npm audit` on the new lock: 0 vulnerabilities.

## Checked

In one gVisor container (`--runtime=runsc`, image `histor-node:22`) on the sandbox host, tree = `git archive` of main `85dda6cae`,
`warden/`, without the release archives under `docs/evidence`. Two passes in the same tree (`logs/run.sh`): first
with the old lock, as the baseline for this environment, then with the new one.

| | old lock | new lock |
|---|---|---|
| `npm ci --ignore-scripts` | 53 packages | 53 packages |
| installed | vite 8.3.5, vitest 5.0.5, rolldown 1.2.15 | vite 8.3.8, vitest 5.0.5, rolldown 1.2.19 |
| typecheck, build | pass | pass |
| tests | 2655 of 2655 (103 files), 281 s | 2655 of 2655 (103 files), 287 s |
| red team | 0 of 28 delivered, 0 of 4 field regressions | the same |

The build made in the second pass has the build digest of the published 0.43.5 (`4f02cb19…`): `vite` takes no part in
the build, which is `tsc`.

Not checked: the tests on macOS with the new lock (the release run of 16 December was on macOS with the old one), and
the coverage run.

## What it does not need

No new WARDEN version: nothing that ships changed. The alert on GitHub closes when the mirror of `warden` carries this
lock (colleague task 220, addendum of 17 December).

## Elsewhere in the monorepo

On the same day 14 other folders in main hold a lock with `vite` 8.3.5 or 8.3.6 (`aimarket-sdks/typescript`,
`alien-monitor/frontend`, `apps/pulse-terminal`, `cite-desks/emberline/frontend`, `gaia/frontend`, `hephaestus`,
`hephaestus/studio`, `logos/frontend`, `momus/frontend`, `oracles/frontend`, `oracles/oracles/platon/frontend`,
`platon/frontend`, `signal-hunt/frontend`, `web/frontend`). They were not changed here.
