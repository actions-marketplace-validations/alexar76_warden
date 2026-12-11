# WARDEN 0.41.0 release (prepared, not published)

This record replaces the one cut earlier on 29 November from `a8393a2aa`. That build was put on hold and must not
be published. A review of the same commit found four P1 and three P2 findings. The review record is
`docs/evidence/warden-review-2026-11-29/README.ru.md`.

The tarball below is cut from main `5b32d6d36`, which contains these fixes:
- `590622e84`: the review session's patch, which closes all seven findings;
- `18ab1e02b`: the declared-set digest taken over the raw list, the CHANGELOG list and the translated docs.

Two additions since 0.40.0.

- **Signed approvals: who admitted a tool set.**
  - `warden-mcp approver keygen` creates an approver key.
  - `pins approve --approver-key FILE --as NAME` signs an approval.
  - `wrap --approvers FILE` and `scan --approvers FILE` admit only approvals signed by a listed key. Anything else gives `TOOL_DEF_APPROVER_UNVERIFIED`.
  - `scan --update-lock --approver-key` signs lock entries.
  - The verdict log names the approval each verdict rested on.
- **Tool sets a publisher declares.**
  - `wrap --histor-declared NAME` refuses a privileged call unless the served set is one HISTOR reports the publisher declares for exactly that name.
  - `scan --histor` reports `HISTOR_UNDECLARED_TOOLSET` and understands the HISTOR answer `same-other-revision`.

Fixes from the review (CHANGELOG, first bullet):
- The flow policy fails closed.
- `scan --update-lock` keeps the lock when a config source cannot be read.
- A pin-check exception is fatal under `pinToolDefs` or `requireApproval`.
- `--histor-revision` and `--histor-declared` digest the raw tool list.
- HISTOR verdicts expire after 60 s, or after 5 s following an error.
- `echo $VAR` is no longer classified as a write.
- The macOS demo window no longer takes focus.

**Upgrade note.** A path named in `WARDEN_FLOW_POLICY` must now exist. If it does not, guarded calls are refused until the file is written or the variable is removed.

| Artifact | Value |
| --- | --- |
| npm package | `aimarket-warden-0.41.0.tgz` (524 files, 3,944,174 bytes) |
| SHA-256 | `f36c536a0c65c9da60c16b29cd82ac944bc4a5306a7a9ac308bc8f93f485f9d3` |
| npm shasum | `dc8a6f81d43a75d0f0a835db10988b60c431208a` |
| Integrity | `sha512-iWwaXDE6u8GJB1AcqdMNzx68mWcpxRyA5vFDnfJ7yqzx2efuv6UBvutm22TQr4JS50bYkF86sUGjjKe0InDUVQ==` |
| Build digest (`dist/*.js`, what MOMUS signs) | `87dab00964a462d952ee247023df702a9273c14f88f5b43bfeed3f0a285f1e4a` |
| Source commit | main `5b32d6d36` (WARDEN tree as in `18ab1e02b`) |

**Build.**
- Built on 29 November 2026, about 18:57–19:06Z, from a clean export of the commit (`git archive 5b32d6d36 warden`).
- Steps: `npm ci`, build, typecheck, the full suite twice, the red team gate, the ruleset and version checks, `npm pack`.
- The build digest is the same for the export's `dist/` and for the `dist/` inside the tarball.
- The Mac clock matched a server's `Date` header at 19:06:26Z. The logs beside this file show the Mac's local time, UTC+1.

## Checks

**Full suite:** 94 files, 2,303 tests passed.
- Once with the default 5 s timeout: `wd0410-vitest-5s.log`, 85 s.
- Once with `--testTimeout=30000`: `wd0410-vitest.log`.
- Load average was 17–20, from other sessions on the Mac.

**Typecheck:** clean.

**Red team gate:** 28 scenarios, 0 delivered; 4 field regressions, 0 delivered.

**`check-doc-versions.mjs --release`:** every install pin is 0.41.0.

**`check:ruleset`:** static scan ruleset v24, digest `sha256-Zopy0S98Rea7ozLSCa82BNsFO1ttse9ck6b/B4LrD9A=`. It is unchanged from 0.40.0.

**Adapters, in the worktree on the same WARDEN tree:** OpenClaw 5/5, Canari 37/37, Hermes OK.

**Against the on-hold 0.41.0 tarball** (`wd0410-diff-vs-onhold-tarball.txt`):
- These runtime files differ: `claude-hook`, `declared-set`, `flow-guard-classify`, `flow-guard-policy`, `flow-guard-pre`, `gateway*`, `index`, `scan`, `signed-revision`, `tool-list`, `wrap`.
- The Codex hook scripts differ.
- So do the docs (`flow-guard*`, `gates*`), the CHANGELOG and the macOS demo host source.
- WARDEN's own MCP tool list is byte-identical: `tools/list` sha256 `9cb69a5e…`.

**Against the published 0.40.0:**
- The MCP tool list differs as recorded for the on-hold build. The handshake gives serverInfo 0.41.0 and protocol 2025-03-26, with the same 9 tools.
- Two tools changed:
  - `approve_mcp_server`: a new description, which says its approvals carry no approver signature;
  - `status_mcp_server`: a new output schema, in which the stored approval may include `approval`.
- A host that pinned WARDEN's own tools sees this as a change to review.

**`warden-mcp` from the installed tarball** (`wd0410-installed-smoke.log`; scripts in `smoke/`; fixture `test/fixtures/wrap-server.mjs`):

Signed approvals:
1. `approver keygen` writes a key with mode 600.
2. `wrap --approvers` blocks first contact (`TOOL_DEF_APPROVAL_REQUIRED`).
3. `pins approve` from a pipe is refused, because it needs a terminal.
4. In a pseudo-terminal, `pins approve` without a key is refused: "would not accept this approval".
5. With `--approver-key … --as alice@example.org` it is accepted.
6. The next `wrap` lists the tool.
7. The verdict log carries `approval: { by: "alice@example.org", verified: true }`.

Flow policy, through `hook pre-tool-use`:

| Case | Result |
| --- | --- |
| Default file absent | No decision; the call proceeds |
| `WARDEN_FLOW_POLICY` set to `{}` | No decision |
| `WARDEN_FLOW_POLICY` set to a file with a syntax error | Deny: "must contain valid UTF-8 JSON" |
| The same file, with `WARDEN_FLOW_MODE=off` | Still deny |
| `WARDEN_FLOW_POLICY` set to a missing file | Deny: "was not found" |

`scan --update-lock`: a lock with one entry, then a run with a broken config.
- The run exits 1.
- The lock is unchanged byte for byte.

**Live HISTOR answers the way `--histor-declared` asks** (about 19:08Z). `POST https://histor.modelmarket.dev/api/v1/check` with only `{"name"}`:

| Name | `target.name` | `publisherDeclares` |
| --- | --- | --- |
| `dev.modelmarket/domains` | the same name | one set, source `signed` |
| `io.github.alexar76/histor` | the same name | none, so the call would be refused with `no_declaration` |

No wrapped server was run against live HISTOR.

## Not done

- **MOMUS quality gate.** `npm run check:quality` reports "This exact WARDEN build has not passed". That is expected for a new build digest. The owner runs MOMUS for build digest `87dab009…` before npm, as for 0.40.0.
- **npm publish, the GitHub mirror and tag, the MCP registry entry, the Marketplace release.** These are the colleague's steps after MOMUS passes.
- **Pre-existing text, not changed here.** `docs/flow-guard*.md` still calls the approval-request explanation (section "What an approval request explains") "unreleased source". That text has been in released packages since October.
