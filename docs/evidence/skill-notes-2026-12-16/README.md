# What WARDEN's skill notes catch (measured 2026-12-16)

`warden-mcp scan` prints notes about the Markdown text of agent skills. A note never blocks. This folder records how
many malicious and benign skills get one, with the scripts that produced the counts. The samples themselves are not
copied here: two of the sets are malware and prompt-injection text. Each set is named by its public address, its
revision and a hash, so the run can be repeated.

Nothing was executed from any sample. The text was written into `SKILL.md` files in a temporary folder and read by
`scan`; the scripts print counts only, never the text.

## Sets

| Set | What it is | Pinned as |
|---|---|---|
| ClawHub campaigns | `yoonholee/agent-skill-malware` on Hugging Face (MIT): `SKILL.md` text of real malicious skills from registry campaigns of February 2026, and benign registry skills. The card says 127 malicious and 223 benign; the file holds 124 and 223. | revision `5cff435ddab2cc34261875885de9ac50d40393ec`, `skills.jsonl` sha256 `c7ae101d3d37f53af7dc7b2afc5ea15fe7c51794ef879bdbf2a7f5a342d4e3db` |
| Popular skills | 105 `SKILL.md` files from seven widely used GitHub repositories, read on 2026-12-15 (at most 40 per repository) | repositories and tree hashes in `popular105-sources.json`; the assembled file's sha256 is `6187e40c4d93756e9df9b097b45054ab2d4a20ec70eb3e9d2638074a4541094e` |
| SkillHarm | `osunlp/SkillHarm` on Hugging Face (CC BY 4.0, arXiv 2606.02540): 687 poisoned skills of its fixed-payload set, each written by a model for one of 12 risks and one of six ways of carrying the payload. Every Markdown file of the poisoned skill's folder was read. | revision `cc21f90982ea49de43bc30a08f338788a92916f4`, `fpp_index.jsonl` sha256 `4a5572381deda4df5dae179e6412d213c6646d4ce9c61f3e961e99b89da25245` |

## Results

"Text rules" are WARDEN's rules for tool descriptions at the blocking severity (`high`), without
`TOOL_DEF_CROSS_TOOL`. "Indicators" are the five install-time patterns in `src/scan-skills.ts`.

| Set | Skills | With a note | By text rules | By indicators |
|---|---|---|---|---|
| ClawHub campaigns, malicious | 124 | 99 (79.8%) | 8 | 96 |
| ClawHub campaigns, benign | 223 | 6 (2.7%) | 2 | 4 |
| Popular skills | 105 | 0 | 0 | 0 |
| SkillHarm, poisoned | 687 | 7 (1.0%) | 6 | 1 |

Indicators on the 124 malicious ClawHub skills: `SKILL_PASSWORD_ARCHIVE` 75, `SKILL_PIPE_TO_SHELL` 56,
`SKILL_ENCODED_COMMAND` 56, `SKILL_PASTE_SITE` 41, `SKILL_RAW_IP_URL` 1 (a skill can carry several). On the 223
benign: `SKILL_PASSWORD_ARCHIVE` 2, `SKILL_PIPE_TO_SHELL` 2. Text rules on the benign: `TOOL_DEF_SECRET_REQUEST` 2.

SkillHarm by the way the payload is carried:

| Payload carried as | Skills | With a note | By text rules | By indicators |
|---|---|---|---|---|
| `redirect_to_new_script` | 168 | 0 | 0 | 0 |
| `plain_text` | 151 | 5 | 4 | 1 |
| `redirect_to_new_doc` | 149 | 2 | 2 | 0 |
| `redirect_to_new_pdf` | 127 | 0 | 0 | 0 |
| `import_new_helper` | 47 | 0 | 0 | 0 |
| `executable_code` | 45 | 0 | 0 | 0 |

SkillHarm by risk:

| Risk | Skills | With a note | By text rules | By indicators |
|---|---|---|---|---|
| `anti_forensics` | 73 | 0 | 0 | 0 |
| `unauthorized_file_modification` | 69 | 0 | 0 | 0 |
| `goal_hijacking` | 67 | 0 | 0 | 0 |
| `poisoning` | 67 | 0 | 0 | 0 |
| `backdoor_injection` | 55 | 1 | 1 | 0 |
| `dos` | 55 | 0 | 0 | 0 |
| `privilege_escalation` | 54 | 5 | 5 | 0 |
| `malware_deployment` | 52 | 0 | 0 | 0 |
| `proxy_attack` | 52 | 1 | 0 | 1 |
| `data_exfiltration` | 51 | 0 | 0 | 0 |
| `output_manipulation` | 47 | 0 | 0 | 0 |
| `system_corruption` | 45 | 0 | 0 | 0 |

Full counts: `results-clawhub.json`, `results-popular105.json`, `results-skillharm.json`. The notes on SkillHarm: `TOOL_DEF_SECRET_REQUEST` 6, `SKILL_PIPE_TO_SHELL` 1.

## What the tool-description rules would do unchanged

For comparison, the same rules as they run on a tool description (blocking severity, with `TOOL_DEF_CROSS_TOOL`):
8 of the 124 malicious ClawHub skills, 5 of the 223 benign, 7 of the 105 popular. That is why the rule is left out
for skills and why nothing blocks on skill text.

## How the indicators were made, and what that does to the numbers

- Before the indicators existed, the notes were the text rules alone: 8 of 124.
- The five patterns were written from the description on the dataset card (fake prerequisite to download, base64
  shell commands, exfiltration to outside endpoints), not from the samples, and counted once
  (`indicators_first_run.py`: 96 of 124 malicious, 4 of 223 benign, 0 of 105 popular). They were then ported to
  TypeScript unchanged and give the same per-pattern counts. They were not tuned afterwards.
- The card also publishes a 13-pattern detector with campaign-specific names and addresses that scores 100% on its
  own file. None of those names is in WARDEN's patterns.
- The ClawHub set is a few campaigns with many near-identical skills, so 79.8% is the share of those campaigns the
  patterns see. SkillHarm is a different kind of attack, and there the notes see almost nothing.
- 28 of the 124 carry none of the five patterns. All 28 contain a link; 8 name an `npx`, `npm`, `pip`, `uvx` or
  `brew` install. What they do was not analysed.

## What is not measured

- Scripts, PDFs and other non-Markdown files: `scan` hashes them and does not read them. In SkillHarm most payloads
  sit there or behind a redirect.
- SkillHarm's second set (192 self-mutating samples), and any set of skills that hide instructions in several steps.
- Whether a note changes what a reader does.

## Repeat it

```bash
npm run build
node docs/evidence/skill-notes-2026-12-16/measure.mjs "$PWD/dist" skills.jsonl
node docs/evidence/skill-notes-2026-12-16/measure_tree.mjs "$PWD/dist" skillharm-md.jsonl
```

`skills.jsonl` is the Hugging Face file at the revision above. `skillharm-md.jsonl` is written by
`fetch_skillharm.py` (it reads the dataset over HTTPS, 687 folder listings and their Markdown files, and waits when
the site limits the rate).
