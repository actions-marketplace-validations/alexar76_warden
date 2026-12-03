#!/usr/bin/env node
// Release rhythm: at most one npm version a week (GOVERNANCE.md, "Releases").
//
//   node scripts/check-release-rhythm.mjs     run by prepublishOnly
//
// The rule was written down in November 2026 and still 21 versions went out between 16 Nov and 1 Dec
// (0.28.0 → 0.42.0). Each release makes the npm mirrors download the package again, so the download count
// stopped meaning people, and a user who pinned a version saw it go stale within days. This check makes the
// rule hold at publish time: the version being published must be at least MIN_DAYS after the previous one,
// unless its CHANGELOG heading says it is a security release (a fix for a reported bypass).
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

export const MIN_DAYS = 7;

const HEADING = /^## (\d+\.\d+\.\d+) — (\d{4}-\d{2}-\d{2})(.*)$/gm;

/** Dated release headings, newest first, as written in the CHANGELOG. */
export function releases(changelog) {
  return [...changelog.matchAll(HEADING)].map(m => ({ version: m[1], date: m[2], title: m[3].trim() }));
}

/** Problems with publishing `version`; empty when it may go out. */
export function rhythmProblems(changelog, version) {
  const list = releases(changelog);
  const i = list.findIndex(r => r.version === version);
  if (i < 0) return [`CHANGELOG has no "## ${version} — YYYY-MM-DD" heading`];
  const current = list[i];
  const previous = list[i + 1];
  if (!previous) return [];
  if (/\bsecurity\b/i.test(current.title)) return [];
  const days = (Date.parse(current.date) - Date.parse(previous.date)) / 86_400_000;
  if (days >= MIN_DAYS) return [];
  return [`${version} is dated ${current.date}, ${days} day(s) after ${previous.version} (${previous.date}); ` +
    `releases go out at most once in ${MIN_DAYS} days. Keep the changes under "## Unreleased" and ship them ` +
    `together, or mark a fix for a reported bypass with "security" in the heading.`];
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const root = join(dirname(fileURLToPath(import.meta.url)), '..');
  const { version } = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
  const problems = rhythmProblems(readFileSync(join(root, 'CHANGELOG.md'), 'utf8'), version);
  for (const p of problems) console.error(`release rhythm: ${p}`);
  if (problems.length) process.exit(1);
  console.log(`release rhythm OK for ${version}`);
}
