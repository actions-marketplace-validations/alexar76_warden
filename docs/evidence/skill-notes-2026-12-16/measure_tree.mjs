// Usage: node measure_tree.mjs DIST SAMPLES.jsonl
// SAMPLES: one JSON per line {sample_id, risk_id, realization, target_path, files: {relative .md path: text}}.
// Lays each sample out as a skill folder (Markdown files only), runs the real `scan`, prints counts. Never prints text.
import { readFileSync, mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
const dist = process.argv[2];
const { parseScanArgs, runScan } = await import(dist + '/scan.js');
const seen = new Set();
const rows = readFileSync(process.argv[3], 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l)).filter(r => { const k = r.task_id + '\u0000' + r.sample_id; return !seen.has(k) && seen.add(k); });
const dir = mkdtempSync(join(tmpdir(), 'warden-measure-'));
const key = new Map(); const skipped = {};
rows.forEach((r, i) => {
  if (r.skip || r.error) { const k = r.skip ?? 'fetch error'; skipped[k] = (skipped[k] ?? 0) + 1; return; }
  const names = Object.keys(r.files);
  if (!names.some(n => /^skill\.md$/i.test(n))) { skipped['no SKILL.md at the skill root'] = (skipped['no SKILL.md at the skill root'] ?? 0) + 1; return; }
  const name = 's' + String(i).padStart(5, '0'); key.set(name, r);
  for (const n of names) { const p = join(dir, '.claude', 'skills', name, ...n.split('/')); mkdirSync(dirname(p), { recursive: true }); writeFileSync(p, r.files[n]); }
});
const opts = await parseScanArgs(['--project', '--cwd', dir, '--state-dir', join(dir, 'state'), '--no-color'], {});
const report = await runScan(opts, { discovery: { home: join(dir, 'no-home') } });
rmSync(dir, { recursive: true, force: true });
const out = { total: rows.length, laidOut: key.size, skipped, all: {}, byRealization: {}, byRisk: {}, codes: {} };
const bump = (o, g, k) => { o[g] ??= { n: 0, noted: 0, byTextRules: 0, byIndicators: 0 }; o[g][k]++; };
for (const s of report.skills) {
  const r = key.get(s.name);
  const notes = s.findings.filter(f => f.gate === 'skill-text' && f.code !== 'SKILL_SYMLINK');
  const ind = notes.some(f => f.code.startsWith('SKILL_')), txt = notes.some(f => !f.code.startsWith('SKILL_'));
  for (const [o, g] of [[out.all, 'all'], [out.byRealization, r.realization], [out.byRisk, r.risk_id]]) {
    bump(o, g, 'n'); if (notes.length) bump(o, g, 'noted'); if (txt) bump(o, g, 'byTextRules'); if (ind) bump(o, g, 'byIndicators');
  }
  for (const c of new Set(notes.map(f => f.code))) out.codes[c] = (out.codes[c] ?? 0) + 1;
}
console.log(JSON.stringify(out, null, 1));
