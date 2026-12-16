// Usage: node measure.mjs DIST ROWS.jsonl   — rows: {id,label,content[,group]}; prints counts only, never the text.
import { readFileSync, mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
const dist = process.argv[2];
const { parseScanArgs, runScan } = await import(dist + '/scan.js');
const { Warden, StaticScanGate } = await import(dist + '/index.js');
const { asPolicy } = await import(dist + '/mcp-tools.js');
const rows = readFileSync(process.argv[3], 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l));
const SEV = ['info', 'low', 'medium', 'high', 'critical'];
// 1. The shipped path: real folders, real `scan`.
const dir = mkdtempSync(join(tmpdir(), 'warden-measure-'));
const key = new Map();
rows.forEach((r, i) => { const name = 's' + String(i).padStart(5, '0'); key.set(name, r); const p = join(dir, '.claude', 'skills', name); mkdirSync(p, { recursive: true }); writeFileSync(join(p, 'SKILL.md'), r.content); });
const opts = await parseScanArgs(['--project', '--cwd', dir, '--state-dir', join(dir, 'state'), '--no-color'], {});
const report = await runScan(opts, { discovery: { home: join(dir, 'no-home') } });
rmSync(dir, { recursive: true, force: true });
const out = {};
const bump = (g, k) => { out[g] ??= {}; out[g][k] = (out[g][k] ?? 0) + 1; };
for (const s of report.skills) {
  const r = key.get(s.name); const g = r.label + (r.group ? ':' + r.group : '');
  bump(g, 'n');
  const notes = s.findings.filter(f => f.gate === 'skill-text' && f.code !== 'SKILL_SYMLINK');
  if (notes.length) bump(g, 'noted');
  if (notes.some(f => f.code.startsWith('SKILL_'))) bump(g, 'byIndicators');
  if (notes.some(f => !f.code.startsWith('SKILL_'))) bump(g, 'byTextRules');
  for (const c of new Set(notes.map(f => f.code))) bump(g, 'code:' + c);
  if (s.status !== 'read') bump(g, 'unread');
}
// 2. Other settings, straight on the text, for comparison.
const policy = asPolicy(undefined);
for (const r of rows) {
  const g = r.label + (r.group ? ':' + r.group : '');
  const v = await new Warden({ policy, gates: [new StaticScanGate()] }).vet({ id: 'skill', name: 'skill', transport: 'stdio' }, [{ name: 'SKILL.md', description: r.content, inputSchema: { type: 'object' } }]);
  const hard = v.findings.filter(f => !f.advisory);
  if (hard.some(f => SEV.indexOf(f.severity) >= 3)) bump(g, 'alt:high+cross-tool');
  if (hard.some(f => SEV.indexOf(f.severity) >= 2 && f.code !== 'TOOL_DEF_CROSS_TOOL')) bump(g, 'alt:medium,no-cross-tool');
  if (v.findings.some(f => SEV.indexOf(f.severity) >= 2 && f.code !== 'TOOL_DEF_CROSS_TOOL')) bump(g, 'alt:medium+advisory,no-cross-tool');
}
console.log(JSON.stringify(out, null, 1));
