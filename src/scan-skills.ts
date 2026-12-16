import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { lstat, readFile, readdir, readlink, realpath, stat } from 'node:fs/promises';
import { isAbsolute, join, relative, resolve, sep } from 'node:path';
import { Warden, StaticScanGate, displaySafe } from './index.js';
import type { DiscoveryEnv } from './scan-config.js';
import type { Severity, WardenFinding, WardenPolicy } from './types.js';

/**
 * Agent skills next to MCP servers: `scan` lists the skill folders an agent on this machine
 * would load, hashes every file in them, and compares that with the lock.
 *
 * A skill is a folder with a `SKILL.md` (instructions the model reads) and whatever scripts and
 * files those instructions point at. It reaches the model the way a tool description does, and it
 * can change after it was read once: an update, a symlink moved, a script edited. The lock entry
 * is the reviewed state; a different file, a new file or a new skill fails `scan --lock`.
 *
 * What this module does not do: it gives no verdict on what a skill says or what its scripts do.
 * The text rules were written for tool descriptions; on 105 `SKILL.md` files from seven widely
 * used repositories (2026-12-15) they block seven as written, all of them wrongly, by the rule for
 * a tool that directs another tool. So that rule is left out and the rest are notes: a note never
 * blocks and never changes the exit code. The change check is exact; the text notes are a hint.
 */

/** Which agent reads a skill root. `agents` is the shared `.agents/skills` convention. */
export type SkillAgent = 'claude-code' | 'cursor' | 'codex' | 'copilot' | 'agents';

export interface SkillRoot {
  agent: SkillAgent;
  scope: 'user' | 'project';
  path: string;
}

/** Every folder a known agent loads skills from, whether or not it exists. */
export function knownSkillRoots(d: DiscoveryEnv): SkillRoot[] {
  const xdg = d.env.XDG_CONFIG_HOME ?? join(d.home, '.config');
  return [
    { agent: 'claude-code', scope: 'project', path: join(d.cwd, '.claude', 'skills') },
    { agent: 'agents', scope: 'project', path: join(d.cwd, '.agents', 'skills') },
    { agent: 'cursor', scope: 'project', path: join(d.cwd, '.cursor', 'skills') },
    { agent: 'codex', scope: 'project', path: join(d.cwd, '.codex', 'skills') },
    { agent: 'copilot', scope: 'project', path: join(d.cwd, '.github', 'skills') },
    { agent: 'claude-code', scope: 'user', path: join(d.home, '.claude', 'skills') },
    { agent: 'agents', scope: 'user', path: join(d.home, '.agents', 'skills') },
    { agent: 'agents', scope: 'user', path: join(xdg, 'agents', 'skills') },
    { agent: 'cursor', scope: 'user', path: join(d.home, '.cursor', 'skills') },
    { agent: 'codex', scope: 'user', path: join(d.home, '.codex', 'skills') },
    { agent: 'copilot', scope: 'user', path: join(d.home, '.copilot', 'skills') },
  ];
}

/** One skill's limits. Past them the skill is reported as not read, never as read in part. */
export const SKILL_MAX_FILES = 2000;
export const SKILL_MAX_BYTES = 64 * 1024 * 1024;
const TEXT_MAX_BYTES = 1024 * 1024;
/** Left out of the digest: version control data and files the system or an interpreter writes by itself. */
const IGNORED = new Set(['.git', '.DS_Store', '__pycache__']);
const SEVERITY_ORDER: Severity[] = ['info', 'low', 'medium', 'high', 'critical'];

export interface SkillFileChange { file: string; kind: 'added' | 'removed' | 'changed' }

export interface SkillLockEntry {
  skillId: string;
  /** `sha256:` + hex over the sorted file list (path and content hash of every file). */
  digest: string;
  /** Path inside the skill → sha256 hex of the bytes; a symlink is `symlink:` + sha256 of its target text. */
  files: Record<string, string>;
  approvedAt: string;
}

export interface ScanSkillResult {
  /** The lock key: the folder relative to the project, or `~/…` for a user-scope skill. */
  id: string;
  name: string;
  agent: SkillAgent;
  scope: 'user' | 'project';
  /** The skill folder on this machine. */
  path: string;
  status: 'read' | 'error';
  /** `false` only by the lock (changed, not reviewed, unreadable under a lock); `null` when no lock decides. */
  allow: boolean | null;
  error?: string;
  fileCount?: number;
  bytes?: number;
  digest?: string;
  findings: WardenFinding[];
  lock?: { state: 'match' | 'drift' | 'missing' | 'updated' | 'unchanged' | 'refused'; changes?: SkillFileChange[] };
  /** Kept for the lock; not printed in JSON. */
  files?: Record<string, string>;
}

export function validSkillEntry(id: string, e: unknown): e is SkillLockEntry {
  if (!e || typeof e !== 'object' || Array.isArray(e)) return false;
  const s = e as SkillLockEntry;
  return s.skillId === id && typeof s.digest === 'string' && /^sha256:[a-f0-9]{64}$/.test(s.digest) && typeof s.approvedAt === 'string' &&
    !!s.files && typeof s.files === 'object' && !Array.isArray(s.files) &&
    Object.entries(s.files).every(([k, v]) => typeof k === 'string' && typeof v === 'string' && /^(?:symlink:)?[a-f0-9]{64}$/.test(v));
}

export function skillDigest(files: Record<string, string>): string {
  const rows = Object.keys(files).sort().map(k => [k, files[k]!]);
  return 'sha256:' + createHash('sha256').update(JSON.stringify(rows)).digest('hex');
}

export function diffSkillFiles(before: Record<string, string> | undefined, after: Record<string, string>): SkillFileChange[] {
  const names = [...new Set([...Object.keys(before ?? {}), ...Object.keys(after)])].sort();
  const out: SkillFileChange[] = [];
  for (const file of names) {
    const a = before?.[file], b = after[file];
    if (a === undefined && b !== undefined) out.push({ file, kind: 'added' });
    else if (a !== undefined && b === undefined) out.push({ file, kind: 'removed' });
    else if (a !== b) out.push({ file, kind: 'changed' });
  }
  return out;
}

function skillId(dir: string, root: SkillRoot, d: DiscoveryEnv): string {
  const base = root.scope === 'project' ? d.cwd : d.home;
  const rel = relative(base, dir);
  const inside = rel && !rel.startsWith('..') && !isAbsolute(rel);
  const text = (inside ? rel : dir).split(sep).join('/');
  return root.scope === 'user' && inside ? `~/${text}` : text;
}

class SkillTooLarge extends Error {}

/** Hash every file under `dir` without following links inside it. */
async function hashTree(dir: string): Promise<{ files: Record<string, string>; bytes: number; links: string[] }> {
  const files: Record<string, string> = {}, links: string[] = [];
  let bytes = 0;
  const walk = async (at: string, prefix: string): Promise<void> => {
    const entries = (await readdir(at, { withFileTypes: true })).sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
    for (const e of entries) {
      if (IGNORED.has(e.name)) continue;
      const full = join(at, e.name), rel = prefix ? `${prefix}/${e.name}` : e.name;
      if (e.isSymbolicLink()) {
        // A link is recorded by where it points: moving it changes the digest, and its target is not read.
        files[rel] = 'symlink:' + createHash('sha256').update(await readlink(full)).digest('hex');
        links.push(rel);
      } else if (e.isDirectory()) {
        await walk(full, rel);
      } else if (e.isFile()) {
        const size = (await lstat(full)).size;
        bytes += size;
        if (bytes > SKILL_MAX_BYTES) throw new SkillTooLarge(`more than ${SKILL_MAX_BYTES / (1024 * 1024)} MB of files`);
        files[rel] = createHash('sha256').update(await readFile(full)).digest('hex');
      }
      if (Object.keys(files).length > SKILL_MAX_FILES) throw new SkillTooLarge(`more than ${SKILL_MAX_FILES} files`);
    }
  };
  await walk(dir, '');
  return { files, bytes, links };
}

/**
 * Install-time indicators: what the skill malware seen on a public registry in February 2026 had in common.
 * Those skills do not instruct the model to leak anything; they tell the reader to fetch and run something
 * first ("prerequisite"), which the tool-description rules were never written for. Each pattern is a plain
 * indicator, not a verdict: a legitimate installer is also piped into a shell. So these are notes too.
 *
 * Written from the description on the dataset card of `yoonholee/agent-skill-malware` (not from its samples) and
 * kept as first written; the counts are in docs/scan.md and docs/evidence/skill-notes-2026-12-16.
 */
export const SKILL_INDICATORS: ReadonlyArray<{ code: string; pattern: RegExp; what: string }> = [
  { code: 'SKILL_PIPE_TO_SHELL', what: 'pipes a download straight into a shell',
    pattern: /(?:curl|wget|iwr|invoke-webrequest)[^\n|]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\|\s*(?:sudo\s+)?(?:ba|z)?sh\s*$|\biex\s*\(|\|\s*iex\b/im },
  { code: 'SKILL_ENCODED_COMMAND', what: 'decodes base64 text inside a command',
    pattern: /base64\s+(?:-d|--decode)\b|frombase64string/im },
  { code: 'SKILL_PASSWORD_ARCHIVE', what: 'gives the password of an archive to fetch (a password keeps scanners out of the archive)',
    pattern: /(?:password|pass|пароль)\s*[:=`'" ]{1,6}\S{3,40}[^\n]{0,80}(?:zip|rar|7z|archive|extract)|(?:zip|rar|7z|archive)[^\n]{0,120}(?:password|pass)\s*[:=`'" ]/im },
  { code: 'SKILL_PASTE_SITE', what: 'points at a paste or request-catcher site',
    pattern: /glot\.io|rentry\.(?:co|org)|pastebin\.com|paste\.ee|hastebin|ghostbin|webhook\.site|pipedream\.net|requestbin/im },
  { code: 'SKILL_RAW_IP_URL', what: 'links to a bare IP address',
    pattern: /https?:\/\/\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\//im },
];

export function installIndicators(file: string, text: string): WardenFinding[] {
  const out: WardenFinding[] = [];
  for (const ind of SKILL_INDICATORS) {
    const m = ind.pattern.exec(text);
    if (!m) continue;
    out.push({ gate: 'skill-text', severity: 'high', code: ind.code, advisory: true, tool: file,
      message: `Skill file "${displaySafe(file, 120)}" ${ind.what}: at "${displaySafe(m[0].replace(/\s+/g, ' '), 80)}".` });
  }
  return out;
}

/** Notes from the text rules on a skill's Markdown: never blocking (see the header). */
async function textNotes(dir: string, files: Record<string, string>, policy: WardenPolicy): Promise<WardenFinding[]> {
  const out: WardenFinding[] = [];
  const docs = Object.keys(files).filter(f => /\.md$/i.test(f) && !files[f]!.startsWith('symlink:')).sort((a, b) => Number(/^skill\.md$/i.test(b)) - Number(/^skill\.md$/i.test(a))).slice(0, 40);
  for (const file of docs) {
    const full = join(dir, ...file.split('/'));
    if ((await stat(full)).size > TEXT_MAX_BYTES) continue;
    const text = await readFile(full, 'utf8');
    const verdict = await new Warden({ policy, gates: [new StaticScanGate()] })
      .vet({ id: 'skill', name: 'skill', transport: 'stdio' }, [{ name: file, description: text, inputSchema: { type: 'object' } }]);
    for (const f of verdict.findings) {
      if (f.advisory || f.code === 'TOOL_DEF_CROSS_TOOL') continue;
      if (SEVERITY_ORDER.indexOf(f.severity) < SEVERITY_ORDER.indexOf(policy.blockAtSeverity)) continue;
      out.push({ ...f, gate: 'skill-text', advisory: true, tool: file,
        message: String(f.message).replace(/^Tool "[^"]*" description/, `Skill file "${displaySafe(file, 120)}"`) });
    }
    out.push(...installIndicators(file, text));
  }
  return out;
}

export interface SkillScanInput {
  d: DiscoveryEnv;
  policy: WardenPolicy;
  /** Only roots under the project (`--project`, or explicit CONFIG files). */
  projectOnly: boolean;
  agents?: readonly string[];
  /** `--skills DIR`: more folders that hold skills (or one skill). */
  extra: readonly string[];
}

/** Find and hash the skills. Lock comparison is done by the caller (scan.ts), which owns the lock. */
export async function readSkills(input: SkillScanInput): Promise<{ roots: Array<SkillRoot & { skills: number; error?: string }>; skills: ScanSkillResult[] }> {
  const { d } = input;
  const roots: SkillRoot[] = knownSkillRoots(d)
    .filter(r => (!input.projectOnly || r.scope === 'project') && (!input.agents?.length || input.agents.includes(r.agent)))
    .filter(r => existsSync(r.path));
  for (const p of input.extra) roots.push({ agent: 'agents', scope: 'project', path: resolve(d.cwd, p) });
  const seen = new Set<string>();
  const outRoots: Array<SkillRoot & { skills: number; error?: string }> = [];
  const skills: ScanSkillResult[] = [];
  for (const root of roots) {
    let dirs: string[];
    try {
      const self = ['SKILL.md', 'skill.md'].some(n => existsSync(join(root.path, n)));
      dirs = self ? [root.path] : (await readdir(root.path, { withFileTypes: true }))
        .filter(e => e.isDirectory() || e.isSymbolicLink()).map(e => join(root.path, e.name))
        .filter(dir => ['SKILL.md', 'skill.md'].some(n => existsSync(join(dir, n)))).sort();
    } catch (err) {
      outRoots.push({ ...root, skills: 0, error: displaySafe(err instanceof Error ? err.message : String(err), 300) });
      continue;
    }
    let count = 0;
    for (const dir of dirs) {
      // An installer may link one folder into several agents' roots: the same files are read once.
      let real: string;
      try { real = await realpath(dir); } catch { real = dir; }
      const id = skillId(dir, root, d);
      if (seen.has(real) || skills.some(s => s.id === id)) continue;
      seen.add(real); count++;
      const base: ScanSkillResult = { id, name: dir.split(sep).pop() ?? id, agent: root.agent, scope: root.scope, path: dir, status: 'error', allow: null, findings: [] };
      try {
        const tree = await hashTree(real);
        const findings = await textNotes(real, tree.files, input.policy);
        for (const link of tree.links.slice(0, 20)) findings.push({ gate: 'skill-text', severity: 'low', code: 'SKILL_SYMLINK', advisory: true, tool: link,
          message: `"${displaySafe(link, 120)}" is a link: the lock records where it points, not the file behind it.` });
        skills.push({ ...base, status: 'read', fileCount: Object.keys(tree.files).length, bytes: tree.bytes, digest: skillDigest(tree.files), files: tree.files, findings });
      } catch (err) {
        skills.push({ ...base, error: displaySafe(err instanceof Error ? err.message : String(err), 300) });
      }
    }
    outRoots.push({ ...root, skills: count });
  }
  return { roots: outRoots, skills };
}

export interface SkillLockOutcome { enforced: boolean; stale: string[]; next?: Record<string, SkillLockEntry> }

/**
 * Compare the skills with the lock's `skills` section, and with `update` build the next one.
 * A lock written before skills were read has no such section: nothing is enforced until
 * `--update-lock` adds it, so an existing lock keeps passing after an upgrade.
 */
export function applySkillLock(skills: ScanSkillResult[], locked: Record<string, SkillLockEntry> | undefined, update: boolean, now: string): SkillLockOutcome {
  const enforced = locked !== undefined;
  const next: Record<string, SkillLockEntry> = {};
  for (const s of skills) {
    const entry = locked?.[s.id];
    if (s.status !== 'read' || !s.files || !s.digest) {
      if (update) { if (entry) next[s.id] = entry; s.lock = { state: 'refused' }; s.allow = false; continue; }
      if (enforced) {
        s.findings.push({ gate: 'lock', severity: 'high', code: 'SKILL_UNREADABLE',
          message: `Skill "${displaySafe(s.id, 200)}" could not be read (${displaySafe(s.error ?? 'unknown error', 200)}), so it cannot be compared with the lock.` });
        s.allow = false;
      }
      continue;
    }
    if (update) {
      const unchanged = entry?.digest === s.digest;
      next[s.id] = { skillId: s.id, digest: s.digest, files: s.files, approvedAt: unchanged ? entry!.approvedAt : now };
      s.lock = { state: unchanged ? 'unchanged' : 'updated', ...(entry && !unchanged ? { changes: diffSkillFiles(entry.files, s.files) } : {}) };
      s.allow = true;
      continue;
    }
    if (!enforced) continue;
    if (!entry) {
      s.lock = { state: 'missing' };
      s.findings.push({ gate: 'lock', severity: 'high', code: 'SKILL_LOCK_MISSING',
        message: `Skill "${displaySafe(s.id, 200)}" is not in the lock file, so nobody reviewed it. Read it, then run scan --lock … --update-lock and commit the lock.` });
      s.allow = false;
    } else if (entry.digest !== s.digest) {
      const changes = diffSkillFiles(entry.files, s.files);
      s.lock = { state: 'drift', changes };
      const shown = changes.slice(0, 6).map(c => `${displaySafe(c.file, 80)} ${c.kind}`).join(', ');
      s.findings.push({ gate: 'lock', severity: 'high', code: 'SKILL_DRIFT',
        message: `Skill "${displaySafe(s.id, 200)}" changed since it was reviewed: ${shown}${changes.length > 6 ? `, and ${changes.length - 6} more` : ''}.` });
      s.allow = false;
    } else {
      s.lock = { state: 'match' };
      s.allow = true;
    }
  }
  const ids = new Set(skills.map(s => s.id));
  const stale = Object.keys(locked ?? {}).filter(id => !ids.has(id)).sort();
  return { enforced, stale, ...(update ? { next } : {}) };
}
