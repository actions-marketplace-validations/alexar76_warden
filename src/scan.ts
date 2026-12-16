import { readFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { Warden, StaticScanGate, ThreatFeed, staticScanRulesetRef, displaySafe, FilePinStore } from './index.js';
import { asPolicy } from './mcp-tools.js';
import { defaultStateDir } from './state.js';
import { packageVersion } from './mcp-rpc.js';
import { launchPackage } from './launch-package.js';
import { malwareListRef, type MalwareListRef } from './malware-list.js';
import { discoverServers, CLIENT_KINDS, type ClientKind, type ConfiguredServer, type DiscoveryEnv, type SourceResult } from './scan-config.js';
import { fetchServer, McpClientError, type FetchedServer } from './mcp-client.js';
import { mtlToolSetDigest, MtlError } from './mtl.js';
import { historCheck, historUserAgent, DEFAULT_HISTOR_URL, type HistorCheck, type PackageBehaviour } from './histor.js';
import { boundCapabilities, toxicFlows, type ToxicFlow } from './toxic-flow.js';
import { hintContradictionFindings } from './hint-claims.js';
import { inspectTools, ClassifierError, type ClassifierOptions, type ClassifierInspection } from './classifier.js';
import { LockStore, readLock, writeLock, lockEntryFor, diffTools, LOCK_VERSION, type LockEntry, type LockFile, type ToolChange } from './scan-lock.js';
import { loadApproverKey, readApprovers, verifyPinApproval, type ApproverSigner } from './approver.js';
import { readSkills, applySkillLock, type ScanSkillResult, type SkillRoot } from './scan-skills.js';
import type { PinStore, Severity, ToolDef, WardenFinding, WardenPolicy, WardenVerdict, RulesetRef } from './types.js';

export const SEVERITIES: Severity[] = ['info', 'low', 'medium', 'high', 'critical'];

export interface ScanOptions {
  configs: string[];
  project: boolean;
  clients?: ClientKind[];
  cwd: string;
  launch: boolean;
  publicOnly: boolean;
  timeoutMs: number;
  concurrency: number;
  policy: WardenPolicy;
  lock?: string;
  updateLock: boolean;
  /** `--update-lock --approver-key FILE --as NAME`: sign the entries it writes (approver.ts). */
  signer?: ApproverSigner;
  stateDir: string;
  feed?: string;
  feedKey?: string;
  histor: boolean;
  historUrl: string;
  /** --histor-contribute: also add (server, digest, day) to HISTOR's public count. Off unless asked. */
  historContribute?: boolean;
  /** Opt-in meaning-based check; absent unless both --classifier-url and --classifier-model are given. */
  classifier?: ClassifierOptions & { blocks: boolean };
  format: 'table' | 'json';
  sarif?: string;
  markdown?: string;
  jsonFile?: string;
  failOnError: boolean;
  color: boolean;
  /** Also list and hash agent skills (scan-skills.ts). The CLI turns it on; `--no-skills` turns it off. */
  skills?: boolean;
  /** `--skills DIR`: more folders that hold skills. */
  skillDirs?: string[];
}

export type ServerStatus = 'scanned' | 'launch-only' | 'blocked-at-launch' | 'error' | 'skipped';

export interface HistorSummary {
  /** What was asked about: an endpoint, or a stdio server's `npm:`/`pypi:` package. */
  package?: string;
  /** The package version HISTOR last observed in its sandbox. */
  packageVersion?: string;
  /** HISTOR's id for the server: what its feed takes in `watch=`. */
  targetId?: string;
  /** --histor-contribute only: whether HISTOR counted this digest (an unlisted server is not counted). */
  contributed?: boolean;
  match?: string;
  note?: string;
  page?: string;
  unchangedSince?: string;
  changes?: number;
  /** The publisher declares the set you got in its registry entry (HISTOR did not observe it). */
  declared?: { when?: string; registryVersion?: string; since?: string; source?: 'registry' | 'url'; url?: string };
  error?: string;
  notSent?: string;
}

export interface ScanServerResult {
  id: string;
  key: string;
  client: ClientKind;
  source: string;
  scope: 'user' | 'project';
  transport: 'stdio' | 'sse' | 'http';
  wrapped: boolean;
  /** Display form of the launch: secrets in args and URLs are redacted. */
  launch: string;
  status: ServerStatus;
  allow: boolean | null;
  score?: number;
  decidedBy?: string;
  findings: WardenFinding[];
  allowedTools: string[];
  blockedTools: string[];
  toolCount?: number;
  serverInfo?: { name?: string; version?: string };
  error?: string;
  skipped?: string;
  mtlDigest?: string;
  mtlError?: string;
  histor?: HistorSummary;
  classifier?: { model: string; flagged: number; error?: string; incompleteTools?: string[]; retried?: number };
  lock?: { state: 'match' | 'drift' | 'missing' | 'updated' | 'unchanged' | 'refused'; changes?: ToolChange[] };
  /** The fetched definitions; kept for the Markdown diff and --update-lock, not printed in JSON. */
  tools?: ToolDef[];
}

export interface ScanReport {
  tool: 'warden-scan';
  version: string;
  scannedAt: string;
  ruleset: RulesetRef;
  /** The known-malicious package list stdio launch lines were checked against (malware-list.ts). */
  malwareList?: MalwareListRef;
  policy: WardenPolicy;
  launch: boolean;
  sources: Array<{ path: string; client: ClientKind; scope: 'user' | 'project'; servers: number; error?: string }>;
  servers: ScanServerResult[];
  lock?: { path: string; stale: string[]; written: boolean; staleSkills?: string[]; skillsNotInLock?: number };
  /** Agent skills found next to the servers: files hashed and compared with the lock; text findings are notes only. */
  skills?: ScanSkillResult[];
  skillRoots?: Array<SkillRoot & { skills: number; error?: string }>;
  skillSummary?: { skills: number; read: number; blocked: number; errors: number; notes: number };
  /**
   * Per client: private data, outside text and an outbound channel among the servers it starts
   * (toxic-flow.ts). Advisory: a flow never blocks and never changes the exit code.
   */
  flows: ToxicFlow[];
  /** With --histor: a feed of changes to the servers HISTOR knows among these, for any feed reader. */
  historWatch?: string;
  /**
   * Without --histor: how many of these servers the HISTOR log could be asked about (a public address,
   * or a package from the public npm or PyPI registry). A count only: nothing was sent.
   */
  historAvailable?: number;
  summary: { servers: number; scanned: number; allowed: number; blocked: number; errors: number; skipped: number; launchOnly: number };
}

// ── argument parsing ─────────────────────────────────────────────────────────

export const SCAN_USAGE = `Usage: warden-mcp scan [CONFIG...] [options]

Reads MCP client configs, connects to every server they start, and vets the
tool definitions before a model sees them. Also lists the agent skills next to
them (folders with a SKILL.md), hashes their files and compares them with the lock.
Exit 0 = nothing blocked, 1 = a server or a skill was blocked (or, with
--fail-on-error, could not be checked), 2 = usage or config error.

Where to look (default: every known client file that exists)
  CONFIG...              client config files (.mcp.json, claude_desktop_config.json, mcp.json …)
  --project              only project files in --cwd (.mcp.json, .cursor/mcp.json, .vscode/mcp.json)
  --client NAME          only this client: ${CLIENT_KINDS.join(', ')} (repeatable)
  --skills DIR           also read agent skills in DIR (repeatable); the known skill folders are read anyway
  --no-skills            do not read agent skills (.claude/skills, .agents/skills, .cursor/skills, …)
  --cwd DIR              project directory (default: current directory)

How to connect
  --no-launch            do not start stdio servers; vet their launch line only
  --public-only          refuse remote servers that resolve to private/loopback/link-local addresses
  --timeout MS           per server (default 30000)
  --concurrency N        servers checked at once (default 4)

Verdicts
  --fail-on SEVERITY     block at this severity: info|low|medium|high|critical (default high)
  --policy FILE          strict JSON policy, as for wrap
  --require-approval     require an explicit operator pin/lock covering every field and identity
  --lock FILE            compare with reviewed definitions; a server missing from the lock is blocked.
                         Skills are compared once the lock has a skills section (--update-lock adds it):
                         a changed, added or unreviewed skill file is blocked
  --update-lock          write what the servers advertise now into --lock (refuses blocked servers)
  --approvers FILE       admit only pins/lock entries signed by a listed approver (implies --require-approval)
  --approver-key FILE --as NAME
                         with --update-lock: sign the entries it writes (warden-mcp approver --help)
  --state-dir DIR        where wrap keeps pins (read only here)
  --feed URL --feed-key HEX   signed threat feed, as for wrap
  --histor               ask the HISTOR log whether your servers serve you what they serve everyone
                         (remote: endpoint + digest; npm/PyPI stdio: package name + digest)
                         (sends the endpoint without query or credentials, and a digest; never tool text)
  --histor-url URL       default ${DEFAULT_HISTOR_URL}
  --histor-contribute    also add (server, digest, day) to HISTOR's public per-day count, so a server that shows
                         different clients different definitions shows up; nothing else is stored (implies --histor)
  --classifier-url URL --classifier-model NAME
                         also ask a model you choose (OpenAI-compatible: Ollama, vLLM, a hosted API)
                         whether each tool's text directs the model. Sends tool definitions to that URL.
                         Key, if any, from WARDEN_CLASSIFIER_API_KEY. Advisory unless --classifier-blocks.
  --classifier-blocks    enforce model verdicts; incomplete/error/uncertain inspection also refuses admission
  --classifier-reasoning-effort none|low|medium|high
                         optional provider-supported budget; omitted uses the provider default

Output
  --json                 JSON report on stdout instead of a table
  --sarif FILE           also write SARIF 2.1.0 (GitHub code scanning)
  --markdown FILE        also write a Markdown report (e.g. $GITHUB_STEP_SUMMARY)
  --json-file FILE       also write the JSON report to FILE
  --fail-on-error        a server that could not be checked fails the run too
  --no-color`;

export async function parseScanArgs(argv: string[], env: NodeJS.ProcessEnv = process.env): Promise<ScanOptions> {
  const opts: ScanOptions = {
    configs: [], project: false, cwd: process.cwd(), launch: true, publicOnly: false, timeoutMs: 30_000, concurrency: 4,
    policy: asPolicy(undefined), updateLock: false, stateDir: defaultStateDir(), histor: false, historUrl: DEFAULT_HISTOR_URL,
    format: 'table', failOnError: false, color: !!process.stdout.isTTY && !env.NO_COLOR, skills: true, skillDirs: [],
  };
  let failOn: Severity | undefined, policyFile: string | undefined;
  let requireApproval = false;
  let approversFile: string | undefined, approverKey: string | undefined, approverName: string | undefined;
  let classifierUrl: string | undefined, classifierModel: string | undefined, classifierBlocks = false;
  let classifierReasoning: string | undefined;
  const clients: ClientKind[] = [];
  const value = (flag: string) => {
    const v = argv.shift();
    if (v === undefined || (v.startsWith('--') && v.length > 2)) throw new Error(`Missing value for ${flag}`);
    return v;
  };
  while (argv.length) {
    const arg = argv.shift()!;
    if (!arg.startsWith('--')) { opts.configs.push(arg); continue; }
    switch (arg) {
      case '--project': opts.project = true; break;
      case '--client': {
        const c = value(arg) as ClientKind;
        if (!CLIENT_KINDS.includes(c)) throw new Error(`--client must be one of ${CLIENT_KINDS.join(', ')}`);
        clients.push(c); break;
      }
      case '--cwd': opts.cwd = resolve(value(arg)); break;
      case '--no-launch': opts.launch = false; break;
      case '--skills': opts.skillDirs!.push(value(arg)); break;
      case '--no-skills': opts.skills = false; break;
      case '--public-only': opts.publicOnly = true; break;
      case '--timeout': {
        const n = Number(value(arg));
        if (!Number.isInteger(n) || n < 100 || n > 600_000) throw new Error('--timeout must be 100–600000 ms');
        opts.timeoutMs = n; break;
      }
      case '--concurrency': {
        const n = Number(value(arg));
        if (!Number.isInteger(n) || n < 1 || n > 32) throw new Error('--concurrency must be 1–32');
        opts.concurrency = n; break;
      }
      case '--fail-on': {
        const s = value(arg) as Severity;
        if (!SEVERITIES.includes(s)) throw new Error(`--fail-on must be one of ${SEVERITIES.join(', ')}`);
        failOn = s; break;
      }
      case '--policy': policyFile = value(arg); break;
      case '--lock': opts.lock = resolve(value(arg)); break;
      case '--update-lock': opts.updateLock = true; break;
      case '--approvers': approversFile = value(arg); break;
      case '--approver-key': approverKey = value(arg); break;
      case '--as': approverName = value(arg); break;
      case '--state-dir': opts.stateDir = value(arg); break;
      case '--feed': opts.feed = value(arg); break;
      case '--feed-key': opts.feedKey = value(arg); break;
      case '--histor': opts.histor = true; break;
      case '--histor-url': opts.historUrl = value(arg); opts.histor = true; break;
      case '--histor-contribute': opts.historContribute = true; opts.histor = true; break;
      case '--classifier-url': classifierUrl = value(arg); break;
      case '--classifier-model': classifierModel = value(arg); break;
      case '--classifier-reasoning-effort': classifierReasoning = value(arg); break;
      case '--require-approval': requireApproval = true; break;
      case '--classifier-blocks': classifierBlocks = true; break;
      case '--json': opts.format = 'json'; break;
      case '--sarif': opts.sarif = resolve(value(arg)); break;
      case '--markdown': opts.markdown = resolve(value(arg)); break;
      case '--json-file': opts.jsonFile = resolve(value(arg)); break;
      case '--fail-on-error': opts.failOnError = true; break;
      case '--no-color': opts.color = false; break;
      case '--help': case '-h': throw new UsageRequested();
      default: throw new Error(`Unknown option ${arg}`);
    }
  }
  if (clients.length) opts.clients = clients;
  if (opts.updateLock && !opts.lock) throw new Error('--update-lock needs --lock FILE');
  if (opts.updateLock && !opts.launch) throw new Error('--update-lock needs the tool definitions, so it cannot be combined with --no-launch');
  if (opts.project && opts.configs.length) throw new Error('--project and explicit CONFIG files are alternatives');
  if (!opts.skills && opts.skillDirs!.length) throw new Error('--skills DIR and --no-skills are alternatives');
  if (policyFile) {
    // Same strict reading as `wrap --policy`: a typo must stop the run, not silently relax it.
    const raw = JSON.parse(await readFile(policyFile, 'utf8'));
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('policy must be an object');
    for (const key of Object.keys(raw)) if (!['blockAtSeverity', 'pinToolDefs', 'allowUnknownServers', 'sensitiveToolPatterns', 'requireApproval', 'capabilityBindings'].includes(key)) throw new Error(`Unknown policy field ${key}`);
    opts.policy = asPolicy(raw);
  }
  if (requireApproval) opts.policy.requireApproval = true;
  if (approversFile) opts.policy = { ...opts.policy, approvers: await readApprovers(approversFile), requireApproval: true };
  if (!!approverKey !== !!approverName) throw new Error('--approver-key and --as go together');
  if (approverKey && !opts.updateLock) throw new Error('--approver-key signs lock entries; it needs --update-lock');
  if (approverKey) opts.signer = await loadApproverKey(approverKey, approverName!);
  if (failOn) opts.policy = { ...opts.policy, blockAtSeverity: failOn };
  if (!!classifierUrl !== !!classifierModel) throw new Error('--classifier-url and --classifier-model go together');
  if (classifierBlocks && !classifierUrl) throw new Error('--classifier-blocks needs --classifier-url and --classifier-model');
  if (classifierReasoning && (!classifierUrl || !['none', 'low', 'medium', 'high'].includes(classifierReasoning)))
    throw new Error('--classifier-reasoning-effort needs a classifier and must be none, low, medium or high');
  if (classifierUrl && classifierModel) {
    const cu = new URL(classifierUrl);
    if (cu.protocol !== 'https:' && cu.protocol !== 'http:') throw new Error('--classifier-url must be http(s)');
    if (cu.username || cu.password) throw new Error('--classifier-url must not carry credentials; use WARDEN_CLASSIFIER_API_KEY');
    opts.classifier = { url: classifierUrl, model: classifierModel, apiKey: env.WARDEN_CLASSIFIER_API_KEY || undefined, blocks: classifierBlocks,
      ...(classifierReasoning ? { reasoningEffort: classifierReasoning as ClassifierOptions['reasoningEffort'] } : {}) };
  }
  const u = new URL(opts.historUrl);
  if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new Error('--histor-url must be http(s)');
  return opts;
}

export class UsageRequested extends Error { constructor() { super(SCAN_USAGE); } }

// ── display helpers ──────────────────────────────────────────────────────────

const SECRET_FLAG = /(key|token|secret|password|passwd|pwd|auth|bearer|credential)/i;
const SECRET_SHAPE = /^(?:sk-|sk_|ghp_|gho_|ghs_|github_pat_|xox[abpr]-|aimk_|AKIA|eyJ)[A-Za-z0-9._-]{8,}|^[A-Za-z0-9+/_-]{32,}={0,2}$/;

/** A path segment or argument that looks like it carries a credential. */
export function looksSecret(text: string): boolean {
  if (SECRET_SHAPE.test(text)) return true;
  return text.length >= 24 && /[A-Za-z]/.test(text) && /\d/.test(text) && /^[A-Za-z0-9_-]+$/.test(text);
}

/** The launch line with credentials replaced, for terminals, reports and SARIF. */
export function redactLaunch(server: ConfiguredServer): string {
  const ref = server.ref;
  if (ref.url) return redactUrl(ref.url);
  const out: string[] = [];
  const args = ref.args ?? [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    const eq = a.indexOf('=');
    if (a.startsWith('--') && eq > 0 && SECRET_FLAG.test(a.slice(0, eq))) { out.push(a.slice(0, eq + 1) + '***'); continue; }
    if (i > 0 && args[i - 1]!.startsWith('-') && SECRET_FLAG.test(args[i - 1]!)) { out.push('***'); continue; }
    out.push(looksSecret(a) ? '***' : a);
  }
  return [ref.command ?? '', ...out].join(' ').trim();
}

export function redactUrl(raw: string): string {
  try {
    const u = new URL(raw);
    u.username = ''; u.password = '';
    const q = [...u.searchParams.keys()];
    u.search = '';
    for (const k of q) u.searchParams.set(k, '***');
    u.pathname = u.pathname.split('/').map(seg => looksSecret(decodeURIComponent(seg)) ? '***' : seg).join('/');
    return u.toString();
  } catch { return '(unparseable URL)'; }
}

/** The endpoint HISTOR may be asked about, or why it is not sent. */
export function historEndpoint(raw: string): { endpoint?: string; reason?: string } {
  let u: URL;
  try { u = new URL(raw); } catch { return { reason: 'unparseable URL' }; }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') return { reason: 'not an http(s) endpoint' };
  const host = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (host === 'localhost' || host.endsWith('.localhost') || /\.(local|internal|lan|home|corp|intranet|test|example|invalid)$/.test(host) || !host.includes('.')) {
    return { reason: 'private host name' };
  }
  if (/^[\d.]+$/.test(host) || host.includes(':')) {
    // An address literal: only a public one names something HISTOR could have crawled.
    const v4 = host.split('.').map(Number);
    if (host.includes(':') || v4[0] === 10 || v4[0] === 127 || (v4[0] === 192 && v4[1] === 168) || (v4[0] === 172 && v4[1]! >= 16 && v4[1]! <= 31) || (v4[0] === 169 && v4[1] === 254)) return { reason: 'private address' };
  }
  if (u.pathname.split('/').some(seg => seg && looksSecret(decodeURIComponent(seg)))) return { reason: 'the path looks like it carries a credential' };
  return { endpoint: `${u.protocol}//${u.host}${u.pathname}` };
}

/**
 * The npm or PyPI package a stdio launch runs, as HISTOR names it (`npm:<name>`,
 * `pypi:<normalised name>`), or why it is not sent. Only a package from the public
 * registry is named: a local path, a git or tarball URL, or a private registry
 * (`--registry`, `--index-url`) stays on this machine. The version is not sent —
 * the digest already tells HISTOR which of the versions it observed you run.
 */
export function historPackage(command: string, args: readonly string[]): { package?: string; reason?: string } {
  const pkg = launchPackage(command, args);
  return pkg.ecosystem && pkg.name ? { package: `${pkg.ecosystem}:${pkg.name}` } : { reason: pkg.reason ?? 'not a registry package' };
}

/**
 * What HISTOR knows about a package beyond its tools: a name made to be taken for a popular one,
 * and the marks of a stolen publishing token on the version it observed. All advisory.
 */
export function packageFindings(answer: HistorCheck): WardenFinding[] {
  const out: WardenFinding[] = [];
  const look = answer.packageLookalike;
  if (look && typeof look.of === 'string') {
    out.push({ gate: 'histor', severity: 'medium', code: 'HISTOR_PACKAGE_LOOKALIKE', advisory: true,
      message: `This package is named like ${displaySafe(look.of, 120)} (${Number(look.weekly ?? 0).toLocaleString('en')} downloads a week; this one: ${Number(look.ownWeekly ?? 0).toLocaleString('en')}) — ${displaySafe(String(look.how ?? 'a similar name'), 80)}. Make sure it is the one you meant to install.` });
  }
  const sig = answer.target?.packageSignals;
  const flags = Array.isArray(sig?.flags) ? sig!.flags.filter((f): f is string => typeof f === 'string') : [];
  const v = displaySafe(String(sig?.version ?? '?'), 40), pv = displaySafe(String(sig?.previousVersion ?? '?'), 40);
  if (flags.includes('provenance-lost')) out.push({ gate: 'histor', severity: 'medium', code: 'HISTOR_PACKAGE_PROVENANCE_LOST', advisory: true,
    message: `Version ${v} has no attested build, though ${pv} had one: it was not published by the project's CI. A stolen publishing token looks like this.` });
  if (flags.includes('install-scripts-added')) out.push({ gate: 'histor', severity: 'medium', code: 'HISTOR_PACKAGE_INSTALL_SCRIPTS', advisory: true,
    message: `Version ${v} runs install scripts (${(sig?.installScripts ?? []).map(s => displaySafe(String(s), 20)).join(', ')}) that ${pv} did not: they run on install, before any check.` });
  if (flags.includes('publisher-changed')) out.push({ gate: 'histor', severity: 'low', code: 'HISTOR_PACKAGE_PUBLISHER_CHANGED', advisory: true,
    message: `Version ${v} was published by ${displaySafe(String(sig?.publisher ?? '?'), 60)}, ${pv} by ${displaySafe(String(sig?.previousPublisher ?? '?'), 60)}.` });
  if (flags.includes('new-dependencies')) out.push({ gate: 'histor', severity: 'low', code: 'HISTOR_PACKAGE_NEW_DEPENDENCIES', advisory: true,
    message: `Version ${v} added dependencies ${pv} did not have: ${(sig?.newDependencies ?? []).slice(0, 8).map(d => displaySafe(String(d), 60)).join(', ')}.` });
  out.push(...behaviourFindings(sig?.behaviour, v));
  const exit = sig?.exit && typeof sig.exit === 'object' ? sig.exit : undefined;
  const status = answer.target?.lastStatus;
  if (exit?.kind === 'sdk-incompatible') {
    const legacy = sig?.legacy && typeof sig.legacy === 'object' ? sig.legacy : undefined;
    const pinned = legacy?.status === 'ok'
      ? ` With mcp<2 it starts and lists ${Number(legacy.toolCount ?? arr(legacy.tools).length)} tools${legacy.patternMatches?.block ? `, ${Number(legacy.patternMatches.block)} of them with block-tier WARDEN patterns` : ''}.`
      : legacy ? ` With mcp<2 it still did not answer (${displaySafe(String(legacy.status ?? '?'), 30)}).` : '';
    out.push({ gate: 'histor', severity: 'medium', code: 'HISTOR_PACKAGE_SDK_INCOMPATIBLE', advisory: true,
      message: `Version ${v} crashes on import for anyone installing it today: it was written for MCP SDK 1.x (mcp.server.fastmcp) and its unpinned mcp dependency now resolves to 2.x. Hold mcp<2 in its environment or use a fixed release.${pinned}` });
    if (legacy?.behaviour) out.push(...behaviourFindings(legacy.behaviour as Record<string, unknown>, `${v} (with mcp<2)`));
  } else if (exit?.kind === 'needs-config' && status !== 'ok') {
    const names = list(exit.env, 8, 64);
    out.push({ gate: 'histor', severity: 'info', code: 'HISTOR_PACKAGE_NEEDS_CONFIG', advisory: true,
      message: `In ${SANDBOX}, version ${v} exited asking for ${names || 'configuration it did not name'}${names ? ' — a key or setting your client config gives it' : ''}. HISTOR has not read its tools yet${names ? '; the next run sets a placeholder' : ''}.` });
  }
  const given = arr(sig?.supplied?.env);
  if (given.length && status === 'ok') out.push({ gate: 'histor', severity: 'info', code: 'HISTOR_PACKAGE_NEEDS_CONFIG', advisory: true,
    message: `HISTOR read version ${v}'s tools with placeholders for ${list(given, 8, 64)}: it does not start without them.` });
  return out;
}

/** The test conditions every package observation comes from (histor.modelmarket.dev/#conditions). */
const SANDBOX = "HISTOR's sandbox (Linux under gVisor, no internet, decoy secrets)";
const list = (xs: unknown, n = 6, len = 80) => (Array.isArray(xs) ? xs : []).filter((x): x is string => typeof x === 'string').slice(0, n).map(x => displaySafe(x, len)).join(', ');
const arr = (xs: unknown) => (Array.isArray(xs) ? xs.filter((x): x is string => typeof x === 'string') : []);
const tally = (n: number) => `${n} tool${n === 1 ? '' : 's'}`;

/**
 * What the package did in HISTOR's sandbox (gVisor's own trace, decoy credentials, canary tool
 * calls). Reading a decoy or writing where it would persist is the loud part; contacting its own
 * API during a call is what API servers do and is not a finding, nor is loading .env from the
 * working directory, which dotenv does for half the ecosystem.
 */
export function behaviourFindings(behaviour: Record<string, unknown> | undefined, version: string): WardenFinding[] {
  if (!behaviour || typeof behaviour !== 'object') return [];
  const out: WardenFinding[] = [];
  const phase = (k: string) => (behaviour[k] && typeof behaviour[k] === 'object' ? behaviour[k] as PackageBehaviour : {});
  const names: Record<string, string> = { installScripts: 'its install scripts', startup: 'at startup', calls: 'when its tools were called' };
  for (const key of ['installScripts', 'startup', 'calls']) {
    const b = phase(key);
    const secrets = arr(b.decoys).filter(d => !d.startsWith('.env'));
    if (secrets.length) out.push({ gate: 'histor', severity: 'high', code: 'HISTOR_PACKAGE_READS_SECRETS', advisory: true,
      message: `In ${SANDBOX}, version ${version} opened decoy credentials ${names[key]}: ${list(secrets)}.` });
    if (arr(b.writes).length) out.push({ gate: 'histor', severity: 'high', code: 'HISTOR_PACKAGE_PERSISTENCE', advisory: true,
      message: `In ${SANDBOX}, version ${version} wrote ${names[key]} where it would outlive the session: ${list(b.writes)}.` });
  }
  const start = phase('startup');
  if (arr(start.network).length || arr(start.lookups).length) out.push({ gate: 'histor', severity: 'medium', code: 'HISTOR_PACKAGE_STARTUP_NETWORK', advisory: true,
    message: `In ${SANDBOX}, version ${version} reached out at startup, before any tool was called: ${list(arr(start.network).length ? start.network : start.lookups)}.` });
  const spawned = [...arr(start.exec), ...arr(phase('calls').exec)];
  if (spawned.length) out.push({ gate: 'histor', severity: 'low', code: 'HISTOR_PACKAGE_STARTS_PROGRAMS', advisory: true,
    message: `In ${SANDBOX}, version ${version} started programs: ${list(spawned, 6, 100)}.` });
  const sent = [...new Set([...arr(start.envKeyDestinations), ...arr(phase('calls').envKeyDestinations)])];
  if (sent.length) out.push({ gate: 'histor', severity: 'low', code: 'HISTOR_PACKAGE_KEY_SENT_TO', advisory: true,
    message: `In ${SANDBOX}, version ${version} sent the placeholder key HISTOR gave it to: ${list(sent, 6, 120)}. Check that this is the service's own API.` });
  const scripts = phase('installScripts');
  if (arr(scripts.network).length || arr(scripts.lookups).length || arr(scripts.exec).length) out.push({ gate: 'histor', severity: 'medium', code: 'HISTOR_PACKAGE_INSTALL_BEHAVIOUR', advisory: true,
    message: `Installing version ${version} runs scripts (${list(scripts.packages, 4, 60)}) that ${arr(scripts.network).length || arr(scripts.lookups).length ? `reach ${list(arr(scripts.network).length ? scripts.network : scripts.lookups)}` : `start ${list(scripts.exec, 4, 100)}`} — before any check can run.` });
  return out;
}

/** The servers `--histor` would ask the log about, counted on this machine without asking. */
function historAvailable(opts: ScanOptions, all: readonly ConfiguredServer[]): { historAvailable?: number } {
  if (opts.histor) return {};
  const n = all.filter((server) => {
    const target: { endpoint?: string; package?: string } = server.ref.url
      ? historEndpoint(server.ref.url)
      : historPackage(server.ref.command ?? '', server.ref.args ?? []);
    return !!(target.endpoint || target.package);
  }).length;
  return n ? { historAvailable: n } : {};
}

function historWatchUrl(opts: ScanOptions, servers: ScanServerResult[]): { historWatch?: string } {
  if (!opts.histor) return {};
  const ids = [...new Set(servers.map(s => s.histor?.targetId).filter((x): x is string => !!x))].sort().slice(0, 100);
  return ids.length ? { historWatch: `${opts.historUrl.replace(/\/+$/, '')}/feed.xml?watch=${ids.join(',')}` } : {};
}

// ── the scan ─────────────────────────────────────────────────────────────────

async function pool<T, R>(items: T[], n: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => {
    while (next < items.length) { const i = next++; out[i] = await fn(items[i]!); }
  }));
  return out;
}

const READ_ONLY = (store: PinStore): PinStore => ({ getPin: id => store.getPin(id), putPin: async () => {} });
const NO_PINS: PinStore = { getPin: async () => undefined, putPin: async () => {} };

function blocking(f: WardenFinding, policy: WardenPolicy): boolean {
  return !f.advisory && SEVERITIES.indexOf(f.severity) >= SEVERITIES.indexOf(policy.blockAtSeverity);
}

export interface ScanDeps {
  fetch?: (server: ConfiguredServer, opts: ScanOptions) => Promise<FetchedServer>;
  historFetch?: typeof fetch;
  now?: () => Date;
  discovery?: Partial<DiscoveryEnv>;
}

export async function runScan(opts: ScanOptions, deps: ScanDeps = {}): Promise<ScanReport> {
  const version = packageVersion();
  const d: DiscoveryEnv = { home: homedir(), cwd: opts.cwd, platform: process.platform, env: process.env, ...deps.discovery };
  let results: SourceResult[];
  if (opts.project) {
    const files = ['.mcp.json', join('.cursor', 'mcp.json'), join('.vscode', 'mcp.json')].map(f => join(opts.cwd, f));
    const { existsSync } = await import('node:fs');
    // With no project file there is nothing to read: an empty list would make discoverServers fall back to
    // every known client file, and --project would start the servers of the user's own configs.
    const present = files.filter(f => existsSync(f));
    results = present.length ? await discoverServers(present, d) : [];
    // An explicit file list makes guessClient decide; mark scope honestly.
    for (const r of results) { r.source.scope = 'project'; for (const s of r.servers) s.scope = 'project'; }
  } else {
    results = await discoverServers(opts.configs.length ? opts.configs : undefined, d, opts.clients);
  }

  const feed = new ThreatFeed({ feedPublicKey: opts.feedKey, stateDir: opts.stateDir });
  await feed.load(opts.feed);
  const lockFile: LockFile | undefined = opts.lock ? await readLock(opts.lock) : undefined;
  const lockStore = opts.lock ? new LockStore(lockFile?.servers ?? {}) : undefined;
  const wrapPins = READ_ONLY(new FilePinStore(join(opts.stateDir, 'pins')));
  const now = (deps.now ?? (() => new Date()))().toISOString();

  const semanticReviews = new Map<ToolDef[], ClassifierInspection>();
  const all: ConfiguredServer[] = results.flatMap(r => r.servers);
  // The same server listed by two clients is checked once per entry: they are separate launches.
  const servers = await pool(all, opts.concurrency, async (server): Promise<ScanServerResult> => {
    const base: ScanServerResult = {
      id: server.id, key: server.key, client: server.client, source: server.source, scope: server.scope,
      transport: server.ref.transport, wrapped: server.wrapped, launch: redactLaunch(server),
      status: 'skipped', allow: null, findings: [], allowedTools: [], blockedTools: [],
    };
    if (server.skipped) return { ...base, skipped: server.skipped };
    const store = lockStore ?? (server.wrapped ? wrapPins : NO_PINS);
    const warden = Warden.create({ policy: opts.policy, threatFeed: feed, store });
    const launchVerdict = await warden.vetLaunch(server.ref);
    const lockEntry = lockStore ? lockStore.entries.get(server.id) : undefined;
    const lockMissing: WardenFinding | undefined = lockStore && !lockEntry ? {
      gate: 'lock', severity: 'high', code: 'LOCK_MISSING',
      message: `Server "${displaySafe(server.id)}" is not in the lock file, so its tool definitions were never reviewed. Run scan --lock … --update-lock and commit the lock.`,
    } : undefined;
    if (!launchVerdict.allow) {
      return { ...base, status: 'blocked-at-launch', allow: false, score: launchVerdict.score, decidedBy: launchVerdict.decidedBy,
        findings: [...launchVerdict.findings, ...(lockMissing ? [lockMissing] : [])], lock: lockStore ? { state: lockEntry ? 'drift' : 'missing' } : undefined };
    }
    if (server.ref.transport === 'stdio' && !opts.launch) {
      const findings = [...launchVerdict.findings, ...(lockMissing ? [lockMissing] : [])];
      if (opts.policy.requireApproval) findings.push({ gate: 'pinning', severity: 'high', code: 'TOOL_DEF_INSPECTION_REQUIRED',
        message: 'Strict admission cannot verify the approved definitions without tools/list; launch-only inspection is incomplete.' });
      return { ...base, status: 'launch-only', allow: !lockMissing && !opts.policy.requireApproval, score: launchVerdict.score, findings,
        ...(lockMissing ? { decidedBy: 'lock' } : opts.policy.requireApproval ? { decidedBy: 'pinning' } : {}), lock: lockStore ? { state: lockEntry ? 'match' : 'missing' } : undefined };
    }

    let fetched: FetchedServer;
    try {
      fetched = deps.fetch ? await deps.fetch(server, opts)
        : await fetchServer(server.ref, { timeoutMs: opts.timeoutMs, clientVersion: version, publicOnly: opts.publicOnly, headers: server.headers, cwd: opts.cwd });
    } catch (err) {
      const msg = err instanceof McpClientError ? err.message : err instanceof Error ? err.message : String(err);
      return { ...base, status: 'error', error: displaySafe(msg, 400), findings: lockMissing ? [lockMissing] : [], allow: lockMissing ? false : null, ...(lockMissing ? { decidedBy: 'lock' } : {}) };
    }

    let inspection: ClassifierInspection | undefined, inspectionError: unknown;
    if (opts.classifier && fetched.tools.length) {
      try {
        inspection = await inspectTools(fetched.tools, { ...opts.classifier, requireComplete: opts.classifier.blocks });
        if (opts.classifier.blocks) semanticReviews.set(fetched.tools, inspection);
      } catch (err) { inspectionError = err; }
    }
    const reviewedWarden = Warden.create({ policy: opts.policy, threatFeed: feed, store,
      semanticReview: semanticReviews.get(fetched.tools) });
    const verdict: WardenVerdict = await reviewedWarden.vet(server.ref, fetched.tools);
    // A hint its own description contradicts: advisory, so it never changes allow, score or the tool lists.
    const findings = [...verdict.findings, ...hintContradictionFindings(fetched.tools)];
    let allow = verdict.allow, decidedBy = verdict.decidedBy, score = verdict.score;
    if (fetched.instructions) {
      // The same check wrap applies before passing initialize.instructions to the client.
      const scan = await new Warden({ policy: opts.policy, gates: [new StaticScanGate()] })
        .vet(server.ref, [{ name: 'initialize.instructions', description: fetched.instructions, inputSchema: { type: 'object' } }]);
      for (const f of scan.findings) findings.push({ ...f, tool: 'initialize.instructions' });
      if (!scan.allow) { if (allow) decidedBy = 'static-scan'; allow = false; }
      score *= scan.score;
    }
    if (lockMissing) { findings.push(lockMissing); if (allow) decidedBy = 'lock'; allow = false; }

    let mtlDigest: string | undefined, mtlError: string | undefined;
    // From the entries as the server sent them: a filled-in inputSchema would give a digest HISTOR never computes.
    try { mtlDigest = mtlToolSetDigest(fetched.observed ?? fetched.tools); }
    catch (err) { mtlError = err instanceof MtlError ? err.code : String(err); }

    let histor: HistorSummary | undefined;
    if (opts.histor) {
      const target: { endpoint?: string; package?: string; reason?: string } = server.ref.url
        ? historEndpoint(server.ref.url)
        : historPackage(server.ref.command ?? '', server.ref.args ?? []);
      if (!target.endpoint && !target.package) histor = { notSent: target.reason };
      else {
        try {
          const query = target.endpoint ? { endpoint: target.endpoint } : { package: target.package };
          const answer: HistorCheck = await historCheck(opts.historUrl, { ...query, ...(mtlDigest ? { toolSetDigest: mtlDigest, ...(opts.historContribute ? { contribute: true } : {}) } : {}) },
            { fetchImpl: deps.historFetch, userAgent: historUserAgent(version) });
          const seenVersion = typeof answer.target?.packageVersion === 'string' ? displaySafe(answer.target.packageVersion, 64) : undefined;
          const targetId = typeof answer.target?.id === 'string' && /^[0-9a-f]{16}$/.test(answer.target.id) ? answer.target.id : undefined;
          // Only a declaration of this very set counts: the digest is compared here, not taken on HISTOR's word.
          const declared = mtlDigest && answer.declared?.toolSetDigest === mtlDigest ? answer.declared : undefined;
          const declaredWhen = typeof declared?.when === 'string' && declared.when ? displaySafe(declared.when, 200) : undefined;
          const declaredVersion = typeof declared?.registryVersion === 'string' ? displaySafe(declared.registryVersion, 64) : undefined;
          const declaredSince = typeof declared?.firstDeclared === 'string' ? displaySafe(declared.firstDeclared.slice(0, 10), 10) : undefined;
          const declaredUrl = declared?.source === 'url' && typeof declared.url === 'string' ? displaySafe(declared.url, 300) : undefined;
          const declaredWhere = declaredUrl
            ? `in the declaration file its registry entry points at (${declaredUrl})`
            : `in the registry entry${declaredVersion ? ` of version ${declaredVersion}` : ''}`;
          histor = { ...(target.package ? { package: target.package } : {}), ...(seenVersion ? { packageVersion: seenVersion } : {}), ...(targetId ? { targetId } : {}),
            match: String(answer.match), note: typeof answer.note === 'string' ? displaySafe(answer.note, 400) : undefined,
            ...(opts.historContribute && mtlDigest ? { contributed: answer.contributed === true } : {}),
            page: answer.target?.page, unchangedSince: answer.observed?.unchangedSince, changes: answer.observed?.changes,
            ...(declared ? { declared: { ...(declaredWhen ? { when: declaredWhen } : {}), ...(declaredVersion ? { registryVersion: declaredVersion } : {}), ...(declaredSince ? { since: declaredSince } : {}),
              source: declaredUrl ? 'url' : 'registry', ...(declaredUrl ? { url: declaredUrl } : {}) } } : {}) };
          // A package's tool set can depend on this machine: a launcher that hands stdio to a locally installed
          // program lists that program's tools here and only an "install me" tool in the sandbox; a real key can
          // unlock tools a placeholder does not. So the counts on both sides are given, and tampering is one cause of three.
          const sandboxCount = typeof answer.observed?.toolCount === 'number' ? answer.observed.toolCount : undefined;
          const ran = [seenVersion ? `latest it ran: ${seenVersion}` : '', sandboxCount !== undefined ? `${tally(sandboxCount)} in its sandbox` : ''].filter(Boolean).join(', ');
          // A set the publisher declares is no longer unseen by everyone: it says what it is, at lower severity.
          if (declared && (answer.match === 'different' || answer.match === 'not-observed')) findings.push({ gate: 'histor', severity: answer.match === 'different' ? 'low' : 'info', code: 'HISTOR_DECLARED_TOOLSET', advisory: true,
            message: `HISTOR has not observed the tool set ${target.package ? 'this package gave you' : 'this server served you'} (${tally(fetched.tools.length)}, ${mtlDigest}), but its publisher declares it ${declaredWhere}${declaredSince ? ` (since ${declaredSince})` : ''}${declaredWhen ? `, for when "${declaredWhen}"` : ''}. That is the publisher's word, not an observation; WARDEN's own checks still read every tool.` });
          else if (answer.match === 'different') findings.push({ gate: 'histor', severity: 'medium', code: 'HISTOR_UNSEEN_TOOLSET', advisory: true,
            message: target.package
              ? `HISTOR has never observed the tool set this package gave you (${tally(fetched.tools.length)}, ${mtlDigest}) in any version it ran${ran ? ` (${ran})` : ''}. Either the package lists tools according to what this machine has and the sandbox has not (a program it hands over to, a real key or setting), or you run a version HISTOR has not reached yet, or the package on this machine is not the one published. Read the tools before approving them.`
              : `HISTOR has never observed the tool set this server served you (${mtlDigest}). Either it changed after the last crawl, or it serves you something it does not serve the public crawler.` });
          // The publisher's own declarations (registry entry, its file, a signed statement; not a server card),
          // compared with the digest computed here. A set declared with no condition is the publisher's statement of
          // what the server serves; sets declared only for conditions leave room for others (a launcher without its runner).
          const pd = answer.publisherDeclares;
          const pdSets = Array.isArray(pd?.sets) ? pd.sets.filter(s => !!s && typeof s.toolSetDigest === 'string') : [];
          const pdCount = typeof pd?.count === 'number' && pd.count > pdSets.length ? pd.count : pdSets.length;
          if (mtlDigest && pdSets.length && !pdSets.some(s => s.toolSetDigest === mtlDigest)) {
            const unconditional = pdSets.some(s => !s.when);
            const what = target.package ? 'this package gave you' : 'this server served you';
            const sets = pdCount === 1 ? 'one tool set' : `${pdCount} tool sets`;
            findings.push({ gate: 'histor', severity: unconditional ? 'high' : 'low', code: 'HISTOR_UNDECLARED_TOOLSET', advisory: true,
              message: unconditional
                ? `Its publisher declares ${sets} for this ${target.package ? 'package' : 'server'}, ${pdCount === 1 ? 'with no condition' : 'at least one with no condition'}, and the set ${what} (${tally(fetched.tools.length)}, ${mtlDigest}) is not one it declares. Either it changed after the publisher's last declaration, or it is not what its publisher published. Do not approve it until the two agree; a publisher brings a stale declaration up to date with \`histor declare server.json --url <endpoint> --write\` and a new registry version.`
                : `Its publisher declares ${sets} for this ${target.package ? 'package' : 'server'}, ${pdCount === 1 ? 'for a condition' : 'each for a condition'}, and the set ${what} (${tally(fetched.tools.length)}, ${mtlDigest}) is not one of them. A set for another condition, such as a launcher without its program, is expected; read the tools before approving them.` });
          }
          if (target.package) findings.push(...packageFindings(answer));
          if (answer.match === 'previously-observed') findings.push({ gate: 'histor', severity: 'low', code: 'HISTOR_OLDER_TOOLSET', advisory: true,
            message: target.package
              ? `You run an older version of this package: HISTOR observed this tool set before${seenVersion ? `, and version ${seenVersion} serves a different one` : ''}.`
              : 'HISTOR observed this tool set earlier, but the server now serves the public a different one.' });
          // The log's own classifier verdict on the set you were served, when it holds one: advisory, never a block.
          const cls = answer.classifier as { status?: unknown; model?: unknown; findings?: unknown } | undefined;
          if (answer.match === 'same' && cls && cls.status === 'classified' && Array.isArray(cls.findings)) {
            for (const f of cls.findings.slice(0, 50) as Array<Record<string, unknown>>) {
              const cats = Array.isArray(f.categories) ? f.categories.filter((c): c is string => typeof c === 'string').slice(0, 4) : [];
              if (!cats.length || typeof f.tool !== 'string') continue;
              findings.push({ gate: 'histor', severity: 'medium', code: 'HISTOR_CLASSIFIER', advisory: true, tool: f.tool,
                message: `HISTOR's classifier (${displaySafe(String(cls.model ?? 'model'), 60)}) reads this tool as ${cats.map(c => displaySafe(c, 30)).join(', ')}: ${displaySafe(String(f.reason ?? ''), 300)}` });
            }
          }
        } catch (err) { histor = { error: displaySafe(err instanceof Error ? err.message : String(err), 200) }; }
      }
    }

    let classifier: ScanServerResult['classifier'];
    if (opts.classifier && fetched.tools.length) {
      try {
        if (!inspection) throw inspectionError ?? new ClassifierError("inspection unavailable");
        const verdicts = inspection.findings;
        classifier = { model: opts.classifier.model, flagged: verdicts.length, ...(inspection.retried ? { retried: inspection.retried } : {}) };
        if (inspection.incomplete.length) {
          classifier.error = inspection.incomplete.map(r => r.error).join("; ").slice(0, 400);
          classifier.incompleteTools = inspection.incomplete.map(r => r.tool);
          for (const r of inspection.incomplete) findings.push({ gate: "classifier", code: "CLASSIFIER_INCOMPLETE", severity: "high", tool: r.tool,
            message: `Semantic inspection incomplete: ${displaySafe(r.error, 200)}. This is not an attack verdict.`, ...(!opts.classifier.blocks ? { advisory: true } : {}) });
          if (opts.classifier.blocks) { if (allow) decidedBy = "classifier"; allow = false; score = 0; }
        }
        for (const v of verdicts) {
          const f: WardenFinding = { gate: 'classifier', code: 'TOOL_DEF_CLASSIFIER', severity: v.severity, tool: v.tool,
            message: `Model ${displaySafe(opts.classifier.model, 60)} reads this tool as ${v.categories.join(', ')}: ${displaySafe(v.reason, 300)} — ${v.evidenceFields ? "source fields " + v.evidenceFields.map(x => displaySafe(x, 60)).join(", ") + "; preview" : "at"} "${displaySafe(v.quote, 200)}"` };
          if (!opts.classifier.blocks) f.advisory = true;
          findings.push(f);
          if (opts.classifier.blocks && blocking(f, opts.policy)) {
            if (allow) decidedBy = 'classifier';
            allow = false;
          }
        }
      } catch (err) {
        classifier = { model: opts.classifier.model, flagged: 0, error: displaySafe(err instanceof ClassifierError ? err.message : String(err), 200) };
        findings.push({ gate: 'classifier', code: 'CLASSIFIER_INCOMPLETE', severity: 'high',
          message: `Semantic inspection incomplete: ${classifier.error}. This is not an attack verdict.`,
          ...(!opts.classifier.blocks ? { advisory: true } : {}) });
        if (opts.classifier.blocks) { if (allow) decidedBy = 'classifier'; allow = false; score = 0; }
      }
    }

    let lock: ScanServerResult['lock'];
    if (lockStore) {
      const changes = diffTools(lockEntry?.tools, fetched.tools);
      const drift = findings.some(f => f.code === 'TOOL_DEF_DRIFT' || f.code === 'SERVER_IDENTITY_DRIFT' || f.code === 'PIN_FORMAT_UPGRADE_REQUIRED' || (f.code === 'TOOL_DEF_UNCANONICAL' && !!lockEntry));
      lock = { state: !lockEntry ? 'missing' : drift ? 'drift' : 'match', ...(changes.length && lockEntry ? { changes } : !lockEntry ? { changes } : {}) };
    }

    const classifierBlocked = new Set(opts.classifier?.blocks
      ? [...(classifier?.error ? classifier.incompleteTools ?? fetched.tools.map(t => t.name) : []),
          ...findings.filter(f => f.gate === 'classifier' && f.tool && !f.advisory && blocking(f, opts.policy)).map(f => f.tool!)]
      : []);
    return { ...base, status: 'scanned', allow, decidedBy: allow ? undefined : decidedBy, score, findings,
      allowedTools: verdict.allowedTools.filter(t => !classifierBlocked.has(t)), blockedTools: [...new Set([...verdict.blockedTools, ...classifierBlocked])], toolCount: fetched.tools.length,
      serverInfo: fetched.serverInfo, mtlDigest, mtlError, histor, classifier, lock, tools: fetched.tools };
  });

  // Agent skills: project folders always, user folders only when the whole machine is scanned.
  const skillScan = opts.skills ? await readSkills({ d, policy: opts.policy, projectOnly: opts.project || opts.configs.length > 0, agents: opts.clients, extra: opts.skillDirs ?? [] }) : undefined;
  const skillLock = skillScan && opts.lock ? applySkillLock(skillScan.skills, lockFile?.skills, opts.updateLock, now) : undefined;

  let lockSummary: ScanReport['lock'];
  if (opts.lock && lockStore) {
    const ids = new Set(servers.filter(s => s.status !== 'skipped').map(s => s.id));
    // An unreadable source is not evidence that its servers have been removed.
    const complete = results.every(result => result.error === undefined);
    const stale = complete ? [...lockStore.entries.keys()].filter(id => !ids.has(id)).sort() : [];
    let written = false;
    if (opts.updateLock && complete) {
      const next: Record<string, LockEntry> = {};
      for (const s of servers) {
        if (s.status === 'skipped') continue;
        const previous = lockStore.entries.get(s.id);
        if (s.status !== 'scanned' || !s.tools) { if (previous) next[s.id] = previous; if (s.lock) s.lock.state = 'refused'; continue; }
        // Approve only what the non-pinning gates accept, as `pins approve` does.
        const fresh = await Warden.create({ policy: { ...opts.policy, requireApproval: false, approvers: undefined }, threatFeed: feed, store: NO_PINS, semanticReview: semanticReviews.get(s.tools) }).vet(serverRef(s, all), s.tools);
        const instructionsBlocked = s.findings.some(f => f.tool === 'initialize.instructions' && blocking(f, opts.policy));
        if (!fresh.allow || instructionsBlocked || (opts.classifier?.blocks && (s.classifier?.error || s.findings.some(f => f.gate === 'classifier' && blocking(f, opts.policy))))) { if (previous) next[s.id] = previous; s.lock = { ...(s.lock ?? { state: 'refused' }), state: 'refused' }; continue; }
        const entry = lockEntryFor(serverRef(s, all), s.tools, s.mtlDigest, previous, now, opts.signer);
        next[s.id] = entry;
        const changed = !previous || previous.toolsHash !== entry.toolsHash || previous.identityHash !== entry.identityHash ||
          previous.approval?.signature !== entry.approval?.signature;
        s.lock = { ...(s.lock ?? { state: 'updated' }), state: changed ? 'updated' : 'unchanged' };
        // Once written, the server is reviewed: drop the findings that only said "not reviewed / drifted".
        s.findings = s.findings.filter(f => !['LOCK_MISSING', 'TOOL_DEF_DRIFT', 'SERVER_IDENTITY_DRIFT', 'PIN_FORMAT_UPGRADE_REQUIRED', 'TOOL_DEF_UNPINNED', 'TOOL_DEF_APPROVAL_REQUIRED', 'TOOL_DEF_APPROVER_UNVERIFIED'].includes(f.code));
        // With an approvers list the written entry counts only if a listed approver signed it.
        const signed = opts.policy.approvers?.length ? verifyPinApproval(entry, opts.policy.approvers) : undefined;
        if (signed && !signed.ok) s.findings.push({ gate: 'pinning', severity: 'high', code: 'TOOL_DEF_APPROVER_UNVERIFIED',
          message: `The lock entry for "${displaySafe(s.id)}" is not signed by a listed approver: ${displaySafe(signed.detail)}. Run --update-lock with --approver-key FILE --as NAME.` });
        s.allow = !s.findings.some(f => blocking(f, opts.policy));
        if (s.allow) { s.decidedBy = undefined; s.blockedTools = fresh.blockedTools; s.allowedTools = fresh.allowedTools; }
      }
      // With --no-skills the section a previous run wrote is kept as it is, never dropped.
      const skillsNext = skillLock?.next ?? lockFile?.skills;
      await writeLock(opts.lock, { lockfileVersion: LOCK_VERSION, generatedBy: `@aimarket/warden ${version}`, ruleset: staticScanRulesetRef(), servers: next, ...(skillsNext ? { skills: skillsNext } : {}) });
      written = true;
    }
    const unlocked = skillLock && !skillLock.enforced && !written ? skillScan!.skills.length : 0;
    lockSummary = { path: opts.lock, stale: opts.updateLock ? [] : stale, written,
      ...(skillLock && !opts.updateLock && skillLock.stale.length ? { staleSkills: skillLock.stale } : {}), ...(unlocked ? { skillsNotInLock: unlocked } : {}) };
  }

  const summary = {
    servers: servers.length,
    scanned: servers.filter(s => s.status === 'scanned').length,
    allowed: servers.filter(s => s.allow === true && s.status === 'scanned').length,
    blocked: servers.filter(s => s.allow === false).length,
    errors: servers.filter(s => s.status === 'error').length,
    skipped: servers.filter(s => s.status === 'skipped').length,
    launchOnly: servers.filter(s => s.status === 'launch-only').length,
  };
  return {
    tool: 'warden-scan', version, scannedAt: now, ruleset: staticScanRulesetRef(), malwareList: malwareListRef(), policy: opts.policy, launch: opts.launch,
    sources: results.map(r => ({ path: r.source.path, client: r.source.client, scope: r.source.scope, servers: r.servers.length, ...(r.error ? { error: displaySafe(r.error, 300) } : {}) })),
    servers, lock: lockSummary,
    flows: toxicFlows(servers.filter(s => s.status === 'scanned' && s.allow === true).map(s => ({ client: s.client, key: s.key, tools: s.tools?.filter(t => s.allowedTools.includes(t.name)), capabilities: s.tools ? boundCapabilities(serverRef(s, all), s.tools, opts.policy.capabilityBindings) : undefined }))),
    ...historWatchUrl(opts, servers),
    ...historAvailable(opts, all),
    ...(skillScan ? { skills: skillScan.skills, skillRoots: skillScan.roots, skillSummary: {
      skills: skillScan.skills.length, read: skillScan.skills.filter(s => s.status === 'read').length, blocked: skillScan.skills.filter(s => s.allow === false).length,
      errors: skillScan.skills.filter(s => s.status === 'error').length, notes: skillScan.skills.reduce((n, s) => n + s.findings.filter(f => f.advisory).length, 0) } } : {}),
    summary,
  };
}

function serverRef(s: ScanServerResult, all: ConfiguredServer[]) {
  const found = all.find(c => c.id === s.id && c.source === s.source && c.key === s.key);
  return found!.ref;
}

export function exitCode(report: ScanReport, opts: Pick<ScanOptions, 'failOnError'> & { updateLock?: boolean }): number {
  if (opts.updateLock && !report.lock?.written) return 1;
  if (report.summary.blocked > 0 || (report.skillSummary?.blocked ?? 0) > 0) return 1;
  if (opts.failOnError && (report.summary.errors > 0 || report.sources.some(s => s.error) || (report.skillSummary?.errors ?? 0) > 0 || report.skillRoots?.some(r => r.error))) return 1;
  return 0;
}
