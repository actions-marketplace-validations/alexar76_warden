/**
 * HISTOR — the public transparency log of MCP tool definitions
 * (https://histor.modelmarket.dev, source github.com/alexar76/histor).
 *
 * `scan --histor` asks the log one question per server: is the tool set this
 * machine was served the one the log observes for everyone? The request carries
 * the server's endpoint — or, for a stdio server started from npm or PyPI, the
 * package name (`npm:<name>`, `pypi:<name>`), which the log runs in a sandbox —
 * and the MTL/1 digest of the set, nothing else:
 * no tool description ever leaves the machine, and the log cannot learn what a
 * private server advertises. The answer is signed by the log and says `same`,
 * `different` (you were served something the log never saw: a targeted
 * definition, or a change the crawl has not reached yet), `previously-observed`
 * (a set the log saw earlier: stale or rolled back), `same-other-revision` (the
 * server lists other definitions in MCP 2026-07-28 than after `initialize`, and
 * this set is what the log's crawler read after a handshake: no finding), or
 * that the server is not listed / not observed. When the set is one the publisher declares in its
 * registry entry, the answer says so in `declared`.
 */
export const DEFAULT_HISTOR_URL = 'https://histor.modelmarket.dev';
export const HISTOR_RESPONSE_BYTES = 256 * 1024;

export type HistorMatch = 'same' | 'different' | 'previously-observed' | 'same-other-revision' | 'not-listed' | 'not-observed' | 'no-digest' | 'undigestible';

export interface HistorQuery {
  endpoint?: string;
  /** A stdio server's package: `npm:<name>` or `pypi:<name>` (see `historPackage`). */
  package?: string;
  name?: string;
  /** `sha256-<base64>` from {@link mtlToolSetDigest}. */
  toolSetDigest?: string;
  /** Opt-in (`warden scan --histor-contribute`): add (server, digest, day) to HISTOR's public per-day count, the only
   *  way a server that shows different clients different definitions becomes visible. Sent only with a digest. */
  contribute?: boolean;
}

export interface HistorCheck {
  match: HistorMatch | string;
  /** True when HISTOR counted this client's digest (the request asked to contribute and the server is listed). */
  contributed?: boolean;
  note?: string;
  checkedAt?: string;
  issuer?: string;
  target?: { id?: string; name?: string; endpoint?: string; page?: string; badge?: string; lastStatus?: string; listed?: boolean; packageVersion?: string;
    /** What the registry says about the version HISTOR observed, and what changed since the one before. */
    packageSignals?: { version?: string; previousVersion?: string; provenance?: boolean; publisher?: string | null; previousPublisher?: string; installScripts?: string[]; newDependencies?: string[]; flags?: string[];
      /** What the package did in HISTOR's gVisor sandbox, per phase. */
      behaviour?: Record<string, PackageBehaviour | unknown>;
      /** Why the run exited before answering, read from what the package printed. */
      exit?: { kind?: string; env?: string[]; args?: string[] };
      /** The placeholders HISTOR started it with: variable names, start arguments, dependency pins. */
      supplied?: { env?: string[]; args?: string[]; pins?: string[] };
      /** Where it ran: the image digest and the runtime. */
      conditions?: { image?: string; runtime?: string };
      /** The same version run again with a legacy pin (mcp<2), beside the record and never its status. */
      legacy?: { version?: string; status?: string; supplied?: { env?: string[]; args?: string[]; pins?: string[] }; toolCount?: number; tools?: string[];
        patternMatches?: { block?: number; advise?: number }; behaviour?: Record<string, PackageBehaviour | unknown>; exit?: { kind?: string; env?: string[] } } } };
  /** The popular package this package's name imitates, for any package asked about. */
  packageLookalike?: { of?: string; weekly?: number; how?: string; ownWeekly?: number };
  observed?: { toolSetDigest?: string; subjectDigest?: string; toolCount?: number; firstPinned?: string; unchangedSince?: string; lastObserved?: string; observations?: number; changes?: number };
  /**
   * The publisher's declaration of the set you sent, read from its registry entry (server.json
   * `_meta` → publisher-provided → `dev.modelmarket.histor/tool-sets`): a set it lists under
   * conditions HISTOR does not have, such as a launcher's tools where its program is installed.
   * The publisher's word, never an observation; `match` stays what HISTOR observed.
   */
  declared?: { toolSetDigest?: string; toolCount?: number; when?: string; registryVersion?: string; firstDeclared?: string; lastDeclared?: string;
    /** `registry`: in the server.json itself; `url`: in the declaration file it points at, on the publisher's domain. */
    source?: string; url?: string };
  /**
   * The publisher declarations HISTOR reports for target.name, with provenance assigned by HISTOR.
   * Sources are registry entries, linked files and publisher statements verified by HISTOR.
   * When the request includes a digest, includesYours is HISTOR's membership calculation.
   */
  publisherDeclares?: { count?: number; includesYours?: boolean;
    sets?: Array<{ toolSetDigest?: string; toolCount?: number; when?: string; source?: string; url?: string; registryVersion?: string; firstDeclared?: string; lastDeclared?: string }> };
  seenBefore?: unknown;
  patternScan?: unknown;
  classifier?: unknown;
  log?: { treeSize?: number; rootHash?: string; timestamp?: string };
  [field: string]: unknown;
}

/** One phase of a package's run in HISTOR's sandbox: install scripts, startup, or the canary tool calls. */
export interface PackageBehaviour {
  exec?: string[];
  network?: string[];
  lookups?: string[];
  decoys?: string[];
  writes?: string[];
  packages?: string[];
  tools?: number;
  /** Where a placeholder key HISTOR set was sent (host/path, as the trap recorded it). */
  envKeyDestinations?: string[];
}

export interface HistorOptions {
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  userAgent?: string;
}

export class HistorError extends Error {}

/**
 * The User-Agent of a check. A check that runs in CI comes back on every build, and that repeat is what
 * HISTOR's operators want to count; the marker says only that it ran in CI, never which repository,
 * runner or account.
 */
export function historUserAgent(version: string, env: Record<string, string | undefined> = process.env): string {
  const base = `warden-scan/${version}`;
  if (env.GITHUB_ACTIONS === 'true') return `${base} (ci; github-actions)`;
  if (env.GITLAB_CI === 'true') return `${base} (ci; gitlab)`;
  const ci = (env.CI ?? '').trim().toLowerCase();
  return ci && ci !== 'false' && ci !== '0' ? `${base} (ci)` : base;
}

/** POST /api/v1/check with endpoint/package/name + digest only. */
export async function historCheck(base: string, query: HistorQuery, opts: HistorOptions = {}): Promise<HistorCheck> {
  const root = new URL(base);
  if (root.protocol !== 'https:' && root.protocol !== 'http:') throw new HistorError('HISTOR URL must be http(s)');
  if (!query.endpoint && !query.package && !query.name) throw new HistorError('a HISTOR check needs an endpoint, a package or a name');
  // Only these fields, ever. `tools` is never forwarded; `contribute` only when the user opted in and a digest goes too.
  const body: HistorQuery = {};
  if (query.endpoint) body.endpoint = query.endpoint;
  else if (query.package) body.package = query.package;
  if (query.name) body.name = query.name;
  if (query.toolSetDigest) body.toolSetDigest = query.toolSetDigest;
  if (query.contribute === true && query.toolSetDigest) body.contribute = true;
  const url = new URL('/api/v1/check', root);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), opts.timeoutMs ?? 10_000);
  try {
    const res = await (opts.fetchImpl ?? fetch)(url, {
      method: 'POST', signal: controller.signal, redirect: 'error',
      headers: { 'content-type': 'application/json', accept: 'application/json', 'user-agent': opts.userAgent ?? 'warden-scan' },
      body: JSON.stringify(body),
    });
    const text = await readBounded(res, HISTOR_RESPONSE_BYTES);
    if (!res.ok) throw new HistorError(`HISTOR answered HTTP ${res.status}`);
    let parsed: unknown;
    try { parsed = JSON.parse(text); } catch { throw new HistorError('HISTOR answered non-JSON'); }
    if (!parsed || typeof parsed !== 'object' || typeof (parsed as HistorCheck).match !== 'string') throw new HistorError('HISTOR answer has no match field');
    return parsed as HistorCheck;
  } catch (err) {
    if (err instanceof HistorError) throw err;
    throw new HistorError(controller.signal.aborted ? 'HISTOR timed out' : `HISTOR did not answer (${err instanceof Error ? err.message : String(err)})`);
  } finally { clearTimeout(timer); }
}

/** Read a response body up to `limit` bytes; refuse a longer one. */
export async function readBounded(res: Response, limit: number): Promise<string> {
  if (!res.body) return '';
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of res.body as unknown as AsyncIterable<Uint8Array>) {
    total += chunk.byteLength;
    if (total > limit) { await res.body.cancel().catch(() => {}); throw new HistorError(`response exceeds ${limit} bytes`); }
    chunks.push(Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString('utf8');
}
