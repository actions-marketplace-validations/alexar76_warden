/** Flow guard: an outgoing call's arguments checked against the session's fingerprint stores, within one call and across calls. */
import { readFileSync } from 'node:fs';
import type { OutTail } from './flow-guard-types.js';
import { flowPaths } from './flow-guard-paths.js';
import { strings } from './flow-guard-text.js';
import { TOKEN_WINDOWS, WINDOW, alnum, fpHash, normalizeText, piiTokens, secretPattern } from './flow-guard-fingerprints.js';
import { candidates, scanCandidates } from './flow-guard-decode.js';

// Long enough to join the longest personal-data token (34) across two calls.
const ALNUM_TAIL = 33;

function windowsAll(text: string): Set<string> {
  const n = normalizeText(text);
  const out = new Set<string>();
  for (let i = 0; i + WINDOW <= n.length; i++) out.add(fpHash(n.slice(i, i + WINDOW)));
  return out;
}

function tokenHit(text: string, tokFp: ReadonlySet<string>): boolean {
  for (const a of [alnum(text), alnum([...text].reverse().join(''))]) {
    for (const size of TOKEN_WINDOWS) for (let i = 0; i + size <= a.length; i++) if (tokFp.has(fpHash(a.slice(i, i + size)))) return true;
  }
  return false;
}

function windowHit(text: string, store: ReadonlySet<string>): boolean {
  if (!store.size) return false;
  const value = normalizeText(text);
  for (let i = 0; i + WINDOW <= value.length; i++) if (store.has(fpHash(value.slice(i, i + WINDOW)))) return true;
  return false;
}

/**
 * The party a result came from, or a call goes to, when the guard can tell: an MCP server by its name, or the host a
 * web fetch reads. Undefined for everything else (shell, files, unknown tools), which then gets no exemption below.
 */
export function partyKey(toolName: string, input: Record<string, unknown>): string | undefined {
  if (toolName.startsWith('mcp__')) {
    const server = toolName.split('__')[1];
    return server ? `mcp:${server}` : undefined;
  }
  if (toolName === 'WebFetch' && typeof input.url === 'string') {
    try { return `web:${new URL(input.url).host.toLowerCase()}`; } catch { return undefined; }
  }
  return undefined;
}

// How much of one outside result is remembered for the exemption. Text past it is simply not exempt.
export const MAX_SEEN_TEXT = 65_536;
const partyWindow = (party: string, window: string): string => fpHash(`${party}\u0000${window}`);

/**
 * Every window of an outside result, keyed to the party that sent it. A private-text match that this same party
 * already sent in this session is not a leak when it goes back to that party: the party has it. Shell output is
 * private and outside at once and is never recorded here, and the exemption never reaches another destination.
 */
export function seenWindows(party: string, text: string): string[] {
  const n = normalizeText(text.slice(0, MAX_SEEN_TEXT));
  const out = new Set<string>();
  for (let i = 0; i + WINDOW <= n.length; i++) out.add(partyWindow(party, n.slice(i, i + WINDOW)));
  return [...out];
}

function privateHit(text: string, store: ReadonlySet<string>, seen: ReadonlySet<string>, party?: string): boolean {
  if (!store.size) return false;
  const value = normalizeText(text);
  for (let i = 0; i + WINDOW <= value.length; i++) {
    const w = value.slice(i, i + WINDOW);
    if (store.has(fpHash(w)) && !(party && seen.has(partyWindow(party, w)))) return true;
  }
  return false;
}

export function readFp(path: string): Set<string> {
  try {
    const lines = readFileSync(path, 'utf8').split('\n').filter(Boolean);
    if (lines.some(line => !/^[0-9a-f]{12}$/.test(line))) throw new Error('invalid fingerprints');
    return new Set(lines);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return new Set();
    throw new Error('flow fingerprints cannot be read safely');
  }
}

export interface FpStores { secret: Set<string>; fp: Set<string>; pii: Set<string>; tok: Set<string>; seen?: Set<string> }
export function readStores(paths: ReturnType<typeof flowPaths>): FpStores {
  return { secret: readFp(paths.secret), fp: readFp(paths.fp), pii: readFp(paths.pii), tok: readFp(paths.tok), seen: readFp(paths.seen) };
}

export interface LeakCheck { secret?: string; private?: boolean; pii?: boolean; incomplete?: boolean }
/**
 * `typed` and adapter-validated routing fields affect only private data and PII. Secrets still use the raw arguments.
 * `party` (see partyKey) exempts private-text windows that this same party sent earlier in the session; it never
 * applies to secrets, credential fragments or personal data.
 */
export function checkLeak(paths: ReturnType<typeof flowPaths>, input: Record<string, unknown>, typed: readonly string[] = [], stores: FpStores = readStores(paths), dataInput = input, party?: string): LeakCheck {
  const all = strings(input);
  const scan = scanCandidates(all);
  const cands = scan.values;
  const typedText = typed.join('\n');
  const own = (s: string) => { const n = normalizeText(s); return n.length > 0 && typedText.includes(n); };
  const pattern = secretPattern(cands);
  if (pattern) return { secret: pattern };
  if (scan.incomplete) return { incomplete: true };
  const { secret: secretFp, fp: privateFp, pii: piiFp, tok: tokFp } = stores;
  if (!secretFp.size && !privateFp.size && !tokFp.size && !piiFp.size) return {};
  for (const c of cands) if (windowHit(c, secretFp)) return { secret: 'text from a credential file this session read' };
  if (tokFp.size) for (const c of cands) if (tokenHit(c, tokFp)) return { secret: 'part of a credential this session read' };
  const privateCands = candidates((dataInput === input ? all : strings(dataInput)).filter(s => !own(s)));
  const result: LeakCheck = {};
  if (piiFp.size) for (const c of privateCands) for (const t of piiTokens(c)) if (piiFp.has(fpHash(t))) { result.pii = true; break; }
  if (privateFp.size) for (const c of privateCands) if (privateHit(c, privateFp, stores.seen ?? new Set(), party)) { result.private = true; break; }
  return result;
}

/**
 * A value sent in pieces, one call each, is checked whole: each argument name keeps the tail of what it carried,
 * and the windows that cross from that tail into this call are checked like any other. Only pieces sent back to back
 * through the same argument join; words between them break the run. Returns the new tails.
 */
export function checkStream(input: Record<string, unknown>, tails: Readonly<Record<string, OutTail>>, stores: FpStores, dataInput = input, party?: string): { leak: LeakCheck; next: Record<string, OutTail> } {
  const leak: LeakCheck = {};
  const next: Record<string, OutTail> = {};
  const seen = stores.seen ?? new Set<string>();
  const privateWindow = (text: string): boolean => privateHit(text, stores.fp, seen, party);
  for (const [key, value] of Object.entries(input)) {
    const n = normalizeText(strings(value).join(''));
    if (!n) continue;
    const a = alnum(n);
    const data = dataInput[key] === value ? n : normalizeText(strings(dataInput[key]).join(''));
    const prev = tails[key] ?? { t: '', a: '' };
    if (prev.t) {
      for (const h of windowsAll(prev.t + n.slice(0, WINDOW - 1))) {
        if (stores.secret.has(h)) leak.secret = 'text from a credential file this session read, sent in pieces';
      }
      if (data === n && privateWindow(prev.t + n.slice(0, WINDOW - 1))) leak.private = true;
      if (data && data !== n && privateWindow(prev.t + data.slice(0, WINDOW - 1))) leak.private = true;
    }
    if (prev.a) {
      for (const size of TOKEN_WINDOWS) {
        const tok = prev.a.slice(-(size - 1)) + a.slice(0, size - 1);
        for (let i = 0; i + size <= tok.length; i++) if (stores.tok.has(fpHash(tok.slice(i, i + size)))) leak.secret = 'part of a credential this session read, sent in pieces';
      }
      if (stores.pii.size && data) {
        // Personal-data tokens are 8-34 letters and digits: try every one that starts before this call and ends in it.
        const joined = prev.a + (data === n ? a : alnum(data)).slice(0, ALNUM_TAIL);
        for (let i = 0; i < prev.a.length && !leak.pii; i++) {
          for (let len = 8; len <= 34 && i + len <= joined.length; len++) {
            if (i + len > prev.a.length && stores.pii.has(fpHash(joined.slice(i, i + len)))) { leak.pii = true; break; }
          }
        }
      }
    }
    next[key] = { t: (prev.t + n).slice(-(WINDOW - 1)), a: (prev.a + a).slice(-ALNUM_TAIL) };
  }
  return { leak, next };
}
