/**
 * `wrap --histor-declared NAME` asks HISTOR for the publisher declarations it attributes to NAME.
 * WARDEN checks the returned target and source, then compares the served MTL/1 digest locally.
 * HISTOR supplies the list and its provenance, including the verification behind a "signed" source.
 * An incorrect list for the requested name can therefore authorize an incorrect set.
 */
import { mtlToolSetDigest, MtlError } from './mtl.js';
import { historCheck, DEFAULT_HISTOR_URL, type HistorCheck, type HistorOptions } from './histor.js';
import { displaySafe } from './sanitize.js';

const SRI = /^sha256-[A-Za-z0-9+/]{43}=$/;
const DECLARATION_SOURCES = new Set(['registry', 'url', 'signed']);

export type DeclaredSetVerdict =
  | { ok: true; digest: string; when?: string; source?: string; registryVersion?: string }
  | { ok: false; reason: 'no_declaration' | 'undeclared' | 'undigestible' | 'histor_error'; detail: string; digest?: string };

export interface DeclaredSetQuery {
  /** The server's registry name, e.g. `io.github.example/units`. */
  name: string;
  tools: readonly unknown[];
}

export async function checkDeclaredSet(
  query: DeclaredSetQuery,
  opts: HistorOptions & { historUrl?: string } = {},
): Promise<DeclaredSetVerdict> {
  let digest: string;
  try { digest = mtlToolSetDigest(query.tools); }
  catch (err) {
    return { ok: false, reason: 'undigestible', detail: err instanceof MtlError ? `${err.code}: ${err.message}` : String(err) };
  }
  let answer: HistorCheck;
  try { answer = await historCheck(opts.historUrl ?? DEFAULT_HISTOR_URL, { name: query.name }, opts); }
  catch (err) {
    return { ok: false, reason: 'histor_error', detail: err instanceof Error ? err.message : String(err), digest };
  }
  const pd = answer.publisherDeclares;
  if (pd && answer.target?.name !== query.name) {
    return { ok: false, reason: 'histor_error', digest,
      detail: `HISTOR did not identify ${displaySafe(query.name, 200)} as the target of its declaration list` };
  }
  const returned = Array.isArray(pd?.sets) ? pd.sets : [];
  const sets = returned.filter(s => s && typeof s.toolSetDigest === 'string' && SRI.test(s.toolSetDigest)
    && typeof s.source === 'string' && DECLARATION_SOURCES.has(s.source));
  if (!sets.length) {
    return { ok: false, reason: 'no_declaration', digest,
      detail: `HISTOR returned no eligible publisher declaration for ${displaySafe(query.name, 200)}` };
  }
  const hit = sets.find(s => s.toolSetDigest === digest);
  if (hit) {
    return { ok: true, digest,
      ...(typeof hit.when === 'string' && hit.when ? { when: displaySafe(hit.when, 200) } : {}),
      ...(typeof hit.source === 'string' ? { source: displaySafe(hit.source, 20) } : {}),
      ...(typeof hit.registryVersion === 'string' ? { registryVersion: displaySafe(hit.registryVersion, 64) } : {}) };
  }
  return { ok: false, reason: 'undeclared', digest,
    detail: `HISTOR's eligible declarations for ${displaySafe(query.name, 200)} do not include served digest ${digest}` +
      (typeof pd?.count === 'number' && pd.count > returned.length ? ` (HISTOR returned ${returned.length} of ${pd.count})` : '') };
}
