import { createHash } from 'node:crypto';
import { canonicalizeRfc8785, CanonicalizationError } from './jcs.js';
import { deeperThan, MAX_LEVEL, mtlToolSet, mtlToolSetDigest, MtlError, TOOL_SET_SERIALIZE_DEPTH } from './mtl.js';

/**
 * The digests of the specification `mcp-tool-set-digest/1`: one way to hash a `tools/list`
 * result that tools which never exchanged the tool text can compare. The specification's
 * vectors are in test/fixtures/tool-set-digest-vectors.json and run in test/interceptor.test.ts.
 *
 * - The **contract digest** covers `name`, `description`, `inputSchema` and (when the server
 *   sent one) `outputSchema`: what a model reads and a call must satisfy. It is the digest
 *   {@link mtlToolSetDigest} already computes and HISTOR's public log keys tool sets by.
 * - The **extras digest** covers everything else a tool carries (`title`, `annotations`, `icons`,
 *   `_meta`, vendor members), so it moves when an annotation flips or a title is edited. A set in
 *   which no tool has extras has none.
 *
 * Neither is {@link pinToolsHash}: a pin is WARDEN's local state and is compared only with
 * itself. These two are for comparing with someone else.
 */
export const TOOL_SET_DIGEST_SPEC = 'mcp-tool-set-digest/1';

/** A digest the specification says cannot be computed: `TSD-TOOL`, `TSD-NUMBER`, `TSD-TEXT`, `TSD-NAME`, `TSD-DEPTH`. */
export class ToolSetDigestError extends Error {
  constructor(readonly code: 'TSD-TOOL' | 'TSD-NUMBER' | 'TSD-TEXT' | 'TSD-NAME' | 'TSD-DEPTH', detail: string) {
    super(`${code}: ${detail}`);
    this.name = 'ToolSetDigestError';
  }
}

function canonical(value: unknown): string {
  try { return canonicalizeRfc8785(value, TOOL_SET_SERIALIZE_DEPTH); }
  catch (err) {
    if (err instanceof CanonicalizationError && err.code === 'AWR-CANON-001') {
      throw new ToolSetDigestError('TSD-NUMBER', 'a number with no IEEE 754 double');
    }
    if (err instanceof CanonicalizationError) throw new ToolSetDigestError('TSD-TEXT', `not canonicalizable (${err.code})`);
    throw err;
  }
}

function toolObject(tool: unknown): Record<string, unknown> {
  if (!tool || typeof tool !== 'object' || Array.isArray(tool)) throw new ToolSetDigestError('TSD-TOOL', 'a tool entry is not a JSON object');
  const t = tool as Record<string, unknown>;
  if (typeof t.name !== 'string' || !t.name) throw new ToolSetDigestError('TSD-TOOL', 'a tool entry has no non-empty string name');
  return t;
}

const sri = (text: string): string => 'sha256-' + createHash('sha256').update(text, 'utf8').digest('base64');

/** `sha256-<base64>` over the contract members of every tool (SPEC.md sections 4 to 7). */
export function contractDigest(tools: readonly unknown[]): string {
  try { return mtlToolSetDigest(tools); }
  catch (err) {
    if (!(err instanceof MtlError)) throw err;
    // MTL-SUBJ-001 covers both "not a tool" and "a string RFC 8785 refuses"; the specification tells them apart.
    if (err.code === 'MTL-NUM-001') throw new ToolSetDigestError('TSD-NUMBER', 'a number with no IEEE 754 double');
    if (err.code === 'MTL-SUBJ-005') throw new ToolSetDigestError('TSD-DEPTH', err.message.replace(/^MTL-SUBJ-005: /, ''));
    throw new ToolSetDigestError(/not canonicalizable/.test(err.message) ? 'TSD-TEXT' : 'TSD-TOOL', err.message.replace(/^MTL-SUBJ-001: /, ''));
  }
}

const CONTRACT_MEMBERS = new Set(['name', 'description', 'inputSchema', 'outputSchema']);

/**
 * `{"tools": {name: extras}}` for the tools that carry a member outside the contract, or
 * undefined when none does (SPEC.md section 8). Two tools with one name that both carry extras
 * are `TSD-NAME`: an object keyed by name cannot hold both.
 */
export function extrasObject(tools: readonly unknown[]): { tools: Record<string, unknown> } | undefined {
  const byName = new Map<string, Record<string, unknown>>();
  for (const item of tools) {
    const tool = toolObject(item);
    const extra = Object.fromEntries(Object.entries(tool).filter(([key]) => !CONTRACT_MEMBERS.has(key)));
    if (!Object.keys(extra).length) continue;
    const name = tool.name as string;
    if (byName.has(name)) throw new ToolSetDigestError('TSD-NAME', `two tools named ${JSON.stringify(name)} both carry extras`);
    byName.set(name, extra);
  }
  if (!byName.size) return undefined;
  // A null-prototype object, filled with defineProperty, keeps a tool named "__proto__" an ordinary member.
  const members = Object.create(null) as Record<string, unknown>;
  for (const [name, extra] of byName) Object.defineProperty(members, name, { value: extra, enumerable: true });
  return { tools: members };
}

/** `sha256-<base64>` over the extras object (SPEC.md section 8); undefined when no tool has extras. */
export function extrasDigest(tools: readonly unknown[]): string | undefined {
  const body = extrasObject(tools);
  if (!body) return undefined;
  // A tool's extras are read at the tool's own level (2), so the values of its members are at 3.
  for (const [name, extra] of Object.entries(body.tools)) {
    if (deeperThan(extra, 2)) throw new ToolSetDigestError('TSD-DEPTH', `an extra of tool ${JSON.stringify(name)} nests deeper than level ${MAX_LEVEL}`);
  }
  return sri(canonical(body));
}

/** Per tool, lowercase hex SHA-256 of its canonical contract entry (SPEC.md section 9), in digest order. */
export function perToolContract(tools: readonly unknown[]): Array<{ name: string; contract: string }> {
  let entries: Record<string, unknown>[];
  try { entries = mtlToolSet(tools); }
  catch (err) {
    if (!(err instanceof MtlError)) throw err;
    throw new ToolSetDigestError(err.code === 'MTL-SUBJ-005' ? 'TSD-DEPTH' : 'TSD-TOOL', err.message);
  }
  return entries.map(entry => ({
    name: entry.name as string,
    contract: createHash('sha256').update(canonical(entry), 'utf8').digest('hex'),
  }));
}

/** One per-tool digest (SPEC.md section 9): lowercase hex SHA-256, or the code of the reason there is none. */
export type PerToolValue = { hex: string } | { error: ToolSetDigestError['code'] };

/**
 * One tool's two per-tool digests (SPEC.md section 9): of its contract entry alone and of its extras
 * alone. `extras` is null when the tool carries no member outside the contract. A digest that cannot
 * be computed (a number with no double, a lone surrogate, nesting too deep) is `{error}` for that part
 * only: the other part of the same tool, and the other tools, keep theirs.
 */
export interface ToolDigests { name: string; contract: PerToolValue; extras: PerToolValue | null }

const isPlainObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const sha256Hex = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex');

function projectionValue(name: string, projection: Record<string, unknown>): PerToolValue {
  try {
    // Read at the tool's own level (2), as the set digests read it, so the values of its members are at 3.
    if (deeperThan(projection, 2)) throw new ToolSetDigestError('TSD-DEPTH', `tool ${JSON.stringify(name)} nests deeper than level ${MAX_LEVEL}`);
    return { hex: sha256Hex(canonical(projection)) };
  } catch (err) {
    if (!(err instanceof ToolSetDigestError)) throw err;
    return { error: err.code };
  }
}

/**
 * The per-tool digests of one tool definition (SPEC.md section 9), for a record of which definition a
 * decision relied on: the contract digest says what the model read and a call must satisfy, the extras
 * digest covers annotations such as `readOnlyHint`, titles and `_meta`. Throws `TSD-TOOL` for an entry
 * that is not a tool and `TSD-TEXT` for a name with a lone surrogate (a row is told apart by its name).
 */
export function toolDigests(tool: unknown): ToolDigests {
  const t = toolObject(tool);
  const name = t.name as string;
  canonical(name);
  const entry: Record<string, unknown> = {
    name,
    description: typeof t.description === 'string' ? t.description : '',
    inputSchema: isPlainObject(t.inputSchema) ? t.inputSchema : {},
  };
  if (isPlainObject(t.outputSchema)) entry.outputSchema = t.outputSchema;
  const extra = Object.fromEntries(Object.entries(t).filter(([key]) => !CONTRACT_MEMBERS.has(key)));
  return { name, contract: projectionValue(name, entry), extras: Object.keys(extra).length ? projectionValue(name, extra) : null };
}

const rank = (v: PerToolValue | null): [number, string] => (v === null ? [0, ''] : 'error' in v ? [1, v.error] : [2, v.hex]);
const order = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/**
 * The per-tool digests of every tool (SPEC.md section 9), one row per tool, in the specification's order:
 * by name in UTF-16 code units, then by contract, then by extras (none, an error, a digest). Two tools
 * that share a name each keep their own row: unlike the set's extras digest (`TSD-NAME`), a per-tool
 * digest never needs the name to be unique. Throws `TSD-TOOL` or `TSD-TEXT` as {@link toolDigests} does.
 * The rows are those of `perTool` in the specification's vectors.
 */
export function perToolDigests(tools: readonly unknown[]): ToolDigests[] {
  return tools.map(toolDigests).sort((a, b) => {
    const [ca, cb, ea, eb] = [rank(a.contract), rank(b.contract), rank(a.extras), rank(b.extras)];
    return order(a.name, b.name) || ca[0] - cb[0] || order(ca[1], cb[1]) || ea[0] - eb[0] || order(ea[1], eb[1]);
  });
}

/**
 * Per tool, lowercase hex SHA-256 of its extras alone (SPEC.md section 9), null for a tool that carries
 * none; the companion of {@link perToolContract}, in the same order as {@link perToolDigests}. Throws
 * the code of the first tool whose extras digest cannot be computed.
 */
export function perToolExtras(tools: readonly unknown[]): Array<{ name: string; extras: string | null }> {
  return perToolDigests(tools).map(row => {
    if (row.extras && 'error' in row.extras) throw new ToolSetDigestError(row.extras.error, `the extras of tool ${JSON.stringify(row.name)} have no digest`);
    return { name: row.name, extras: row.extras ? row.extras.hex : null };
  });
}

/** The canonical text of one whole tool definition, or the code of the reason it has none. */
export function definitionText(tool: unknown): { text?: string; code?: string } {
  try {
    const whole = toolObject(tool);
    if (deeperThan(whole, 2)) throw new ToolSetDigestError('TSD-DEPTH', `tool ${JSON.stringify(whole.name)} nests deeper than level ${MAX_LEVEL}`);
    return { text: canonical(whole) };
  }
  catch (err) {
    if (!(err instanceof ToolSetDigestError)) throw err;
    return { code: err.code };
  }
}

/** Read `sha256-<base64>` or `sha256:<hex>` as the 32 bytes both name; undefined when it is neither. */
export function digestBytes(text: unknown): Buffer | undefined {
  if (typeof text !== 'string') return undefined;
  const hex = /^sha256:([0-9a-f]{64})$/.exec(text);
  if (hex) return Buffer.from(hex[1]!, 'hex');
  const b64 = /^sha256-([A-Za-z0-9+/]{43}=)$/.exec(text);
  if (!b64) return undefined;
  const bytes = Buffer.from(b64[1]!, 'base64');
  return bytes.length === 32 ? bytes : undefined;
}

/** True when two digest strings, in either form, name the same 32 bytes. */
export function sameDigest(a: unknown, b: unknown): boolean {
  const x = digestBytes(a), y = digestBytes(b);
  return !!x && !!y && x.equals(y);
}
