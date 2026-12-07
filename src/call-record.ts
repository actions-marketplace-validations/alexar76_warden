/**
 * Call records: which tool definition, hint included, a call relied on when WARDEN let it through.
 *
 * A record is opt-in and carries names and digests only: the server, the tool, the tool's two per-tool digests
 * (mcp-tool-set-digest/1 section 9: its contract entry, and its extras, which hold annotations such as
 * `readOnlyHint`), the time and the session. Never arguments, results or tool text, so a record can be kept or
 * shared without exposing what the call did or what the tool says.
 *
 * Its use is after the fact: a dispute about a call can check the two digests against what the server publicly
 * served at that time (a HISTOR label), and an AMEP interpretation record can carry them, so a verifier knows
 * which definition the host relied on (`amepToolDigest`).
 */
import { appendFileSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { toolDigests, type PerToolValue } from './tool-set-digest.js';

export const CALL_RECORD_TYPE = 'warden-call-record/1';
/** The per-tool digests of mcp-tool-set-digest/1, section 9. */
export const PER_TOOL_PROFILE = 'mcp-tool-set-digest/1#9';

export interface CallRecord {
  type: typeof CALL_RECORD_TYPE;
  /** When WARDEN let the call through, RFC 3339 UTC. */
  at: string;
  /** The server's name as WARDEN knows it (`--flow NAME`, `--id`, or the wrapper's derived id). */
  server: string;
  tool: string;
  /**
   * `serverInfo` from the server's initialize result, as the server reported it: what AMEP's MCP binding builds the
   * adapter id from when the package name is not known, and `package_version` from when the installed package's
   * version is not known. The server's word about itself, never a verified identity; the digests are the identity.
   */
  serverInfo?: { name?: string; version?: string };
  /** The session the call belongs to, when WARDEN knows one. */
  session?: string;
  digests: { profile: typeof PER_TOOL_PROFILE; contract: PerToolValue; extras: PerToolValue | null };
}

/** The record for one call, from the definition as the server sent it. Throws as `toolDigests` does for an entry that is not a tool. */
export function callRecord(input: { server: string; definition: unknown; at?: Date; serverInfo?: { name?: string; version?: string }; session?: string }): CallRecord {
  const d = toolDigests(input.definition);
  return {
    type: CALL_RECORD_TYPE,
    at: (input.at ?? new Date()).toISOString(),
    server: input.server,
    tool: d.name,
    ...(input.serverInfo && (input.serverInfo.name !== undefined || input.serverInfo.version !== undefined) ? { serverInfo: { ...input.serverInfo } } : {}),
    ...(input.session ? { session: input.session } : {}),
    digests: { profile: PER_TOOL_PROFILE, contract: d.contract, extras: d.extras },
  };
}

/** Append one record as a JSON line (file mode 0600). Throws if it cannot be written: a caller that promised a record refuses the call instead. */
export function appendCallRecord(path: string, record: CallRecord): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  appendFileSync(path, JSON.stringify(record) + '\n', { mode: 0o600 });
}

/**
 * The digests in the form an AMEP interpretation record carries them (member `x-mcp-tool-set-digest`, AMEP's MCP
 * binding): each part as its section 9 per-tool value, `{hex}` or `{error}`, and `extras: null` for a tool with no
 * extras, exactly as in the specification's `perTool` rows, so a record can be checked against the vectors as is.
 */
export function amepToolDigest(record: CallRecord):
  { profile: typeof PER_TOOL_PROFILE; tool: string; contract: PerToolValue; extras: PerToolValue | null } {
  return { profile: PER_TOOL_PROFILE, tool: record.tool, contract: record.digests.contract, extras: record.digests.extras };
}
