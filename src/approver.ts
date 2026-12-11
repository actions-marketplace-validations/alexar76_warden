/**
 * Who admitted a tool set: approvals signed by a named approver.
 *
 * A pin says which definitions were approved and when. Without this module it does not say who: `approvalMode:
 * "operator"` is a word in a file that anyone able to write the file can put there. An approver signs the decision
 * with an Ed25519 key, and a run with an approvers list (`wrap --approvers FILE`, `scan --approvers FILE`) admits a
 * pin only when one of the listed keys signed it, under the name the list gives that key.
 *
 * The signed statement is the RFC 8785 form of
 *
 *   { statement: "warden-approval/1", serverId, toolsHash, toolsHashVersion, identityHash, approvalMode, approvedAt,
 *     by, keyId }
 *
 * so the signature covers the decision (approvalMode "operator"), the definitions (toolsHash over every advertised
 * field), the program serving them (identityHash), the time and the approver. The definitions themselves stay
 * where they are; the gate compares the live set with toolsHash as before.
 *
 * What a signature proves is that the holder of the key approved. If the agent being guarded can read the key
 * file, it proves no more than that the file was readable: keep the key where the agent's tools cannot reach it.
 */
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify, type KeyObject } from 'node:crypto';
import { open, readFile, stat } from 'node:fs/promises';
import { canonicalizeRfc8785 } from './jcs.js';
import type { PinApproval, PinnedServer, TrustedApprover } from './types.js';

export const APPROVAL_STATEMENT = 'warden-approval/1';
const NAME = /^[A-Za-z0-9][A-Za-z0-9._@+-]{0,127}$/;
const HEX64 = /^[a-f0-9]{64}$/;

export interface ApproverSigner { name: string; privateKey: KeyObject }

export type ApprovalCheck =
  | { ok: true; by: string; keyId: string }
  | { ok: false; reason: 'unsigned' | 'malformed' | 'not_operator' | 'unknown_key' | 'name_mismatch' | 'bad_signature'; detail: string };

export function validApproverName(name: unknown): name is string {
  return typeof name === 'string' && NAME.test(name);
}

function spkiHex(key: KeyObject): string {
  return createPublicKey(key).export({ format: 'der', type: 'spki' }).toString('hex');
}

/** SHA-256 (hex) of an Ed25519 public key in SPKI DER form, given as hex. */
export function approverKeyId(publicKeyHex: string): string {
  return createHash('sha256').update(Buffer.from(publicKeyHex, 'hex')).digest('hex');
}

function ed25519Public(hex: string): KeyObject {
  if (!/^(?:[a-f0-9]{2})+$/.test(hex)) throw new Error('an approver key must be Ed25519 SPKI DER in lowercase hex');
  const key = createPublicKey({ key: Buffer.from(hex, 'hex'), format: 'der', type: 'spki' });
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('an approver key must be Ed25519');
  return key;
}

/** The exact bytes an approver signs for this pin. Throws for a pin that is not an operator approval of a v2 snapshot. */
export function approvalStatement(pin: PinnedServer, by: string, keyId: string): Buffer {
  if (pin.approvalMode !== 'operator') throw new Error('only an operator approval can be signed');
  if (pin.toolsHashVersion !== 2 || !pin.identityHash) throw new Error('only a v2 snapshot with a launch identity can be signed');
  return Buffer.from(canonicalizeRfc8785({
    statement: APPROVAL_STATEMENT, serverId: pin.serverId, toolsHash: pin.toolsHash, toolsHashVersion: pin.toolsHashVersion,
    identityHash: pin.identityHash, approvalMode: pin.approvalMode, approvedAt: pin.approvedAt, by, keyId,
  }), 'utf8');
}

/** The pin with the signer's approval attached. Ed25519 is deterministic: signing an unchanged pin again gives the same bytes. */
export function signPin<T extends PinnedServer>(pin: T, signer: ApproverSigner): T {
  if (!validApproverName(signer.name)) throw new Error('approver name must be 1–128 letters, digits, ., _, @, + or -');
  const keyId = approverKeyId(spkiHex(signer.privateKey));
  const unsigned = { ...pin };
  delete unsigned.approval;
  const signature = sign(null, approvalStatement(unsigned, signer.name, keyId), signer.privateKey).toString('hex');
  return { ...unsigned, approval: { v: 1, by: signer.name, keyId, signature } };
}

/** Shape only, for state validation: a malformed approval makes the pin invalid rather than unsigned. */
export function validApprovalShape(value: unknown): value is PinApproval | undefined {
  if (value === undefined) return true;
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const a = value as Record<string, unknown>;
  return Object.keys(a).every(k => ['v', 'by', 'keyId', 'signature'].includes(k)) && a.v === 1 && validApproverName(a.by) &&
    typeof a.keyId === 'string' && HEX64.test(a.keyId) && typeof a.signature === 'string' && /^[a-f0-9]{128}$/.test(a.signature);
}

/** Was this pin signed by one of these approvers, under the name the list gives the key? */
export function verifyPinApproval(pin: PinnedServer, approvers: readonly TrustedApprover[]): ApprovalCheck {
  const a = pin.approval;
  if (!a) return { ok: false, reason: 'unsigned', detail: 'the approval carries no approver signature' };
  if (!validApprovalShape(a)) return { ok: false, reason: 'malformed', detail: 'the approval signature is malformed' };
  if (pin.approvalMode !== 'operator' || pin.toolsHashVersion !== 2 || !pin.identityHash) {
    return { ok: false, reason: 'not_operator', detail: 'only an operator approval of a v2 snapshot with a launch identity can be signed' };
  }
  const listed = approvers.find(x => approverKeyId(x.publicKey) === a.keyId);
  if (!listed) return { ok: false, reason: 'unknown_key', detail: `signed by key ${a.keyId.slice(0, 16)}…, which is not in the approvers list` };
  if (listed.name !== a.by) return { ok: false, reason: 'name_mismatch', detail: `signed as "${a.by}", but the list names that key "${listed.name}"` };
  const ok = verify(null, approvalStatement(pin, a.by, a.keyId), ed25519Public(listed.publicKey), Buffer.from(a.signature, 'hex'));
  return ok ? { ok: true, by: a.by, keyId: a.keyId } : { ok: false, reason: 'bad_signature', detail: 'the signature does not match this approval' };
}

/** An approvers file: { "approvers": [{ "name": "…", "publicKey": "<Ed25519 SPKI DER hex>" }] }. Strict: a typo stops the run. */
export function parseApprovers(raw: unknown): TrustedApprover[] {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw) || Object.keys(raw).some(k => k !== 'approvers')) {
    throw new Error('approvers file must be an object with only "approvers"');
  }
  const list = (raw as { approvers?: unknown }).approvers;
  if (!Array.isArray(list) || list.length === 0 || list.length > 256) throw new Error('approvers must list 1–256 approvers');
  const names = new Set<string>(), ids = new Set<string>();
  return list.map((entry, i) => {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry) || Object.keys(entry).some(k => k !== 'name' && k !== 'publicKey')) {
      throw new Error(`approvers[${i}] must be { name, publicKey }`);
    }
    const { name, publicKey } = entry as Record<string, unknown>;
    if (!validApproverName(name)) throw new Error(`approvers[${i}].name must be 1–128 letters, digits, ., _, @, + or -`);
    if (typeof publicKey !== 'string') throw new Error(`approvers[${i}].publicKey must be Ed25519 SPKI DER hex`);
    ed25519Public(publicKey);
    const id = approverKeyId(publicKey);
    if (names.has(name) || ids.has(id)) throw new Error(`approvers[${i}] repeats a name or a key`);
    names.add(name); ids.add(id);
    return { name, publicKey };
  });
}

export async function readApprovers(path: string): Promise<TrustedApprover[]> {
  let raw: unknown;
  try { raw = JSON.parse(await readFile(path, 'utf8')); }
  catch (err) { throw new Error(`${path}: ${err instanceof Error ? err.message : String(err)}`); }
  try { return parseApprovers(raw); }
  catch (err) { throw new Error(`${path}: ${err instanceof Error ? err.message : String(err)}`); }
}

/** A PKCS#8 PEM Ed25519 private key that only its owner can read. */
export async function loadApproverKey(path: string, name: string): Promise<ApproverSigner> {
  if (!validApproverName(name)) throw new Error('--as must be 1–128 letters, digits, ., _, @, + or -');
  if (process.platform !== 'win32' && ((await stat(path)).mode & 0o077) !== 0) {
    throw new Error(`${path}: an approver key must be readable by its owner only (chmod 600)`);
  }
  const privateKey = createPrivateKey(await readFile(path, 'utf8'));
  if (privateKey.asymmetricKeyType !== 'ed25519') throw new Error(`${path}: an approver key must be Ed25519`);
  return { name, privateKey };
}

/** Write a new key (mode 600, never over an existing file) and return the entry for the approvers list. */
export async function generateApproverKey(path: string, name: string): Promise<TrustedApprover> {
  if (!validApproverName(name)) throw new Error('--as must be 1–128 letters, digits, ., _, @, + or -');
  const { privateKey } = generateKeyPairSync('ed25519');
  const file = await open(path, 'wx', 0o600);
  try { await file.writeFile(privateKey.export({ format: 'pem', type: 'pkcs8' })); await file.sync(); }
  finally { await file.close(); }
  return { name, publicKey: spkiHex(privateKey) };
}

const APPROVER_USAGE = `Usage:
  warden-mcp approver keygen --as NAME --out FILE   new Ed25519 key (mode 600); prints its approvers-list entry
  warden-mcp approver show --as NAME --key FILE     the approvers-list entry for an existing key

Put the printed entries in a file { "approvers": [ … ] } and pass it to wrap or scan with --approvers FILE. Approve with
warden-mcp pins approve --id ID --approver-key FILE --as NAME (or scan --update-lock --approver-key FILE --as NAME).
Keep the key file where the agent's tools cannot read it.`;

export async function runApproverCli(argv: string[]): Promise<number> {
  const action = argv.shift();
  if (action === '--help' || action === '-h' || action === 'help') { process.stdout.write(APPROVER_USAGE + '\n'); return 0; }
  const flags: Record<string, string> = {};
  while (argv.length) {
    const flag = argv.shift()!, value = argv.shift();
    if (!['--as', '--out', '--key'].includes(flag) || flags[flag] !== undefined) throw new Error(`Unknown or repeated flag ${flag}\n${APPROVER_USAGE}`);
    if (!value || value.startsWith('--')) throw new Error(`Missing value for ${flag}`);
    flags[flag] = value;
  }
  let entry: TrustedApprover;
  if (action === 'keygen' && flags['--as'] && flags['--out'] && !flags['--key']) entry = await generateApproverKey(flags['--out'], flags['--as']);
  else if (action === 'show' && flags['--as'] && flags['--key'] && !flags['--out']) {
    const signer = await loadApproverKey(flags['--key'], flags['--as']);
    entry = { name: signer.name, publicKey: spkiHex(signer.privateKey) };
  } else throw new Error(APPROVER_USAGE);
  process.stdout.write(JSON.stringify(entry) + '\n');
  return 0;
}
