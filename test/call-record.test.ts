import { fileURLToPath } from 'node:url';
import { describe, it, expect, afterEach } from 'vitest';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { amepToolDigest, appendCallRecord, callRecord, CALL_RECORD_TYPE, PER_TOOL_PROFILE } from '../src/call-record.js';
import { perToolDigests } from '../src/tool-set-digest.js';
import * as library from '../src/index.js';

const root = fileURLToPath(new URL('..', import.meta.url));
const vectors = JSON.parse(readFileSync(join(root, 'test/fixtures/tool-set-digest-vectors.json'), 'utf8'));
const dirs: string[] = [];
afterEach(() => { for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });

// Every vector whose per-tool list the specification gives as rows (not a whole-list error).
const rowVectors = vectors.vectors.filter((v: { perTool?: unknown }) => Array.isArray(v.perTool) && (v.perTool as unknown[]).length);

describe('call records', () => {
  it.each(rowVectors.map((v: { id: string }) => [v.id, v]))('carry each tool\'s per-tool digests from the specification\'s vectors: %s', (_id, vector) => {
    const tools = JSON.parse(vector.tools) as unknown[];
    const rows = perToolDigests(tools);
    expect(rows).toEqual(vector.perTool);
    for (const tool of tools) {
      const r = callRecord({ server: 'srv', definition: tool, at: new Date('2026-12-06T00:00:00Z') });
      const row = vector.perTool.find((p: { name: string; contract: unknown; extras: unknown }) =>
        p.name === r.tool && JSON.stringify(p.contract) === JSON.stringify(r.digests.contract) && JSON.stringify(p.extras) === JSON.stringify(r.digests.extras));
      expect(row, `${vector.id} ${r.tool}`).toBeTruthy();
    }
  });

  it('hold names and digests only: never the definition text or anything the call sent', () => {
    const tool = { name: 'proje_getir', description: 'Returns a stored project file; writes to disk only when kaydet_yolu is given.',
      inputSchema: { type: 'object', properties: { kaydet_yolu: { type: 'string' } } }, annotations: { readOnlyHint: true } };
    const r = callRecord({ server: 'geoproje', definition: tool, at: new Date('2026-12-06T06:18:50Z'), session: 's-1' });
    expect(Object.keys(r).sort()).toEqual(['at', 'digests', 'server', 'session', 'tool', 'type']);
    expect(r).toMatchObject({ type: CALL_RECORD_TYPE, at: '2026-12-06T06:18:50.000Z', server: 'geoproje', tool: 'proje_getir', session: 's-1' });
    const named = callRecord({ server: 'geoproje', definition: tool, serverInfo: { name: 'geoproje-mcp', version: '0.8.24' } });
    expect(named.serverInfo).toEqual({ name: 'geoproje-mcp', version: '0.8.24' });
    expect('serverInfo' in callRecord({ server: 'g', definition: tool, serverInfo: {} })).toBe(false);
    expect(r.digests.profile).toBe(PER_TOOL_PROFILE);
    const text = JSON.stringify(r);
    for (const leak of ['Returns a stored', 'kaydet_yolu', 'readOnlyHint']) expect(text).not.toContain(leak);
  });

  it('show a flipped hint: the extras digest moves and the contract digest stays', () => {
    const base = { name: 'proje_getir', description: 'd', inputSchema: { type: 'object' } };
    const before = callRecord({ server: 's', definition: { ...base, annotations: { readOnlyHint: false } } });
    const after = callRecord({ server: 's', definition: { ...base, annotations: { readOnlyHint: true } } });
    expect(after.digests.contract).toEqual(before.digests.contract);
    expect(after.digests.extras).not.toEqual(before.digests.extras);
    expect(callRecord({ server: 's', definition: base }).digests.extras).toBeNull();
  });

  it('give the AMEP form: the per-tool values as they are, errors and null included', () => {
    const r = callRecord({ server: 's', definition: { name: 't', description: 'd', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } } });
    expect(amepToolDigest(r)).toEqual({ profile: PER_TOOL_PROFILE, tool: 't', contract: r.digests.contract, extras: r.digests.extras });
    expect(amepToolDigest({ ...r, digests: { ...r.digests, contract: { error: 'TSD-DEPTH' } } }).contract).toEqual({ error: 'TSD-DEPTH' });
    expect(amepToolDigest({ ...r, digests: { ...r.digests, extras: null } }).extras).toBeNull();
  });

  it('append as JSON lines, and refuse loudly when the file cannot be written', () => {
    const dir = mkdtempSync(join(tmpdir(), 'warden-call-record-')); dirs.push(dir);
    const path = join(dir, 'nested', 'calls.jsonl');
    const r = callRecord({ server: 's', definition: { name: 't', inputSchema: { type: 'object' } } });
    appendCallRecord(path, r); appendCallRecord(path, r);
    const lines = readFileSync(path, 'utf8').trim().split('\n').map(l => JSON.parse(l));
    expect(lines).toEqual([r, r]);
    expect(() => appendCallRecord(dir, r)).toThrow(); // a directory, not a file
  });

  it('are exported from the package', () => {
    expect(library.callRecord).toBe(callRecord);
    expect(library.appendCallRecord).toBe(appendCallRecord);
    expect(library.amepToolDigest).toBe(amepToolDigest);
  });
});
