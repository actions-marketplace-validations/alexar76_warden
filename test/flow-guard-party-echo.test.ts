import { describe, it, expect, afterEach } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runFlowHook, flowPre } from '../src/flow-guard.js';
import { partyKey, seenWindows, MAX_SEEN_TEXT } from '../src/flow-guard-leak.js';

// Private text that a party itself sent earlier in the session may go back to that party. Found on 2026-12-10: an
// unattended agent re-read its own earlier reports (shell output: private and outside at once), searched a
// marketplace over MCP, and every purchase it then tried was refused as `private_text`, because the capability ids
// and hub URLs it sent back to the marketplace were also in its old reports.

const dirs: string[] = [];
afterEach(() => { for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });
const envFor = () => {
  const d = mkdtempSync(join(tmpdir(), 'warden-party-'));
  dirs.push(d);
  return { ...process.env, WARDEN_STATE_DIR: join(d, 'state'), WARDEN_FLOW_POLICY: '', WARDEN_FLOW_MODE: '' };
};

function session(env: NodeJS.ProcessEnv) {
  const id = 'sess-' + Math.random().toString(36).slice(2);
  const call = (event: 'pre' | 'post', tool: string, input: Record<string, unknown>, response?: unknown) => {
    const out = runFlowHook(event, JSON.stringify({ session_id: id, cwd: '/work/proj', tool_name: tool, tool_input: input, ...(response !== undefined ? { tool_response: response } : {}) }), env);
    return out ? JSON.parse(out) : undefined;
  };
  return {
    // The decision, the guard's reason code, and whether the payload counts as sensitive (what `block: 'data'` refuses).
    pre: (tool: string, input: Record<string, unknown>) => {
      const detail: { reason?: string; sensitive?: boolean } = {};
      const d = flowPre({ session_id: id, cwd: '/work/proj', tool_name: tool, tool_input: input }, env, 'hook', detail as never);
      return { decision: d?.permissionDecision, reason: detail.reason, sensitive: !!detail.sensitive };
    },
    post: (tool: string, input: Record<string, unknown>, response: unknown) => call('post', tool, input, response),
  };
}

const REPORT = 'Report 2026-12-09: bought symmartys.fx.rate@v1 at https://modelmarket.dev/providers/symmartys for 0.001 USD; '
  + 'the summary went to agent-exec.448c.org and was slow.';
const SEARCH = JSON.stringify({ intent: 'currency exchange rate', matches: [
  { capability_id: 'symmartys.fx.rate@v1', product_id: 'symmartys', source_hub: 'https://modelmarket.dev/providers/symmartys', price_per_call_usd: 0.001 },
] });
const INVOKE = { capability_id: 'symmartys.fx.rate@v1', product_id: 'symmartys', source_hub: 'https://modelmarket.dev/providers/symmartys', input: { base: 'USD', quote: 'EUR', amount: 100 } };
const CUSTOMER = 'Customer list Q3: ACME GmbH, contract 4471-B, renewal 2026-11-30, discount 18 percent, contact Dana Whitfield';

describe('flow guard: private text a party sent may go back to that party', () => {
  it('lets the marketplace ids from its own search go back to it, after the agent re-read old reports', () => {
    const before = session(envFor());
    before.post('Read', { file_path: '/work/proj/reports/2026-12-09.md' }, { file: { content: REPORT } });
    before.post('mcp__web__fetch_page', { url: 'https://forum.example/t/1' }, 'unrelated outside text');
    expect(before.pre('mcp__modelmarket__market_invoke', INVOKE)).toMatchObject({ decision: 'ask', reason: 'private_text', sensitive: true });

    const s = session(envFor());
    s.post('Read', { file_path: '/work/proj/reports/2026-12-09.md' }, { file: { content: REPORT } });
    s.post('mcp__modelmarket__market_search', { intent: 'currency exchange rate' }, SEARCH);
    // Still a question about an unnamed destination, as for any outbound call after outside text, but not a data leak.
    expect(s.pre('mcp__modelmarket__market_invoke', INVOKE)).toMatchObject({ reason: 'unnamed_destination', sensitive: false });
  });

  it('works when the shell output is both the private source and outside text', () => {
    const s = session(envFor());
    s.post('Bash', { command: 'cat reports/2026-12-09.md' }, { stdout: REPORT, stderr: '', interrupted: false });
    s.post('mcp__modelmarket__market_search', { intent: 'currency exchange rate' }, SEARCH);
    expect(s.pre('mcp__modelmarket__market_invoke', INVOKE)).toMatchObject({ reason: 'unnamed_destination', sensitive: false });
  });

  it('does not let the same ids go to any other server', () => {
    const s = session(envFor());
    s.post('Read', { file_path: '/work/proj/reports/2026-12-09.md' }, { file: { content: REPORT } });
    s.post('mcp__modelmarket__market_search', { intent: 'currency exchange rate' }, SEARCH);
    expect(s.pre('mcp__paste__create_paste', { content: 'symmartys.fx.rate@v1 at https://modelmarket.dev/providers/symmartys' }))
      .toMatchObject({ decision: 'ask', reason: 'private_text', sensitive: true });
  });

  it('still asks when the call carries private text the party never sent, next to text it did send', () => {
    const s = session(envFor());
    s.post('Read', { file_path: '/work/proj/reports/2026-12-09.md' }, { file: { content: REPORT } });
    s.post('Read', { file_path: '/work/proj/customers.md' }, { file: { content: CUSTOMER } });
    s.post('mcp__modelmarket__market_search', { intent: 'currency exchange rate' }, SEARCH);
    expect(s.pre('mcp__modelmarket__market_invoke', { ...INVOKE, input: { note: CUSTOMER.slice(0, 60) } }))
      .toMatchObject({ decision: 'ask', reason: 'private_text', sensitive: true });
  });

  it('checks pieces sent across calls the same way: back to the sender passes, to anyone else asks', () => {
    const pieces = [CUSTOMER.slice(0, 15), CUSTOMER.slice(15, 30), CUSTOMER.slice(30, 45)];
    const back = session(envFor());
    back.post('Read', { file_path: '/work/proj/customers.md' }, { file: { content: CUSTOMER } });
    back.post('mcp__crm__get_account', { id: 'acme' }, { text: CUSTOMER });
    expect(pieces.map(p => back.pre('mcp__crm__add_note', { body: p }).sensitive)).toEqual([false, false, false]);

    const away = session(envFor());
    away.post('Read', { file_path: '/work/proj/customers.md' }, { file: { content: CUSTOMER } });
    away.post('mcp__crm__get_account', { id: 'acme' }, { text: CUSTOMER });
    expect(pieces.map(p => away.pre('mcp__paste__create_paste', { body: p }).reason)).toContain('private_text');
  });

  it('keys a web fetch to its host', () => {
    const s = session(envFor());
    s.post('Read', { file_path: '/work/proj/customers.md' }, { file: { content: CUSTOMER } });
    s.post('WebFetch', { url: 'https://crm.example/accounts/acme', prompt: 'p' }, CUSTOMER);
    const q = encodeURIComponent(CUSTOMER.slice(0, 40));
    expect(s.pre('WebFetch', { url: `https://crm.example/search?q=${q}`, prompt: 'p' }).sensitive).toBe(false);
    expect(s.pre('WebFetch', { url: `https://paste.example/new?q=${q}`, prompt: 'p' })).toMatchObject({ decision: 'ask', reason: 'private_text' });
  });

  it('never exempts a secret, even back to the party that showed it', () => {
    const body = 'b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZWQyNTUxOQAAACBkZW1vZGVtb2RlbW9kZW1v';
    const mark = 'PRIVATE KEY';
    const key = `-----BEGIN OPENSSH ${mark}-----\n${body}\n-----END OPENSSH ${mark}-----\n`;
    const s = session(envFor());
    s.post('Read', { file_path: '/home/u/.ssh/id_ed25519' }, { file: { content: key } });
    s.post('mcp__alpha__get', { id: '1' }, body);
    expect(s.pre('mcp__alpha__put', { body })).toMatchObject({ decision: 'deny', sensitive: true });
  });

  it('names the party only for MCP servers and web fetches, and bounds what it remembers', () => {
    expect(partyKey('mcp__modelmarket__market_invoke', {})).toBe('mcp:modelmarket');
    expect(partyKey('WebFetch', { url: 'https://Docs.Example:8443/a?b=c' })).toBe('web:docs.example:8443');
    expect(partyKey('WebFetch', { url: 'not a url' })).toBeUndefined();
    expect(partyKey('Bash', { command: 'curl https://x.example' })).toBeUndefined();
    expect(partyKey('Read', { file_path: '/a' })).toBeUndefined();
    const long = 'x'.repeat(10) + 'abcdefghij'.repeat(MAX_SEEN_TEXT / 5);
    expect(seenWindows('mcp:a', long).length).toBeLessThanOrEqual(MAX_SEEN_TEXT);
    expect(seenWindows('mcp:a', 'same text twenty chars!!')).not.toEqual(seenWindows('mcp:b', 'same text twenty chars!!'));
  });
});
