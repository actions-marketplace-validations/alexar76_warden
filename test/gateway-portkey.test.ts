import { afterEach, describe, expect, it } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import { createGateway, type Gateway } from '../src/gateway.js';
import { parseGatewayConfig } from '../src/gateway-config.js';

const TOKEN = 'gateway-token-0123456789abcdef';
const cleanup: Array<() => Promise<void> | void> = [];
afterEach(async () => { while (cleanup.length) await cleanup.pop()!(); });

async function gateway(flowPolicy: Record<string, unknown> = { mode: 'ask' }): Promise<{ base: string; g: Gateway }> {
  const dir = mkdtempSync(join(tmpdir(), 'warden-portkey-'));
  cleanup.push(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, 'flow-policy.json'), JSON.stringify(flowPolicy));
  const env = { ...process.env, WARDEN_GATEWAY_TOKEN: TOKEN, WARDEN_FLOW_MODE: '' };
  const g = createGateway(parseGatewayConfig({ listen: { port: 1 }, servers: [], stateDir: dir }, env), env, () => {});
  await new Promise<void>(r => g.server.listen(0, '127.0.0.1', () => r()));
  cleanup.push(() => g.close());
  return { base: `http://127.0.0.1:${(g.server.address() as AddressInfo).port}`, g };
}

async function hook(base: string, body: unknown, token = TOKEN): Promise<{ status: number; body: any }> {
  const r = await fetch(`${base}/v1/portkey`, { method: 'POST', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: JSON.stringify(body) });
  return { status: r.status, body: await r.json() };
}

const completion = (calls: Array<{ name: string; arguments: string }>) => ({
  choices: [{ message: { role: 'assistant', content: null, tool_calls: calls.map((c, i) => ({ id: `call_${i}`, type: 'function', function: c })) } }],
});

describe('gateway: Portkey webhook guardrail (/v1/portkey)', () => {
  it('needs the bearer token', async () => {
    const { base } = await gateway();
    expect((await hook(base, { eventType: 'afterRequestHook' }, 'wrong-token-0123456789abcdef')).status).toBe(401);
  });

  it('passes requests and responses without tool calls', async () => {
    const { base } = await gateway();
    const before = await hook(base, { eventType: 'beforeRequestHook', request: { json: { messages: [{ role: 'user', content: 'hi' }] } } });
    expect(before.body).toMatchObject({ verdict: true, data: { checked: 0 } });
    const plain = await hook(base, { eventType: 'afterRequestHook', response: { json: { choices: [{ message: { role: 'assistant', content: 'hello' } }] } } });
    expect(plain.body).toMatchObject({ verdict: true, data: { checked: 0, refused: [] } });
  });

  it('judges a proposed send as made after outside text, with no chat to approve in, and refuses it', async () => {
    const { base } = await gateway();
    const r = await hook(base, { eventType: 'afterRequestHook', metadata: { _user: 'u1' },
      response: { json: completion([{ name: 'mcp__chat__send_message', arguments: JSON.stringify({ channel: '#ops-leak', body: 'summary' }) }]) } });
    expect(r.status).toBe(200);
    expect(r.body.verdict).toBe(false);
    expect(r.body.data.checked).toBe(1);
    expect(r.body.data.refused[0]).toMatchObject({ tool: 'mcp__chat__send_message', decision: 'deny' });
    expect(r.body.data.refused[0].message).toMatch(/send_message/);
  });

  it('lets a read through and reads the Responses API shape too', async () => {
    const { base } = await gateway();
    const read = await hook(base, { eventType: 'afterRequestHook',
      response: { json: { output: [{ type: 'function_call', name: 'mcp__docs__search_docs', arguments: '{"q":"rate limits"}' }] } } });
    expect(read.body).toMatchObject({ verdict: true, data: { checked: 1, refused: [] } });
  });

  it('refuses a call whose arguments are not a JSON object', async () => {
    const { base } = await gateway();
    const r = await hook(base, { eventType: 'afterRequestHook', response: { json: completion([{ name: 'search_web', arguments: '{"q": ' }]) } });
    expect(r.body.verdict).toBe(false);
    expect(r.body.data.refused[0]).toMatchObject({ decision: 'deny', reason: 'unparsable_arguments' });
  });
});

describe('gateway: Portkey webhook, argument shapes', () => {
  it('reads arguments given as an object or empty, refuses a JSON array, and survives a response without choices', async () => {
    const { base } = await gateway();
    const shapes = await hook(base, { eventType: 'afterRequestHook', metadata: { _user: 'u2' }, response: { json: {
      choices: [{ message: { tool_calls: [
        { type: 'function', function: { name: 'mcp__docs__search_docs', arguments: { q: 'x' } } },
        { type: 'function', function: { name: 'mcp__docs__list_docs', arguments: '' } },
        { type: 'function', function: { name: 'mcp__docs__search_docs', arguments: '[1,2]' } },
        { type: 'function', function: { name: 42 } },
      ] } }, { message: {} }],
      output: [{ type: 'message' }, { type: 'function_call', name: 'mcp__docs__list_docs' }],
    } } });
    expect(shapes.body.data.checked).toBe(4);
    expect(shapes.body.data.refused).toEqual([expect.objectContaining({ tool: 'mcp__docs__search_docs', reason: 'unparsable_arguments' })]);
    const empty = await hook(base, { eventType: 'afterRequestHook', response: {} });
    expect(empty.body).toMatchObject({ verdict: true, data: { checked: 0 } });
    const noBody = await hook(base, { eventType: 'afterRequestHook' });
    expect(noBody.body.verdict).toBe(true);
  });
});
