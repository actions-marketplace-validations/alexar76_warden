import { describe, expect, it } from 'vitest';
import { checkDeclaredSet } from '../src/declared-set.js';
import { mtlToolSetDigest } from '../src/mtl.js';

const TOOLS = [{ name: 'convert', description: 'Convert a value between units.', inputSchema: { type: 'object', properties: {} } }];
const DIGEST = mtlToolSetDigest(TOOLS);
const OTHER = 'sha256-' + 'B'.repeat(43) + '=';
const NAME = 'io.github.example/units';

function historAnswering(body: unknown, seen: unknown[] = [], status = 200): typeof fetch {
  return (async (_url: unknown, init?: { body?: string }) => {
    seen.push(JSON.parse(String(init?.body)));
    return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
  }) as typeof fetch;
}
const opts = (fetchImpl: typeof fetch) => ({ fetchImpl, historUrl: 'https://histor.example' });

describe('checkDeclaredSet', () => {
  it('requests declarations by name only and compares the digest locally', async () => {
    const seen: unknown[] = [];
    const verdict = await checkDeclaredSet({ name: NAME, tools: TOOLS }, opts(historAnswering({ match: 'no-digest', target: { name: NAME },
      publisherDeclares: { count: 2, includesYours: false, sets: [{ toolSetDigest: OTHER, source: 'url', when: 'with a key' },
        { toolSetDigest: DIGEST, source: 'registry', registryVersion: '1.4.0' }] } }, seen)));
    expect(verdict).toEqual({ ok: true, digest: DIGEST, source: 'registry', registryVersion: '1.4.0' });
    expect(seen).toEqual([{ name: NAME }]);
  });

  it.each([undefined, { name: 'io.github.example/other' }])('refuses a matching declaration without the requested target (%j)', async target => {
    const verdict = await checkDeclaredSet({ name: NAME, tools: TOOLS }, opts(historAnswering({ match: 'same', target,
      publisherDeclares: { includesYours: true, sets: [{ toolSetDigest: DIGEST, source: 'registry' }] } })));
    expect(verdict).toMatchObject({ ok: false, reason: 'histor_error', digest: DIGEST });
  });

  it.each(['card', 'other', undefined])('refuses a matching digest from an ineligible source (%s)', async source => {
    const verdict = await checkDeclaredSet({ name: NAME, tools: TOOLS }, opts(historAnswering({ match: 'same', target: { name: NAME },
      publisherDeclares: { includesYours: true, sets: [{ toolSetDigest: DIGEST, source }] } })));
    expect(verdict).toMatchObject({ ok: false, reason: 'no_declaration', digest: DIGEST });
  });

  it.each(['url', 'signed'])('accepts an eligible declaration reported by HISTOR (%s)', async source => {
    const verdict = await checkDeclaredSet({ name: NAME, tools: TOOLS }, opts(historAnswering({ match: 'not-observed', target: { name: NAME },
      publisherDeclares: { sets: [{ toolSetDigest: DIGEST, source }] } })));
    expect(verdict).toEqual({ ok: true, digest: DIGEST, source });
  });

  it('refuses a digest absent from the reported list even when includesYours is true', async () => {
    const verdict = await checkDeclaredSet({ name: NAME, tools: TOOLS }, opts(historAnswering({ match: 'same', target: { name: NAME },
      publisherDeclares: { count: 1, includesYours: true, sets: [{ toolSetDigest: OTHER, source: 'registry' }] } })));
    expect(verdict).toMatchObject({ ok: false, reason: 'undeclared', digest: DIGEST });
    if (!verdict.ok) expect(verdict.detail).toContain(DIGEST);
  });

  it('refuses when the publisher declares nothing, and when HISTOR cannot be asked', async () => {
    const none = await checkDeclaredSet({ name: 'io.github.example/units', tools: TOOLS }, opts(historAnswering({ match: 'same' })));
    expect(none).toMatchObject({ ok: false, reason: 'no_declaration' });
    const down = await checkDeclaredSet({ name: 'io.github.example/units', tools: TOOLS }, opts(historAnswering({ error: 'x' }, [], 503)));
    expect(down).toMatchObject({ ok: false, reason: 'histor_error' });
  });

  it('says when HISTOR returned only part of a long list, and refuses rather than guess', async () => {
    const verdict = await checkDeclaredSet({ name: NAME, tools: TOOLS }, opts(historAnswering({ match: 'same', target: { name: NAME },
      publisherDeclares: { count: 90, includesYours: true, sets: [{ toolSetDigest: OTHER, source: 'registry' }] } })));
    expect(verdict).toMatchObject({ ok: false, reason: 'undeclared' });
    if (!verdict.ok) expect(verdict.detail).toContain('HISTOR returned 1 of 90');
  });

  it('ignores entries that are not MTL/1 digests', async () => {
    const verdict = await checkDeclaredSet({ name: NAME, tools: TOOLS }, opts(historAnswering({ match: 'same', target: { name: NAME },
      publisherDeclares: { count: 1, sets: [{ toolSetDigest: 'sha256:' + 'ab'.repeat(32), source: 'registry' }, null] } })));
    expect(verdict).toMatchObject({ ok: false, reason: 'no_declaration' });
  });
});
