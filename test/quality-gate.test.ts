import { generateKeyPairSync, sign } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildDigest, checkReleaseGate } from '../scripts/check-quality-gate.mjs';

const { publicKey, privateKey } = generateKeyPairSync('ed25519');
const pub = publicKey.export({ type: 'spki', format: 'pem' });
const build = mkdtempSync(join(tmpdir(), 'warden-gate-'));
mkdirSync(join(build, 'dist'));
writeFileSync(join(build, 'dist', 'a.js'), 'export {}');
const digest = buildDigest(build);
const now = Date.now() / 1000;

function envelope(buildDigest: string, extra: Record<string, unknown> = {}) {
  const ok = { passed: true, counts: { attacks: 30, benign: 30, missed: 0, falsePositives: 0, incomplete: 0 } };
  const payload = Buffer.from(JSON.stringify({
    type: 'momus.release-quality/v1', policy: 'zero-regressions-v1', status: 'passed', buildDigest,
    evaluatedAt: now - 60, expiresAt: now + 3600, holdoutSha256: 'h',
    fullEvidence: { status: 'passed', buildDigest, holdoutSha256: 'h', evaluatedAt: now - 60 },
    suites: { development: ok, holdout: ok, candidates: ok },
    behaviour: { passed: true, cases: 72, executed: 72, evaluatedAt: now - 60, missed: 0, falsePositives: 0, incomplete: 0, observerSha256: 'o', fixturesSha256: 'f' },
    discovery: { status: 'complete', generation: { status: 'ok' } },
    behaviourSmoke: { passed: true, executed: 3, evaluatedAt: now - 60, observerSha256: 'o', fixturesSha256: 'f', missed: 0, falsePositives: 0, incomplete: 0 },
    ...extra,
  }));
  return { payload: payload.toString('base64'), signature: sign(null, payload, privateKey).toString('base64') };
}

const serve = (files: Record<string, unknown>) => async (name: string) => {
  if (!(name in files)) throw Error('Quality service unavailable');
  return files[name];
};

describe('release quality gate', () => {
  const live = envelope('0'.repeat(64));
  const candidate = envelope(digest);

  it('by default accepts only the live receipt', async () => {
    await expect(checkReleaseGate(build, pub, { fetchReceipt: serve({ 'latest.json': live, 'candidate.json': candidate }) }))
      .rejects.toThrow('This exact WARDEN build has not passed');
  });

  it('on the publish path accepts a signed candidate receipt for the exact digest', async () => {
    const report = await checkReleaseGate(build, pub, { acceptCandidate: true, fetchReceipt: serve({ 'latest.json': live, 'candidate.json': candidate }) });
    expect(report.buildDigest).toBe(digest);
  });

  it('still refuses a candidate for another digest, an expired one and a forged one', async () => {
    const other = envelope('1'.repeat(64));
    const expired = envelope(digest, { expiresAt: now - 1 });
    const forged = { ...candidate, signature: Buffer.alloc(64).toString('base64') };
    for (const c of [other, expired, forged]) {
      await expect(checkReleaseGate(build, pub, { acceptCandidate: true, fetchReceipt: serve({ 'latest.json': live, 'candidate.json': c }) })).rejects.toThrow();
    }
  });

  it('keeps zero-regressions rules for the candidate', async () => {
    const bad = envelope(digest, { suites: { development: { passed: true, counts: { missed: 1, falsePositives: 0, incomplete: 0 } }, holdout: {}, candidates: {} } });
    await expect(checkReleaseGate(build, pub, { acceptCandidate: true, fetchReceipt: serve({ 'candidate.json': bad }) })).rejects.toThrow();
  });
});
