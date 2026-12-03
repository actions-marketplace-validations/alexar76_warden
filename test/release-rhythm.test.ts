import { describe, expect, it } from 'vitest';
import { releases, rhythmProblems } from '../scripts/check-release-rhythm.mjs';

const log = (...headings: string[]) => ['# Changelog', '', '## Unreleased', '', ...headings.flatMap(h => [h, '', '- change', ''])].join('\n');

describe('release rhythm', () => {
  it('reads dated headings newest first and skips Unreleased', () => {
    expect(releases(log('## 0.43.0 — 2026-12-08 (batch)', '## 0.42.0 — 2026-12-01'))).toEqual([
      { version: '0.43.0', date: '2026-12-08', title: '(batch)' },
      { version: '0.42.0', date: '2026-12-01', title: '' },
    ]);
  });

  it('lets a release out a week after the previous one', () => {
    expect(rhythmProblems(log('## 0.43.0 — 2026-12-08 (batch)', '## 0.42.0 — 2026-12-01'), '0.43.0')).toEqual([]);
  });

  it('refuses a release six days after the previous one', () => {
    const [problem] = rhythmProblems(log('## 0.43.0 — 2026-12-07 (batch)', '## 0.42.0 — 2026-12-01'), '0.43.0');
    expect(problem).toContain('6 day(s) after 0.42.0');
  });

  it('refuses the same-day patch that made November noisy', () => {
    expect(rhythmProblems(log('## 0.41.1 — 2026-12-01 (Open Terminal)', '## 0.41.0 — 2026-11-29'), '0.41.1')).toHaveLength(1);
  });

  it('lets a security release out at once', () => {
    expect(rhythmProblems(log('## 0.42.1 — 2026-12-02 (security: wrap bypass reported by a user)', '## 0.42.0 — 2026-12-01'), '0.42.1')).toEqual([]);
  });

  it('needs a heading for the version being published', () => {
    expect(rhythmProblems(log('## 0.42.0 — 2026-12-01'), '0.43.0')[0]).toContain('no "## 0.43.0');
  });

  it('a first release has nothing to wait for', () => {
    expect(rhythmProblems(log('## 0.1.0 — 2026-08-01'), '0.1.0')).toEqual([]);
  });
});
