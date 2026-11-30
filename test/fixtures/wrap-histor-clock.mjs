// Preloaded only in the proxy process so a test can advance its monotonic cache clock.
import { readFileSync } from 'node:fs';
import { performance } from 'node:perf_hooks';

Object.defineProperty(performance, 'now', {
  value: () => Number(readFileSync(process.env.WARDEN_FIXTURE_CLOCK, 'utf8')),
});
