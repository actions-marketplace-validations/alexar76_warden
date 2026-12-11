#!/usr/bin/env node
// WARDEN flow guard, PreToolUse: asks or denies a call that could send data out after the session read
// outside text. Logic lives in flow-guard.mjs (generated from the package).
//
// On its own failure (a missing or broken guard file, an unexpected exception) it decides nothing for a person at the
// keyboard, so a broken install does not lock them out. With `"mode": "deny"` nobody is there: Claude Code runs a call
// whose hook crashed, so the failure must be a refusal. The mode is read here with Node built-ins only, because the
// guard's own files may be what failed to load.
import { constants, lstatSync, readFileSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

function failureRefusal() {
  const state = process.env.WARDEN_STATE_DIR || join(process.env.XDG_STATE_HOME || join(homedir(), '.local', 'state'), 'warden');
  const path = process.env.WARDEN_FLOW_POLICY || join(state, 'flow-policy.json');
  const invalid = 'WARDEN could not run the flow guard or load a valid flow policy. Repair the policy and hook installation before retrying.';
  const modes = ['ask', 'deny', 'audit', 'off'];
  let mode = 'ask';
  try {
    if (!statSync(path).isFile()) return invalid;
    const bytes = readFileSync(path, { flag: constants.O_RDONLY | constants.O_NONBLOCK });
    const policy = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    if (!policy || typeof policy !== 'object' || Array.isArray(policy) || (policy.mode !== undefined && !modes.includes(policy.mode))) return invalid;
    mode = policy.mode ?? mode;
  } catch (error) {
    if (error.code !== 'ENOENT' || process.env.WARDEN_FLOW_POLICY) return invalid;
    try { if (lstatSync(path, { throwIfNoEntry: false })) return invalid; } catch { return invalid; }
  }
  if (modes.includes(process.env.WARDEN_FLOW_MODE)) mode = process.env.WARDEN_FLOW_MODE;
  return mode === 'deny' ? 'WARDEN flow guard could not run, and the flow policy is "deny". Repair the guard installation before retrying.' : undefined;
}

try {
  const { flowGuardMain } = await import('./flow-guard.mjs');
  flowGuardMain(['pre']);
} catch (err) {
  process.stderr.write(`warden flow guard: ${err instanceof Error ? err.message : String(err)}\n`);
  const reason = failureRefusal();
  if (reason) {
    process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny',
      permissionDecisionReason: reason } }) + '\n');
  }
}
