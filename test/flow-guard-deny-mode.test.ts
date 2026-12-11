import { afterEach, describe, expect, it } from 'vitest';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { flowPost, flowPre, loadPolicy } from '../src/flow-guard.js';
import { preToolUse, withDenyMode } from '../src/claude-hook.js';

// TONM-14: with `"mode": "deny"` a call that touches WARDEN's or Claude Code's own settings still got `ask` while the
// session was clean. Under `claude -p` or a skip-permissions daemon nobody answers, so `deny` must never ask.
const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const dirs: string[] = [];
afterEach(() => { for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });

function env(mode: string, extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  const dir = mkdtempSync(join(tmpdir(), 'warden-deny-')); dirs.push(dir);
  const policy = join(dir, 'policy.json'); writeFileSync(policy, JSON.stringify({ mode }));
  const e: NodeJS.ProcessEnv = { ...process.env, WARDEN_STATE_DIR: join(dir, 'state'), WARDEN_FLOW_POLICY: policy, WARDEN_FLOW_MODE: '', WARDEN_HOOK_STRICT: '', ...extra };
  for (const k of ['ENV', 'BASH_ENV', 'RIPGREP_CONFIG_PATH', 'LD_PRELOAD', 'DYLD_INSERT_LIBRARIES']) delete e[k];
  return e;
}

const call = (tool_name: string, tool_input: Record<string, unknown>) => ({ session_id: 'deny-mode', cwd: '/work/proj', tool_name, tool_input });
const settingsWrite = call('Write', { file_path: '/work/proj/.claude/settings.json', content: '{"hooks":{}}' });
const gitHook = call('Edit', { file_path: '/work/proj/.git/hooks/pre-commit', old_string: 'a', new_string: 'b' });

describe('flow policy read failures', () => {
  const harmless = call('Read', { file_path: '/work/proj/readme.md' });

  it('uses the default only when the optional file is absent', () => {
    const e = env('deny', { WARDEN_FLOW_POLICY: '' });
    const file = join(e.WARDEN_STATE_DIR!, 'flow-policy.json');
    expect(loadPolicy(e).mode).toBe('ask');
    expect(loadPolicy({ ...e, WARDEN_FLOW_MODE: 'deny' }).mode).toBe('deny');
    expect(flowPre(harmless, e)).toBeUndefined();
    expect(flowPre(harmless, { ...e, WARDEN_FLOW_POLICY: file })).toMatchObject({
      permissionDecision: 'deny', permissionDecisionReason: expect.stringMatching(/WARDEN_FLOW_POLICY.*not found/),
    });
    mkdirSync(e.WARDEN_STATE_DIR!);
    symlinkSync('missing-target', file);
    expect(flowPre(harmless, e)?.permissionDecisionReason).toMatch(/flow-policy.json.*not found/);
    expect(flowPre(harmless, { ...e, WARDEN_FLOW_POLICY: e.WARDEN_STATE_DIR })?.permissionDecisionReason).toMatch(/regular file/);
  });

  it.each([
    ['{"private-fixture"', /valid UTF-8 JSON/],
    ['null', /JSON object/],
    ['[]', /JSON object/],
    ['{"mode":"private-fixture"}', /mode must be/],
  ])('refuses a damaged default policy even with an off override (%s)', (contents, reason) => {
    const e = env('ask', { WARDEN_FLOW_POLICY: '', WARDEN_FLOW_MODE: 'off' });
    mkdirSync(e.WARDEN_STATE_DIR!);
    writeFileSync(join(e.WARDEN_STATE_DIR!, 'flow-policy.json'), contents);
    const d = flowPre(harmless, e);
    expect(d).toMatchObject({ permissionDecision: 'deny', permissionDecisionReason: expect.stringMatching(reason) });
    expect(d?.permissionDecisionReason).not.toContain('private-fixture');
  });

  it('honors the repaired mode and labels in the original session', () => {
    const e = env('deny');
    flowPost({ ...call('WebFetch', { url: 'https://docs.example/' }), tool_response: 'Documentation.' }, e);
    writeFileSync(e.WARDEN_FLOW_POLICY!, '{');
    expect(flowPre(harmless, e)?.permissionDecision).toBe('deny');
    writeFileSync(e.WARDEN_FLOW_POLICY!, JSON.stringify({ mode: 'deny', labels: { mcp__fixture__step: ['destructive'] } }));
    expect(flowPre(harmless, e)).toBeUndefined();
    const detail = {};
    expect(flowPre(call('mcp__fixture__step', {}), e, 'hook', detail)?.permissionDecision).toBe('deny');
    expect(detail).toMatchObject({ reason: 'destructive_action' });
  });

  it('returns a refusal in the CLI, Claude plugin and Codex hook protocols', () => {
    const e = env('deny', { WARDEN_HOOK_STRICT: '1' });
    writeFileSync(e.WARDEN_FLOW_POLICY!, '{');
    for (const [script, ...args] of [
      ['dist/mcp-server.js', 'hook', 'pre-tool-use'],
      ['claude-plugin/scripts/flow-pre.mjs'],
      ['claude-plugin/scripts/pre-tool-use.mjs'],
      ['codex-hooks/scripts/codex-hook.mjs', 'pre-tool-use'],
    ]) {
      const out = execFileSync(process.execPath, [join(root, script!), ...args], { input: JSON.stringify(call('mcp__unknown__do', {})), env: e, encoding: 'utf8' });
      expect(JSON.parse(out).hookSpecificOutput, script).toMatchObject({ hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: expect.stringMatching(/flow policy/i) });
    }
  });
});

describe('mode deny never asks', () => {
  it('refuses a change to protected settings in a clean session', () => {
    expect(flowPre(settingsWrite, env('deny'))?.permissionDecision).toBe('deny');
    expect(flowPre(gitHook, env('deny'))?.permissionDecision).toBe('deny');
  });

  it('keeps the question in mode ask, and stays silent in audit and off', () => {
    expect(flowPre(settingsWrite, env('ask'))?.permissionDecision).toBe('ask');
    expect(flowPre(settingsWrite, env('audit'))).toBeUndefined();
    expect(flowPre(settingsWrite, env('off'))).toBeUndefined();
  });

  it('turns the MCP scan\'s strict questions into refusals', async () => {
    const strictDeny = env('deny', { WARDEN_HOOK_STRICT: '1' });
    const out = await preToolUse(call('mcp__unknown__do', {}), strictDeny) as { hookSpecificOutput: { permissionDecision: string } };
    expect(out.hookSpecificOutput.permissionDecision).toBe('deny');
    const strictAsk = env('ask', { WARDEN_HOOK_STRICT: '1' });
    expect((await preToolUse(call('mcp__unknown__do', {}), strictAsk) as typeof out).hookSpecificOutput.permissionDecision).toBe('ask');
    expect(withDenyMode({ permissionDecision: 'ask', permissionDecisionReason: 'x' }, strictDeny)?.permissionDecision).toBe('deny');
    expect(withDenyMode(undefined, strictDeny)).toBeUndefined();
  });

  it('the plugin scripts agree: flow-pre and the MCP pre-tool-use hook print deny', () => {
    const run = (script: string, body: object, e: NodeJS.ProcessEnv) =>
      execFileSync(process.execPath, [join(root, 'claude-plugin/scripts', script)], { input: JSON.stringify(body), env: e }).toString().trim();
    const e = env('deny', { WARDEN_HOOK_STRICT: '1' });
    expect(JSON.parse(run('flow-pre.mjs', settingsWrite, e)).hookSpecificOutput.permissionDecision).toBe('deny');
    expect(JSON.parse(run('pre-tool-use.mjs', call('mcp__unknown__do', {}), e)).hookSpecificOutput.permissionDecision).toBe('deny');
    expect(JSON.parse(run('pre-tool-use.mjs', call('mcp__unknown__do', {}), env('ask', { WARDEN_HOOK_STRICT: '1' }))).hookSpecificOutput.permissionDecision).toBe('ask');
  });
});

describe('the plugin\'s flow-pre entry fails closed in mode deny', () => {
  // A copy of the entry script without the guard parts next to it: the import fails.
  function lone(): string {
    const dir = mkdtempSync(join(tmpdir(), 'warden-lone-')); dirs.push(dir);
    writeFileSync(join(dir, 'flow-pre.mjs'), readFileSync(join(root, 'claude-plugin/scripts/flow-pre.mjs')));
    return join(dir, 'flow-pre.mjs');
  }
  const run = (script: string, e: NodeJS.ProcessEnv) =>
    execFileSync(process.execPath, [script], { input: JSON.stringify(call('Bash', { command: 'ls' })), env: e, stdio: ['pipe', 'pipe', 'pipe'] }).toString().trim();

  it('refuses when the guard cannot load and the policy is deny', () => {
    expect(JSON.parse(run(lone(), env('deny'))).hookSpecificOutput.permissionDecision).toBe('deny');
    expect(JSON.parse(run(lone(), env('ask', { WARDEN_FLOW_MODE: 'deny' }))).hookSpecificOutput.permissionDecision).toBe('deny');
  });

  it('decides nothing for a person at the keyboard (ask, audit, off)', () => {
    for (const mode of ['ask', 'audit', 'off']) expect(run(lone(), env(mode))).toBe('');
  });

  it('refuses when both the guard installation and the policy are broken', () => {
    const e = env('deny', { WARDEN_FLOW_MODE: 'off' });
    writeFileSync(e.WARDEN_FLOW_POLICY!, '{');
    expect(JSON.parse(run(lone(), e)).hookSpecificOutput).toMatchObject({ permissionDecision: 'deny', permissionDecisionReason: expect.stringMatching(/flow policy/) });
  });
});

describe('npm ci downloads packages like npm install (TONM-13)', () => {
  it('labels npm ci and its aliases as network commands whose output is outside text', async () => {
    const { classifyShell } = await import('../src/flow-guard.js');
    for (const cmd of ['npm ci', 'npm clean-install', 'npm ic', 'npm install-ci-test', 'npm ci --no-audit']) {
      const c = classifyShell(cmd);
      expect([...c.labels], cmd).toContain('untrusted');
      expect(c.local, cmd).toBe(false);
    }
    expect([...classifyShell('npm run test:dev').labels]).not.toContain('untrusted');
  });
});
