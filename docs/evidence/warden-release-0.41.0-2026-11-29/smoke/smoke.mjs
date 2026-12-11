// Smoke checks of the INSTALLED 0.41.0 tarball. Args: <bin> <fixture> <workdir>
import { spawn, spawnSync } from 'node:child_process';
import { mkdirSync, writeFileSync, readFileSync, existsSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
const [bin, fixture, work] = process.argv.slice(2);
rmSync(work, { recursive: true, force: true }); mkdirSync(work, { recursive: true });
const out = [];
const log = (k, v) => { out.push(`${k}: ${typeof v === 'string' ? v : JSON.stringify(v)}`); };
function rpc(args, msgs, env = {}, wait = 2500) {
  return new Promise(res => {
    const p = spawn(process.execPath, [bin, ...args], { env: { ...process.env, ...env }, stdio: 'pipe' });
    let buf = '', err = '';
    p.stdout.on('data', d => buf += d); p.stderr.on('data', d => err += d);
    for (const m of msgs) p.stdin.write(JSON.stringify(m) + '\n');
    setTimeout(() => { p.stdin.end(); setTimeout(() => { p.kill(); res({ lines: buf.trim().split('\n').filter(Boolean).map(l => JSON.parse(l)), err }); }, 500); }, wait);
  });
}
const init = { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } } };
const inited = { jsonrpc: '2.0', method: 'notifications/initialized' };
// 1. WARDEN's own MCP server.
{
  const r = await rpc([], [init, inited, { jsonrpc: '2.0', id: 2, method: 'tools/list' }]);
  const i = r.lines.find(l => l.id === 1), t = r.lines.find(l => l.id === 2);
  log('mcp serverInfo.version', i.result.serverInfo.version); log('mcp protocol', i.result.protocolVersion);
  log('mcp tools', t.result.tools.map(x => x.name));
  log('mcp tools/list sha256', createHash('sha256').update(JSON.stringify(t.result.tools)).digest('hex'));
}
// 2. Signed approvals through wrap.
{
  const state = join(work, 'state'), key = join(work, 'alice.key'), approvers = join(work, 'approvers.json'), vlog = join(work, 'verdicts.jsonl');
  const cfg = join(work, 'fixture.json'); writeFileSync(cfg, JSON.stringify({}));
  const env = { WARDEN_FIXTURE_CONFIG: cfg };
  const kg = spawnSync(process.execPath, [bin, 'approver', 'keygen', '--as', 'alice@example.org', '--out', key], { encoding: 'utf8' });
  log('keygen exit', kg.status); log('key mode', (readFileSync && (await import('node:fs')).statSync(key).mode & 0o777).toString(8));
  const show = spawnSync(process.execPath, [bin, 'approver', 'show', '--as', 'alice@example.org', '--key', key], { encoding: 'utf8' });
  writeFileSync(approvers, show.stdout.trim().startsWith('{"approvers"') ? show.stdout : JSON.stringify({ approvers: [JSON.parse(show.stdout)] }));
  const wrapArgs = ['wrap', '--id', 'fixture', '--state-dir', state, '--approvers', approvers, '--verdict-log', vlog, '--', process.execPath, fixture];
  let r = await rpc(wrapArgs, [init, inited, { jsonrpc: '2.0', id: 2, method: 'tools/list' }], env);
  const first = r.lines.find(l => l.id === 2);
  log('wrap first contact', first.error ? first.error.message.slice(0, 120) : `tools ${first.result.tools.length}`);
  const noKey = spawnSync(process.execPath, [bin, 'pins', 'approve', '--id', 'fixture', '--state-dir', state], { encoding: 'utf8' });
  log('pins approve without key exit', noKey.status); log('pins approve without key says', (noKey.stderr || noKey.stdout).trim().split('\n')[0].slice(0, 140));
  const withKey = spawnSync(process.execPath, [bin, 'pins', 'approve', '--id', 'fixture', '--state-dir', state, '--approver-key', key, '--as', 'alice@example.org'], { encoding: 'utf8' });
  log('pins approve with key exit', withKey.status);
  r = await rpc(wrapArgs, [init, inited, { jsonrpc: '2.0', id: 2, method: 'tools/list' }], env);
  const second = r.lines.find(l => l.id === 2);
  log('wrap after signed approval', second.error ? second.error.message.slice(0, 120) : `tools ${second.result.tools.map(x => x.name)}`);
  const last = readFileSync(vlog, 'utf8').trim().split('\n').map(l => JSON.parse(l)).pop();
  log('verdict log approval', { by: last.approval?.by, verified: last.approval?.verified });
}
// 3. Flow policy fails closed (hook pre-tool-use).
{
  const call = JSON.stringify({ hook_event_name: 'PreToolUse', tool_name: 'Read', tool_input: { file_path: '/tmp/notes.txt' }, session_id: 'smoke', cwd: '/tmp' });
  const hook = (env) => {
    const p = spawnSync(process.execPath, [bin, 'hook', 'pre-tool-use'], { input: call, encoding: 'utf8', env: { ...process.env, WARDEN_FLOW_MODE: '', ...env } });
    let decision = 'none';
    try { const j = JSON.parse(p.stdout); decision = (j.hookSpecificOutput?.permissionDecision ?? 'none') + ' ' + (j.hookSpecificOutput?.permissionDecisionReason ?? '').slice(0, 110); } catch { decision = `exit ${p.status} ${p.stdout.slice(0, 80)}`; }
    return decision;
  };
  const d = join(work, 'flow'); mkdirSync(d);
  log('policy: default file absent', hook({ WARDEN_STATE_DIR: d, WARDEN_FLOW_POLICY: '' }));
  writeFileSync(join(d, 'broken.json'), '{ "mode": "deny", }');
  log('policy: broken file', hook({ WARDEN_STATE_DIR: d, WARDEN_FLOW_POLICY: join(d, 'broken.json') }));
  log('policy: broken file, WARDEN_FLOW_MODE=off', hook({ WARDEN_STATE_DIR: d, WARDEN_FLOW_POLICY: join(d, 'broken.json'), WARDEN_FLOW_MODE: 'off' }));
  log('policy: named file missing', hook({ WARDEN_STATE_DIR: d, WARDEN_FLOW_POLICY: join(d, 'missing.json') }));
  writeFileSync(join(d, 'empty.json'), '{}');
  log('policy: named file {}', hook({ WARDEN_STATE_DIR: d, WARDEN_FLOW_POLICY: join(d, 'empty.json') }));
}
// 4. scan --update-lock leaves the lock alone when a config cannot be read.
{
  const d = join(work, 'scan'); mkdirSync(d);
  const good = join(d, 'good.json'), bad = join(d, 'bad.json'), lock = join(d, 'warden.lock');
  const cfg = join(d, 'fixture.json'); writeFileSync(cfg, JSON.stringify({}));
  writeFileSync(good, JSON.stringify({ mcpServers: { fixture: { command: process.execPath, args: [fixture], env: { WARDEN_FIXTURE_CONFIG: cfg } } } }));
  const s1 = spawnSync(process.execPath, [bin, 'scan', good, '--lock', lock, '--update-lock'], { encoding: 'utf8' });
  log('scan write lock exit', s1.status);
  const before = existsSync(lock) ? readFileSync(lock) : Buffer.alloc(0);
  log('lock entries before', existsSync(lock) ? Object.keys(JSON.parse(before).servers ?? JSON.parse(before).entries ?? {}).length : 'no lock');
  writeFileSync(bad, '{ "mcpServers": { "fixture": ');
  const s2 = spawnSync(process.execPath, [bin, 'scan', bad, '--lock', lock, '--update-lock'], { encoding: 'utf8' });
  log('scan with broken config exit', s2.status);
  log('lock unchanged byte for byte', Buffer.compare(before, readFileSync(lock)) === 0);
}
console.log(out.join('\n'));
