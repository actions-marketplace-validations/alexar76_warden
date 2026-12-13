#!/usr/bin/env node
// Сводка журнала стража потоков для замера ложных срабатываний на реальной установке.
//
//   node scripts/flow-log-stats.mjs [state-dir] [--gateway] [--since ISO] [--until ISO] [--json]
//
// state-dir — WARDEN_STATE_DIR (по умолчанию ~/.local/state/warden). Читает журналы сессий
// <state-dir>/claude-code/flow/*.log и считает: сессии, заражённые сессии (прочитан внешний текст), решения по
// режиму, исходу, причине и инструменту. Для сессий в `audit` показывает, что отклонил бы `deny`: в `deny` отказ —
// и `deny`, и `ask` (нет человека, чтобы ответить). Число всех вызовов инструментов в журнал стража не пишется —
// знаменатель для доли ложных срабатываний берите из журналов прогонов (Multica, CI).
//
// --gateway считает решения шлюза Open WebUI и других клиентов. --until исключает указанную границу.
// Только чтение. В сводку не попадают аргументы вызовов и результаты.
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { parseArgs } from 'node:util';

function timestamp(value) {
  const parsed = Date.parse(value);
  if (!Number.isFinite(parsed)) throw new Error(`Invalid timestamp: ${value}`);
  return parsed;
}

export function readLogs(stateDir, since, until) {
  const start = since === undefined ? -Infinity : timestamp(since);
  const end = until === undefined ? Infinity : timestamp(until);
  if (start >= end) throw new Error('--until must be after --since');
  const dir = join(stateDir, 'claude-code', 'flow');
  if (!existsSync(dir)) return [];
  return readdirSync(dir).filter(n => n.endsWith('.log')).map(name => {
    const events = [];
    for (const line of readFileSync(join(dir, name), 'utf8').split('\n')) {
      if (!line.trim()) continue;
      let e;
      try { e = JSON.parse(line); } catch { continue; }
      if (!e || typeof e !== 'object' || Array.isArray(e)) continue;
      if (since !== undefined || until !== undefined) {
        const at = Date.parse(e.at);
        if (!(at >= start && at < end)) continue;
      }
      events.push(e);
    }
    return { session: name.slice(0, 12), events };
  }).filter(s => s.events.length);
}

const inc = (o, k) => { o[k] = (o[k] ?? 0) + 1; };

export function stats(sessions) {
  const out = { sessions: sessions.length, tainted: 0, decisions: 0, byMode: {}, byDisposition: {}, byReason: {}, byTool: {},
    auditWouldRefuseInDeny: 0, adapterResolutions: {}, perSession: [] };
  for (const s of sessions) {
    let decisions = 0, refused = 0, wouldRefuse = 0;
    const tainted = s.events.some(e => e.event === 'taint');
    if (tainted) out.tainted++;
    for (const e of s.events) {
      if (e.event === 'pre' && e.decision && e.decision !== 'allow') {
        decisions++; out.decisions++;
        inc(out.byMode, e.mode ?? '?'); inc(out.byDisposition, e.disposition ?? '?');
        inc(out.byReason, e.reason ?? '?'); inc(out.byTool, e.tool ?? '?');
        if (e.disposition === 'refused') refused++;
        if (e.disposition === 'audit_only') { wouldRefuse++; out.auditWouldRefuseInDeny++; }
      }
      // Адаптеры без человека (OpenCode, Codex) пишут, чем стал вопрос: refused или allowed_unattended.
      if ((e.event === 'opencode' || e.event === 'codex') && e.resolution) inc(out.adapterResolutions, `${e.event}:${e.resolution}`);
    }
    out.perSession.push({ session: s.session, tainted, decisions, refused, auditWouldRefuseInDeny: wouldRefuse,
      first: s.events[0]?.at ?? null, last: s.events.at(-1)?.at ?? null });
  }
  return out;
}

export function gatewayStats(sessions) {
  const out = {
    sessions: 0, checks: 0, byDecision: { allow: 0, ask: 0, deny: 0 },
    auditChecks: 0, auditWouldRefuseInDeny: 0,
    auditChecksByTool: Object.create(null), auditByReason: Object.create(null),
    auditByToolAndReason: Object.create(null),
    deniedByReason: Object.create(null), maskRefusals: 0,
  };
  for (const { events } of sessions) {
    let active = false;
    for (const e of events) {
      if (e.event !== 'gateway' || !Object.hasOwn(out.byDecision, e.decision)) continue;
      active = true;
      // The mask refusal can follow a recorded allow. Count it without adding a second policy check.
      if (e.kind === 'mask_refusal') {
        out.maskRefusals++;
        continue;
      }
      out.checks++;
      out.byDecision[e.decision]++;
      if (e.decision === 'deny') inc(out.deniedByReason, e.reason ?? '?');
      if (e.resolution !== 'audit') continue;
      out.auditChecks++;
      const tool = e.tool ?? '?';
      inc(out.auditChecksByTool, tool);
      if (!e.wouldRefuse) continue;
      out.auditWouldRefuseInDeny++;
      inc(out.auditByReason, e.wouldRefuse);
      const byReason = out.auditByToolAndReason[tool] ??= Object.create(null);
      inc(byReason, e.wouldRefuse);
    }
    if (active) out.sessions++;
  }
  return out;
}

function table(obj) {
  return Object.entries(obj).sort((a, b) => b[1] - a[1]).map(([k, v]) => `  ${String(v).padStart(5)}  ${k}`).join('\n') || '  —';
}

if (process.argv[1] && import.meta.url === `file://${process.argv[1]}`) {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: { gateway: { type: 'boolean' }, since: { type: 'string' }, until: { type: 'string' }, json: { type: 'boolean' } },
  });
  const { since, until } = values;
  const dir = positionals[0]
    ?? process.env.WARDEN_STATE_DIR ?? join(process.env.XDG_STATE_HOME || join(homedir(), '.local', 'state'), 'warden');
  const logs = readLogs(dir, since, until);
  const s = values.gateway ? gatewayStats(logs) : stats(logs);
  if (values.json) {
    console.log(JSON.stringify(s, null, 2));
  } else {
    console.log(`WARDEN ${values.gateway ? 'gateway' : 'flow'} log: ${dir}${since ? ` since ${since}` : ''}${until ? ` until ${until}` : ''}`);
    if (values.gateway) {
      console.log(`sessions ${s.sessions}, policy checks ${s.checks}, audit checks ${s.auditChecks}`);
      console.log(`audit: ${s.auditWouldRefuseInDeny} of ${s.auditChecks} checks would be refused in deny`);
      console.log(`\nby policy decision\n${table(s.byDecision)}\n\naudit findings by reason\n${table(s.auditByReason)}`);
      console.log(`\naudit checks by tool\n${table(s.auditChecksByTool)}`);
      for (const [tool, byReason] of Object.entries(s.auditByToolAndReason)) console.log(`\naudit findings for ${tool}\n${table(byReason)}`);
      console.log(`\ndenied by policy or check error\n${table(s.deniedByReason)}\n\nmasking refusals: ${s.maskRefusals}`);
    } else {
      console.log(`sessions ${s.sessions}, tainted by outside text ${s.tainted}, guard decisions ${s.decisions}`);
      console.log(`audit sessions: ${s.auditWouldRefuseInDeny} decisions would be refused in deny`);
      console.log(`\nby mode\n${table(s.byMode)}\n\nby disposition\n${table(s.byDisposition)}\n\nby reason\n${table(s.byReason)}\n\nby tool\n${table(s.byTool)}`);
      if (Object.keys(s.adapterResolutions).length) console.log(`\nunattended adapters\n${table(s.adapterResolutions)}`);
      console.log('\nper session (tainted, decisions, refused, would refuse in deny)');
      for (const p of s.perSession) console.log(`  ${p.session}  ${p.tainted ? 'T' : '-'}  ${p.decisions}  ${p.refused}  ${p.auditWouldRefuseInDeny}  ${p.first ?? ''}`);
    }
  }
}
