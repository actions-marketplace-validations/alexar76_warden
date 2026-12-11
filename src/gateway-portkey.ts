/**
 * `POST /v1/portkey`: the WARDEN gateway as a Portkey "bring your own guardrail" webhook (integrations/portkey).
 *
 * Portkey posts `{request, response, eventType, metadata}` and blocks on `{verdict: false}` when the guardrail is set
 * to deny. WARDEN judges the tool calls the model proposes, so it acts on `afterRequestHook`: every call in
 * `response.json` (Chat Completions `choices[].message.tool_calls[]`, Responses `output[]` of type `function_call`)
 * goes through the flow guard's `pre`. A request (`beforeRequestHook`) passes: it holds no call to judge.
 *
 * Portkey never shows WARDEN a tool's result, so WARDEN cannot know what a chat has read. Every call is judged as
 * made after outside text (an empty chat id), the strict reading: with no chat to bind an approval to, a call the
 * flow guard would ask about is refused outright, and the answer carries WARDEN's reason. A call whose arguments are
 * not a JSON object is refused. Portkey passes a request when the webhook times out (3 s), which this route cannot change: keep the
 * gateway next to Portkey.
 */

import type { Decider, Who } from './gateway-decide.js';

interface ProposedCall { name: string; args: Record<string, unknown> | null }

function proposedCalls(json: unknown): ProposedCall[] {
  const out: ProposedCall[] = [];
  const parse = (raw: unknown): Record<string, unknown> | null => {
    if (raw && typeof raw === 'object' && !Array.isArray(raw)) return raw as Record<string, unknown>;
    if (typeof raw !== 'string') return raw === undefined || raw === '' ? {} : null;
    if (raw.trim() === '') return {};
    try {
      const v = JSON.parse(raw);
      return v && typeof v === 'object' && !Array.isArray(v) ? v : null;
    } catch { return null; }
  };
  const body = (json && typeof json === 'object' ? json : {}) as Record<string, any>;
  for (const choice of Array.isArray(body.choices) ? body.choices : []) {
    for (const tc of Array.isArray(choice?.message?.tool_calls) ? choice.message.tool_calls : []) {
      if (typeof tc?.function?.name === 'string') out.push({ name: tc.function.name, args: parse(tc.function.arguments) });
    }
  }
  for (const item of Array.isArray(body.output) ? body.output : []) {
    if (item?.type === 'function_call' && typeof item.name === 'string') out.push({ name: item.name, args: parse(item.arguments) });
  }
  return out;
}

/** `mcp__<server>__<tool>` names its server; any other name is a tool of the platform itself (`portkey`). */
function split(name: string): { server: string; tool: string } {
  const m = /^mcp__([A-Za-z0-9_-]{1,64})__(.+)$/.exec(name);
  return m ? { server: m[1]!, tool: m[2]! } : { server: 'portkey', tool: name };
}

export interface PortkeyAnswer {
  verdict: boolean;
  data: { checked: number; refused: Array<{ tool: string; decision: string; reason?: string; message: string; code?: string }>; note?: string; mode?: string };
}

export function portkeyVerdict(decider: Decider, body: Record<string, unknown>): PortkeyAnswer {
  if (body.eventType !== 'afterRequestHook') {
    return { verdict: true, data: { checked: 0, refused: [], note: 'WARDEN judges the tool calls in the model\'s response (afterRequestHook); a request holds none' } };
  }
  const meta = (body.metadata && typeof body.metadata === 'object' ? body.metadata : {}) as Record<string, unknown>;
  // The chat id stays empty on purpose: WARDEN has not seen this chat's tool results (see the header).
  const who: Who = { user: typeof meta._user === 'string' ? meta._user.slice(0, 200) : '', chat: '' };
  const calls = proposedCalls((body.response as Record<string, unknown> | undefined)?.json);
  const refused: PortkeyAnswer['data']['refused'] = [];
  let mode: string | undefined;
  for (const c of calls) {
    if (c.args === null) {
      refused.push({ tool: c.name, decision: 'deny', reason: 'unparsable_arguments', message: `WARDEN: the arguments of ${c.name} are not a JSON object; the call is refused.` });
      continue;
    }
    const { server, tool } = split(c.name);
    const answer = decider.pre(who, server, tool, c.args);
    mode = answer.mode;
    if (answer.decision !== 'allow') {
      refused.push({ tool: c.name, decision: answer.decision, ...(answer.reason ? { reason: answer.reason } : {}),
        message: decider.refusal(answer, tool), ...(answer.code ? { code: answer.code } : {}) });
    }
  }
  return { verdict: refused.length === 0, data: { checked: calls.length, refused, ...(mode ? { mode } : {}) } };
}
