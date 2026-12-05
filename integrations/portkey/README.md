# WARDEN as a Portkey webhook guardrail

The WARDEN gateway answers Portkey's "bring your own guardrail" webhook at `POST /v1/portkey`
(`src/gateway-portkey.ts`). On `afterRequestHook` it reads the tool calls the model proposes in the response
(Chat Completions `choices[].message.tool_calls`, Responses `output[]` of type `function_call`) and runs each through
the flow guard; it answers `{"verdict": false, "data": {...}}` when any is refused. A request (`beforeRequestHook`)
passes: it holds no call.

What it can and cannot see. Portkey shows WARDEN the model's traffic, never a tool's result, so every proposed call is
judged as made after outside text: reads pass, a call that sends data out or acts for the user is refused unless its
destination is confirmed by the destination policy. A tool named `mcp__<server>__<tool>` is judged as that server's;
any other name as a tool of the platform. Arguments that are not a JSON object are refused.

Portkey passes the request when the webhook does not answer within its timeout (3 s): run the gateway next to Portkey
and watch its log. Set the guardrail to deny on failure in Portkey, or a `false` verdict is only reported.

## Setup

1. Run the WARDEN gateway (`WARDEN_GATEWAY_TOKEN=... npx -y @aimarket/warden gateway --config gateway.json`) where
   Portkey's gateway can reach it.
2. In Portkey, add an output (after request) guardrail check of type **Webhook** with URL
   `https://<your gateway>/v1/portkey`, header `Authorization: Bearer <WARDEN_GATEWAY_TOKEN>`, and the action
   **deny**. In a config for the open-source gateway the shorthand is (the check id is the key):

       {"output_guardrails": [{"default.webhook": {"webhookURL": "https://<your gateway>/v1/portkey",
         "headers": {"Authorization": "Bearer <token>"}, "timeout": 3000}, "deny": true}]}

   A `checks: [{"id": "default.webhook", ...}]` list in that place did not run the check at all (see below).
   Optional: send `metadata._user` so WARDEN's log names the user.

## Portkey passes the request when the check does not run

Seen in the gVisor run below, twice: with a config the gateway could not execute ("Error executing check") and with
the WARDEN gateway paused (webhook timeout after 3,000 ms), Portkey returned the model's answer with its
`send_email` call and HTTP 200, `deny` notwithstanding. A refusal only happens when the webhook answers
`verdict: false`. Run the WARDEN gateway next to Portkey, alert on its health, and check `hook_results` in your logs.

## Checked

- `test/gateway-portkey.test.ts` (6 tests): token required, requests and plain answers pass, a send is refused, a read
  passes in both response shapes, argument shapes, malformed arguments are refused.
- **For real, in gVisor (2026-12-05, competing-lab, every container `--runtime=runsc`):** the open-source Portkey
  gateway 1.15.2 (`portkeyai/gateway:latest`, digest `sha256:97f094d9…`), the WARDEN gateway installed from this
  package, and an OpenAI-compatible stand-in model that proposes one tool call. Model proposes `mcp__docs__search_docs`
  → 200 with the call, check `verdict: true`. Model proposes `mcp__mail__send_email` to an unconfirmed address →
  HTTP 446 `hooks_failed`, no tool call in the answer, WARDEN's reason (`unnamed_destination`) in `hook_results`.
  Transcript: `artifacts/gateways-gvisor-2026-12-05/portkey-run.txt` in the aicom monorepo.
