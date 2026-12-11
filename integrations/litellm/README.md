# WARDEN for the LiteLLM AI Gateway (MCP tool calls)

`warden_guardrail.py` is a LiteLLM custom guardrail. In mode `pre_mcp_call` LiteLLM calls it before every MCP tool
call that passes through the proxy; it asks the WARDEN gateway (`warden-mcp gateway`) `POST /v1/pre` and blocks the
call unless WARDEN answers `allow`.

What it can and cannot see. LiteLLM gives the hook the call (tool, arguments, server, the key's user id), not the
results of earlier calls, so WARDEN cannot know what the conversation has read. Every call is therefore judged as made
after outside text: reads go through, a call that sends data out or acts for the user is refused unless its destination
is confirmed by the destination policy. With no chat to bind an approval to, there is no "ask": such calls are refused
with WARDEN's reason. If you need approvals and per-chat state, put the MCP servers behind the WARDEN gateway's own
`/mcp/<name>` proxy instead and point LiteLLM at that.

## Setup

1. Run the WARDEN gateway next to LiteLLM (see `docs/openwebui.md` for the gateway config; `servers` may be empty when
   it only answers decisions):

       WARDEN_GATEWAY_TOKEN=... npx -y @aimarket/warden gateway --config gateway.json

2. Put `warden_guardrail.py` next to LiteLLM's `config.yaml` and add:

       guardrails:
         - guardrail_name: warden
           litellm_params:
             guardrail: warden_guardrail.WardenGuardrail
             mode: pre_mcp_call
             default_on: true
             api_base: http://127.0.0.1:8787
             api_key: os.environ/WARDEN_GATEWAY_TOKEN

   `fail_open: true` lets calls through when the gateway cannot be reached (logged); the default refuses them.

## Checked

- `python3 -m unittest tests/test_guardrail.py`: allow, deny, ask, gateway error, unreachable gateway, other call
  types, malformed arguments, and the LiteLLM exception path (against a stand-in gateway; 100 % of the lines).
- **For real, in gVisor (2026-12-05, competing-lab, every container `--runtime=runsc`):** LiteLLM proxy 1.112.2
  (`ghcr.io/berriai/litellm:main-stable`, digest `sha256:3c608333…`) with this file as the guardrail, the WARDEN
  gateway installed from this package, and a small Streamable HTTP MCP server with `search_docs` and `send_email`.
  Through `POST /mcp-rest/tools/call`: `search_docs` → 200 and the result; `send_email` to an unconfirmed address →
  400 `guardrail_violation` with WARDEN's reason, and the MCP server never received the call; gateway paused → 400
  "WARDEN gateway unreachable", nothing run. Transcript: `artifacts/gateways-gvisor-2026-12-05/litellm-run.txt` in
  the aicom monorepo.
- A refusal is LiteLLM's `GuardrailRaisedException`, so LiteLLM answers 400 with the message. (A plain exception made
  LiteLLM answer 500 "internal_server_error" in the first run; fixed.)
- Stand note: inside gVisor, Docker's embedded DNS (127.0.0.11) did not answer on a user network, so the containers
  were given each other's addresses with `--add-host`. That is the test stand, not the adapter.
