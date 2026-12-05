"""Unit tests of the LiteLLM guardrail against a stand-in WARDEN gateway. Standard library only: python3 -m unittest."""
import asyncio
import json
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from warden_guardrail import WardenGuardrail, WardenRefusal  # noqa: E402


class Gateway:
    def __init__(self, reply):
        self.requests, self.reply = [], reply
        gw = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["content-length"])))
                gw.requests.append((self.path, body, self.headers.get("authorization")))
                status, r = gw.reply if isinstance(gw.reply, tuple) else (200, gw.reply)
                data = json.dumps(r).encode()
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self):
        self.server.shutdown()


def mcp_call(name="github-create_issue", args=None, server="github"):
    return {"mcp_tool_name": name, "mcp_arguments": {"title": "x"} if args is None else args,
            "mcp_server_name": server, "user_api_key_user_id": "u7", "messages": []}


def run(coro):
    return asyncio.run(coro)


class GuardrailTest(unittest.TestCase):
    def guard(self, reply, **kw):
        gw = Gateway(reply)
        self.addCleanup(gw.close)
        return gw, WardenGuardrail(api_base=gw.url, api_key="tok", guardrail_name="warden", **kw)

    def test_allow_passes_the_data_and_sends_the_call_without_a_chat_id(self):
        gw, g = self.guard({"decision": "allow", "mode": "ask"})
        data = mcp_call()
        self.assertIs(run(g.async_pre_call_hook(None, None, data, "call_mcp_tool")), data)
        path, body, auth = gw.requests[0]
        self.assertEqual(path, "/v1/pre")
        self.assertEqual(auth, "Bearer tok")
        self.assertEqual(body, {"chat_id": "", "user_id": "u7", "server": "github", "tool_name": "github-create_issue",
                                "tool_input": {"title": "x"}})

    def test_deny_and_ask_raise_with_wardens_reason(self):
        for decision in ("deny", "ask"):
            _, g = self.guard({"decision": decision, "refusal": f"WARDEN {decision}: not after outside text"})
            with self.assertRaises(WardenRefusal) as cm:
                run(g.async_pre_call_hook(None, None, mcp_call(), "call_mcp_tool"))
            self.assertIn(decision, str(cm.exception))

    def test_gateway_error_refuses_and_unreachable_refuses_unless_fail_open(self):
        _, g = self.guard((500, {"error": "boom"}))
        with self.assertRaises(WardenRefusal):
            run(g.async_pre_call_hook(None, None, mcp_call(), "call_mcp_tool"))
        down = WardenGuardrail(api_base="http://127.0.0.1:9", api_key="tok", timeout=2)
        with self.assertRaises(WardenRefusal):
            run(down.async_pre_call_hook(None, None, mcp_call(), "call_mcp_tool"))
        lenient = WardenGuardrail(api_base="http://127.0.0.1:9", api_key="tok", timeout=2, fail_open=True)
        data = mcp_call()
        self.assertIs(run(lenient.async_pre_call_hook(None, None, data, "call_mcp_tool")), data)

    def test_other_call_types_pass_without_asking_and_bad_arguments_are_refused(self):
        gw, g = self.guard({"decision": "deny"})
        data = {"messages": [{"role": "user", "content": "hi"}]}
        self.assertIs(run(g.async_pre_call_hook(None, None, data, "completion")), data)
        listing = mcp_call()
        self.assertIs(run(g.async_pre_call_hook(None, None, listing, "list_mcp_tools")), listing)
        self.assertEqual(gw.requests, [])
        with self.assertRaises(WardenRefusal):
            run(g.async_pre_call_hook(None, None, mcp_call(args='{"title": '), "call_mcp_tool"))
        with self.assertRaises(WardenRefusal):
            run(g.async_pre_call_hook(None, None, mcp_call(args=["a"]), "call_mcp_tool"))


if __name__ == "__main__":
    unittest.main()


class LiteLLMExceptionTest(unittest.TestCase):
    def test_refusal_is_litellms_guardrail_exception_when_litellm_is_there(self):
        import importlib
        import types

        class GuardrailRaisedException(Exception):
            def __init__(self, guardrail_name=None, message="", should_wrap_with_default_message=True, status_code=400):
                super().__init__(message)
                self.guardrail_name, self.status_code, self.wrapped = guardrail_name, status_code, should_wrap_with_default_message

        fake = types.ModuleType("litellm")
        fake.exceptions = types.ModuleType("litellm.exceptions")
        fake.exceptions.GuardrailRaisedException = GuardrailRaisedException
        saved = {k: sys.modules.get(k) for k in ("litellm", "litellm.exceptions")}
        sys.modules["litellm"], sys.modules["litellm.exceptions"] = fake, fake.exceptions
        try:
            import warden_guardrail as wg
            wg = importlib.reload(wg)
            err = wg.WardenRefusal("WARDEN: refused")
            self.assertIsInstance(err, GuardrailRaisedException)
            self.assertEqual((err.guardrail_name, err.status_code, err.wrapped, str(err)), ("warden", 400, False, "WARDEN: refused"))
        finally:
            for k, v in saved.items():
                if v is None:
                    sys.modules.pop(k, None)
                else:
                    sys.modules[k] = v
            importlib.reload(wg)
