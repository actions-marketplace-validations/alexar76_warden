"""
title: WARDEN flow guard
author: AIMarket (alexar76)
version: 0.2.1
license: MIT
description: Tells the WARDEN gateway what happens in a chat (the user's own words, web search, documents, files, approval codes) so it can refuse a send or a destructive call made after the model read someone else's text; masks credentials (and personal data, when the gateway has it on) in what the model reads and shows the person the real values in the answer.
requirements:
"""
# Install: Admin Panel -> Functions -> Import (this one file) -> enable it and make it Global.
# Settings (Valves): gateway_url, token, approve_token. The gateway itself is `warden-mcp gateway --config gateway.json`.
#
# What this filter does, and nothing more (every decision is the gateway's):
# - inlet: if the user's last message is "<phrase> <CODE>", approves that code (/v1/approve); records the message as the
#   user's own words (/v1/prompt); records outside text this turn will read (/v1/source): web search, attached files,
#   knowledge collections, fetched pages.
# - inlet, masking (mask_messages, default on): the chat's text goes to the model with credentials replaced by placeholders
#   (WARDEN_SECRET_…), and personal data too when the gateway's mask config turns it on (/v1/mask). The table that links
#   a placeholder to its value stays in the gateway's memory.
# - request: masks the final text after Open WebUI adds retrieved file and web context, before each model call.
#   In document-edit mode, refuse the draft if a credential is found or the source cannot be checked.
# - outlet: records the sources the answer was built from (web pages it cites); with reveal_answers (default on) the
#   person sees the answer with personal data back in place of its placeholders (/v1/reveal); credentials stay masked.
# - built-in tools: the model's placeholders become real values for the tool (/v1/pre returns tool_input), and the
#   result reaches the model masked (/v1/post returns tool_response).
# - guard_builtin_tools (default on): wraps OpenWebUI's built-in and integrated terminal tools in the chat middleware.
#   Like @warden_guard for a Python tool, it calls /v1/pre before execution (a confirmation dialog for `ask`) and
#   /v1/post before returning the result. If get_builtin_tools is unavailable, the inlet still reports web search.
# An approval code is taken ONLY from the last message with role "user", never from model output or a document.

import asyncio
import io
import json
import re
import urllib.error
import urllib.request
from functools import wraps
from hashlib import sha256
from typing import Any, Optional
from uuid import uuid4
from xml.etree import ElementTree as ET
from zipfile import ZIP_DEFLATED, ZipFile

try:  # OpenWebUI ships pydantic; the fallback keeps the file importable in plain tests.
    from pydantic import BaseModel, Field
except ImportError:  # pragma: no cover
    class BaseModel:  # type: ignore
        def __init__(self, **kw):
            for k, v in type(self).__dict__.items():
                if not k.startswith("_") and not callable(v):
                    setattr(self, k, kw.get(k, v))

    def Field(default=None, **_kw):  # type: ignore
        return default


CODE = re.compile(r"^\s*(?P<phrase>[^\W\d_]{2,30})\s+(?P<code>[A-Za-z0-9]{4,8})\s*[.!]?\s*$", re.UNICODE)


class GatewayUnavailable(Exception):
    """The gateway could not be reached at all."""


class GatewayRefused(Exception):
    """The gateway answered with an error: whatever was asked is refused."""


# The Filter instance OpenWebUI created last (its valves are read at call time) and whether the wrap is in place.
_STATE = {"filter": None, "builtin_guard": False}
# Built-in tools that neither read outside text nor act: the only ones that run when the gateway cannot be reached.
SAFE_BUILTIN = {"get_current_timestamp", "calculate_timestamp", "ask_user", "view_skill"}
TERMINAL_DOCUMENT_TOOL = "warden_create_docx"
DOCX_MIME = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"


def _jsonable(v: Any) -> Any:
    try:
        json.dumps(v)
        return v
    except (TypeError, ValueError):
        return str(v)


def _wrap_tool(name: str, fn, extra_params: dict, policy_name: str, terminal_document: bool = False):
    # Preserve the callable's signature without copying OpenWebUI's __function__ / __extra_params__.
    # The middleware would otherwise rebuild the callable from those fields and drop the guard.
    @wraps(fn, updated=())
    async def guarded(*args, **kwargs):
        f = _STATE["filter"]
        if f is None or not f.valves.guard_builtin_tools:
            if terminal_document:
                return {"error": "The WARDEN DOCX tool requires the active Filter."}
            return await fn(*args, **kwargs)
        meta = (extra_params or {}).get("__metadata__") or {}
        user = (extra_params or {}).get("__user__") or {}
        who = {"chat_id": str(meta.get("chat_id") or (extra_params or {}).get("__chat_id__") or ""), "user_id": str(user.get("id") or "")}
        call = {**who, "server": "builtin", "tool_name": policy_name, "tool_input": {k: _jsonable(v) for k, v in kwargs.items() if not k.startswith("__")}}
        if terminal_document:
            if not f.valves.enable_terminal_docx or not who["user_id"] or not who["chat_id"]:
                return {"error": "The WARDEN DOCX tool requires an authenticated chat and an enabled Filter."}
            call["terminal_document"] = True
        event_call = (extra_params or {}).get("__event_call__")
        emitter = (extra_params or {}).get("__event_emitter__")
        try:
            pre = await f._call("/v1/pre", call)
            if pre.get("decision") == "ask" and event_call and pre.get("code"):
                answer = await event_call({"type": "confirmation", "data": {
                    "title": f"WARDEN: подтвердите {name}",
                    "message": f"{pre.get('message', '')}\n\nАргументы:\n```\n{pre.get('preview', '')}\n```"}})
                if answer is True or answer is False:
                    await f._call("/v1/approve", {**who, "code": pre["code"], "approved": answer}, approve=True)
                    if answer is False:
                        return f"Refused: the user declined {name} in the WARDEN confirmation."
                    pre = await f._call("/v1/pre", call)
                # No dialog answer (no browser session): the refusal below carries the code for the person to type.
            if pre.get("decision") != "allow":
                return pre.get("refusal") or "Refused by the WARDEN flow guard."
            if terminal_document and pre.get("terminalDocument") is not True:
                return {"error": "The WARDEN gateway did not authorize the fixed DOCX operation."}
            if isinstance(pre.get("tool_input"), dict):
                # The model passed placeholders; the tool gets the real values the masking policy allows.
                kwargs = {**kwargs, **{k: v for k, v in pre["tool_input"].items() if not k.startswith("__")}}
        except GatewayRefused as e:
            return f"Refused by WARDEN ({e}): {name} was not run."
        except GatewayUnavailable as e:
            safe = policy_name in SAFE_BUILTIN
            await f._warn(emitter, f"WARDEN недоступен ({e}): {name} {'выполнен без проверки' if safe else 'не выполнен'}")
            if not safe:
                return f"Refused: the WARDEN gateway is unavailable ({e}), so {name} cannot be checked."
            return await fn(*args, **kwargs)
        error = False
        try:
            result = await fn(*args, **kwargs)
        except Exception as e:  # recorded like any other result, then raised as OpenWebUI expects
            error, result = True, e
        # OpenWebUI pairs the terminal's payload with non-JSON HTTP headers.
        # Inspect and mask the payload, then return the original headers to OpenWebUI.
        terminal_response = policy_name.startswith("terminal:") and isinstance(result, tuple) and len(result) == 2
        payload = result[0] if terminal_response else result
        tool_error = error or (terminal_response and isinstance(payload, dict) and "error" in payload)
        try:
            out = await f._call("/v1/post", {**call, "tool_response": _jsonable(payload) if not error else f"{type(result).__name__}: {result}", "tool_error": tool_error})
        except (GatewayUnavailable, GatewayRefused) as e:
            await f._warn(emitter, f"WARDEN недоступен ({e}): результат {name} не записан")
            return f"Result withheld: the WARDEN gateway could not record it ({e})."
        if error:
            raise result
        if out.get("withhold"):
            return f"Tool result withheld by WARDEN: it reads as instructions to the model ({', '.join(out.get('codes') or [])})."
        if "tool_response" in out:
            # Masked by the gateway: the model reads placeholders, never the credentials or personal data in the result.
            result = (out["tool_response"], result[1]) if terminal_response else out["tool_response"]
        if isinstance(result, str):
            notice, note = out.get("notice"), out.get("flowNote")
            return "\n\n".join(x for x in (notice, result, f"[WARDEN] {note}" if note else None, out.get("mask_note")) if x)
        return result

    guarded.__warden_guarded__ = True
    return guarded


def _guard_tools(tools, extra_params: dict, prefix: str = "") -> None:
    for name, tool in (tools or {}).items():
        if isinstance(tool, dict) and callable(tool.get("callable")) and not getattr(tool["callable"], "__warden_guarded__", False):
            tool["callable"] = _wrap_tool(name, tool["callable"], extra_params, prefix + name)


def _render_docx(content: str) -> bytes:
    """Render plain text without loading templates, creating links or executing code."""
    if not isinstance(content, str) or not content.strip() or re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]", content):
        raise ValueError("Invalid document text.")
    if len(content.encode("utf-16-le")) > 96_000:
        raise ValueError("Document text exceeds 48,000 characters.")
    document = ET.Element("w:document", {"xmlns:w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main"})
    body = ET.SubElement(document, "w:body")
    for line in content.splitlines():
        run = ET.SubElement(ET.SubElement(body, "w:p"), "w:r")
        for i, part in enumerate(line.split("\t")):
            if i:
                ET.SubElement(run, "w:tab")
            ET.SubElement(run, "w:t", {"xml:space": "preserve"}).text = part
    result = io.BytesIO()
    with ZipFile(result, "w", ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml",
                         '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                         '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                         '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
                         '</Types>')
        archive.writestr("_rels/.rels",
                         '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                         '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
                         '</Relationships>')
        archive.writestr("word/document.xml", ET.tostring(document, encoding="utf-8", xml_declaration=True))
    return result.getvalue()


async def _store_terminal_docx(request, terminal_id, user, extra_params, document: bytes) -> str:
    from aiohttp import ClientSession, ClientTimeout, FormData
    from open_webui.utils.terminals import get_terminal_request_info

    chat_id = (extra_params.get("__metadata__") or {}).get("chat_id")
    if not chat_id or not user.id:
        raise ValueError("A chat and an authenticated user are required.")
    # Pass only the registered terminal selector. In particular, omit client-supplied direct servers.
    info = await get_terminal_request_info(request, user, {"terminal_id": terminal_id, "chat_id": chat_id}, extra_params)
    if not info or not info[0] or info[1].get("X-User-Id") != user.id:
        raise ValueError("The user's terminal connection is unavailable.")
    base, headers, cookies = info
    headers = {key: value for key, value in headers.items() if key.lower() != "content-type"}
    user_name = re.sub(r"[^a-z0-9]", "", user.id.lower())
    user_name = user_name[:8] if len(user_name) >= 4 else sha256(user.id.encode()).hexdigest()[:8]
    home = "/home/" + ("u" if user_name[0].isdigit() else "") + user_name
    filename = f"document-{uuid4().hex}.docx"
    expected = f"{home}/{filename}"
    async with ClientSession(timeout=ClientTimeout(total=15), headers=headers, cookies=cookies) as client:
        # Refuse shared homes and terminals that do not report the authenticated user's home.
        async with client.get(base + "/files/cwd", allow_redirects=False) as response:
            if response.status != 200 or (await response.json()).get("home") != home:
                raise ValueError("The terminal did not confirm the user's private home directory.")
        data = FormData()
        data.add_field("file", document, filename=filename, content_type=DOCX_MIME)
        async with client.post(base + "/files/upload", params={"directory": home}, data=data, allow_redirects=False) as response:
            if response.status != 200 or (await response.json()).get("path") != expected:
                raise ValueError("The terminal did not confirm the document upload.")
    return expected


def _terminal_document(request, terminal_id, user, extra_params) -> dict:
    async def create(content: str) -> dict:
        try:
            document = _render_docx(content)
        except ValueError as e:
            return {"error": str(e)}
        try:
            return {"path": await _store_terminal_docx(request, terminal_id, user, extra_params, document)}
        except Exception:
            return {"error": "The document upload could not be confirmed."}

    return {
        "tool_id": f"terminal:{terminal_id}",
        "callable": create,
        "type": "terminal",
        "spec": {
            "name": TERMINAL_DOCUMENT_TOOL,
            "description": "Create a new DOCX in the user's private terminal home from plain text. Use display_file with the returned path to deliver it.",
            "parameters": {
                "type": "object",
                "properties": {"content": {"type": "string", "description": "Document text. Separate paragraphs with newlines."}},
                "required": ["content"],
                "additionalProperties": False,
            },
        },
    }


def install_builtin_guard() -> bool:
    """Wrap the middleware's tool factories, including on versions with integrated terminals."""
    try:
        import open_webui.utils.middleware as mw  # noqa: PLC0415 - only inside OpenWebUI
    except Exception:
        return False
    builtin = getattr(mw, "get_builtin_tools", None)
    if callable(builtin):
        original_builtin = getattr(builtin, "__warden_original__", builtin)

        async def get_builtin_tools(request, extra_params, *args, **kwargs):
            tools = await original_builtin(request, extra_params, *args, **kwargs)
            _guard_tools(tools, extra_params)
            return tools

        get_builtin_tools.__warden_original__ = original_builtin
        mw.get_builtin_tools = get_builtin_tools

    terminal = getattr(mw, "get_terminal_tools", None)
    if callable(terminal):
        original_terminal = getattr(terminal, "__warden_original__", terminal)

        async def get_terminal_tools(request, terminal_id, user, extra_params, *args, **kwargs):
            result = await original_terminal(request, terminal_id, user, extra_params, *args, **kwargs)
            tools = result[0] if isinstance(result, tuple) else result
            # Include the connection in the tool identity so approval for one terminal cannot authorize another.
            connection = sha256(terminal_id.encode()).hexdigest()[:24]
            context = {**extra_params, "__user__": {"id": user.id}}
            if isinstance(tools, dict):
                tools.pop(TERMINAL_DOCUMENT_TOOL, None)
                f = _STATE["filter"]
                if f and f.valves.guard_builtin_tools and f.valves.enable_terminal_docx and "write_file" in tools:
                    document = _terminal_document(request, terminal_id, user, context)
                    document["callable"] = _wrap_tool(
                        TERMINAL_DOCUMENT_TOOL, document["callable"], context, f"terminal:{connection}:{TERMINAL_DOCUMENT_TOOL}",
                        terminal_document=True,
                    )
                    tools[TERMINAL_DOCUMENT_TOOL] = document
            _guard_tools(tools, context, f"terminal:{connection}:")
            return result

        get_terminal_tools.__warden_original__ = original_terminal
        mw.get_terminal_tools = get_terminal_tools
    _STATE["builtin_guard"] = callable(builtin)
    return _STATE["builtin_guard"]


def _post(url: str, token: str, body: dict, timeout: float) -> dict:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"content-type": "application/json", "authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        try:
            detail = json.loads(e.read().decode()).get("error", "")
        except Exception:
            detail = ""
        raise GatewayRefused(f"HTTP {e.code} {detail}".strip()) from None
    except Exception as e:  # connection refused, timeout, bad JSON
        raise GatewayUnavailable(type(e).__name__) from None


def _text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(p.get("text", "") for p in content if isinstance(p, dict) and p.get("type") == "text")
    return ""


def last_user_text(messages: Any) -> str:
    for m in reversed(messages if isinstance(messages, list) else []):
        if isinstance(m, dict) and m.get("role") == "user":
            return _text(m.get("content"))
    return ""


def approval_code(text: str, phrases: list) -> Optional[str]:
    m = CODE.match(text or "")
    if not m or m.group("phrase").lower() not in phrases:
        return None
    return m.group("code").upper()


def file_sources(files: Any) -> list:
    """(kind, name, url) for each attached file, knowledge collection or fetched page."""
    out = []
    for f in files if isinstance(files, list) else []:
        if not isinstance(f, dict):
            continue
        t = f.get("type") or ""
        name = str(f.get("name") or (f.get("file") or {}).get("filename") or f.get("id") or "")[:500]
        url = f.get("url") if isinstance(f.get("url"), str) else ""
        if t in ("web", "url") or (url and re.match(r"^https?://", url) and t not in ("file", "collection")):
            out.append(("url", name, url))
        elif t == "collection" or f.get("collection_names") or f.get("legacy"):
            out.append(("knowledge", name, ""))
        else:
            out.append(("file", name, ""))
    return out


def _document_edit(meta: dict) -> bool:
    features = meta.get("features")
    return isinstance(features, dict) and features.get("warden_document_edit") is True


def _edit_file_id(meta: dict) -> str:
    files = meta.get("files")
    if not isinstance(files, list) or len(files) != 1 or not isinstance(files[0], dict):
        raise RuntimeError("source_check_unavailable")
    file = files[0]
    file_id = file.get("id")
    if (file.get("type") != "file" or file.get("context") != "full" or "file" in file or
            not isinstance(file_id, str) or not file_id):
        raise RuntimeError("source_check_unavailable")
    return file_id


def _edit_source_text(meta: dict, file_id: str) -> str:
    # Open WebUI full-context retrieval returns one document for the stored file.
    sources = meta.get("sources")
    if not isinstance(sources, list) or len(sources) != 1 or not isinstance(sources[0], dict):
        raise RuntimeError("source_check_unavailable")
    source = sources[0]
    ref, documents = source.get("source"), source.get("document")
    if (not isinstance(ref, dict) or ref.get("type") != "file" or ref.get("id") != file_id or
            not isinstance(documents, list) or len(documents) != 1 or
            not isinstance(documents[0], str) or not documents[0].strip()):
        raise RuntimeError("source_check_unavailable")
    return documents[0]


def answer_sources(messages: Any) -> list:
    """Web URLs the last assistant message cites (OpenWebUI `sources`)."""
    for m in reversed(messages if isinstance(messages, list) else []):
        if isinstance(m, dict) and m.get("role") == "assistant":
            urls = []
            for s in m.get("sources") or []:
                if not isinstance(s, dict):
                    continue
                for meta in s.get("metadata") or []:
                    u = meta.get("source") if isinstance(meta, dict) else None
                    if isinstance(u, str) and re.match(r"^https?://", u):
                        urls.append(u)
                u = (s.get("source") or {}).get("url") if isinstance(s.get("source"), dict) else None
                if isinstance(u, str) and re.match(r"^https?://", u):
                    urls.append(u)
            return list(dict.fromkeys(urls))[:50]
    return []


class Filter:
    class Valves(BaseModel):
        gateway_url: str = Field(default="http://127.0.0.1:8787", description="WARDEN gateway base URL")
        token: str = Field(default="", description="Gateway bearer token (WARDEN_GATEWAY_TOKEN)")
        approve_token: str = Field(default="", description="Token for /v1/approve if the gateway sets approveTokenEnv; else leave empty")
        approve_phrases: str = Field(default="подтверждаю,approve", description="Words the user types before an approval code")
        guard_builtin_tools: bool = Field(default=True, description="Check OpenWebUI's built-in and integrated terminal tools with WARDEN before and after each chat tool call")
        enable_terminal_docx: bool = Field(default=False, description="Offer a plain-text DOCX tool for registered Open Terminal servers with private user home directories")
        native_tools_read_outside_text: bool = Field(default=False, description="Treat every chat whose model may call OpenWebUI's built-in web/knowledge tools as having read outside text (only needed when guard_builtin_tools is off)")
        mask_messages: bool = Field(default=True, description="Mask credentials (and enabled personal data) in messages and retrieved context before model calls")
        mask_fail_closed: bool = Field(default=False, description="Stop all model requests when masking fails. Requests with retrieved context or attachments stop regardless of this setting.")
        reveal_answers: bool = Field(default=True, description="Show the person the answer with personal data back in place of its placeholders (credentials stay masked)")
        timeout_seconds: float = Field(default=5.0, description="Per request to the gateway")
        priority: int = Field(default=-100, description="Run before other filters")

    def __init__(self):
        self.valves = self.Valves()
        _STATE["filter"] = self
        install_builtin_guard()

    async def _call(self, path: str, body: dict, approve: bool = False) -> dict:
        token = (self.valves.approve_token or self.valves.token) if approve else self.valves.token
        url = self.valves.gateway_url.rstrip("/") + path
        return await asyncio.to_thread(_post, url, token, body, float(self.valves.timeout_seconds))

    async def _warn(self, emitter, text: str) -> None:
        if emitter:
            try:
                await emitter({"type": "status", "data": {"description": text, "done": True}})
            except Exception:
                pass

    async def _approve(self, who: dict, code: str, event_call, emitter) -> None:
        """The person typed an approval code. Show them what it approves (OpenWebUI's dialog when there is one), then answer."""
        peek = await self._call("/v1/approve", {**who, "code": code, "peek": True}, approve=True)
        if not peek.get("ok"):
            await self._warn(emitter, "WARDEN: код не подошёл или устарел")
            return
        tool, preview = peek.get("tool", ""), peek.get("preview", "")
        # The typed code is the person's answer; the dialog only lets them take it back. Only an explicit Cancel declines:
        # without a browser session OpenWebUI answers the dialog with an error object, which is not a "no".
        approved = True
        if event_call:
            try:
                answer = await event_call({"type": "confirmation", "data": {
                    "title": f"WARDEN: подтвердить {tool}?",
                    "message": f"Код {code} разрешит один вызов {tool} с этими аргументами:\n```\n{preview}\n```"}})
            except Exception:
                answer = None
            if answer is False:
                approved = False
        r = await self._call("/v1/approve", {**who, "code": code, "approved": approved}, approve=True)
        if r.get("ok") and approved:
            await self._warn(emitter, f"WARDEN: подтверждён один вызов {tool}: {preview[:300]}")
        elif r.get("ok"):
            await self._warn(emitter, f"WARDEN: вызов {tool} отклонён")
        else:
            await self._warn(emitter, "WARDEN: код не подошёл или устарел")

    async def inlet(self, body: dict, __user__: Optional[dict] = None, __metadata__: Optional[dict] = None,
                    __event_emitter__=None, __event_call__=None) -> dict:
        meta = __metadata__ or {}
        chat_id = str(meta.get("chat_id") or body.get("chat_id") or "")
        user_id = str((__user__ or {}).get("id") or "")
        document_edit = _document_edit(meta)
        if document_edit:
            _edit_file_id(meta)
            if not (chat_id and user_id and self.valves.mask_messages):
                raise RuntimeError("source_check_unavailable")
        if not chat_id:
            # No chat id: the gateway judges this chat's proxied tool calls as made after outside text.
            return body
        who = {"chat_id": chat_id, "user_id": user_id}
        text = last_user_text(body.get("messages"))
        phrases = [p.strip().lower() for p in self.valves.approve_phrases.split(",") if p.strip()]
        try:
            code = approval_code(text, phrases)
            if code:
                await self._approve(who, code, __event_call__, __event_emitter__)
        except (GatewayUnavailable, GatewayRefused) as e:
            await self._warn(__event_emitter__, f"WARDEN: код не принят ({e})")
        first = False
        try:
            if text:
                first = bool((await self._call("/v1/prompt", {**who, "prompt": text})).get("first"))
        except (GatewayUnavailable, GatewayRefused) as e:
            # Not recorded as the person's words: later destinations they named are judged as unnamed (stricter).
            await self._warn(__event_emitter__, f"WARDEN недоступен ({e}): сообщение не записано")
        _STATE["filter"] = self
        native = (meta.get("params") or {}).get("function_calling") != "legacy"
        guarded = self.valves.guard_builtin_tools and _STATE["builtin_guard"]
        features = body.get("features") or meta.get("features") or {}
        sources = []
        # A chat the gateway has no state for (new to it, removed after retention, older than the install) but with earlier
        # messages: what those messages brought in is unknown, so it counts as outside text.
        history = [m for m in (body.get("messages") or [])[:-1] if isinstance(m, dict) and m.get("role") in ("user", "assistant")]
        if first and history:
            sources.append({"kind": "other", "name": "earlier messages of this chat"})
        # In native function calling a guarded search_web records what it really read, when it reads it; the legacy mode
        # searches before the model runs and puts the results into its prompt.
        if features.get("web_search") and not (native and guarded):
            sources.append({"kind": "web_search", "query": text[:2000]})
        for kind, name, url in file_sources(body.get("files") or meta.get("files")):
            sources.append({"kind": kind, "name": name, **({"url": url} if url else {})})
        if self.valves.native_tools_read_outside_text and native and not guarded:
            sources.append({"kind": "other", "name": "built-in tools"})
        failed = None
        history_failed = False
        for src in sources:
            try:
                await self._call("/v1/source", {**who, **src})
            except (GatewayUnavailable, GatewayRefused) as e:
                failed = e
                history_failed = history_failed or src.get("name") == "earlier messages of this chat"
        if history_failed:
            # The chat's earlier messages are outside text WARDEN could not record: the model gets this message without
            # them (system prompt and the person's last message only).
            msgs = body.get("messages") or []
            body["messages"] = [m for m in msgs[:-1] if isinstance(m, dict) and m.get("role") == "system"] + msgs[-1:]
            await self._warn(__event_emitter__, f"WARDEN недоступен ({failed}): ранние сообщения чата не переданы модели")
        if failed:
            if document_edit:
                raise RuntimeError("source_check_unavailable")
            # Outside text that WARDEN could not record must not reach the model: this message goes without its web
            # search and files.
            body.pop("files", None)
            if isinstance(meta.get("files"), list):
                meta["files"] = []
            if isinstance(body.get("metadata"), dict):
                body["metadata"].pop("files", None)
            if isinstance(body.get("features"), dict):
                body["features"]["web_search"] = False
            await self._warn(__event_emitter__, f"WARDEN недоступен ({failed}): веб-поиск и файлы для этого сообщения отключены")
        if self.valves.mask_messages:
            await self._mask_messages(who, body, __event_emitter__)
        return body

    async def request(self, body: dict, __user__: Optional[dict] = None, __metadata__: Optional[dict] = None,
                      __event_emitter__=None) -> dict:
        payload_meta = body.get("metadata") or {}
        meta = __metadata__ if __metadata__ is not None else payload_meta
        document_edit = _document_edit(meta)
        if not self.valves.mask_messages:
            if document_edit:
                raise RuntimeError("source_check_unavailable")
            return body
        who = {
            "chat_id": str(meta.get("chat_id") or payload_meta.get("chat_id") or body.get("chat_id") or ""),
            "user_id": str((__user__ or {}).get("id") or ""),
        }
        has_context = any(data.get("files") or data.get("sources") for data in (meta, payload_meta, body))
        edit_source = None
        if document_edit:
            if not (who["chat_id"] and who["user_id"]):
                raise RuntimeError("source_check_unavailable")
            edit_source = _edit_source_text(meta, _edit_file_id(meta))
        # Open WebUI can put retrieved text in a user or system message. Neither role
        # establishes its origin. Keep origins already recorded by the inlet and tool guards.
        await self._mask_messages(who, body, __event_emitter__, final_request=True,
                                  require_masking=has_context, edit_source=edit_source)
        if document_edit and __event_emitter__:
            await __event_emitter__({"type": "status", "data": {
                "action": "warden_document_edit", "code": "source_checked", "done": True, "hidden": True}})
        return body

    async def _mask_messages(self, who: dict, body: dict, emitter, *, final_request: bool = False,
                             require_masking: bool = False, edit_source: Optional[str] = None) -> None:
        """Replace credentials (and personal data, when on) in the text of every message with the gateway's placeholders.

        Only text: an image part's data URL is not text and is left alone. The person's own messages are masked with origin
        `user` (their personal data may go to any tool, a key they typed only where the policy names); every other message
        is history, whose known values keep the origins they had."""
        slots = []  # (message, part index or None, role)
        for m in body.get("messages") or []:
            if not isinstance(m, dict):
                continue
            content = m.get("content")
            if isinstance(content, str) and content:
                slots.append((m, None, m.get("role")))
            elif isinstance(content, list):
                for i, part in enumerate(content):
                    if isinstance(part, dict) and part.get("type") == "text" and isinstance(part.get("text"), str) and part["text"]:
                        slots.append((m, i, m.get("role")))
        def text_of(slot):
            m, i, _ = slot
            return m["content"] if i is None else m["content"][i]["text"]

        def set_text(slot, value):
            m, i, _ = slot
            if i is None:
                m["content"] = value
            else:
                m["content"][i] = {**m["content"][i], "text": value}

        if edit_source is not None and not any(edit_source in text_of(slot) for slot in slots):
            raise RuntimeError("source_check_unavailable")
        if not slots:
            return

        if final_request:
            groups = [({"server": "openwebui-chat"}, slots)]
        else:
            groups = [
                ({"origin": "user"}, [s for s in slots if s[2] == "user"]),
                ({"server": "openwebui-chat"}, [s for s in slots if s[2] != "user"]),
            ]
        try:
            for origin, group in groups:
                if not group:
                    continue
                args = {**who, **origin, "value": [text_of(s) for s in group], "history": True}
                if edit_source is not None:
                    args["require_credentials"] = True
                r = await self._call("/v1/mask", args)
                values = r.get("value") if isinstance(r, dict) else None
                total = r.get("total") if isinstance(r, dict) else None
                if (not isinstance(values, list) or len(values) != len(group) or
                        not all(isinstance(value, str) for value in values) or type(total) is not int or total < 0):
                    raise GatewayRefused("invalid masking response")
                if edit_source is not None:
                    counts = r.get("counts")
                    if (r.get("credentials_checked") is not True or not isinstance(counts, dict) or
                            any(type(n) is not int or n < 0 for n in counts.values()) or sum(counts.values()) != total):
                        raise GatewayRefused("credential check unavailable")
                    if counts.get("SECRET", 0):
                        raise RuntimeError("secret_in_source")
                if total:
                    for s, v in zip(group, values):
                        set_text(s, v)
        except (GatewayUnavailable, GatewayRefused):
            if edit_source is not None:
                raise RuntimeError("source_check_unavailable") from None
            if require_masking or self.valves.mask_fail_closed:
                raise RuntimeError("WARDEN could not mask this request. It was not sent to the model.") from None
            await self._warn(emitter, "WARDEN не смог замаскировать текст. Запрос продолжится без этой проверки.")

    async def outlet(self, body: dict, __user__: Optional[dict] = None, __metadata__: Optional[dict] = None,
                     __event_emitter__=None) -> dict:
        meta = __metadata__ or {}
        chat_id = str(meta.get("chat_id") or body.get("chat_id") or "")
        user_id = str((__user__ or {}).get("id") or "")
        if not chat_id:
            return body
        try:
            for url in answer_sources(body.get("messages")):
                await self._call("/v1/source", {"chat_id": chat_id, "user_id": user_id, "kind": "url", "url": url[:4000]})
        except (GatewayUnavailable, GatewayRefused) as e:
            await self._warn(__event_emitter__, f"WARDEN недоступен ({e})")
        if self.valves.reveal_answers:
            # The answer the person reads: personal data back in place of its placeholders (the gateway keeps credentials
            # masked). The next turn sends this text to the model again, and the inlet masks it again.
            msgs = [m for m in (body.get("messages") or []) if isinstance(m, dict)]
            last = msgs[-1] if msgs else None
            if last and last.get("role") == "assistant" and isinstance(last.get("content"), str) and "warden_" in last["content"].lower():
                try:
                    r = await self._call("/v1/reveal", {"chat_id": chat_id, "user_id": user_id, "text": last["content"]})
                    if isinstance(r.get("text"), str):
                        last["content"] = r["text"]
                except (GatewayUnavailable, GatewayRefused):
                    pass  # the person sees placeholders; nothing is lost
        return body
