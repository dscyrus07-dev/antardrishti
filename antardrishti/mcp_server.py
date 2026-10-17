"""A compact Model Context Protocol server over stdio.

Design rules, chosen from what breaks agent clients in practice:

* few tools, each answering a real analyst question;
* flat input schemas (string / integer / boolean, string enums only) with no
  ``$ref``, ``const``, ``oneOf`` or output schemas, so every client accepts them;
* every result is compact JSON, paginated, and capped in size;
* any tool accepts a file path as ``target``, so no setup call is required.
"""

from __future__ import annotations

import json
import os
import sys
import traceback
from typing import Any, Callable

from . import __version__
from .binary import LoadError
from .project import AntardrishtiError, Project, Session
from .search import PatternError

PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
MAX_CHARS = int(os.environ.get("ANTARDRISHTI_MCP_MAX_CHARS", "24000"))

INSTRUCTIONS = (
    "Antardrishti analyzes native binaries (PE, ELF, Mach-O, raw code) locally without IDA/Ghidra. "
    "Start with triage(target=<path>), then list_functions / get_function(view=pseudo|asm) / xrefs / "
    "trace_feature to follow a behavior from a string or API to the code that implements it. "
    "Rename functions with annotate as you learn; names persist across sessions."
)


def _s(desc: str, enum: list[str] | None = None) -> dict[str, Any]:
    d: dict[str, Any] = {"type": "string", "description": desc}
    if enum:
        d["enum"] = enum
    return d


def _i(desc: str) -> dict[str, Any]:
    return {"type": "integer", "description": desc}


def _b(desc: str) -> dict[str, Any]:
    return {"type": "boolean", "description": desc}


TARGET = _s("Path to the binary, or the id returned by triage/open_binary")
FUNC = _s("Function name (main, sub_401000, a renamed name) or address (0x401000)")

TOOLS: list[dict[str, Any]] = [
    {
        "name": "triage",
        "description": "Start here. Evidence-led investigation guide plus format, hashes, sections, hardening, imports, algorithms and strings. Use brief=true for only the overview, findings, caveats and suggested next steps.",
        "inputSchema": {"type": "object", "properties": {"target": TARGET, "brief": _b("Return a compact investigation brief (default false)"), "arch": _s("Only for raw code: x86, x64, arm, arm64, mips, ppc, riscv64"), "base": _s("Only for raw code: load address, e.g. 0x1000")}, "required": ["target"]},
    },
    {
        "name": "list_functions",
        "description": "List discovered functions with size, complexity and call counts. Filter by name substring/regex; sort to find the biggest or most-called code.",
        "inputSchema": {"type": "object", "properties": {"target": TARGET, "query": _s("Name substring or regex"), "sort": _s("Ordering", ["address", "size", "complexity", "calls", "callers", "name"]), "offset": _i("Pagination offset"), "limit": _i("Max rows (default 40)")}, "required": ["target"]},
    },
    {
        "name": "get_function",
        "description": "Inspect one function. view=summary: callers, callees, strings and data it uses. view=pseudo: C-like pseudocode (x86/x64). view=asm: annotated disassembly. view=cfg: basic blocks and edges. view=all: everything.",
        "inputSchema": {"type": "object", "properties": {"target": TARGET, "function": FUNC, "view": _s("What to return (default summary)", ["summary", "pseudo", "asm", "cfg", "all"])}, "required": ["target", "function"]},
    },
    {
        "name": "xrefs",
        "description": "Cross-references. direction=to: who calls/reads this function, import, string or address. direction=from: everything a function calls and references.",
        "inputSchema": {"type": "object", "properties": {"target": TARGET, "address": _s("Function name, import name, or address"), "direction": _s("Default to", ["to", "from"])}, "required": ["target", "address"]},
    },
    {
        "name": "list_strings",
        "description": "Strings (ASCII/UTF-16) with categories (url, ipv4, domain, email, registry, windows_path, unix_path, guid, format_string, source_path, version, base64_blob) and the functions that use them.",
        "inputSchema": {"type": "object", "properties": {"target": TARGET, "query": _s("Substring or regex"), "category": _s("Only this category"), "referenced_only": _b("Only strings referenced by code"), "offset": _i("Pagination offset"), "limit": _i("Max rows (default 40)")}, "required": ["target"]},
    },
    {
        "name": "list_imports",
        "description": "Imported APIs grouped into feature areas (file, network, registry, crypto, ui, process_thread, memory, dynamic_loading, clipboard, input_capture, services, ...), or exports with exports=true.",
        "inputSchema": {"type": "object", "properties": {"target": TARGET, "query": _s("Name or library substring"), "area": _s("Only this feature area"), "exports": _b("List exports instead of imports"), "offset": _i("Pagination offset"), "limit": _i("Max rows (default 100)")}, "required": ["target"]},
    },
    {
        "name": "trace_feature",
        "description": "Follow a behavior: find functions that use a string or API matching the query (e.g. 'password', 'CreateFile', 'http') and the call path that reaches each from main/entry/exports.",
        "inputSchema": {"type": "object", "properties": {"target": TARGET, "query": _s("Text to look for in strings, API names and function names")}, "required": ["target", "query"]},
    },
    {
        "name": "call_graph",
        "description": "Callees (or callers) of a function to a chosen depth, as caller->callee edges.",
        "inputSchema": {"type": "object", "properties": {"target": TARGET, "function": FUNC, "depth": _i("1-6, default 2"), "direction": _s("Default callees", ["callees", "callers"])}, "required": ["target", "function"]},
    },
    {
        "name": "search",
        "description": "Search the file: kind=hex ('48 8B ?? 05', nibbles '4?', gaps '[2-4]'), text (ASCII+UTF-16), regex, value (integer in any width/endianness), insn (regex over disassembly, e.g. 'rdtsc|cpuid').",
        "inputSchema": {"type": "object", "properties": {"target": TARGET, "pattern": _s("What to find"), "kind": _s("Pattern type (default hex)", ["hex", "text", "regex", "value", "insn"]), "nocase": _b("Case-insensitive text/regex"), "limit": _i("Max hits (default 50)")}, "required": ["target", "pattern"]},
    },
    {
        "name": "read_memory",
        "description": "Read bytes at a virtual address as a hex dump, disassembly, or a C string.",
        "inputSchema": {"type": "object", "properties": {"target": TARGET, "address": _s("Address or symbol"), "length": _i("Bytes to read (default 128, max 4096)"), "format": _s("Default hex", ["hex", "asm", "string"])}, "required": ["target", "address"]},
    },
    {
        "name": "annotate",
        "description": "Rename a function and/or attach a comment. Names and comments persist and appear in pseudocode, listings and later sessions. Empty string removes.",
        "inputSchema": {"type": "object", "properties": {"target": TARGET, "address": _s("Function name or address"), "name": _s("New name (identifier)"), "comment": _s("Comment text")}, "required": ["target", "address"]},
    },
    {
        "name": "diff_binaries",
        "description": "Compare two versions of a program function by function: identical, changed (with similarity, added/removed calls, strings and constants), added and removed functions.",
        "inputSchema": {"type": "object", "properties": {"old": _s("Path or id of the old version"), "new": _s("Path or id of the new version"), "limit": _i("Max rows per list (default 40)")}, "required": ["old", "new"]},
    },
]


class Server:
    def __init__(self, project: Project | None = None):
        self.project = project or Project()
        self.handlers: dict[str, Callable[[dict[str, Any]], Any]] = {
            "triage": self.t_triage,
            "list_functions": self.t_functions,
            "get_function": self.t_function,
            "xrefs": self.t_xrefs,
            "list_strings": self.t_strings,
            "list_imports": self.t_imports,
            "trace_feature": self.t_trace,
            "call_graph": self.t_callgraph,
            "search": self.t_search,
            "read_memory": self.t_read,
            "annotate": self.t_annotate,
            "diff_binaries": self.t_diff,
        }

    # ------------------------------------------------------------- tool impls
    def _session(self, args: dict[str, Any]) -> Session:
        target = str(args.get("target", "")).strip()
        if not target:
            raise AntardrishtiError("target is required: pass a file path or an id from triage")
        if os.path.isfile(target):
            base = args.get("base")
            return self.project.open(target, arch=args.get("arch") or None, base=int(base, 0) if isinstance(base, str) and base else None)
        return self.project.get(target)

    def t_triage(self, a: dict[str, Any]) -> Any:
        if a.get("brief"):
            return self._session(a).brief()
        t = self._session(a).triage()
        t["algorithms"] = [{k: v for k, v in x.items() if k != "evidence"} for x in t["algorithms"]]
        t.pop("largest_functions", None)
        return t

    def t_functions(self, a: dict[str, Any]) -> Any:
        return self._session(a).functions(a.get("query"), int(a.get("offset") or 0), int(a.get("limit") or 40), a.get("sort") or "address")

    def t_function(self, a: dict[str, Any]) -> Any:
        return self._session(a).function_info(str(a["function"]), a.get("view") or "summary", max_lines=600)

    def t_xrefs(self, a: dict[str, Any]) -> Any:
        return self._session(a).xrefs(str(a["address"]), a.get("direction") or "to")

    def t_strings(self, a: dict[str, Any]) -> Any:
        return self._session(a).strings_query(a.get("query"), a.get("category"), bool(a.get("referenced_only")), int(a.get("offset") or 0), int(a.get("limit") or 40))

    def t_imports(self, a: dict[str, Any]) -> Any:
        s = self._session(a)
        if a.get("exports"):
            return s.exports(a.get("query"), int(a.get("offset") or 0), int(a.get("limit") or 100))
        return s.imports(a.get("query"), a.get("area"), int(a.get("offset") or 0), int(a.get("limit") or 100))

    def t_trace(self, a: dict[str, Any]) -> Any:
        return self._session(a).trace(str(a["query"]))

    def t_callgraph(self, a: dict[str, Any]) -> Any:
        return self._session(a).callgraph(str(a["function"]), int(a.get("depth") or 2), a.get("direction") or "callees")

    def t_search(self, a: dict[str, Any]) -> Any:
        return self._session(a).search(str(a["pattern"]), a.get("kind") or "hex", int(a.get("limit") or 50), bool(a.get("nocase")))

    def t_read(self, a: dict[str, Any]) -> Any:
        return self._session(a).read(str(a["address"]), int(a.get("length") or 128), a.get("format") or "hex")

    def t_annotate(self, a: dict[str, Any]) -> Any:
        return self._session(a).annotate(str(a["address"]), a.get("name"), a.get("comment"))

    def t_diff(self, a: dict[str, Any]) -> Any:
        old = self._session({"target": a.get("old")})
        new = self._session({"target": a.get("new")})
        return old.diff(new, limit=int(a.get("limit") or 40))

    # ------------------------------------------------------------- protocol
    def handle(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        method = msg.get("method")
        mid = msg.get("id")
        if mid is None:
            return None  # notification
        try:
            if method == "initialize":
                requested = (msg.get("params") or {}).get("protocolVersion")
                version = requested if requested in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0]
                result: Any = {
                    "protocolVersion": version,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "antardrishti", "version": __version__},
                    "instructions": INSTRUCTIONS,
                }
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": TOOLS}
            elif method == "tools/call":
                params = msg.get("params") or {}
                result = self.call_tool(params.get("name", ""), params.get("arguments") or {})
            elif method in ("resources/list", "prompts/list"):
                result = {method.split("/")[0]: []}
            else:
                return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"method not found: {method}"}}
        except Exception as e:  # pragma: no cover - protocol-level safety net
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32603, "message": f"{type(e).__name__}: {e}"}}
        return {"jsonrpc": "2.0", "id": mid, "result": result}

    def call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        handler = self.handlers.get(name)
        if handler is None:
            return _text(f"unknown tool {name!r}; available: {', '.join(self.handlers)}", error=True)
        try:
            return _text(_compact(handler(args)))
        except (AntardrishtiError, LoadError, PatternError, KeyError, ValueError) as e:
            msg = f"missing argument {e}" if isinstance(e, KeyError) else str(e)
            return _text(msg, error=True)
        except Exception as e:
            traceback.print_exc(file=sys.stderr)
            return _text(f"internal error: {type(e).__name__}: {e}", error=True)


def _text(text: str, error: bool = False) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "isError": error}


def _compact(data: Any) -> str:
    text = json.dumps(data, separators=(",", ":"), ensure_ascii=False)
    if len(text) <= MAX_CHARS:
        return text
    # Shrink the largest list until the payload fits, and say so.
    trimmed = _trim(data, MAX_CHARS)
    return json.dumps(trimmed, separators=(",", ":"), ensure_ascii=False)


def _trim(data: Any, budget: int) -> Any:
    if isinstance(data, dict):
        out = dict(data)
        for _ in range(40):
            text = json.dumps(out, separators=(",", ":"), ensure_ascii=False)
            if len(text) <= budget:
                return out
            key = max(out, key=lambda k: len(json.dumps(out[k], separators=(",", ":"), ensure_ascii=False)))
            val = out[key]
            if isinstance(val, list) and len(val) > 1:
                out[key] = val[: max(1, len(val) // 2)]
                out["truncated"] = f"{key} shortened to fit the response size limit; use offset/limit or a narrower query"
            elif isinstance(val, str) and len(val) > 200:
                out[key] = val[: max(200, len(val) // 2)] + "\n... (truncated; ask for a narrower view)"
            elif isinstance(val, dict):
                out[key] = _trim(val, budget // 2)
            else:
                break
        return out
    return data


def serve() -> None:
    server = Server()
    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer
    for raw in stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            reply: Any = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
        else:
            if isinstance(msg, list):
                replies = [r for m in msg if (r := server.handle(m)) is not None]
                reply = replies or None
            else:
                reply = server.handle(msg)
        if reply is not None:
            stdout.write(json.dumps(reply, ensure_ascii=False).encode("utf-8") + b"\n")
            stdout.flush()
