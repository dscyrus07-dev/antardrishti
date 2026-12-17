"""Sessions over analyzed binaries: caching, annotations and the query API.

Everything user-facing (CLI, MCP server, HTML report) goes through
:class:`Session`, so every interface returns the same facts in the same shape.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import threading
import time
import zlib
from collections import Counter, deque
from pathlib import Path
from typing import Any

from . import ENGINE_VERSION, algorithms, apis, hardening, signatures, toolchain
from .analysis import Analysis, Function, analyze
from .binary import Binary
from .diff import diff as diff_analyses
from .disasm import CALL, CJMP, JMP
from .search import search as search_binary
from .strings import FoundString, attach_xrefs, categorize, extract_strings


class AntardrishtiError(Exception):
    """An error with a message meant for the caller (bad reference, bad input...)."""


def hx(v: int | None) -> str | None:
    return None if v is None else f"0x{v:x}"


def _page(items: list[Any], offset: int, limit: int) -> dict[str, Any]:
    offset = max(0, offset)
    limit = max(1, min(limit, 1000))
    chunk = items[offset : offset + limit]
    nxt = offset + len(chunk)
    return {"total": len(items), "offset": offset, "items": chunk, "next_offset": nxt if nxt < len(items) else None}


def _query_regex(query: str) -> re.Pattern[str] | None:
    """Compile a filter query as a regex only when it uses pattern syntax."""
    if not any(c in query for c in "^$*+?[]()|\\"):
        return None
    try:
        return re.compile(query, re.I)
    except re.error as e:
        raise AntardrishtiError(f"invalid regex {query!r}: {e}") from e


class Project:
    """A local store of analyzed binaries and their annotations."""

    def __init__(self, home: str | Path | None = None):
        self.home = Path(home or os.environ.get("ANTARDRISHTI_HOME") or Path.home() / ".antardrishti")
        self.home.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.db = sqlite3.connect(str(self.home / "antardrishti.db"), check_same_thread=False)
        self.db.executescript(
            """
            CREATE TABLE IF NOT EXISTS binaries (sha256 TEXT PRIMARY KEY, path TEXT, size INTEGER, format TEXT, arch TEXT, last_opened REAL);
            CREATE TABLE IF NOT EXISTS analyses (sha256 TEXT, engine INTEGER, options TEXT, created REAL, data BLOB, PRIMARY KEY (sha256, engine, options));
            CREATE TABLE IF NOT EXISTS annotations (sha256 TEXT, va INTEGER, kind TEXT, value TEXT, updated REAL, PRIMARY KEY (sha256, va, kind));
            """
        )
        self.db.commit()
        self.sessions: dict[str, Session] = {}
        self.sig_dirs = [Path(__file__).resolve().parent / "sigdata", self.home / "sigs"]

    def open(self, path: str | Path, arch: str | None = None, base: int | None = None, slice_arch: str | None = None, use_cache: bool = True, gap_scan: bool = True, use_signatures: bool = True) -> "Session":
        p = Path(path).expanduser()
        try:
            p = p.resolve()
        except OSError:
            pass
        binary = Binary.load(p, arch=arch, base=base, slice_arch=slice_arch)
        key = binary.sha256
        packs = signatures.load_packs(binary.arch, self.sig_dirs) if use_signatures else []
        fingerprint = sorted(f"{p.name}:{len(p.sigs)}" for p in packs)
        options = json.dumps({"arch": arch, "base": base, "slice": slice_arch, "gap_scan": gap_scan, "sigs": fingerprint}, sort_keys=True)
        # Sessions are keyed by content AND analysis options: opening the same
        # file with different arch/base/slice/signature choices must not return
        # an analysis computed under different settings.
        session_key = f"{key}:{options}"
        if use_cache:
            cached = self.sessions.get(session_key)
            if cached is not None and cached.binary.path == binary.path:
                return cached
        analysis = None
        if use_cache:
            row = self._query("SELECT data FROM analyses WHERE sha256=? AND engine=? AND options=?", (key, ENGINE_VERSION, options))
            if row:
                try:
                    analysis = Analysis.from_dict(binary, json.loads(zlib.decompress(row[0][0])))
                    analysis.stats["from_cache"] = True
                except Exception:
                    analysis = None
        if analysis is None:
            analysis = analyze(binary, gap_scan=gap_scan, signatures=signatures.Matcher(packs) if packs else None)
            blob = zlib.compress(json.dumps(analysis.to_dict(), separators=(",", ":")).encode(), 6)
            self._exec("INSERT OR REPLACE INTO analyses VALUES (?,?,?,?,?)", (key, ENGINE_VERSION, options, time.time(), blob))
        self._exec("INSERT OR REPLACE INTO binaries VALUES (?,?,?,?,?,?)", (key, binary.path, len(binary.data), binary.format, binary.arch, time.time()))
        session = Session(self, binary, analysis)
        self.sessions[session_key] = session
        return session

    def get(self, ref: str) -> "Session":
        """Find an open session by id prefix, sha256 or path; open the path if needed."""
        ref = ref.strip()
        for key, s in self.sessions.items():
            if key.startswith(ref.lower()) or s.binary.path == ref or Path(s.binary.path).name == ref:
                return s
        if Path(ref).expanduser().is_file():
            return self.open(ref)
        raise AntardrishtiError(f"no open binary matches {ref!r}; open it first with its path")

    def recent(self, limit: int = 20) -> list[dict[str, Any]]:
        rows = self._query("SELECT sha256, path, size, format, arch, last_opened FROM binaries ORDER BY last_opened DESC LIMIT ?", (limit,))
        return [{"id": r[0][:12], "path": r[1], "size": r[2], "format": r[3], "arch": r[4]} for r in rows]

    # -------------------------------------------------------------- db helpers
    def _exec(self, sql: str, args: tuple) -> None:
        with self._lock:
            self.db.execute(sql, args)
            self.db.commit()

    def _query(self, sql: str, args: tuple) -> list[tuple]:
        with self._lock:
            return self.db.execute(sql, args).fetchall()


class Session:
    def __init__(self, project: Project, binary: Binary, analysis: Analysis):
        self.project = project
        self.binary = binary
        self.analysis = analysis
        self.id = binary.sha256[:12]
        self._strings: list[FoundString] | None = None
        self._pseudo_cache: dict[int, Any] = {}
        self.names: dict[int, str] = {}
        self.comments: dict[int, str] = {}
        self._original_names = {s: f.name for s, f in analysis.functions.items()}
        self._load_annotations()

    # ------------------------------------------------------------ annotations
    def _load_annotations(self) -> None:
        rows = self.project._query("SELECT va, kind, value FROM annotations WHERE sha256=?", (self.binary.sha256,))
        for va, kind, value in rows:
            if kind == "name":
                self.names[va] = value
            elif kind == "comment":
                self.comments[va] = value
        self._apply_names()

    def _apply_names(self) -> None:
        for start, f in self.analysis.functions.items():
            f.name = self.names.get(start, self._original_names.get(start, f.name))
        self.analysis.invalidate()
        self._pseudo_cache.clear()

    def annotate(self, ref: str, name: str | None = None, comment: str | None = None) -> dict[str, Any]:
        va = self.resolve(ref)
        changed = {}
        if name is not None:
            name = name.strip()
            if name and not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_:.$@]*", name):
                raise AntardrishtiError("names must be identifiers: letters, digits, _ : . $ @")
            if name:
                clash = next((f for f in self.analysis.functions.values() if f.name == name and f.start != va), None)
                if clash is not None:
                    raise AntardrishtiError(f"{name!r} is already used by the function at {hx(clash.start)}")
                self.names[va] = name
                self.project._exec("INSERT OR REPLACE INTO annotations VALUES (?,?,?,?,?)", (self.binary.sha256, va, "name", name, time.time()))
            else:
                self.names.pop(va, None)
                self.project._exec("DELETE FROM annotations WHERE sha256=? AND va=? AND kind='name'", (self.binary.sha256, va))
            self._apply_names()
            changed["name"] = name or self._original_names.get(va)
        if comment is not None:
            if comment.strip():
                self.comments[va] = comment.strip()
                self.project._exec("INSERT OR REPLACE INTO annotations VALUES (?,?,?,?,?)", (self.binary.sha256, va, "comment", comment.strip(), time.time()))
            else:
                self.comments.pop(va, None)
                self.project._exec("DELETE FROM annotations WHERE sha256=? AND va=? AND kind='comment'", (self.binary.sha256, va))
            self._pseudo_cache.clear()
            changed["comment"] = comment.strip() or None
        return {"address": hx(va), **changed}

    def annotations(self) -> dict[str, Any]:
        return {
            "names": {hx(k): v for k, v in sorted(self.names.items())},
            "comments": {hx(k): v for k, v in sorted(self.comments.items())},
        }

    # ------------------------------------------------------------- resolution
    def resolve(self, ref: str | int) -> int:
        va = self.analysis.resolve(ref) if isinstance(ref, str) else ref
        if va is None:
            raise AntardrishtiError(f"cannot resolve {ref!r}: use a function name, an address like 0x401000, or a symbol")
        return va

    def function(self, ref: str | int) -> Function:
        va = self.resolve(ref)
        f = self.analysis.function_at(va)
        if f is None:
            raise AntardrishtiError(f"no function contains {hx(va)}")
        return f

    # ----------------------------------------------------------------- .NET
    @property
    def managed(self) -> Any:
        """ManagedIndex for .NET assemblies (None for native code)."""
        if not hasattr(self, "_managed"):
            self._managed = None
            if self.binary.info.get("dotnet"):
                from .dotnet import ManagedIndex, NotDotNet, load

                try:
                    self._managed = ManagedIndex(load(self.binary))
                except (NotDotNet, Exception):  # malformed metadata: fall back to native views
                    self._managed = None
        return self._managed

    def _managed_row(self, m: Any) -> dict[str, Any]:
        idx = self.managed
        return {
            "name": m.full_name,
            "address": hx(m.token),
            "size": idx.il_size.get(m.token, 0),
            "kind": "managed",
            "signature": m.signature,
            "calls": len(idx.callees.get(m.token, [])),
            "callers": len(idx.callers_of(m)),
        }

    def _managed_function(self, ref: str, view: str, max_lines: int) -> dict[str, Any]:
        from .decompiler.lift_il import decompile_method

        idx = self.managed
        m = idx.resolve(ref)
        if m is None:
            raise AntardrishtiError(f"no managed method matches {ref!r}; use Namespace.Type::Method, Type::Method, Method, or a 0x06... token")
        out: dict[str, Any] = {"name": m.full_name, "address": hx(m.token), "signature": m.signature}
        if view in ("summary", "all"):
            out.update(
                {
                    "il_bytes": idx.il_size.get(m.token, 0),
                    "static": m.is_static,
                    "callers": [c.full_name for c in idx.callers_of(m)][:40],
                    "callees": idx.callees.get(m.token, [])[:60],
                    "strings": idx.strings.get(m.token, [])[:40],
                    "fields": sorted(idx.fields.get(m.token, set()))[:40],
                }
            )
        if view in ("asm", "all"):
            lines = idx.asm.il_text(m).splitlines()
            out["asm"] = "\n".join(lines[:max_lines])
        if view in ("pseudo", "all"):
            try:
                out["pseudocode"] = decompile_method(idx.asm, m)
                out["warnings"] = []
            except Exception as e:  # pragma: no cover - never fail a query on decompiler bugs
                out["pseudocode"] = None
                out["warnings"] = [f"decompiler error: {type(e).__name__}: {e}"]
        if view == "cfg":
            out["cfg"] = []
        return out

    # ----------------------------------------------------------------- strings
    @property
    def strings(self) -> list[FoundString]:
        if self._strings is None:
            strs = extract_strings(self.binary, include_code_sections=self.binary.format == "raw")
            self.analysis._build_index()
            refs: dict[int, list[int]] = {va: [x.frm for x in xs] for va, xs in self.analysis.xrefs_to.items()}
            # Strings reached through a pointer variable (const char *g = "...") count as referenced too.
            string_vas = {s.va for s in strs if s.va is not None}
            for target, xs in list(self.analysis.xrefs_to.items()):
                sec = self.binary.section_at(target)
                if sec is None or sec.executable or target in string_vas:
                    continue
                ptr = self.binary.read_pointer(target)
                if ptr in string_vas:
                    refs.setdefault(ptr, []).extend(x.frm for x in xs)
            attach_xrefs(strs, refs)
            self._strings = strs
        return self._strings

    @property
    def strings_by_va(self) -> dict[int, str]:
        return {s.va: s.value for s in self.strings if s.va is not None}

    def _string_at(self, va: int) -> str | None:
        return self.strings_by_va.get(va)

    def _facts(self, namer: Any = None) -> dict[str, Any]:
        """The four expensive whole-image scans, shared by overview and triage."""
        b = self.binary
        return {
            "toolchain": toolchain.identify(b),
            "areas": apis.categorize(b)["areas"],
            "algorithms": algorithms.identify(b, namer),
            "hardening": hardening.check(b),
        }

    # ================================================================ queries
    def overview(self, facts: dict[str, Any] | None = None) -> dict[str, Any]:
        b, a = self.binary, self.analysis
        facts = facts or self._facts()
        main = next((f for f in a.functions.values() if f.name in ("main", "_main", "wmain", "WinMain", "wWinMain")), None)
        return {
            "id": self.id,
            "path": b.path,
            "format": b.format,
            "arch": b.arch,
            "bits": b.bits,
            "kind": b.info.get("kind"),
            "size": len(b.data),
            "sha256": b.sha256,
            "entry": hx(b.entry),
            "main": hx(main.start) if main else None,
            "toolchain": facts["toolchain"]["summary"],
            "functions": len(a.functions),
            "imports": len(b.imports),
            "exports": len(b.exports),
            "strings": len(self.strings),
            "hardening": facts["hardening"].get("score"),
            "feature_areas": {x["area"]: x["count"] for x in facts["areas"][:8]},
            "algorithms": [x["algorithm"] for x in facts["algorithms"] if x["confidence"] != "low"],
            "analysis": {k: v for k, v in a.stats.items() if k in ("seconds", "from_cache", "truncated")},
            **({"dotnet": self.managed.asm.summary(), "functions": len(self.managed.methods), "main": self.managed.asm.summary()["entry_point"]} if self.managed else {}),
        }

    def triage(self) -> dict[str, Any]:
        from .guide import investigation_guide

        b, a = self.binary, self.analysis
        namer = lambda va: (a.function_at(va).name if a.function_at(va) else None)  # noqa: E731
        cats = Counter(c for s in self.strings for c in s.categories)
        interesting = [s for s in self.strings if set(s.categories) & {"url", "ipv4", "email", "registry", "windows_path", "unix_path", "domain"}]
        info = {k: v for k, v in b.info.items() if k not in ("rich_header", "libraries", "dll_characteristics")}
        top_size = sorted(a.functions.values(), key=lambda f: -f.size)[:10]
        top_cc = sorted(a.functions.values(), key=lambda f: -f.cyclomatic)[:10]
        # Compute the expensive scans once; overview() embeds the same facts.
        facts = self._facts(namer)
        result = {
            "overview": self.overview(facts),
            "hashes": {**b.hashes, **({"imphash": b.info["imphash"]} if b.info.get("imphash") else {})},
            "sections": [{"name": s.name, "va": hx(s.va), "size": max(s.vsize, s.raw_size), "perms": s.perms, "entropy": s.entropy} for s in b.sections],
            "format_details": info,
            "toolchain": facts["toolchain"]["findings"],
            "hardening": facts["hardening"],
            "feature_areas": [{**x, "apis": x["apis"][:12]} for x in facts["areas"]],
            "algorithms": facts["algorithms"],
            "string_categories": dict(cats.most_common()),
            "interesting_strings": [self._string_row(s) for s in interesting[:40]],
            "largest_functions": [self._function_row(f) for f in top_size],
            "most_complex_functions": [self._function_row(f) for f in top_cc],
            "analysis": a.stats,
            **({"dotnet": self._dotnet_triage()} if self.managed else {}),
        }
        # Put the compact guide first so bounded agent responses retain it.
        return {"guide": investigation_guide(result), **result}

    def brief(self) -> dict[str, Any]:
        t = self.triage()
        return {"overview": t["overview"], **t["guide"]}

    def _dotnet_triage(self) -> dict[str, Any]:
        asm = self.managed.asm
        return {
            "summary": asm.summary(),
            "types": [f"{t['kind']} {t['name']}" for t in asm.types()][:80],
            "pinvokes": asm.pinvokes(),
            "user_strings": [s for _, s in asm.user_strings()][:60],
        }

    def _function_row(self, f: Function) -> dict[str, Any]:
        self.analysis._build_index()
        return {
            "name": f.name,
            "address": hx(f.start),
            "size": f.size,
            "blocks": len(f.blocks),
            "complexity": f.cyclomatic,
            "calls": len(f.calls),
            "callers": len(self.analysis.callers.get(f.start, ())),
            **({"thunk_to": f.thunk_to} if f.is_thunk else {}),
        }

    def _string_row(self, s: FoundString) -> dict[str, Any]:
        row: dict[str, Any] = {"va": hx(s.va), "value": s.value if len(s.value) <= 200 else s.value[:197] + "...", "encoding": s.encoding}
        if s.categories:
            row["categories"] = s.categories
        if s.xrefs:
            funcs = sorted({f.name for x in s.xrefs if (f := self.analysis.function_at(x)) is not None})
            row["used_by"] = funcs[:8]
        return row

    def functions(self, query: str | None = None, offset: int = 0, limit: int = 50, sort: str = "address", include_thunks: bool = True) -> dict[str, Any]:
        if self.managed:
            rows = [self._managed_row(m) for m in self.managed.methods]
            if query:
                q = query.lower()
                rows = [r for r in rows if q in r["name"].lower()]
            keys = {"address": lambda r: r["address"], "size": lambda r: -r["size"], "calls": lambda r: -r["calls"], "callers": lambda r: -r["callers"], "name": lambda r: r["name"].lower(), "complexity": lambda r: -r["size"]}
            rows.sort(key=keys.get(sort, keys["address"]))
            return _page(rows, offset, limit)
        fs = list(self.analysis.functions.values())
        if query:
            rx = _query_regex(query)
            fs = [f for f in fs if (rx.search(f.name) if rx else query.lower() in f.name.lower())]
        if not include_thunks:
            fs = [f for f in fs if not f.is_thunk]
        self.analysis._build_index()
        keys = {
            "address": lambda f: f.start,
            "size": lambda f: -f.size,
            "complexity": lambda f: -f.cyclomatic,
            "calls": lambda f: -len(f.calls),
            "callers": lambda f: -len(self.analysis.callers.get(f.start, ())),
            "name": lambda f: f.name.lower(),
        }
        if sort not in keys:
            raise AntardrishtiError(f"sort must be one of {', '.join(keys)}")
        fs.sort(key=keys[sort])
        page = _page(fs, offset, limit)
        page["items"] = [self._function_row(f) for f in page["items"]]
        return page

    def function_info(self, ref: str, view: str = "summary", max_lines: int = 400) -> dict[str, Any]:
        if self.managed and self.managed.resolve(ref) is not None:
            return self._managed_function(ref, view, max_lines)
        f = self.function(ref)
        views = ("summary", "asm", "pseudo", "cfg", "all")
        if view not in views:
            raise AntardrishtiError(f"view must be one of {', '.join(views)}")
        out: dict[str, Any] = {"name": f.name, "address": hx(f.start)}
        if view in ("summary", "all"):
            out.update(self._summary(f))
        if view in ("asm", "all"):
            lines = self.listing(f)
            out["asm"] = "\n".join(lines[:max_lines]) + (f"\n... {len(lines) - max_lines} more lines" if len(lines) > max_lines else "")
        if view in ("pseudo", "all"):
            out.update(self.pseudo(f))
        if view in ("cfg", "all"):
            out["cfg"] = [{"block": hx(b.start), "end": hx(b.end), "insns": b.insn_count, "exit": b.term, "succs": [hx(s) for s in b.succs]} for b in sorted(f.blocks.values(), key=lambda b: b.start)]
        return out

    def _summary(self, f: Function) -> dict[str, Any]:
        a = self.analysis
        callees = []
        seen = set()
        for at, target, name in a.callees(f):
            key = name if target is None else target
            if key in seen:
                continue
            seen.add(key)
            callees.append(name)
        strings = []
        data = []
        sv = self.strings_by_va
        for at, ref in f.data_refs:
            if ref in sv:
                if sv[ref] not in strings:
                    strings.append(sv[ref])
            else:
                nm = a.name_of(ref)
                data.append(f"{hx(ref)}{' ' + nm if nm else ''}")
        return {
            "end": hx(f.end),
            "size": f.size,
            "blocks": len(f.blocks),
            "instructions": f.insn_count,
            "complexity": f.cyclomatic,
            "found_by": f.source,
            "noreturn": f.noreturn,
            **({"thunk_to": f.thunk_to} if f.is_thunk else {}),
            "callers": [c.name for c in a.callers_of(f.start)][:40],
            "callees": callees[:60],
            "strings": [s if len(s) <= 120 else s[:117] + "..." for s in strings[:40]],
            "data_refs": sorted(set(data))[:30],
            **({"comment": self.comments[f.start]} if f.start in self.comments else {}),
        }

    def listing(self, f: Function) -> list[str]:
        a = self.analysis
        sv = self.strings_by_va
        lines: list[str] = []
        for blk in sorted(f.blocks.values(), key=lambda b: b.start):
            lines.append(f"{hx(blk.start)}:" if blk.start != f.start else f"{f.name}:")
            for insn in a.block_instructions(blk, detail=False):
                note = []
                if insn.address in self.comments:
                    note.append(self.comments[insn.address])
                if insn.flow in (CALL, JMP, CJMP) and insn.target is not None:
                    nm = a.name_of(insn.target)
                    if nm and (insn.flow == CALL or insn.target in a.functions):
                        note.append(f"-> {nm}")
                ref = insn.mem_ref
                if ref is not None:
                    imp = self.binary.import_by_slot.get(ref)
                    if imp is not None:
                        note.append(f"-> {imp.name}")
                    elif ref in sv:
                        note.append(json.dumps(sv[ref][:60]))
                    else:
                        nm = a.name_of(ref)
                        if nm:
                            note.append(nm)
                elif insn.imms:
                    for v in insn.imms:
                        if v in sv:
                            note.append(json.dumps(sv[v][:60]))
                            break
                text = f"  {insn.address:x}  {insn.text}"
                if note:
                    text = text.ljust(52) + " ; " + " | ".join(note)
                lines.append(text)
        return lines

    def pseudo(self, f: Function) -> dict[str, Any]:
        from .decompiler import UnsupportedArchitecture, decompile

        if f.start in self._pseudo_cache:
            return self._pseudo_cache[f.start]
        try:
            res = decompile(self.analysis, f, comments=self.comments).to_dict()
            out = {"pseudocode": res["code"], "warnings": res["warnings"]}
        except UnsupportedArchitecture as e:
            out = {"pseudocode": None, "warnings": [str(e)]}
        except Exception as e:  # pragma: no cover - defensive: never fail a query on decompiler bugs
            out = {"pseudocode": None, "warnings": [f"decompiler error: {type(e).__name__}: {e}"]}
        self._pseudo_cache[f.start] = out
        return out

    def xrefs(self, ref: str, direction: str = "to", limit: int = 100) -> dict[str, Any]:
        if self.managed:
            idx = self.managed
            m = idx.resolve(ref)
            rows: list[dict[str, Any]] = []
            if m is not None and direction == "to":
                rows = [{"from": c.full_name, "kind": "call"} for c in idx.callers_of(m)]
                name = m.full_name
            elif m is not None:
                rows = [{"to": c, "kind": "call"} for c in idx.callees.get(m.token, [])] + [{"to": s, "kind": "string"} for s in idx.strings.get(m.token, [])]
                name = m.full_name
            else:
                users = {t for s, ts in idx.string_users.items() if ref in s for t in ts} | {t for callee, ts in idx.callers.items() if ref in callee for t in ts}
                rows = [{"from": idx.by_token[t].full_name, "kind": "uses"} for t in sorted(users)]
                name = ref
            return {"address": hx(m.token) if m else None, "name": name, "direction": direction, "count": len(rows), "xrefs": rows[:limit], "truncated": len(rows) > limit}
        va = self.resolve(ref)
        a = self.analysis
        a._build_index()
        if direction not in ("to", "from"):
            raise AntardrishtiError("direction must be 'to' or 'from'")
        rows = []
        if direction == "to":
            targets = {va}
            imp = self.binary.import_by_slot.get(va)
            for x in a.xrefs_to.get(va, []):
                f = a.function_at(x.frm)
                rows.append({"from": hx(x.frm), "function": f.name if f else None, "kind": x.kind})
            # Calls through import slots and to thunks are recorded by label.
            label = imp.name if imp else (a.functions[va].name if va in a.functions and a.functions[va].is_thunk else None)
            if label:
                for f in a.functions.values():
                    for at, target, lab in f.calls:
                        if lab == label and target not in targets:
                            rows.append({"from": hx(at), "function": f.name, "kind": "call"})
        else:
            f = a.function_at(va)
            scope = [f] if f is not None and va == f.start else []
            if scope:
                for at, target, name in a.callees(f):
                    rows.append({"from": hx(at), "to": hx(target) if target is not None else None, "name": name, "kind": "call"})
                sv = self.strings_by_va
                for at, ref2 in f.data_refs:
                    rows.append({"from": hx(at), "to": hx(ref2), "name": sv.get(ref2) or a.name_of(ref2), "kind": "string" if ref2 in sv else "data"})
            else:
                for x in a.xrefs_from.get(va, []):
                    rows.append({"from": hx(x.frm), "to": hx(x.to), "name": a.name_of(x.to), "kind": x.kind})
        name = a.name_of(va) or self._string_at(va)
        return {"address": hx(va), "name": name, "direction": direction, "count": len(rows), "xrefs": rows[:limit], "truncated": len(rows) > limit}

    def strings_query(self, query: str | None = None, category: str | None = None, referenced_only: bool = False, offset: int = 0, limit: int = 50) -> dict[str, Any]:
        if self.managed:
            idx = self.managed
            rows = []
            for token, value in idx.asm.user_strings():
                cats = categorize(value)
                if query and query.lower() not in value.lower():
                    continue
                if category and category not in cats:
                    continue
                users = sorted(idx.by_token[t].full_name for t in idx.string_users.get(value, ()))
                if referenced_only and not users:
                    continue
                rows.append({"token": hx(token), "value": value, "encoding": "utf16 (#US)", **({"categories": cats} if cats else {}), **({"used_by": users[:8]} if users else {})})
            return _page(rows, offset, limit)
        items = self.strings
        if query:
            rx = _query_regex(query)
            items = [s for s in items if (rx.search(s.value) if rx else query.lower() in s.value.lower())]
        if category:
            items = [s for s in items if category in s.categories]
        if referenced_only:
            items = [s for s in items if s.xrefs]
        page = _page(items, offset, limit)
        page["items"] = [self._string_row(s) for s in page["items"]]
        return page

    def imports(self, query: str | None = None, area: str | None = None, offset: int = 0, limit: int = 100) -> dict[str, Any]:
        rows = []
        for imp in self.binary.imports:
            if query and query.lower() not in imp.name.lower() and query.lower() not in imp.library.lower():
                continue
            ar = apis.area_of(imp.name)
            if area and ar != area:
                continue
            rows.append({"library": imp.library, "name": imp.name, "slot": hx(imp.slot), "area": ar})
        return _page(rows, offset, limit)

    def exports(self, query: str | None = None, offset: int = 0, limit: int = 100) -> dict[str, Any]:
        rows = [
            {"name": e.name, "address": hx(e.va), "ordinal": e.ordinal, **({"forwarded": e.forwarded} if e.forwarded else {})}
            for e in self.binary.exports
            if not query or query.lower() in e.name.lower()
        ]
        return _page(rows, offset, limit)

    def search(self, pattern: str, kind: str = "hex", limit: int = 50, nocase: bool = False) -> dict[str, Any]:
        res = search_binary(self.binary, self.analysis, pattern, kind, limit, nocase)
        for h in res["hits"]:
            h["va"] = hx(h["va"])
        return res

    def read(self, ref: str, length: int = 64, fmt: str = "hex") -> dict[str, Any]:
        va = self.resolve(ref)
        length = max(1, min(length, 4096))
        if not self.binary.is_mapped(va):
            raise AntardrishtiError(f"{hx(va)} is not mapped")
        data = self.binary.read(va, length)
        if fmt == "hex":
            lines = []
            for i in range(0, len(data), 16):
                chunk = data[i : i + 16]
                asc = "".join(chr(c) if 32 <= c < 127 else "." for c in chunk)
                lines.append(f"{va + i:016x}  {chunk.hex(' '):<47}  {asc}")
            return {"address": hx(va), "length": len(data), "hex": "\n".join(lines)}
        if fmt == "asm":
            insns = list(self.analysis.disassembler.disasm(data, va))
            return {"address": hx(va), "asm": "\n".join(f"{i.address:x}  {i.text}" for i in insns)}
        if fmt == "string":
            raw = data.split(b"\x00", 1)[0]
            return {"address": hx(va), "string": raw.decode("utf-8", "replace")}
        raise AntardrishtiError("format must be hex, asm or string")

    def callgraph(self, ref: str, depth: int = 2, direction: str = "callees", limit: int = 200) -> dict[str, Any]:
        f = self.function(ref)
        a = self.analysis
        depth = max(1, min(depth, 6))
        edges: list[list[str]] = []
        seen = {f.start}
        frontier = [f]
        for _ in range(depth):
            nxt = []
            for cur in frontier:
                if direction == "callees":
                    for _at, target, name in a.callees(cur):
                        edges.append([cur.name, name])
                        if target is not None and target in a.functions and target not in seen:
                            seen.add(target)
                            nxt.append(a.functions[target])
                else:
                    for c in a.callers_of(cur.start):
                        edges.append([c.name, cur.name])
                        if c.start not in seen:
                            seen.add(c.start)
                            nxt.append(c)
            frontier = nxt
            if len(edges) > limit:
                break
        uniq = list(dict.fromkeys(tuple(e) for e in edges))
        return {"root": f.name, "direction": direction, "depth": depth, "edges": [list(e) for e in uniq[:limit]], "truncated": len(uniq) > limit}

    def trace(self, query: str, max_paths: int = 5, max_depth: int = 12) -> dict[str, Any]:
        """Find code tied to a string or API and the call paths that reach it from the entry point."""
        if self.managed:
            idx = self.managed
            q = query.lower()
            hits: dict[int, list[str]] = {}
            for m in idx.methods:
                why = [f"string {s[:80]!r}" for s in idx.strings.get(m.token, []) if q in s.lower()]
                why += [f"calls {c}" for c in idx.callees.get(m.token, []) if q in c.lower()]
                if q in m.full_name.lower():
                    why.append("name matches")
                if why:
                    hits[m.token] = why
            # Values stored into fields (e.g. by a static constructor) reach the methods that read them.
            for token, why in list(hits.items()):
                for fld in idx.field_writes.get(token, ()):
                    for reader in idx.field_readers.get(fld, ()):
                        if reader != token:
                            hits.setdefault(reader, []).append(f"reads {fld} (set by {idx.by_token[token].name})")
            pinvoke = [p for p in idx.asm.pinvokes() if q in p["entry_point"].lower() or q in p["module"].lower()]
            for p in pinvoke:
                wrapper = idx.resolve(p["managed"])
                if wrapper is None:
                    continue
                hits.setdefault(wrapper.token, []).append(f"P/Invoke {p['module']}!{p['entry_point']}")
                for caller in idx.callers_of(wrapper):
                    hits.setdefault(caller.token, []).append(f"calls {p['managed']} -> {p['module']}!{p['entry_point']}")
            results = [{"function": idx.by_token[t].full_name, "address": hx(t), "evidence": w[:6], "path_from_root": idx.path_from_entry(idx.by_token[t], max_depth)} for t, w in hits.items()]
            results.sort(key=lambda r: (r["path_from_root"] is None, len(r["path_from_root"] or [])))
            return {"query": query, "matches": len(results), "results": results[: max(1, max_paths * 4)], **({"pinvoke": pinvoke} if pinvoke else {})}
        a = self.analysis
        a._build_index()
        q = query.lower()
        anchors: dict[int, list[str]] = {}
        for s in self.strings:
            if q in s.value.lower():
                for x in s.xrefs:
                    f = a.function_at(x)
                    if f is not None:
                        anchors.setdefault(f.start, []).append(f"string {json.dumps(s.value[:80])}")
        for f in a.functions.values():
            for _at, target, label in f.calls:
                name = label or (a.functions[target].name if target in a.functions else None)
                if name and q in name.lower():
                    anchors.setdefault(f.start, []).append(f"calls {name}")
            if q in f.name.lower():
                anchors.setdefault(f.start, []).append("name matches")
        roots = [s for s in (self.binary.entry,) if s in a.functions]
        main = next((f.start for f in a.functions.values() if f.name in ("main", "_main", "wmain", "WinMain", "wWinMain")), None)
        if main is not None:
            roots.insert(0, main)
        for e in self.binary.exports[:200]:
            if e.va in a.functions:
                roots.append(e.va)
        results = []
        for fstart, why in list(anchors.items())[:40]:
            path = self._path_to(fstart, roots, max_depth)
            results.append(
                {
                    "function": a.functions[fstart].name,
                    "address": hx(fstart),
                    "evidence": sorted(set(why))[:6],
                    "path_from_root": [a.functions[p].name for p in path] if path else None,
                }
            )
        results.sort(key=lambda r: (r["path_from_root"] is None, len(r["path_from_root"] or [])))
        return {"query": query, "matches": len(results), "results": results[: max(1, max_paths * 4)]}

    def _path_to(self, target: int, roots: list[int], max_depth: int) -> list[int] | None:
        a = self.analysis
        prev: dict[int, int | None] = {target: None}
        q = deque([(target, 0)])
        root_set = set(roots)
        while q:
            cur, d = q.popleft()
            if cur in root_set:
                path = [cur]
                while prev[path[-1]] is not None:
                    path.append(prev[path[-1]])  # type: ignore[arg-type]
                return path
            if d >= max_depth:
                continue
            for c in a.callers.get(cur, ()):
                if c not in prev:
                    prev[c] = cur
                    q.append((c, d + 1))
        return None

    def diff(self, other: "Session", limit: int = 100) -> dict[str, Any]:
        res = diff_analyses(self.analysis, self.strings_by_va, other.analysis, other.strings_by_va, limit=limit)
        for key in ("changed",):
            for e in res[key]:
                e["old"]["address"] = hx(e["old"]["address"])
                e["new"]["address"] = hx(e["new"]["address"])
        for key in ("added", "removed"):
            for e in res[key]:
                e["address"] = hx(e["address"])
        res["old"] = {"id": self.id, "path": self.binary.path}
        res["new"] = {"id": other.id, "path": other.binary.path}
        return res

    def categories(self) -> list[str]:
        return sorted({c for s in self.strings for c in s.categories})


__all__ = ["Project", "Session", "AntardrishtiError", "hx", "categorize"]
