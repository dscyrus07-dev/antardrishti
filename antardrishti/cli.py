"""Command-line interface. Every command maps 1:1 to a Session query."""

from __future__ import annotations

import argparse
import json
import os
import shlex
import sys
from pathlib import Path
from typing import Any, Callable

from . import __version__
from .binary import LoadError
from .project import AntardrishtiError, Project, Session
from .search import PatternError


def _out(data: Any, as_json: bool, text: Callable[[Any], str] | None = None) -> None:
    if as_json or text is None:
        print(json.dumps(data, indent=2, ensure_ascii=False))
    else:
        print(text(data))


def _table(rows: list[dict[str, Any]], cols: list[str], widths: dict[str, int] | None = None) -> str:
    if not rows:
        return "(none)"
    widths = widths or {}
    w = {c: min(widths.get(c, 60), max(len(c), *(len(str(r.get(c, "") if r.get(c) is not None else "")) for r in rows))) for c in cols}
    line = "  ".join(c.upper().ljust(w[c]) for c in cols)
    out = [line, "  ".join("-" * w[c] for c in cols)]
    for r in rows:
        cells = []
        for c in cols:
            v = r.get(c, "")
            v = "" if v is None else (", ".join(map(str, v)) if isinstance(v, list) else str(v))
            if len(v) > w[c]:
                v = v[: w[c] - 1] + "…"
            cells.append(v.ljust(w[c]))
        out.append("  ".join(cells).rstrip())
    return "\n".join(out)


def _page_note(page: dict[str, Any]) -> str:
    shown = len(page["items"])
    note = f"\n{shown} of {page['total']}"
    if page.get("next_offset") is not None:
        note += f" (next: --offset {page['next_offset']})"
    return note


# --------------------------------------------------------------------- renderers
def _fmt_brief(b: dict[str, Any], args: argparse.Namespace) -> str:
    lines = [f"{Path(b['overview']['path']).name} | Investigation brief", b["summary"], "", "WHAT STANDS OUT"]
    for f in b["findings"]:
        lines += [f"  {f['title']}: {f['evidence']}", f"    {f['basis']}"]
    if not b["findings"]:
        lines.append("  No categorized import or algorithm indicators found. This is not a safety verdict.")
    lines += ["", "WHERE TO START"]
    quote = (lambda v: "'" + v.replace("'", "''") + "'") if os.name == "nt" else shlex.quote
    for i, step in enumerate(b["next_steps"], 1):
        argv = ["antardrishti", step["command"], b["overview"]["path"]]
        if step["ref"] is not None:
            argv.append(str(step["ref"]))
        for flag, value in (("--arch", args.arch), ("--base", args.base), ("--slice", args.slice_arch)):
            if value is not None:
                argv.extend([flag, str(value)])
        lines += [f"  {i}. {step['title']}", f"     {step['reason']}",
                  "     " + " ".join(argv[:2]) + " " + " ".join(quote(v) for v in argv[2:])]
    lines += ["", "KEEP IN MIND", *("  " + c for c in b["caveats"])]
    return "\n".join(lines)


def _fmt_overview(o: dict[str, Any]) -> str:
    lines = [
        f"{Path(o['path']).name}  [{o['id']}]",
        f"  format     {o['format']} {o['kind'] or ''} {o['arch']} ({o['bits']}-bit), {o['size']:,} bytes",
        f"  sha256     {o['sha256']}",
        f"  entry      {o['entry']}    main: {o['main'] or 'not identified'}",
        f"  toolchain  {o['toolchain']}",
        f"  contents   {o['functions']} functions, {o['imports']} imports, {o['exports']} exports, {o['strings']} strings",
        f"  hardening  {o['hardening']} checks enabled",
    ]
    if o["feature_areas"]:
        lines.append("  features   " + ", ".join(f"{k} ({v})" for k, v in o["feature_areas"].items()))
    if o["algorithms"]:
        lines.append("  algorithms " + ", ".join(o["algorithms"]))
    return "\n".join(lines)


def _fmt_triage(t: dict[str, Any]) -> str:
    parts = [_fmt_overview(t["overview"]), "", "HASHES"]
    parts += [f"  {k:8} {v}" for k, v in t["hashes"].items()]
    parts += ["", "SECTIONS", _table(t["sections"], ["name", "va", "size", "perms", "entropy"])]
    parts += ["", "TOOLCHAIN"]
    parts += [f"  [{f['category']}] {f['name']}{' ' + f['version'] if f.get('version') else ''}  ({f['confidence']}: {f['evidence']})" for f in t["toolchain"]] or ["  unknown"]
    parts += ["", f"HARDENING  {t['hardening'].get('score', '')}"]
    for c in t["hardening"].get("checks", []):
        mark = {"enabled": "+", "disabled": "-", "unknown": "?"}.get(c["status"], " ")
        parts.append(f"  [{mark}] {c['name']}{'  — ' + c['detail'] if c['detail'] else ''}")
    parts += ["", "FEATURE AREAS (from imports)"]
    for a in t["feature_areas"]:
        parts.append(f"  {a['area']:<18} {a['count']:>4}  {', '.join(x.split('!')[-1] for x in a['apis'][:6])}")
    if t["algorithms"]:
        parts += ["", "ALGORITHMS"]
        for a in t["algorithms"]:
            where = f"  in {', '.join(a['functions'])}" if a.get("functions") else ""
            parts.append(f"  {a['algorithm']:<34} {a['confidence']:<6}{where}")
    if t["interesting_strings"]:
        parts += ["", "INTERESTING STRINGS"]
        for s in t["interesting_strings"][:25]:
            used = f"  <- {', '.join(s['used_by'])}" if s.get("used_by") else ""
            parts.append(f"  {s['va']}  {s['value'][:90]!r}  [{', '.join(s.get('categories', []))}]{used}")
    parts += ["", "MOST COMPLEX FUNCTIONS", _table(t["most_complex_functions"], ["name", "address", "size", "blocks", "complexity", "callers"])]
    st = t["analysis"]
    parts += ["", f"analysis: {st.get('functions')} functions, {st.get('instructions')} instructions, {st.get('seconds')}s{' (cached)' if st.get('from_cache') else ''}"]
    return "\n".join(parts)


def _fmt_function(d: dict[str, Any]) -> str:
    lines = [f"{d['name']} @ {d['address']}"]
    if "size" in d:
        lines.append(f"  size {d['size']} bytes, {d['blocks']} blocks, {d['instructions']} instructions, complexity {d['complexity']}, found by {d['found_by']}")
        if d.get("thunk_to"):
            lines.append(f"  thunk to {d['thunk_to']}")
        for key in ("callers", "callees", "strings", "data_refs"):
            if d.get(key):
                vals = d[key]
                lines.append(f"  {key:<9} " + (", ".join(json.dumps(v) if key == "strings" else str(v) for v in vals[:25])))
        if d.get("comment"):
            lines.append(f"  comment   {d['comment']}")
    if d.get("asm"):
        lines += ["", d["asm"]]
    if "pseudocode" in d:
        lines.append("")
        lines.append(d["pseudocode"] or "(no pseudocode)")
        for w in d.get("warnings", []):
            lines.append(f"// warning: {w}")
    if d.get("cfg"):
        lines.append("")
        for b in d["cfg"]:
            lines.append(f"  {b['block']}..{b['end']}  {b['insns']:>3} insns  {b['exit']:<6} -> {', '.join(b['succs']) or '-'}")
    return "\n".join(lines)


# ------------------------------------------------------------------------ parser
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="antardrishti", description="Self-contained reverse engineering: triage, disassembly, pseudocode, xrefs, diffing and an MCP server for agents.")
    p.add_argument("--version", action="version", version=f"antardrishti {__version__}")
    sub = p.add_subparsers(dest="cmd", metavar="command")

    def target(sp: argparse.ArgumentParser) -> argparse.ArgumentParser:
        sp.add_argument("file", help="binary to analyze (PE, ELF, Mach-O, or raw code with --arch)")
        sp.add_argument("--json", action="store_true", help="machine-readable output")
        sp.add_argument("--arch", help="load as raw code for this architecture (x86, x64, arm, arm64, mips, ...)")
        sp.add_argument("--base", type=lambda v: int(v, 0), help="base address for raw code")
        sp.add_argument("--slice", dest="slice_arch", help="architecture slice of a universal Mach-O")
        sp.add_argument("--no-cache", action="store_true", help="re-analyze instead of using the cached analysis")
        return sp

    target(sub.add_parser("info", help="one-screen overview"))
    target(sub.add_parser("brief", help="start here: evidence-led summary and suggested next commands"))
    target(sub.add_parser("triage", help="full triage report: hashes, sections, toolchain, hardening, features, algorithms"))

    sp = target(sub.add_parser("funcs", help="list functions"))
    sp.add_argument("-q", "--query", help="substring or regex over names")
    sp.add_argument("--sort", default="address", choices=["address", "size", "complexity", "calls", "callers", "name"])
    sp.add_argument("--offset", type=int, default=0)
    sp.add_argument("--limit", type=int, default=50)

    for name, help_text, default_view in (("fn", "inspect one function", "summary"), ("decompile", "pseudocode for one function", "pseudo"), ("disasm", "annotated disassembly for one function", "asm")):
        sp = target(sub.add_parser(name, help=help_text))
        sp.add_argument("ref", help="function name or address (e.g. main, 0x401000)")
        sp.set_defaults(view=default_view)
        if name == "fn":
            g = sp.add_mutually_exclusive_group()
            g.add_argument("--asm", dest="view", action="store_const", const="asm")
            g.add_argument("--pseudo", dest="view", action="store_const", const="pseudo")
            g.add_argument("--cfg", dest="view", action="store_const", const="cfg")
            g.add_argument("--all", dest="view", action="store_const", const="all")

    sp = target(sub.add_parser("strings", help="list strings with categories and referencing functions"))
    sp.add_argument("-q", "--query")
    sp.add_argument("-c", "--category", help="url, ipv4, email, registry, windows_path, unix_path, guid, format_string, ...")
    sp.add_argument("--refs", action="store_true", help="only strings referenced by code")
    sp.add_argument("--offset", type=int, default=0)
    sp.add_argument("--limit", type=int, default=50)

    sp = target(sub.add_parser("imports", help="list imports with feature areas"))
    sp.add_argument("-q", "--query")
    sp.add_argument("--area")
    sp.add_argument("--limit", type=int, default=200)
    sp = target(sub.add_parser("exports", help="list exports"))
    sp.add_argument("-q", "--query")
    sp.add_argument("--limit", type=int, default=200)

    sp = target(sub.add_parser("xrefs", help="cross-references to (default) or from an address/function"))
    sp.add_argument("ref")
    sp.add_argument("--from", dest="direction", action="store_const", const="from", default="to")

    sp = target(sub.add_parser("search", help="search bytes, text, regex, integer values or instructions"))
    sp.add_argument("pattern", help="'48 8B ?? 05', 'password', 0xEDB88320, '^call.*rax'")
    sp.add_argument("--kind", default="hex", choices=["hex", "text", "regex", "value", "insn"])
    sp.add_argument("-i", "--nocase", action="store_true")
    sp.add_argument("--limit", type=int, default=50)

    sp = target(sub.add_parser("read", help="read memory at an address"))
    sp.add_argument("ref")
    sp.add_argument("-n", "--length", type=int, default=128)
    sp.add_argument("--fmt", default="hex", choices=["hex", "asm", "string"])

    sp = target(sub.add_parser("callgraph", help="callees (or callers) of a function"))
    sp.add_argument("ref")
    sp.add_argument("--depth", type=int, default=2)
    sp.add_argument("--callers", dest="direction", action="store_const", const="callers", default="callees")

    sp = target(sub.add_parser("trace", help="find code tied to a string/API and how it is reached from main"))
    sp.add_argument("query")

    sp = target(sub.add_parser("annotate", help="rename a function or attach a comment (persisted)"))
    sp.add_argument("ref")
    sp.add_argument("--name")
    sp.add_argument("--comment")

    sp = sub.add_parser("diff", help="compare two versions of a binary function by function")
    sp.add_argument("old")
    sp.add_argument("new")
    sp.add_argument("--json", action="store_true")
    sp.add_argument("--limit", type=int, default=50)

    sp = target(sub.add_parser("report", help="write a self-contained interactive HTML report"))
    sp.add_argument("-o", "--output", help="output path (default: <file>.antardrishti.html)")
    sp.add_argument("--pseudo-limit", type=int, default=150, help="functions to include pseudocode for")

    sp = sub.add_parser("sigs", help="library function signatures (name statically linked code)")
    sigs = sp.add_subparsers(dest="sigs_cmd", metavar="action")
    sigs.add_parser("list", help="installed signature packs")
    b = sigs.add_parser("build", help="build packs from .lib/.a/.o files, or --auto from installed toolchains")
    b.add_argument("paths", nargs="*")
    b.add_argument("--auto", action="store_true", help="discover MSVC, UCRT, MinGW and musl libraries on this machine")
    b.add_argument("--name", help="pack name (for explicit paths)")
    lr = sigs.add_parser("learn", help="learn signatures from the named functions of an unstripped binary")
    lr.add_argument("binary")
    lr.add_argument("--name", required=True)

    sub.add_parser("mcp", help="run the MCP server over stdio (for Claude, Cursor, Codex, ...)")
    sp = sub.add_parser("mcp-config", help="print the JSON snippet that registers the MCP server")
    sp.add_argument("--name", default="antardrishti")
    sub.add_parser("recent", help="recently analyzed binaries")
    return p


def main(argv: list[str] | None = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    except Exception:
        pass
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.cmd:
        parser.print_help()
        return 0
    if args.cmd == "mcp":
        from .mcp_server import serve

        serve()
        return 0
    if args.cmd == "mcp-config":
        cmd = [sys.executable, "-m", "antardrishti", "mcp"]
        print(json.dumps({"mcpServers": {args.name: {"command": cmd[0], "args": cmd[1:]}}}, indent=2))
        return 0
    project = Project()
    if args.cmd == "sigs":
        return _sigs(project, args)
    if args.cmd == "recent":
        _out(project.recent(), False, lambda rows: _table(rows, ["id", "format", "arch", "size", "path"]))
        return 0
    try:
        if args.cmd == "diff":
            a, b = project.open(args.old), project.open(args.new)
            res = a.diff(b, limit=args.limit)
            _out(res, args.json, _fmt_diff)
            return 0
        s = project.open(args.file, arch=args.arch, base=args.base, slice_arch=args.slice_arch, use_cache=not args.no_cache)
        return _dispatch(s, args)
    except (AntardrishtiError, LoadError, PatternError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except FileNotFoundError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


def _fmt_diff(d: dict[str, Any]) -> str:
    s = d["summary"]
    lines = [
        f"{Path(d['old']['path']).name} -> {Path(d['new']['path']).name}",
        f"  functions {s['old_functions']} -> {s['new_functions']}; matched {s['matched']} (identical {s['identical']}, changed {s['changed']}); added {s['added']}; removed {s['removed']}",
    ]
    if d["changed"]:
        lines.append("\nCHANGED (least similar first)")
        for c in d["changed"][:40]:
            dl = c["delta"]
            extra = []
            if dl["added_calls"]:
                extra.append("+calls " + ", ".join(dl["added_calls"][:4]))
            if dl["removed_calls"]:
                extra.append("-calls " + ", ".join(dl["removed_calls"][:4]))
            if dl["added_strings"]:
                extra.append("+strings " + ", ".join(json.dumps(x[:30]) for x in dl["added_strings"][:3]))
            lines.append(f"  {c['similarity']:.3f}  {c['old']['name']} ({c['old']['address']}) -> {c['new']['name']} ({c['new']['address']})  insns {dl['instructions']:+d}  {'; '.join(extra)}")
    for key in ("added", "removed"):
        if d[key]:
            lines.append(f"\n{key.upper()}")
            lines += [f"  {e['name']} ({e['address']}, {e['instructions']} insns)" for e in d[key][:30]]
    return "\n".join(lines)


def _dispatch(s: Session, args: argparse.Namespace) -> int:
    j = args.json
    c = args.cmd
    if c == "info":
        _out(s.overview(), j, _fmt_overview)
    elif c == "brief":
        _out(s.brief(), j, lambda b: _fmt_brief(b, args))
    elif c == "triage":
        _out(s.triage(), j, _fmt_triage)
    elif c == "funcs":
        page = s.functions(args.query, args.offset, args.limit, args.sort)
        _out(page, j, lambda p: _table(p["items"], ["address", "name", "size", "blocks", "complexity", "calls", "callers"]) + _page_note(p))
    elif c in ("fn", "decompile", "disasm"):
        _out(s.function_info(args.ref, args.view), j, _fmt_function)
    elif c == "strings":
        page = s.strings_query(args.query, args.category, args.refs, args.offset, args.limit)
        _out(page, j, lambda p: _table(p["items"], ["va", "value", "categories", "used_by"], {"value": 70}) + _page_note(p))
    elif c == "imports":
        page = s.imports(args.query, args.area, 0, args.limit)
        _out(page, j, lambda p: _table(p["items"], ["library", "name", "area", "slot"]) + _page_note(p))
    elif c == "exports":
        page = s.exports(args.query, 0, args.limit)
        _out(page, j, lambda p: _table(p["items"], ["address", "name", "ordinal", "forwarded"]) + _page_note(p))
    elif c == "xrefs":
        res = s.xrefs(args.ref, args.direction)
        cols = ["from", "function", "kind"] if args.direction == "to" else ["from", "to", "name", "kind"]
        _out(res, j, lambda r: f"{r['count']} xrefs {r['direction']} {r['name'] or ''} {r['address']}\n" + _table(r["xrefs"], cols))
    elif c == "search":
        res = s.search(args.pattern, args.kind, args.limit, args.nocase)
        _out(res, j, lambda r: _table(r["hits"], ["va", "offset", "section", "function", "match"]) + ("\n(truncated)" if r["truncated"] else ""))
    elif c == "read":
        res = s.read(args.ref, args.length, args.fmt)
        _out(res, j, lambda r: r.get("hex") or r.get("asm") or r.get("string", ""))
    elif c == "callgraph":
        res = s.callgraph(args.ref, args.depth, args.direction)
        _out(res, j, lambda r: "\n".join(f"  {a} -> {b}" for a, b in r["edges"]) or "(no edges)")
    elif c == "trace":
        res = s.trace(args.query)
        _out(res, j, _fmt_trace)
    elif c == "annotate":
        _out(s.annotate(args.ref, args.name, args.comment), j)
    elif c == "report":
        from .report import write_report

        out = args.output or (str(Path(s.binary.path)) + ".antardrishti.html")
        path = write_report(s, out, pseudo_limit=args.pseudo_limit)
        print(f"report written to {path}")
    return 0


def _sigs(project: Project, args: argparse.Namespace) -> int:
    from . import signatures as S

    out_dir = project.home / "sigs"
    if args.sigs_cmd == "list" or args.sigs_cmd is None:
        rows = []
        for d in project.sig_dirs:
            for p in sorted(d.glob("*.sig.gz")) if d.is_dir() else []:
                pack = S.Pack.load(p)
                rows.append({"name": pack.name, "arch": pack.arch, "signatures": len(pack.sigs), "location": "built-in" if d == project.sig_dirs[0] else str(p)})
        print(_table(rows, ["name", "arch", "signatures", "location"]) if rows else "no signature packs; run `antardrishti sigs build --auto`")
        return 0
    if args.sigs_cmd == "build":
        groups: dict[str, list[Any]] = {}
        if args.auto:
            groups = {k: v for k, v in S.discover_libraries().items()}
            if not groups:
                print("no static runtime libraries found (looked for Visual Studio, Windows SDK UCRT, MinGW, zig/musl, system libc.a)")
                return 1
        if args.paths:
            groups[args.name or Path(args.paths[0]).stem] = [Path(p) for p in args.paths]
        if not groups:
            print("give library paths or --auto", file=sys.stderr)
            return 2
        for name, paths in groups.items():
            try:
                packs = S.build_from_archives(paths, name)
            except Exception as e:  # keep going with the other toolchains
                print(f"  {name}: failed ({type(e).__name__}: {e})")
                continue
            for pack in packs:
                path = pack.save(out_dir / f"{pack.name}.sig.gz")
                print(f"  {pack.name:<36} {pack.arch:<6} {len(pack.sigs):>6} signatures -> {path}")
        print("cached analyses will be refreshed with the new names automatically")
        return 0
    if args.sigs_cmd == "learn":
        s = project.open(args.binary, use_signatures=False)
        pack = S.learn_from_analysis(s.analysis, args.name)
        path = pack.save(out_dir / f"{pack.name}.sig.gz")
        print(f"learned {len(pack.sigs)} signatures from {Path(args.binary).name} -> {path}")
        return 0
    return 2


def _fmt_trace(r: dict[str, Any]) -> str:
    if not r["results"]:
        return f"nothing in the code references {r['query']!r}"
    lines = [f"{r['matches']} function(s) tied to {r['query']!r}"]
    for x in r["results"]:
        path = " -> ".join(x["path_from_root"]) if x["path_from_root"] else "(no path from entry/main/exports found)"
        lines.append(f"\n  {x['function']} ({x['address']})")
        lines.append(f"    evidence: {'; '.join(x['evidence'])}")
        lines.append(f"    reached:  {path}")
    return "\n".join(lines)


if __name__ == "__main__":
    raise SystemExit(main())
