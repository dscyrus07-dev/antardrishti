# System design — Antardrishti

## 1. Design goals

- **Self-contained.** Everything needed to analyze a binary — loading, function
  discovery, disassembly, pseudocode, .NET IL reading, signatures — ships in the
  package. Runtime dependencies: Capstone (disassembly) and LIEF (format
  parsing). No network, no external decompiler, no API keys.
- **One model for every format.** PE, ELF, Mach-O, raw and .NET all project onto
  a single `Binary`/`Analysis` model, so the query layer, CLI, MCP server and
  report generator share one code path.
- **Agent-first interfaces.** A flat 12-tool MCP catalog, bounded JSON results,
  pagination everywhere, and an evidence-led "investigation guide" that tells an
  agent (or a human) where to look next.
- **Facts, not verdicts.** The tool reports static evidence (imports, constants,
  hardening bits) and explicitly separates it from observed behavior.

## 2. Component overview

```text
antardrishti/
├── binary.py        Format loading → unified Binary model (sections, imports,
│                    exports, symbols, function hints, info dict)
├── analysis.py      Function discovery (entry/exports/symbols/unwind/prologue
│                    scan + gap scan), CFGs, xrefs, instruction index
├── disasm.py        Capstone wrapper: normalized instructions, flow types
├── decompiler/      Lift (x86, x64, ARM64) → IL → dataflow → structuring →
│                    type/shape inference → C-like emitter
├── dotnet.py        .NET metadata reader (managed methods, IL bytes)
├── decompiler/lift_il.py   CIL → same structuring/emit pipeline
├── strings.py       ASCII/UTF-16 extraction, categorization, xref attachment
├── apis.py          Import → feature-area taxonomy (file, net, crypto, ...)
├── algorithms.py    Constant/pattern scan for known crypto/hash algorithms
├── toolchain.py     Compiler/runtime identification (PE rich header, comments)
├── hardening.py     Cross-format checksec (ASLR, NX, CFG, RELRO, PIE, ...)
├── signatures.py    FLIRT-like library-function signature packs (load, build,
│                    learn, match)
├── diff.py          Function-level binary diffing (match, similarity, deltas)
├── search.py        Byte/text/regex/value/instruction search
├── project.py       Session API + SQLite cache/annotations + query layer
├── report.py        Standalone HTML report generator
├── cli.py           argparse CLI: 20+ commands over the Session API
└── mcp_server.py    12-tool MCP server over stdio (newline-delimited JSON-RPC)
```

## 3. Data flow

```
file ──► Binary.load ──► analyze() ──► Analysis (functions, CFGs, xrefs)
   │                        ▲                  │
   │                   signatures (optional)   │ to_dict / from_dict
   ▼                        │                  ▼
Session ──► queries (overview/triage/funcs/   SQLite cache (zlib blobs,
 annotations +   strings/xrefs/search/trace/  keyed by sha256+options)
  names/comments) callgraph/diff/pseudo)
   │
   ├──► CLI (text tables / --json)
   ├──► MCP server (bounded compact JSON)
   └──► report.py (standalone HTML)
```

`Project.open()` is the single entry point:

1. `Binary.load` parses the file (LIEF, fat-Mach-O slice selection, or raw mode).
2. Load options (`arch`, `base`, `slice`, `gap_scan`, signature fingerprint)
   are serialized to an `options` string. Sessions and the SQLite cache are both
   keyed on `sha256` + options, so different load configurations never share an
   analysis.
3. A cache hit (`analyses` table, zlib-compressed JSON) reconstructs the
   `Analysis`; a miss runs `analyze()` and stores the blob.
4. `Session` layers annotations (user names/comments, persisted per SHA-256) on
   top and exposes the query API used by every surface.

## 4. Key design decisions

| Decision | Rationale |
| --- | --- |
| Session keyed by `sha256:options` | The same file analyzed as raw x86 vs. PE must not collide; content-hash keys also give free sharing across paths. |
| Flat MCP schemas, 12 tools | Broad client compatibility; agents compose a small vocabulary instead of learning a query language. |
| `MAX_CHARS` trimmer that names what it dropped | Agents reliably see `truncated` and can page, instead of silently truncated JSON. |
| Pseudocode failures return `None` + warnings | One bad function must not fail a triage/report; heuristic output is labeled. |
| Evidence-led `guide` (brief) | Findings carry a `basis` field ("imported APIs; presence does not prove use"); caveats are first-class output, not fine print. |
| `ENGINE_VERSION` cache epoch | Analysis format changes invalidate the SQLite cache automatically instead of serving stale structure. |

## 5. Security & trust boundaries

- **Input binaries are untrusted**: parsed, never executed. Section offsets and
  sizes are clamped to the file length before slicing.
- **Reports are untrusted-content sinks**: all interpolated values are HTML-escaped.
- **User input validation**: function names for annotations must match an
  identifier pattern; user regexes are compiled under error handling that
  surfaces a clean `error:` message (exit 2) rather than a traceback.
- **DB**: parameterized SQLite only; annotations and cached analyses are
  content-keyed, path-independent.
- **The MCP server has no network surface** — stdio only. `max_chars`, page
  sizes, read length and call-graph depth are bounded.

## 6. Persistence

`~/.antardrishti/antardrishti.db` (override `ANTARDRISHTI_HOME`):

- `binaries(sha256, path, size, format, arch, last_opened)` — recent list.
- `analyses(sha256, engine, options, created, data)` — zlib-compressed analysis
  JSON; `engine` invalidates on `ENGINE_VERSION` bumps.
- `annotations(sha256, va, kind, value, updated)` — user names/comments, applied
  on every open regardless of cache state.

## 7. Extensibility points

- New architecture: add to `ARCHES`, map in `_PE_ARCH`/`_ELF_ARCH`, provide a
  Capstone mode and (optionally) a `decompiler/lift_*` lifter.
- New signatures: `sigs build`/`sigs learn` produce packs installed under
  `~/.antardrishti/sigs`.
- New query surface: implement on `Session`; CLI and MCP tools are thin adapters.
