# Product requirements document — Antardrishti

## 1. Product statement

A local-first reverse engineering engine — one command installs a loader,
function-discovery analyzer, x86/x64/ARM64 decompiler, .NET IL reader and a
12-tool MCP server — so humans and AI agents can triage native binaries without
IDA/Ghidra, uploads, or API keys.

## 2. Users & primary journeys

| Journey | Entry | Steps |
| --- | --- | --- |
| Human triage | `antardrishti brief FILE` | read findings → `fn`/`decompile` suggested functions → `annotate` to save names → `report` to share |
| Agent investigation | MCP `triage` | `list_strings`/`trace_feature` → `get_function(pseudo)` → `xrefs` → `annotate` → `diff_binaries` on a new build |
| Compare builds | `diff OLD NEW` | review changed functions by similarity, added calls/strings |

## 3. Functional requirements

### FR-1 Loading & model
- PE (x86/x64/ARM/ARM64), ELF (x86, x64, ARM, ARM64, MIPS, PPC, RISC-V, SPARC),
  Mach-O incl. universal slices (`--slice`), raw code (`--arch/--base`),
  managed PE (.NET IL).
- Never executes the target; bounds-checked parsing (clamped section sizes,
  checked fat-slice offsets).

### FR-2 Analysis
- Function discovery from entry, exports, symbols, unwind/exception metadata,
  TLS callbacks, recursive descent, prologue/gap scan.
- CFGs, caller/callee xrefs, string/data references (incl. pointer-indirect
  strings), import-slot labeling, thunk recognition.
- Signature matching against bundled/self-built packs (musl x64/ARM64 shipped).

### FR-3 Decompilation
- C-like pseudocode for x86, x64, ARM64 (lift → dataflow → structure → types →
  emit) and .NET methods via IL lifting.
- Heuristic output must be labeled: failures return `pseudocode: null` plus
  `warnings`, never a query failure.

### FR-4 Triage & reporting
- `overview`, `triage` (hashes, sections+entropy, toolchain, hardening, feature
  areas, algorithms, interesting strings, complex functions) and `brief`
  (evidence-led findings/next-steps/caveats).
- Standalone HTML report: offline, searchable/filterable, escaped content,
  links from the guide to included code.

### FR-5 Interfaces
- CLI: 20+ subcommands, `--json` everywhere, table renderers, exit code 2 for
  user-facing errors (bad ref, bad regex, unloadable file).
- MCP: `triage, list_functions, get_function, xrefs, list_strings,
  list_imports, trace_feature, call_graph, search, read_memory, annotate,
  diff_binaries`; flat schemas; compact JSON capped at
  `ANTARDRISHTI_MCP_MAX_CHARS` with explicit `truncated` markers.
- `mcp-config` prints a paste-ready client config using `sys.executable`.

### FR-6 Persistence
- SQLite at `ANTARDRISHTI_HOME`/`~/.antardrishti`: recent binaries, cached
  analyses (`sha256+options+ENGINE_VERSION`), annotations (names/comments).

### FR-7 Search
- `hex` (`??`, nibbles, `[a-b]` gaps), `text` (ASCII+UTF-16LE), `regex`,
  `value` (any width/endian), `insn` (regex over disassembly); paginated hits
  mapped to section/function.

## 4. Non-functional requirements

- **NFR-1 Locality:** zero network calls; runs offline end-to-end.
- **NFR-2 Performance:** duplicate whole-image scans eliminated — `brief`,
  `triage` and `overview` share one computed fact set; analysis results cached.
- **NFR-3 Bounded output:** every list is paginated (default 40–100, max 1000);
  MCP replies ≤ 24k chars by default with self-describing truncation.
- **NFR-4 Correctness discipline:** syntax errors in user input surface as
  clean errors (`AntardrishtiError`/`PatternError`, exit 2), never tracebacks.
- **NFR-5 Session integrity:** analyses are keyed by content *and* load options;
  `--no-cache` genuinely re-analyzes.
- **NFR-6 Test coverage:** fixtures ship real PE/ELF/Mach-O/.NET binaries;
  tests cover discovery, decompilation, signatures, MCP protocol, CLI, reports.

## 5. This release (derivative v0.1.0+maintained)

| Change | Type | Detail |
| --- | --- | --- |
| Options-aware session cache | bugfix | same file under different load options no longer reuses stale analysis; `--no-cache` honored (§3.1 #1 audit) |
| Clean errors for invalid regex | bugfix | `funcs`/`strings`/`search --kind insn` return exit 2 / MCP `isError` instead of crashing |
| Single-pass triage facts | perf | `overview()`/`triage()`/`brief()` share one toolchain/areas/algorithms/hardening computation |
| Version from package metadata | DX | `antardrishti --version` tracks `pyproject.toml` |
| Docs | docs | audit, system design, MRD, PRD, architecture/pipeline diagrams, CHANGELOG |

## 6. Acceptance criteria — verified

- [x] `pytest -q` → 80 passed (was 78; +2 new coverage)
- [x] `antardrishti funcs sample32.exe -q "("` → `error: invalid regex '(' …`, exit 2
- [x] `project.open(f, gap_scan=False)` returns a distinct session; `--no-cache` re-analyzes
- [x] `antardrishti brief sample32.exe` renders the guided brief end-to-end
- [x] `--version` reports the installed package version
