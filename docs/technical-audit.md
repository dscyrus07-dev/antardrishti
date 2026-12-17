# Technical audit — Antardrishti

| | |
| --- | --- |
| Source repository | https://github.com/divyanshu-iitian/antardrishti |
| Audited commit | `a25ade7` (`main`, 2-commit history) |
| Derivative repository | https://github.com/dscyrus07-dev/antardrishti |
| License | MIT (LICENSE present; bundled musl signature notices preserved) |
| Audit date | 2026 |

## 1. Summary

Antardrishti is a self-contained static binary-analysis and decompilation engine
(~13k lines of Python, plus test fixtures) that projects PE, ELF, Mach-O, raw and
.NET binaries onto one internal model, discovers functions and cross-references,
lifts x86/x64/ARM64 code to C-like pseudocode, and exposes the whole thing through
a CLI, a 12-tool MCP server over stdio, and standalone HTML reports. Its only
runtime dependencies are Capstone and LIEF; no external decompiler, runtime, API
key or network access is used.

The codebase is unusually mature for a two-commit project: a real decompiler
pipeline (`decompiler/` with lifting, dataflow, structuring, type inference and a
C emitter), a managed-code path for .NET IL, signature packs (FLIRT-like library
identification), an annotation store keyed by content hash, and a thoughtful
agent-facing design (flat JSON schemas, pagination, size caps, evidence-led
investigation guides). 78 baseline tests pass on Python 3.14.

The audit found the architecture sound. The issues below are real but bounded;
the derivative fixes all of them.

## 2. Audit method

1. Read every module in `antardrishti/` (13 source files + `decompiler/` subpackage).
2. Verified README/CLI claims against implementation (12 MCP tools, command list,
   supported formats/architectures, cache location, report behavior).
3. Ran the baseline suite: `pip install -e ".[dev]"` then `pytest -q` →
   **78 passed** on Python 3.14.0 (venv at `sources/antardrishti/.venv`).
4. Scanned full git history for secrets — **clean** (2 commits only).
5. Exercised CLI end-to-end on bundled fixtures (`brief`, `funcs`, `decompile`,
   `report`).

## 3. Findings

### 3.1 Fixed in this derivative

| # | Severity | File | Issue |
| --- | --- | --- | --- |
| 1 | Medium | `project.py` | **Session cache ignored analysis options.** `Project.open()` keyed `self.sessions` by SHA-256 only. Re-opening the same file with different `arch`, `base`, `slice_arch`, `gap_scan`, `use_signatures` — or `use_cache=False` (`--no-cache`) — silently returned the previously computed session. In the CLI each invocation is one-shot so the bug was latent; in the long-lived MCP server a second `triage`/`open` with different options returned stale analysis. **Fix:** sessions are keyed by `sha256:options` and `use_cache=False` bypasses reuse. |
| 2 | Medium | `project.py`, `search.py` | **Invalid user regex crashed the CLI.** `Session.functions()`, `Session.strings_query()` and `search --kind insn` compiled user-supplied patterns with `re.compile` without handling `re.error`. `funcs FILE -q "("` exited with a traceback instead of a clean error; MCP returned a bare "internal error". **Fix:** shared `_query_regex()` raises `AntardrishtiError` (CLI exit 2, MCP `isError` result); insn search raises `PatternError`. |
| 3 | Low | `project.py` | **Duplicate whole-image scans per query.** `triage()` called `toolchain.identify`, `apis.categorize`, `algorithms.identify` and `hardening.check` for itself *and* again inside `overview()`; `brief()` calls `triage()`. On large binaries the algorithm-constant scan is the expensive one. **Fix:** scans run once (`Session._facts`) and are passed through `overview(facts)`. |
| 4 | Low | `__init__.py` | **Version could drift from the package manifest.** `__version__` was a literal. **Fix:** read `importlib.metadata.version("antardrishti")` with a checkout fallback. |

### 3.2 Audited and found sound

- **HTML report escaping** (`report.py`): every interpolated value passes through
  `_e()`/`html.escape`; binary strings (attacker-controlled) cannot inject markup.
- **Format parsing bounds** (`binary.py`): section raw sizes are clamped to
  `len(data)`, fat Mach-O slice offsets are bounds-checked, and LIEF is confined
  to parsing — the target is never executed.
- **Read clamps**: `read` is capped at 4096 bytes, call-graph depth at 6, page
  limits at 1000; MCP output is capped at `ANTARDRISHTI_MCP_MAX_CHARS` (default
  24k) via a deterministic trimmer that says what it dropped.
- **MCP catalog**: 12 tools, flat `string|integer|boolean` schemas with no
  `$ref`/`const`/`oneOf` — a test enforces the catalog stays under 16 KB.
- **SQL**: all statements are parameterized; the SQLite store holds no secrets.
- **Secrets in history**: none (unlike repo 1 of this portfolio — verified before
  publishing).
- **`Project.get()`** still resolves sessions by id-prefix, sha or path — the new
  composite session keys start with the SHA-256, so prefix matching is preserved
  (covered by `test_session_queries` via `triage`/`get` paths).

### 3.3 Accepted limitations (documented, not regressions)

- `except Exception` fallbacks in the decompiler, managed loader and hardening
  checks are deliberate: a query must never fail because of an analysis bug.
  They return `pseudocode: None` + a warning instead of raising.
- No ReDoS protection on user regexes — a local analyst tool accepting patterns
  from its own operator; the fix ensures *syntax* errors are clean, not that
  pathological patterns terminate quickly.
- Sessions are not LRU-bounded; an MCP server holding many large analyses keeps
  them resident. Acceptable for a single-user local tool.
- ARM64/.NET decompilation coverage is narrower than x64 (documented upstream).

## 4. Changes made in the derivative

1. `project.py` — session keys are `sha256:options`; `use_cache=False` forces
   fresh analysis; `_facts()` deduplicates the four whole-image scans;
   `overview()` accepts optional precomputed facts; `_query_regex()` wraps user
   regex compilation in `AntardrishtiError`.
2. `search.py` — `--kind insn` regex errors raise `PatternError`.
3. `__init__.py` — `__version__` from package metadata with fallback.
4. `tests/test_project_mcp_cli.py` — +2 tests (invalid-regex errors across
   CLI/MCP surfaces; options-aware session reuse). **78 → 80 tests, all pass.**
5. `pyproject.toml` — project URLs → derivative repo; `authors`/`maintainers`
   metadata.
6. `README.md`, `SECURITY.md`, `docs/VALIDATION.md`, `docs/LAUNCH.md` — URLs and
   attribution for the maintained derivative (original author credited).
7. New docs: `docs/system-design.md`, `docs/MRD.md`, `docs/PRD.md`,
   `docs/diagrams/*.mmd`, root `CHANGELOG.md`.

## 5. Verification

```text
pytest -q            80 passed (Python 3.14.0, capstone 5.0.9, lief 1.0.0)
antardrishti --version                       → antardrishti 0.1.0
antardrishti funcs sample32.exe -q "("       → error: invalid regex ... (exit 2)
antardrishti brief sample32.exe              → guided brief renders correctly
```

CI matrix (upstream workflow, unchanged): Ubuntu/Windows/macOS × Python
3.10/3.13 plus a wheel packaging check.
