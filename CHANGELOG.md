# Changelog

All notable changes to this maintained derivative. Upstream history (divyanshu-iitian/antardrishti) has no changelog; this file starts at the derivative publication.

## [0.1.0-maintained.1] - 2026-02-21

### Fixed
- `Project.open()` no longer returns a stale session when the same file is
  opened with different analysis options (`arch`, `base`, `slice_arch`,
  `gap_scan`, `use_signatures`) or with `use_cache=False`; sessions and cached
  analyses are now keyed by `sha256:options` — previously `--no-cache` and
  option changes were silently ignored once a session existed
  (`antardrishti/project.py`).
- Invalid regular expressions passed to `funcs -q`, `strings -q` and
  `search --kind insn` now produce a clean `error: invalid regex ...` (CLI exit
  2, MCP `isError`) instead of an uncaught `re.error` traceback
  (`project.py::_query_regex`, `search.py`).
- `triage()`/`brief()`/`overview()` no longer run the four whole-image scans
  (toolchain, API areas, algorithm constants, hardening) twice per call;
  `Session._facts()` computes them once and `overview()` accepts the
  precomputed set (`project.py`).
- `antardrishti --version` now reports the installed package version from
  `importlib.metadata` instead of a hardcoded literal (`__init__.py`).

### Added
- Tests: `test_invalid_regex_is_a_clean_error`, `test_sessions_respect_analysis_options` (78 → 80 tests).
- Documentation: `docs/technical-audit.md`, `docs/system-design.md`,
  `docs/MRD.md`, `docs/PRD.md`, `docs/diagrams/architecture.mmd`,
  `docs/diagrams/analysis-pipeline.mmd`, this changelog.

### Changed
- `Session.overview()` gained an optional `facts` parameter (additive,
  backward-compatible).
- Package metadata: project URLs point to this repository; `authors`
  (Divyanshu, original) and `maintainers` (Cyrus) fields added.

## [0.1.0] - upstream

Initial upstream release by Divyanshu: local RE engine for PE/ELF/Mach-O/raw/.NET,
x86/x64/ARM64 pseudocode, signature packs, binary diffing, SQLite cache,
20-command CLI, 12-tool MCP server, standalone HTML reports.
