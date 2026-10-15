# Contributing to Antardrishti

The most useful contribution is a small case that makes analysis more accurate or easier to understand.

## Local setup

Use Python 3.10+ and a virtual environment:

```bash
python -m pip install -e ".[dev]"
python -m pytest -q
```

Included compiled fixtures allow normal tests without a compiler. Optional rebuild instructions are in `tests/fixtures/build_fixtures.py` (uses `ziglang`). Document source, compiler and flags when replacing binaries.

## Pull requests

- Explain the observed problem and resulting behavior.
- Add a small regression case for analysis bugs.
- Run relevant tests; run the full suite when analysis output changes.
- Update help/docs for changed commands or results.
- Preserve stdout for protocol messages in the MCP server.
- Bump `ENGINE_VERSION` in `antardrishti/__init__.py` when cached semantics change.
- Include provenance and redistribution terms for added binaries/signatures.

Reports should include tool/Python versions, OS, commands, expected/actual output and a minimal authorized sample or source reproducer. Redact private target data. Use [SECURITY.md](SECURITY.md) for sensitive reports.

Help is welcome with compiler fixtures, indirect branches, types, managed IL, signatures, compatibility and benchmarks. Be respectful and discuss behavior and evidence in reviews.
