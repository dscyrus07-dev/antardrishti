# Publication validation

Captured on **16 October 2026** on Windows with Python **3.11.9**, Capstone **5.0.9**, LIEF **1.0.0** and pytest **9.1.1**. These are local checks; cross-platform results are available in [GitHub Actions](https://github.com/divyanshu-iitian/antardrishti/actions).

## Regression suite

```text
$ python -m pytest -q
70 passed in 18.76s
```

The original local baseline also passed all 70 tests before the naming change. The publication change renames the Python package, CLI, MCP server identity and application directory from `rexa` to `antardrishti`; it does not introduce a new analysis algorithm. Existing fixture source names and the original copyright notice are preserved.

## MCP discovery

```text
$ python scripts/measure_mcp.py python -m antardrishti mcp
startup + tools/list: 1.3s
tools: 12
tools/list bytes: 7,815 (~1,953 tokens at 4 bytes/token)
bytes by field: description=2,007, inputSchema=5,059, outputSchema=0, other=146
$ref: 0  const: 0
largest tools: list_imports (780 B), list_strings (778 B), search (755 B), list_functions (705 B), get_function (701 B)
```

Time is environment-dependent. The token estimate is approximate. No matching REA discovery run was captured during this publication.

## Smoke checks

- Version and CLI help under the new module/command.
- Native PE overview, string trace and CRC pseudocode.
- Managed .NET function listing and `Fnv1a` pseudocode.
- Standalone HTML report generation.
- Source distribution and wheel builds; package metadata validation.

See [DEMO.md](DEMO.md) for captured analysis output. A successful command does not establish semantic accuracy on arbitrary targets. The CRC output includes a known heuristic typing limitation, documented with the demo.

## Existing local users

The project was previously called Rexa in local development. Reinstall with `python -m pip install -e .`; use `antardrishti` / `python -m antardrishti` and update MCP settings. Environment variables are now `ANTARDRISHTI_HOME` and `ANTARDRISHTI_MCP_MAX_CHARS`. The default data directory is `~/.antardrishti`, not `~/.rexa`; old annotations are not automatically migrated. Existing `.rexa` data is left intact.
