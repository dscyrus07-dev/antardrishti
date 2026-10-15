# Antardrishti and REA: scope, evidence and reproduction

Reviewed on **16 October 2026**. REA reference: [`fe7bcc3`](https://github.com/morluto/rea/tree/fe7bcc3). This compares implementation choices, not popularity or overall quality.

## Where Antardrishti offers an advantage

1. **Self-contained native decompilation.** The [lifters](../antardrishti/decompiler/) cover x86/x64 and ARM64 without a separately configured decompiler. REA's [native table](https://github.com/morluto/rea/blob/fe7bcc3/README.md#what-you-can-analyze) lists Hopper, Ghidra or IDA for native pseudocode. It also documents offline objdump/Rizin and built-in metadata readers; these differ from deep decompilation.
2. **Focused agent interface.** [The catalog](../antardrishti/mcp_server.py) has 12 tools and simple schemas. [Tests](../tests/test_project_mcp_cli.py) enforce schema restrictions and exercise the protocol. A small catalog reduces discovery payload, but does not establish better task completion or total token use.
3. **Engine-owned findings.** [Project/Session](../antardrishti/project.py) saves annotations independently of a provider, keyed by target hash. Evaluate REA persistence against its provider documentation.
4. **Integrated static triage.** Entropy, hardening, import grouping, algorithm constants and byte-pattern search share the engine. This does not claim that no REA workflow can obtain equivalent information.

## Where REA has the advantage

REA documents broader workflows: JavaScript/Electron, websites, Android tools, firmware, saved captures and runtime behavior. Its external providers can use mature native decompilers. Antardrishti has not been shown to match their recovery quality.

The [pinned README](https://github.com/morluto/rea/blob/fe7bcc3/README.md) supports those scope/setup statements. Check newer releases before making a current tooling decision.

## Reproduce MCP measurements

```bash
python scripts/measure_mcp.py python -m antardrishti mcp
```

For a separately installed, version-pinned REA checkout:

```bash
python scripts/measure_mcp.py node /path/to/rea/scripts/rea.mjs mcp
```

The script reports tool count, response bytes, schema keywords and startup plus discovery time. Compare on the same machine and record commits, versions, command, framing and dependency configuration. Bytes/4 is a rough token estimate, not tokenizer output. Catalog size is not analysis speed. See [captured validation](VALIDATION.md).

## Evidence boundaries

The earlier local draft contained REA tool counts, install sizes, issue statistics and timings without retained raw outputs. Those figures are omitted. No new head-to-head performance or accuracy run was performed for this publication. Fewer lines or tools do not establish better correctness.

Benchmark contributions should include redistributable ground-truth inputs, compiler flags, versions, hardware, cache state, commands, raw outputs and failures. Separate correctness, coverage, latency, memory and model-context cost.
