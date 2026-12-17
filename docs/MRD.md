# Market requirements document — Antardrishti

## 1. Market context

Reverse engineering tooling splits into heavyweight GUI suites (IDA Pro, Ghidra,
Binary Ninja, Hopper) and scriptable libraries (Capstone, angr, radare2). Two
gaps remain underserved:

1. **LLM-agent workflows** need compact, predictable, machine-readable binary
   analysis — not a GUI or a general scripting framework that returns megabytes
   of unbounded output.
2. **Zero-setup decompilation** for quick triage: analysts and developers want
   `pip install` + one command, not a JVM, a license, or a decompiler install.

## 2. Target users

| User | Need |
| --- | --- |
| Security analysts | Fast triage of unknown samples locally (no upload) |
| AI-agent users (Claude, Cursor, Codex) | Agent-callable RE tools with bounded output |
| CTF players / students | Readable pseudocode without buying a decompiler |
| Software engineers | Diff two builds, name functions, persist notes |
| Privacy-sensitive shops | Fully local analysis — binaries never leave disk |

## 3. Competitive landscape

| Tool | Decompiler | Agent interface | Setup | Local-only |
| --- | --- | --- | --- | --- |
| Antardrishti | Built-in x86/x64/ARM64 + .NET IL | 12-tool MCP | `pip install -e .` | yes |
| IDA/Ghidra/BinaryNinja | mature | community plugins vary | heavyweight installer | yes |
| angr / radare2 | partial/scripted | none built-in | library/framework | yes |
| REA (orchestration) | delegates to external engines | broad MCP surface | requires external engines | yes |
| Hosted decompilers | mature | API | account + upload | **no** |

## 4. Requirements

### Must have
- Load PE, ELF, Mach-O, raw code; inspect without executing.
- Function discovery, disassembly, xrefs, strings, imports/exports.
- C-like pseudocode for at least one mainstream architecture.
- CLI with JSON output; documented MCP server for agent clients.
- Local persistence of names/comments; re-analysis cache.
- MIT-compatible licensing and preserved upstream attribution.

### Should have
- Hardening checks (checksec parity), toolchain identification, algorithm
  indicators, entropy/packing signals.
- Binary diffing; standalone shareable HTML reports.
- Signature packs for statically linked library code.
- .NET IL inspection path.

### Nice to have
- Guided "investigation brief" that proposes next steps from evidence.
- Learn-your-own signature packs; multi-arch disassembly (MIPS, PPC, RISC-V,
  SPARC).

## 5. Success criteria

- One command (`antardrishti brief FILE`) produces a useful, honest starting
  point on a real binary in seconds.
- An MCP client can complete a trace investigation with only the 12 tools and
  without unbounded responses.
- The test suite and CI matrix (3 OS × 2 Python) stay green.

## 6. Out of scope

- Debugging/live instrumentation, sandboxing, unpacking, JVM/DEX,
  JavaScript/Electron and packet-capture analysis (upstream-documented
  limitations).
- Verdicts: the product reports evidence; it does not claim "malicious/clean".
