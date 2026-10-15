# Share Antardrishti

## Short launch post

I built Antardrishti (अन्तर्दृष्टि, “inner insight”): a local reverse engineering engine with built-in native decompilation and a focused 12-tool MCP interface.

It reads PE/ELF/Mach-O and .NET IL, traces strings/APIs, saves annotations, compares builds and exports HTML reports. Native pseudocode covers x86/x64/ARM64 without setting up IDA/Ghidra/Hopper.

It is early alpha. I'm looking for small compiler-generated cases that break control-flow or type recovery. Fixture sources and tests are included.

Try the sample: https://github.com/divyanshu-iitian/antardrishti

## Demo to record

Show a real terminal session: install → triage the sample → trace `crc=` → decompile `_crc32_compute` → save a comment → open the report. Keep warnings visible. State version and environment; one fixture does not establish general accuracy.

## Discovery

Use relevant GitHub topics and a clear description. Share reproducible investigations in communities whose rules permit project launches. Ask for specific feedback and keep installation instructions working.

These are preparation materials; no external posts or messages were sent. Popularity is not guaranteed.
