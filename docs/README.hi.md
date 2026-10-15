# Antardrishti · अन्तर्दृष्टि

**Binary ke andar ka logic samjho—terminal se ya AI agent ke saath.**

अन्तर्दृष्टि का अर्थ है भीतर की समझ। यह local reverse engineering engine PE, ELF, Mach-O और .NET IL inspect करता है। Native x86/x64/ARM64 pseudocode के लिए अलग से IDA, Ghidra या Hopper setup नहीं चाहिए।

## शुरू करें

Python 3.10+ चाहिए। [मुख्य README](../README.md#quick-start) के अनुसार virtual environment बनाकर activate करें, फिर:

```bash
python -m pip install -e .
antardrishti info tests/fixtures/sample32.exe
antardrishti decompile tests/fixtures/sample32.exe _crc32_compute
antardrishti report tests/fixtures/sample32.exe -o analysis.html
```

`antardrishti mcp-config` से AI client का MCP configuration मिलता है। Engine को API key नहीं चाहिए; connected AI client की requirements और data policy लागू होंगी।

## REA से कहाँ बेहतर fit है?

- Native static analysis के लिए built-in engine और सरल setup।
- 12-tool MCP interface; paginated और bounded results।
- Sessions के बीच names/comments बचाने के लिए अपना SQLite store।
- एक engine में triage, search, pseudocode, signatures, diff और reports।

REA ज्यादा targets और runtime workflows cover करता है। Antardrishti early alpha है; accuracy/speed में हर जगह बेहतर साबित नहीं हुआ है। [तुलना और evidence](REA_ANALYSIS.md) पढ़ें।

Pseudocode original source नहीं है। Disassembly और warnings से findings verify करें। अपने या अधिकृत software पर उपयोग करें। छोटा source reproducer सबसे उपयोगी bug report है।
