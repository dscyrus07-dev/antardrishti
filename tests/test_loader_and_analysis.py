from __future__ import annotations

import pytest

from antardrishti.analysis import analyze
from antardrishti.binary import Binary, LoadError
from antardrishti.disasm import CALL, CJMP, RET, Disassembler

from .conftest import by_name


def test_pe32_loader(fixtures):
    b = Binary.load(fixtures / "sample32.exe")
    assert (b.format, b.arch, b.bits, b.image_base) == ("PE", "x86", 32, 0x400000)
    assert ".text" in {s.name for s in b.sections}
    names = {i.name for i in b.imports}
    assert {"printf", "strlen", "ExitProcess"} <= names
    assert all(i.slot for i in b.imports if i.library.upper().startswith("KERNEL32"))
    assert b.info["tls_callbacks"], "MinGW CRT registers TLS callbacks"


def test_pe64_loader(fixtures):
    b = Binary.load(fixtures / "sample64.exe")
    assert (b.format, b.arch, b.bits) == ("PE", "x64", 64)
    assert sum(1 for _, src in b.function_hints if src == "exception_table") > 100
    assert b.info["security_cookie"]


def test_elf_loader(fixtures):
    b = Binary.load(fixtures / "tiny_x64.elf")
    assert (b.format, b.arch, b.entry) == ("ELF", "x64", 0x401000)
    assert b.read(0x402000, 17) == b"Hello ELF fixture"
    assert b.info["nx"] is True and b.info["pie"] is False
    arm = Binary.load(fixtures / "tiny_arm64.elf")
    assert arm.arch == "arm64"


def test_raw_and_errors(tmp_path):
    raw = tmp_path / "code.bin"
    raw.write_bytes(bytes.fromhex("554889e5b82a0000005dc3"))
    b = Binary.load(raw, arch="x64", base=0x1000)
    a = analyze(b)
    assert 0x1000 in a.functions
    empty = tmp_path / "empty.bin"
    empty.write_bytes(b"")
    with pytest.raises(LoadError):
        Binary.load(empty)
    junk = tmp_path / "junk.bin"
    junk.write_bytes(b"not a binary at all" * 10)
    with pytest.raises(LoadError):
        Binary.load(junk)
    with pytest.raises(LoadError):
        Binary.load(raw, arch="z80")


def test_read_spans_sections_and_zero_fills(fixtures):
    b = Binary.load(fixtures / "sample32.exe")
    bss = next(s for s in b.sections if s.name == ".bss")
    assert b.read(bss.va, 16) == bytes(16)
    assert b.read(0x10, 4) == b""


def test_disassembler_flow_kinds():
    d = Disassembler("x64")
    insns = list(d.disasm(bytes.fromhex("e8000000007402c3"), 0x1000))
    assert [i.flow for i in insns] == [CALL, CJMP, RET]
    assert insns[0].target == 0x1005 and insns[1].target == 0x1009
    a64 = Disassembler("arm64")
    bl = a64.one(bytes.fromhex("0e000094"), 0x400000)
    assert bl.flow == CALL and bl.target == 0x400038


def test_elf_functions_and_blocks(tiny_x64):
    a = tiny_x64
    assert {f.name for f in a.functions.values()} == {"_start", "add", "max", "loop_sum"}
    assert len(by_name(a, "max").blocks) == 3
    loop = by_name(a, "loop_sum")
    assert loop.cyclomatic == 3
    start = by_name(a, "_start")
    assert [t for _, t, _ in start.calls] == [0x401040, 0x401050, 0x401060]
    assert any(ref == 0x402000 for _, ref in start.data_refs)


def test_arm64_calls(fixtures):
    a = analyze(Binary.load(fixtures / "tiny_arm64.elf"))
    start = by_name(a, "_start")
    assert [t for _, t, _ in start.calls] == [0x401040, 0x401050]


def test_pe32_symbols_thunks_and_xrefs(sample32):
    a = sample32
    names = {f.name for f in a.functions.values()}
    assert {"_main", "_classify", "_sum_to", "_crc32_compute", "_build_crc_table"} <= names
    printf = by_name(a, "_printf")
    assert printf.is_thunk and printf.thunk_to.endswith("!printf")
    main = by_name(a, "_main")
    callees = {a.functions[t].name for _, t, _ in main.calls if t in a.functions}
    assert {"_build_crc_table", "_crc32_compute", "_classify", "_sum_to", "_printf"} <= callees
    assert [c.name for c in a.callers_of(by_name(a, "_classify").start)] == ["_main"]


def test_msvc_main_detection(sample64):
    main = by_name(sample64, "main")
    assert "heuristic_main" in main.source
    assert len(main.calls) >= 6


def test_noreturn_and_coverage(sample64):
    stats = sample64.stats
    assert stats["code_bytes_covered"] / stats["code_bytes_total"] > 0.9
    assert stats["functions"] > 400


def test_analysis_roundtrip(sample32):
    from antardrishti.analysis import Analysis

    d = sample32.to_dict()
    again = Analysis.from_dict(sample32.binary, d)
    assert again.to_dict() == d
    assert again.function_at(by_name(sample32, "_main").start + 5).name == "_main"


def test_resolve_references(sample32):
    a = sample32
    main = by_name(a, "_main")
    assert a.resolve("_main") == main.start
    assert a.resolve(hex(main.start)) == main.start
    assert a.resolve(f"sub_{main.start:x}") == main.start
    assert a.resolve("definitely_not_here") is None
