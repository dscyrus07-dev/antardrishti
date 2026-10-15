from __future__ import annotations

from antardrishti import algorithms, apis, hardening, toolchain
from antardrishti.binary import Binary
from antardrishti.search import PatternError, compile_hex, search
from antardrishti.strings import categorize, extract_strings

import pytest

def test_algorithms_find_crc32_and_its_function(sample32):
    namer = lambda va: (sample32.function_at(va).name if sample32.function_at(va) else None)  # noqa: E731
    found = {r["algorithm"]: r for r in algorithms.identify(sample32.binary, namer)}
    crc = found["CRC-32 (IEEE 802.3)"]
    assert crc["confidence"] in ("medium", "high")
    assert crc["functions"] == ["_build_crc_table"]


def test_algorithms_find_crc_table_in_data(fixtures):
    found = algorithms.identify(Binary.load(fixtures / "tiny_x64.elf"))
    assert found[0]["algorithm"] == "CRC-32 (IEEE 802.3)" and found[0]["confidence"] == "high"


def test_toolchains(sample32, sample64):
    gcc = toolchain.identify(sample32.binary)
    names = {f["name"] for f in gcc["findings"]}
    assert "GCC" in names and "MinGW (GCC for Windows)" in names
    msvc = toolchain.identify(sample64.binary)
    item = next(f for f in msvc["findings"] if f["name"] == "Microsoft Visual C++")
    assert "VS2022" in item["version"]


def test_hardening(sample64, fixtures):
    checks = {c["name"]: c["status"] for c in hardening.check(sample64.binary)["checks"]}
    assert checks["ASLR (dynamic base)"] == "enabled"
    assert checks["DEP / NX compatible"] == "enabled"
    assert checks["Stack cookies (/GS)"] == "enabled"
    elf = {c["name"]: c["status"] for c in hardening.check(Binary.load(fixtures / "tiny_x64.elf"))["checks"]}
    assert elf["NX (non-executable stack)"] == "enabled"
    assert elf["PIE"] == "disabled"


def test_api_areas(sample64):
    areas = {a["area"] for a in apis.categorize(sample64.binary)["areas"]}
    assert {"process_thread", "memory", "file"} <= areas
    assert apis.area_of("CreateFileW") == "file"
    assert apis.area_of("InternetOpenA") == "network"
    assert apis.area_of("RegSetValueExW") == "registry"


def test_strings_and_categories(sample32):
    strs = extract_strings(sample32.binary)
    url = next(s for s in strs if s.value == "https://example.com/api/v1/config")
    assert "url" in url.categories and url.va is not None
    assert "format_string" in categorize("value=%d")
    assert "base64_blob" not in categorize("UnhandledExceptionFilter")
    assert "base64_blob" in categorize("SGVsbG8gd29ybGQgZnJvbSBSZXhhIQ==")
    assert "ipv4" in categorize("connect to 10.0.0.1:8080")


def test_hex_pattern_compiler():
    rx = compile_hex("48 8B ?? 4? [1-2] C3")
    assert rx.search(bytes.fromhex("488b0547aabbc3"))
    assert not rx.search(bytes.fromhex("488b0557aabbc3"))
    with pytest.raises(PatternError):
        compile_hex("zz yy")


def test_search_kinds(sample32):
    b = sample32.binary
    hits = search(b, sample32, "0xEDB88320", "value")["hits"]
    assert hits and hits[0]["function"] == "_build_crc_table"
    assert search(b, sample32, "example.com", "text")["hits"]
    assert search(b, sample32, r"https?://[a-z.]+", "regex")["hits"]
    insn = search(b, sample32, r"^xor eax, dword ptr \[ecx\*4", "insn")["hits"]
    assert insn and insn[0]["function"] == "_crc32_compute"
    with pytest.raises(PatternError):
        search(b, sample32, "x", "nope")
