"""Identify compilers, languages, runtimes, installers and packing indicators."""

from __future__ import annotations

import re
from typing import Any

from .binary import Binary

# Rich header build number ranges -> Visual Studio release (toolset version).
_MSVC_BUILDS: list[tuple[int, int, str]] = [
    (21005, 21005, "VS2013 (12.0)"),
    (30501, 31101, "VS2013 (12.0)"),
    (23026, 23026, "VS2015 (14.0)"),
    (23506, 23918, "VS2015 Update 1-2 (14.0)"),
    (24123, 24247, "VS2015 Update 3 (14.0)"),
    (25017, 25019, "VS2017 15.0-15.2 (14.10)"),
    (25506, 25547, "VS2017 15.3-15.4 (14.11)"),
    (25830, 25835, "VS2017 15.5 (14.12)"),
    (26128, 26132, "VS2017 15.6 (14.13)"),
    (26428, 26433, "VS2017 15.7 (14.14)"),
    (26726, 26732, "VS2017 15.8 (14.15)"),
    (27023, 27054, "VS2017 15.9 (14.16)"),
    (27508, 27508, "VS2019 16.0 (14.20)"),
    (27702, 27702, "VS2019 16.1 (14.21)"),
    (27905, 27905, "VS2019 16.2 (14.22)"),
    (28105, 28107, "VS2019 16.3 (14.23)"),
    (28314, 28316, "VS2019 16.4 (14.24)"),
    (28610, 28614, "VS2019 16.5 (14.25)"),
    (28805, 28806, "VS2019 16.6 (14.26)"),
    (29110, 29112, "VS2019 16.7 (14.27)"),
    (29333, 29337, "VS2019 16.8 (14.28)"),
    (29910, 29915, "VS2019 16.9 (14.28)"),
    (30037, 30040, "VS2019 16.10 (14.29)"),
    (30133, 30159, "VS2019 16.11 (14.29)"),
    (30705, 30709, "VS2022 17.0 (14.30)"),
    (31104, 31114, "VS2022 17.1 (14.31)"),
    (31328, 31332, "VS2022 17.2 (14.32)"),
    (31629, 31631, "VS2022 17.3 (14.33)"),
    (31933, 31948, "VS2022 17.4 (14.34)"),
    (32215, 32217, "VS2022 17.5 (14.35)"),
    (32532, 32537, "VS2022 17.6 (14.36)"),
    (32822, 32826, "VS2022 17.7 (14.37)"),
    (33130, 33145, "VS2022 17.8 (14.38)"),
    (33519, 33523, "VS2022 17.9 (14.39)"),
    (33808, 33813, "VS2022 17.10 (14.40)"),
    (34120, 34123, "VS2022 17.11 (14.41)"),
    (34433, 34438, "VS2022 17.12 (14.42)"),
    (34808, 34810, "VS2022 17.13 (14.43)"),
    (35207, 35215, "VS2022 17.14 (14.44)"),
]

_PACKER_SECTIONS = {
    "UPX0": "UPX", "UPX1": "UPX", "UPX2": "UPX", ".MPRESS1": "MPRESS", ".MPRESS2": "MPRESS", ".aspack": "ASPack",
    ".adata": "ASPack", "PEC2": "PECompact", ".petite": "Petite", ".themida": "Themida", ".winlice": "WinLicense",
    ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".vmp2": "VMProtect", ".enigma1": "Enigma Protector", ".enigma2": "Enigma Protector",
    ".nsp0": "NsPack", ".nsp1": "NsPack", ".perplex": "Perplex", "ExeS": "EXE Stealth", ".yP": "Y0da Crypter", ".spack": "Simple Pack",
    ".packed": "generic packer", "kkrunchy": "kkrunchy", ".boom": "The Boomerang", "BitArts": "Crunch",
}

_INSTALLERS = [
    (b"Nullsoft Install System", "NSIS installer"),
    (b"NullsoftInst", "NSIS installer"),
    (b"Inno Setup Setup Data", "Inno Setup installer"),
    (b"InstallShield", "InstallShield installer"),
    (b".wixburn", "WiX Burn bundle"),
    (b"7zS.sfx", "7-Zip self-extractor"),
    (b";!@Install@!UTF-8!", "7-Zip self-extractor"),
    (b"WinRAR SFX", "WinRAR self-extractor"),
]


def _msvc_version(build: int) -> str:
    best = None
    for lo, hi, label in _MSVC_BUILDS:
        if lo <= build <= hi:
            return label
        if lo <= build and (best is None or lo > best[0]):
            best = (lo, label)
    return f"{best[1]} or later (build {build})" if best else f"toolset build {build}"


def identify(binary: Binary) -> dict[str, Any]:
    data = binary.data
    findings: list[dict[str, Any]] = []

    def add(category: str, name: str, confidence: str, evidence: str, version: str | None = None) -> None:
        if any(f["name"] == name and f["category"] == category for f in findings):
            return
        item = {"category": category, "name": name, "confidence": confidence, "evidence": evidence}
        if version:
            item["version"] = version
        findings.append(item)

    section_names = {s.name for s in binary.sections}
    import_names = {i.name for i in binary.imports}
    libs = {lib.lower() for lib in binary.info.get("libraries", [])}
    symbol_names = {s.name for s in binary.symbols}

    # ---- MSVC via Rich header
    rich = binary.info.get("rich_header") or []
    if rich:
        builds = [e["build"] for e in rich if e["build"]]
        top = max(builds) if builds else 0
        version = _msvc_version(top)
        add("compiler", "Microsoft Visual C++", "high", f"Rich header (highest build {top})", version)
        if any(lib.startswith(("vcruntime", "msvcp1", "msvcr1", "ucrtbase")) for lib in libs):
            add("runtime", "MSVC runtime (dynamic CRT)", "high", "imports " + ", ".join(sorted(l for l in libs if l.startswith(("vcruntime", "msvcp", "msvcr", "ucrt")))))
        else:
            add("runtime", "MSVC runtime (static CRT)", "medium", "no VCRUNTIME/UCRT imports")

    # ---- GCC / Clang / MinGW
    comment = binary.info.get("comment") or ""
    for m in re.finditer(rb"GCC: \(([^)]*)\) ([\d.]+)", data[: 64 * 1024 * 1024]):
        add("compiler", "GCC", "high", f"compiler banner '{m.group(0).decode('latin-1')[:80]}'", m.group(2).decode())
        break
    m = re.search(rb"clang version ([\d.]+)", data)
    if m or "clang" in comment:
        add("compiler", "Clang/LLVM", "high", "clang version banner", m.group(1).decode() if m else None)
    if any(n.startswith("__mingw_") or n.startswith("_mingw") for n in symbol_names) or b"Mingw-w64 runtime failure" in data or b"Mingw runtime failure" in data:
        add("compiler", "MinGW (GCC for Windows)", "high", "MinGW runtime symbols/strings")
    if ".CRT" in section_names and ".tls" in section_names and binary.format == "PE" and not rich:
        add("compiler", "MinGW (GCC for Windows)", "medium", ".CRT and .tls sections without a Rich header")

    # ---- Languages and runtimes
    if binary.info.get("dotnet") or "_CorExeMain" in import_names or "_CorDllMain" in import_names:
        add("language", ".NET (managed code)", "high", "CLR runtime header present; inspect IL with a .NET decompiler")
    gover = re.search(rb"go1\.\d{1,2}(?:\.\d{1,2})?", data)
    if b"\xff Go buildinf:" in data or b"Go build ID:" in data or any("gopclntab" in s for s in section_names):
        add("language", "Go", "high", "Go build info / pclntab", gover.group().decode() if gover else None)
    rustc = re.search(rb"/rustc/([0-9a-f]{40})", data)
    if rustc or b"rust_panic" in data or b"RUST_BACKTRACE" in data or b".cargo/registry" in data or b".cargo\\registry" in data:
        rv = re.search(rb"rustc version ([\d.]+)", data)
        add("language", "Rust", "high", f"rustc commit {rustc.group(1).decode()[:12]}" if rustc else "Rust runtime strings", rv.group(1).decode() if rv else None)
    if any(s.startswith("__swift5") or "__swift5" in s for s in section_names) or any(n.startswith("$s") or n.startswith("_$s") for n in symbol_names):
        add("language", "Swift", "high", "Swift metadata sections/symbols")
    if any("__objc_" in s for s in section_names):
        add("language", "Objective-C", "high", "__objc_* sections")
    if b"@nim" in data or "NimMain" in symbol_names or b"NimMain" in data:
        add("language", "Nim", "medium", "Nim runtime markers")
    if b"zig" in data and (b"reached unreachable code" in data or b"integer overflow" in data and b"index out of bounds" in data):
        add("language", "Zig", "low", "Zig safety-panic strings")
    if b"Embarcadero" in data or b"Borland" in data or ({"CODE", "DATA", "BSS"} <= section_names) or (".itext" in section_names and b"TObject" in data):
        add("language", "Delphi / C++Builder", "medium", "Borland/Embarcadero markers")
    if any(n.startswith("kfun:") for n in symbol_names):
        add("language", "Kotlin/Native", "high", "kfun: symbols")
    if b"Dart_" in data and (b"libflutter" in data or b"Flutter" in data):
        add("runtime", "Flutter / Dart", "medium", "Dart embedding API strings")
    if any(lib.startswith(("qt5core", "qt6core", "qtcore4")) for lib in libs):
        add("framework", "Qt", "high", "links QtCore")
    if b"electron.asar" in data or b"Electron Framework" in data:
        add("framework", "Electron", "medium", "Electron markers")
    if b"NODE_SEA_BLOB" in data:
        add("packaging", "Node.js single executable application", "high", "NODE_SEA_BLOB resource")

    # ---- Python packagers
    if b"MEI\x0c\x0b\x0a\x0b\x0e" in data or b"_MEIPASS" in data or b"pyi-runtime-tmpdir" in data:
        add("packaging", "PyInstaller", "high", "PyInstaller archive cookie / runtime strings")
    if b"NUITKA" in data or b"Nuitka" in data:
        add("packaging", "Nuitka", "medium", "Nuitka strings")
    if b"py2exe" in data:
        add("packaging", "py2exe", "medium", "py2exe strings")

    # ---- Installers
    # Installers carry their payload after the image; a marker string alone (e.g. in an OS
    # library that detects installers) is not enough.
    payload = binary.info.get("overlay_size", 0) - binary.info.get("certificate_size", 0)
    has_payload = binary.format != "PE" or payload > 4096
    for marker, label in _INSTALLERS:
        if marker.decode("latin-1") in section_names or (has_payload and marker in data):
            add("packaging", label, "medium", f"marker {marker.decode('latin-1')!r} with appended payload")
    if ".ndata" in section_names:
        add("packaging", "NSIS installer", "high", ".ndata section")

    # ---- Packing / protection indicators (identification only)
    for s in binary.sections:
        label = _PACKER_SECTIONS.get(s.name)
        if label:
            add("packer", label, "high", f"section {s.name!r}")
    if b"UPX!" in data[:4096] or (binary.format == "PE" and b"UPX!" in data[: 0x1000]):
        add("packer", "UPX", "high", "UPX! magic")
    code = [s for s in binary.sections if s.executable and s.raw_size]
    if code and binary.format == "PE":
        high = [s for s in code if s.entropy >= 7.2]
        few_imports = len(binary.imports) <= 12
        if high and few_imports:
            add("packer", "compressed or encrypted code", "medium", f"executable section(s) {', '.join(s.name for s in high)} entropy >= 7.2 with only {len(binary.imports)} imports")
        if binary.entry is not None:
            ep_sec = binary.section_at(binary.entry)
            if ep_sec is not None and ep_sec is not code[0] and ep_sec.writable:
                add("packer", "unusual entry point", "low", f"entry in writable section {ep_sec.name!r}")
    return {
        "findings": findings,
        "summary": ", ".join(f["name"] + (f" {f['version']}" if f.get("version") else "") for f in findings) or "unknown",
    }
