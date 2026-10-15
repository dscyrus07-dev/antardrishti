"""Compiler and linker hardening checks (a cross-format "checksec")."""

from __future__ import annotations

from typing import Any

from .binary import Binary

# IMAGE_DLLCHARACTERISTICS_*
_HIGH_ENTROPY_VA = 0x0020
_DYNAMIC_BASE = 0x0040
_FORCE_INTEGRITY = 0x0080
_NX_COMPAT = 0x0100
_NO_SEH = 0x0400
_APPCONTAINER = 0x1000
_GUARD_CF = 0x4000
_IMAGE_GUARD_CF_INSTRUMENTED = 0x100
_IMAGE_FILE_RELOCS_STRIPPED = 0x0001


def check(binary: Binary) -> dict[str, Any]:
    if binary.format == "PE":
        return _pe(binary)
    if binary.format == "ELF":
        return _elf(binary)
    if binary.format == "MachO":
        return _macho(binary)
    return {"checks": [], "note": "no hardening metadata for raw images"}


def _item(name: str, enabled: bool | None, detail: str = "") -> dict[str, Any]:
    status = "unknown" if enabled is None else "enabled" if enabled else "disabled"
    return {"name": name, "status": status, "detail": detail}


def _summary(items: list[dict[str, Any]]) -> dict[str, Any]:
    enabled = sum(1 for i in items if i["status"] == "enabled")
    known = sum(1 for i in items if i["status"] != "unknown" and i["status"] != "n/a")
    return {"checks": items, "score": f"{enabled}/{known}"}


def _pe(b: Binary) -> dict[str, Any]:
    pe = b.native
    dc = b.info.get("dll_characteristics", 0)
    relocs_stripped = bool(pe.header.characteristics & _IMAGE_FILE_RELOCS_STRIPPED)
    imports = {i.name for i in b.imports}
    items = [
        _item("ASLR (dynamic base)", bool(dc & _DYNAMIC_BASE) and not relocs_stripped, "relocations stripped" if relocs_stripped else ""),
        _item("High-entropy ASLR", bool(dc & _HIGH_ENTROPY_VA) if b.bits == 64 else None, "" if b.bits == 64 else "only meaningful for 64-bit images"),
        _item("DEP / NX compatible", bool(dc & _NX_COMPAT)),
        _item("Control Flow Guard", bool(dc & _GUARD_CF) and bool(b.info.get("guard_flags", 0) & _IMAGE_GUARD_CF_INSTRUMENTED)),
        _item("Stack cookies (/GS)", bool(b.info.get("security_cookie")) or "__security_check_cookie" in imports or "__report_gsfailure" in imports),
    ]
    if b.bits == 32:
        if dc & _NO_SEH:
            items.append(_item("SafeSEH", True, "image has no SEH handlers (NO_SEH)"))
        else:
            items.append(_item("SafeSEH", b.info.get("se_handler_count", 0) > 0))
    items.append(_item("CET shadow stack compatible", "EX_DLLCHARACTERISTICS" in b.info.get("debug_types", []) or None, "extended DLL characteristics present" if "EX_DLLCHARACTERISTICS" in b.info.get("debug_types", []) else "not declared"))
    items.append(_item("Force integrity", bool(dc & _FORCE_INTEGRITY)))
    items.append(_item("AppContainer", bool(dc & _APPCONTAINER)))
    signed = b.info.get("signed")
    detail = ""
    if signed:
        try:
            detail = str(pe.verify_signature()).rsplit(".", 1)[-1]
        except Exception:  # pragma: no cover
            detail = "signature present"
    items.append(_item("Authenticode signature", bool(signed), detail))
    wx = [s.name for s in b.sections if s.writable and s.executable]
    items.append(_item("No writable+executable sections", not wx, ", ".join(wx)))
    return _summary(items)


def _elf(b: Binary) -> dict[str, Any]:
    names = {i.name for i in b.imports} | {s.name for s in b.symbols}
    fortified = sorted(n for n in names if n.endswith("_chk") and n.startswith("__"))
    kind = b.info.get("kind")
    items = [
        _item("NX (non-executable stack)", b.info.get("nx")),
        _item("PIE", b.info.get("pie") if kind != "DYN" or b.info.get("interpreter") else None, "shared library" if kind == "DYN" and not b.info.get("interpreter") else ""),
        _item("RELRO", b.info.get("relro") != "none", b.info.get("relro", "")),
        _item("Full RELRO (BIND_NOW)", b.info.get("relro") == "full"),
        _item("Stack canary", "__stack_chk_fail" in names or "__stack_chk_guard" in names),
        _item("FORTIFY_SOURCE", bool(fortified), ", ".join(fortified[:6])),
        _item("No RPATH/RUNPATH", not b.info.get("rpath"), "; ".join(b.info.get("rpath", []))),
        _item("Symbols stripped", b.info.get("stripped")),
    ]
    cet = False
    try:
        for note in b.native.notes:
            if "PROPERTY" in str(note.type) and "X86_FEATURE" in str(note):
                cet = True
    except Exception:  # pragma: no cover
        pass
    if b.arch in ("x86", "x64"):
        items.append(_item("CET (IBT/SHSTK property note)", cet or None, "" if cet else "no GNU property note found"))
    wx = [s.name for s in b.sections if s.writable and s.executable]
    items.append(_item("No writable+executable sections", not wx, ", ".join(wx)))
    return _summary(items)


def _macho(b: Binary) -> dict[str, Any]:
    names = {i.name for i in b.imports} | {s.name for s in b.symbols}
    flags = set(b.info.get("flags", []))
    items = [
        _item("PIE", b.info.get("pie")),
        _item("Non-executable stack", "ALLOW_STACK_EXECUTION" not in flags),
        _item("Non-executable heap", "NO_HEAP_EXECUTION" in flags or b.arch == "arm64"),
        _item("Stack canary", "___stack_chk_fail" in names or "___stack_chk_guard" in names),
        _item("ARC", "_objc_release" in names or "_swift_release" in names, "Objective-C/Swift reference counting"),
        _item("Code signature", b.info.get("has_code_signature")),
        _item("Restricted segment", any(s.name.startswith("__RESTRICT") for s in b.sections)),
    ]
    if b.info.get("encrypted"):
        items.append(_item("Encrypted segment", True, "LC_ENCRYPTION_INFO cryptid != 0; code bytes are not analyzable"))
    return _summary(items)
