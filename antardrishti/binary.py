"""Unified loading of PE, ELF, Mach-O and raw code images.

Every format is projected onto one small model (sections, imports, exports,
symbols, function hints) so the analysis layers never touch format-specific
parsers. Format-specific facts that callers may still want are kept in
``Binary.info`` and the parsed LIEF object in ``Binary.native``.
"""

from __future__ import annotations

import hashlib
import math
import struct
from collections import Counter
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from typing import Any, Iterable

import lief

lief.logging.disable()

ARCHES = ("x86", "x64", "arm", "arm64", "mips", "mips64", "ppc", "ppc64", "riscv32", "riscv64", "sparc")


class LoadError(Exception):
    """The input could not be loaded as an analyzable image."""


@dataclass(slots=True)
class Section:
    name: str
    va: int
    vsize: int
    offset: int
    raw_size: int
    readable: bool
    writable: bool
    executable: bool
    entropy: float = 0.0

    @property
    def end(self) -> int:
        return self.va + max(self.vsize, self.raw_size)

    @property
    def perms(self) -> str:
        return ("r" if self.readable else "-") + ("w" if self.writable else "-") + ("x" if self.executable else "-")

    def contains(self, va: int) -> bool:
        return self.va <= va < self.end


@dataclass(slots=True)
class Import:
    library: str
    name: str
    slot: int | None = None  # VA of the IAT/GOT/lazy pointer the code dereferences
    ordinal: int | None = None


@dataclass(slots=True)
class Export:
    name: str
    va: int
    ordinal: int | None = None
    forwarded: str | None = None


@dataclass(slots=True)
class Symbol:
    name: str
    va: int
    size: int = 0
    kind: str = "other"  # function | object | other


@dataclass
class Binary:
    path: str
    data: bytes
    format: str  # PE | ELF | MachO | raw
    arch: str
    bits: int
    endian: str  # little | big
    image_base: int
    entry: int | None
    sections: list[Section]
    imports: list[Import] = field(default_factory=list)
    exports: list[Export] = field(default_factory=list)
    symbols: list[Symbol] = field(default_factory=list)
    function_hints: list[tuple[int, str]] = field(default_factory=list)
    info: dict[str, Any] = field(default_factory=dict)
    native: Any = None

    # ------------------------------------------------------------------ loading
    @classmethod
    def load(cls, path: str | Path, arch: str | None = None, base: int | None = None, slice_arch: str | None = None) -> "Binary":
        p = Path(path)
        if not p.is_file():
            raise LoadError(f"not a file: {p}")
        data = p.read_bytes()
        if not data:
            raise LoadError(f"empty file: {p}")
        if arch is not None:
            return _load_raw(str(p), data, arch, base or 0)
        fat = _parse_fat_macho(data)
        if fat:
            chosen = _choose_slice(fat, slice_arch)
            off, size, slice_name = chosen
            binary = _load_lief(str(p), data[off : off + size])
            binary.info["fat_slices"] = [name for _, _, name in fat]
            binary.info["fat_slice"] = slice_name
            binary.info["fat_slice_offset"] = off
            return binary
        return _load_lief(str(p), data)

    # --------------------------------------------------------------- addressing
    @cached_property
    def _sorted_sections(self) -> list[Section]:
        return sorted(self.sections, key=lambda s: s.va)

    def section_at(self, va: int) -> Section | None:
        for s in self._sorted_sections:
            if s.contains(va):
                return s
        return None

    def is_mapped(self, va: int) -> bool:
        return self.section_at(va) is not None

    def is_code(self, va: int) -> bool:
        s = self.section_at(va)
        return bool(s and s.executable)

    def offset_of(self, va: int) -> int | None:
        s = self.section_at(va)
        if s is None:
            return None
        delta = va - s.va
        if delta >= s.raw_size:
            return None
        return s.offset + delta

    def va_of_offset(self, offset: int) -> int | None:
        for s in self._sorted_sections:
            if s.raw_size and s.offset <= offset < s.offset + s.raw_size:
                return s.va + (offset - s.offset)
        return None

    def read(self, va: int, size: int) -> bytes:
        """Read ``size`` bytes at ``va``; unmapped or uninitialized bytes read as zero."""
        out = bytearray()
        while len(out) < size:
            cur = va + len(out)
            s = self.section_at(cur)
            if s is None:
                break
            want = min(size - len(out), s.end - cur)
            delta = cur - s.va
            if delta < s.raw_size:
                n = min(want, s.raw_size - delta)
                chunk = self.data[s.offset + delta : s.offset + delta + n]
                out += chunk
                if len(chunk) < n:
                    out += bytes(n - len(chunk))
                want -= n
            out += bytes(want)
        return bytes(out)

    def read_uint(self, va: int, size: int) -> int | None:
        raw = self.read(va, size)
        if len(raw) < size or not self.is_mapped(va):
            return None
        return int.from_bytes(raw, "little" if self.endian == "little" else "big")

    def read_pointer(self, va: int) -> int | None:
        return self.read_uint(va, self.bits // 8)

    def code_sections(self) -> list[Section]:
        return [s for s in self.sections if s.executable]

    @property
    def pointer_size(self) -> int:
        return self.bits // 8

    # ----------------------------------------------------------------- identity
    @cached_property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    @cached_property
    def hashes(self) -> dict[str, str]:
        return {
            "md5": hashlib.md5(self.data).hexdigest(),
            "sha1": hashlib.sha1(self.data).hexdigest(),
            "sha256": self.sha256,
        }

    @cached_property
    def import_by_slot(self) -> dict[int, Import]:
        return {imp.slot: imp for imp in self.imports if imp.slot is not None}

    @cached_property
    def names_by_va(self) -> dict[int, str]:
        """Best known original name for each address (symbols, then exports)."""
        names: dict[int, str] = {}
        for sym in self.symbols:
            if sym.name and sym.va and not sym.name.startswith("."):
                names.setdefault(sym.va, sym.name)
        for exp in self.exports:
            if exp.name and not exp.forwarded:
                names[exp.va] = exp.name
        return names


# ---------------------------------------------------------------------- helpers
def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def _enum_name(value: Any) -> str:
    return str(value).rsplit(".", 1)[-1]


def _section_entropy(data: bytes, offset: int, size: int) -> float:
    return abs(round(shannon_entropy(data[offset : offset + size]), 3)) if size else 0.0


# ---------------------------------------------------------------------- fat Mach-O
_FAT_CPU = {7: "x86", 0x01000007: "x64", 12: "arm", 0x0100000C: "arm64", 18: "ppc", 0x01000012: "ppc64"}


def _parse_fat_macho(data: bytes) -> list[tuple[int, int, str]] | None:
    if len(data) < 8:
        return None
    magic = struct.unpack(">I", data[:4])[0]
    if magic not in (0xCAFEBABE, 0xCAFEBABF):
        return None
    count = struct.unpack(">I", data[4:8])[0]
    # Java class files share the 0xCAFEBABE magic; their "count" is a version >= 45.
    if count == 0 or count > 30:
        return None
    is64 = magic == 0xCAFEBABF
    entry = 32 if is64 else 20
    slices = []
    for i in range(count):
        base = 8 + i * entry
        if is64:
            cpu, _sub, off, size = struct.unpack(">iiQQ", data[base : base + 24])
        else:
            cpu, _sub, off, size = struct.unpack(">iiII", data[base : base + 16])
        if off + size > len(data):
            continue
        slices.append((off, size, _FAT_CPU.get(cpu & 0xFFFFFFFF, f"cpu_{cpu:#x}")))
    return slices or None


def _choose_slice(slices: list[tuple[int, int, str]], wanted: str | None) -> tuple[int, int, str]:
    if wanted:
        for s in slices:
            if s[2] == wanted:
                return s
        raise LoadError(f"no {wanted} slice; available: {', '.join(s[2] for s in slices)}")
    for pref in ("x64", "arm64"):
        for s in slices:
            if s[2] == pref:
                return s
    return slices[0]


# ---------------------------------------------------------------------- raw
def _load_raw(path: str, data: bytes, arch: str, base: int) -> Binary:
    if arch not in ARCHES:
        raise LoadError(f"unknown architecture {arch!r}; choose one of {', '.join(ARCHES)}")
    bits = 64 if arch in ("x64", "arm64", "mips64", "ppc64", "riscv64") else 32
    endian = "big" if arch in ("ppc", "ppc64", "sparc") else "little"
    sec = Section("raw", base, len(data), 0, len(data), True, True, True, _section_entropy(data, 0, len(data)))
    return Binary(path, data, "raw", arch, bits, endian, base, base, [sec], function_hints=[(base, "entry")])


# ---------------------------------------------------------------------- LIEF
def _load_lief(path: str, data: bytes) -> Binary:
    raw = list(data)
    if lief.is_pe(raw):
        cfg = lief.PE.ParserConfig()
        cfg.parse_exceptions = True
        cfg.parse_arm64x_binary = False
        parsed = lief.PE.parse(raw, cfg)
        if parsed is None:
            raise LoadError("malformed PE")
        return _from_pe(path, data, parsed)
    if lief.is_elf(raw):
        parsed = lief.ELF.parse(raw)
        if parsed is None:
            raise LoadError("malformed ELF")
        return _from_elf(path, data, parsed)
    if lief.is_macho(raw):
        fat = lief.MachO.parse(raw)
        if fat is None or fat.size == 0:
            raise LoadError("malformed Mach-O")
        return _from_macho(path, data, fat.at(0))
    raise LoadError("unrecognized format (not PE, ELF or Mach-O); pass an architecture to load it as raw code")


# ---------------------------------------------------------------------- PE
_PE_ARCH = {"I386": ("x86", 32), "AMD64": ("x64", 64), "ARM64": ("arm64", 64), "ARMNT": ("arm", 32), "ARM": ("arm", 32), "THUMB": ("arm", 32)}
_MEM_EXECUTE, _MEM_READ, _MEM_WRITE, _CNT_CODE = 0x20000000, 0x40000000, 0x80000000, 0x20


def _from_pe(path: str, data: bytes, pe: Any) -> Binary:
    machine = _enum_name(pe.header.machine)
    arch, bits = _PE_ARCH.get(machine, ("unknown", 64 if _enum_name(pe.optional_header.magic) == "PE32_PLUS" else 32))
    base = pe.optional_header.imagebase

    sections = []
    for s in pe.sections:
        name = s.name
        try:
            if name.startswith("/") and s.coff_string is not None:
                name = s.coff_string.str or name
        except Exception:  # pragma: no cover - LIEF variations
            pass
        ch = s.characteristics
        raw_size = min(s.sizeof_raw_data, max(0, len(data) - s.pointerto_raw_data))
        sections.append(
            Section(
                name=name,
                va=base + s.virtual_address,
                vsize=s.virtual_size or s.sizeof_raw_data,
                offset=s.pointerto_raw_data,
                raw_size=raw_size,
                readable=bool(ch & _MEM_READ),
                writable=bool(ch & _MEM_WRITE),
                executable=bool(ch & _MEM_EXECUTE or ch & _CNT_CODE),
                entropy=_section_entropy(data, s.pointerto_raw_data, raw_size),
            )
        )

    imports: list[Import] = []
    for lib in pe.imports:
        for e in lib.entries:
            ordinal = e.ordinal if e.is_ordinal else None
            name = e.name if not e.is_ordinal else f"ord_{e.ordinal}"
            imports.append(Import(lib.name, name, base + e.iat_address if e.iat_address else None, ordinal))
    if pe.has_delay_imports:
        for lib in pe.delay_imports:
            for e in lib.entries:
                name = e.name if e.name else f"ord_{getattr(e, 'ordinal', 0)}"
                slot = getattr(e, "iat_value", None)
                imports.append(Import(lib.name, name, None if not slot else base + slot if slot < base else slot))

    exports: list[Export] = []
    exp = pe.get_export()
    if exp is not None:
        for e in exp.entries:
            fwd = None
            if e.is_forwarded:
                fi = e.forward_information
                fwd = f"{fi.library}.{fi.function}"
            exports.append(Export(e.name or f"ord_{e.ordinal}", base + e.address, e.ordinal, fwd))

    symbols: list[Symbol] = []
    pe_sections = list(pe.sections)
    for sym in pe.symbols:
        idx = sym.section_idx
        if not sym.name or idx <= 0 or idx > len(pe_sections):
            continue
        va = base + pe_sections[idx - 1].virtual_address + sym.value
        kind = "function" if sym.is_function else "object" if _enum_name(sym.storage_class) in ("EXTERNAL", "STATIC") else "other"
        if _enum_name(sym.storage_class) not in ("EXTERNAL", "STATIC", "LABEL"):
            continue
        if kind == "object" and pe_sections[idx - 1].characteristics & _MEM_EXECUTE:
            # Static labels inside code (e.g. ".text") are section markers, not data.
            if sym.name.startswith("."):
                continue
        symbols.append(Symbol(sym.name, va, 0, kind))

    hints: list[tuple[int, str]] = []
    entry = None
    if pe.optional_header.addressof_entrypoint:
        entry = base + pe.optional_header.addressof_entrypoint
        hints.append((entry, "entry"))
    for e in exports:
        if not e.forwarded:
            hints.append((e.va, "export"))
    for s in symbols:
        if s.kind == "function":
            hints.append((s.va, "symbol"))
    if pe.has_exceptions:
        for rf in pe.exceptions:
            ui = getattr(rf, "unwind_info", None)
            if ui is not None and int(ui.flags) & 0x4:
                continue  # UNW_FLAG_CHAININFO: a fragment of another function, not a function start
            hints.append((base + rf.rva_start, "exception_table"))
    if pe.has_tls:
        for cb in pe.tls.callbacks:
            hints.append((cb, "tls_callback"))

    info = _pe_info(pe, data)
    return Binary(path, data, "PE", arch, bits, "little", base, entry, sections, imports, exports, symbols, hints, info, pe)


def _pe_info(pe: Any, data: bytes) -> dict[str, Any]:
    oh = pe.optional_header
    dirs = {_enum_name(d.type): (d.rva, d.size) for d in pe.data_directories}
    info: dict[str, Any] = {
        "kind": "DLL" if pe.header.has_characteristic(lief.PE.Header.CHARACTERISTICS.DLL) else "EXE",
        "subsystem": _enum_name(oh.subsystem),
        "timestamp": pe.header.time_date_stamps,
        "dll_characteristics": oh.dll_characteristics,
        "checksum": oh.checksum,
        "overlay_size": len(pe.overlay),
        "overlay_offset": pe.overlay_offset if len(pe.overlay) else None,
        # The Authenticode certificate table lives in the overlay of signed files.
        "certificate_size": dirs.get("CERTIFICATE_TABLE", (0, 0))[1],
        "dotnet": dirs.get("CLR_RUNTIME_HEADER", (0, 0))[1] > 0,
        "signed": pe.has_signatures,
        "tls_callbacks": [hex(c) for c in pe.tls.callbacks] if pe.has_tls else [],
        "has_resources": pe.has_resources,
        "libraries": [lib.name for lib in pe.imports],
    }
    try:
        info["computed_checksum"] = pe.compute_checksum()
    except Exception:  # pragma: no cover
        info["computed_checksum"] = None
    try:
        info["imphash"] = lief.PE.get_imphash(pe, lief.PE.IMPHASH_MODE.PEFILE)
    except Exception:  # pragma: no cover
        info["imphash"] = None
    cv = pe.codeview_pdb
    info["pdb"] = cv.filename if cv is not None else None
    if pe.has_rich_header:
        info["rich_header"] = [{"product_id": e.id, "build": e.build_id, "count": e.count} for e in pe.rich_header.entries]
    if pe.has_configuration:
        lc = pe.load_configuration
        info["security_cookie"] = getattr(lc, "security_cookie", 0) or 0
        info["guard_flags"] = int(getattr(lc, "guard_flags", 0) or 0)
        info["se_handler_count"] = int(getattr(lc, "se_handler_count", 0) or 0)
    info["debug_types"] = [_enum_name(d.type) for d in pe.debug]
    return info


# ---------------------------------------------------------------------- ELF
_ELF_ARCH = {
    "X86_64": "x64",
    "I386": "x86",
    "AARCH64": "arm64",
    "ARM": "arm",
    "MIPS": "mips",
    "PPC": "ppc",
    "PPC64": "ppc64",
    "RISCV": "riscv",
    "SPARC": "sparc",
    "SPARCV9": "sparc",
}


def _from_elf(path: str, data: bytes, elf: Any) -> Binary:
    hdr = elf.header
    bits = 64 if _enum_name(hdr.identity_class) == "ELF64" else 32
    endian = "big" if _enum_name(hdr.identity_data) == "MSB" else "little"
    arch = _ELF_ARCH.get(_enum_name(hdr.machine_type), "unknown")
    if arch == "riscv":
        arch = "riscv64" if bits == 64 else "riscv32"
    if arch == "mips" and bits == 64:
        arch = "mips64"

    sections: list[Section] = []
    for s in elf.sections:
        flags = int(s.flags)
        if not flags & 0x2 or not s.virtual_address:  # SHF_ALLOC
            continue
        nobits = _enum_name(s.type) == "NOBITS"
        raw_size = 0 if nobits else min(s.size, max(0, len(data) - s.offset))
        sections.append(
            Section(
                s.name or f"sec_{s.virtual_address:x}",
                s.virtual_address,
                s.size,
                s.offset,
                raw_size,
                True,
                bool(flags & 0x1),
                bool(flags & 0x4),
                _section_entropy(data, s.offset, raw_size),
            )
        )
    loads = [seg for seg in elf.segments if _enum_name(seg.type) == "LOAD"]
    if not sections:
        for i, seg in enumerate(loads):
            fl = int(seg.flags)
            raw_size = min(seg.physical_size, max(0, len(data) - seg.file_offset))
            sections.append(
                Section(f"seg{i}", seg.virtual_address, seg.virtual_size, seg.file_offset, raw_size, bool(fl & 4), bool(fl & 2), bool(fl & 1), _section_entropy(data, seg.file_offset, raw_size))
            )
    image_base = min((seg.virtual_address for seg in loads), default=0)

    thumb = arch == "arm"
    # Symbol versions (GLIBC_2.2.5) name the library that provides them (libc.so.6).
    version_lib: dict[str, str] = {}
    try:
        for req in elf.symbols_version_requirement:
            for aux in req.get_auxiliary_symbols():
                version_lib[aux.name] = req.name
    except Exception:  # pragma: no cover - LIEF variations
        pass
    imports: list[Import] = []
    seen_slots: set[int] = set()
    for rel in list(elf.pltgot_relocations) + list(elf.dynamic_relocations):
        if not rel.has_symbol or not rel.symbol.name:
            continue
        if rel.address in seen_slots:
            continue
        seen_slots.add(rel.address)
        sym = rel.symbol
        if sym.is_function or _enum_name(sym.type) in ("FUNC", "NOTYPE", "GNU_IFUNC") and sym.value == 0:
            lib = ""
            if sym.has_version and sym.symbol_version.has_auxiliary_version:
                aux_name = sym.symbol_version.symbol_version_auxiliary.name
                lib = version_lib.get(aux_name, aux_name)
            imports.append(Import(lib, sym.name, rel.address))
    known = {i.name for i in imports}
    for f in elf.imported_functions:
        if f.name and f.name not in known:
            imports.append(Import("", f.name, None))

    exports = [Export(f.name, f.address & ~1 if thumb else f.address) for f in elf.exported_functions if f.name and f.address]

    symbols: list[Symbol] = []
    seen: set[tuple[str, int]] = set()
    for sym in list(elf.symtab_symbols) + list(elf.dynamic_symbols):
        if not sym.name or not sym.value:
            continue
        t = _enum_name(sym.type)
        kind = "function" if t in ("FUNC", "GNU_IFUNC") else "object" if t in ("OBJECT", "TLS") else "other"
        va = sym.value & ~1 if thumb and kind == "function" else sym.value
        key = (sym.name, va)
        if key in seen or kind == "other":
            continue
        seen.add(key)
        symbols.append(Symbol(sym.name, va, sym.size, kind))

    hints: list[tuple[int, str]] = []
    entry = elf.entrypoint or None
    if entry:
        hints.append((entry & ~1 if thumb else entry, "entry"))
    for s in symbols:
        if s.kind == "function":
            hints.append((s.va, "symbol"))
    for e in exports:
        hints.append((e.va, "export"))
    ptr = bits // 8
    for name in (".init_array", ".fini_array", ".preinit_array", ".ctors", ".dtors"):
        sec = elf.get_section(name)
        if sec is None:
            continue
        content = bytes(sec.content)
        for i in range(0, len(content) - ptr + 1, ptr):
            v = int.from_bytes(content[i : i + ptr], endian)
            if v not in (0, (1 << bits) - 1):
                hints.append((v & ~1 if thumb else v, "init_array"))
    for name in (".init", ".fini"):
        sec = elf.get_section(name)
        if sec is not None and sec.virtual_address:
            hints.append((sec.virtual_address, "symbol"))

    info = _elf_info(elf)
    return Binary(path, data, "ELF", arch, bits, endian, image_base, entry, sections, imports, exports, symbols, hints, info, elf)


def _elf_info(elf: Any) -> dict[str, Any]:
    info: dict[str, Any] = {
        "kind": _enum_name(elf.header.file_type),
        "interpreter": elf.interpreter if elf.has_interpreter else None,
        "libraries": list(elf.libraries),
        "stripped": not any(True for _ in elf.symtab_symbols),
        "os_abi": _enum_name(elf.header.identity_os_abi),
    }
    segs = {_enum_name(s.type): s for s in elf.segments}
    stack = segs.get("GNU_STACK")
    info["nx"] = bool(stack is not None and not int(stack.flags) & 1)
    info["relro"] = "none"
    if "GNU_RELRO" in segs:
        bind_now = False
        for d in elf.dynamic_entries:
            tag = _enum_name(d.tag)
            if tag == "BIND_NOW":
                bind_now = True
            elif tag in ("FLAGS", "FLAGS_1") and int(d.value) & (0x8 if tag == "FLAGS" else 0x1):
                bind_now = True
        info["relro"] = "full" if bind_now else "partial"
    info["pie"] = _enum_name(elf.header.file_type) == "DYN" and elf.has_interpreter
    rpaths = []
    for d in elf.dynamic_entries:
        tag = _enum_name(d.tag)
        if tag in ("RPATH", "RUNPATH"):
            rpaths.append(f"{tag}={getattr(d, 'name', getattr(d, 'runpath', getattr(d, 'rpath', '')))}")
    info["rpath"] = rpaths
    build_id = None
    for note in elf.notes:
        if _enum_name(note.type) == "BUILD_ID":
            build_id = bytes(note.description).hex()
    info["build_id"] = build_id
    comment = elf.get_section(".comment")
    info["comment"] = bytes(comment.content).replace(b"\x00", b"\n").decode("latin-1").strip() if comment is not None else None
    return info


# ---------------------------------------------------------------------- Mach-O
_MACHO_ARCH = {"x86_64": ("x64", 64), "x86": ("x86", 32), "arm64": ("arm64", 64), "arm": ("arm", 32), "powerpc": ("ppc", 32), "powerpc64": ("ppc64", 64)}


def _from_macho(path: str, data: bytes, mo: Any) -> Binary:
    cpu = _enum_name(mo.header.cpu_type).lower()
    arch, bits = _MACHO_ARCH.get(cpu, ("unknown", 64))
    if cpu == "x86_64" or cpu == "x86-64":
        arch, bits = "x64", 64

    sections: list[Section] = []
    image_base = 0
    for seg in mo.segments:
        if seg.name == "__TEXT":
            image_base = seg.virtual_address
        prot = int(seg.init_protection)
        for s in seg.sections:
            zerofill = _enum_name(s.type) in ("ZEROFILL", "GB_ZEROFILL", "THREAD_LOCAL_ZEROFILL")
            raw_size = 0 if zerofill else min(s.size, max(0, len(data) - s.offset))
            exec_flag = bool(prot & 4) and (s.name in ("__text", "__stubs", "__stub_helper", "__auth_stubs") or bool(int(s.flags) & 0x80000400))
            sections.append(
                Section(f"{seg.name},{s.name}", s.virtual_address, s.size, s.offset, raw_size, bool(prot & 1), bool(prot & 2), exec_flag, _section_entropy(data, s.offset, raw_size))
            )

    imports: list[Import] = []
    try:
        for b in mo.bindings:
            if not b.has_symbol:
                continue
            lib = b.library.name if b.has_library else ""
            imports.append(Import(lib.rsplit("/", 1)[-1], b.symbol.name, b.address or None))
    except Exception:  # pragma: no cover - older LIEF
        pass
    known = {i.name for i in imports}
    for s in mo.imported_symbols:
        if s.name and s.name not in known:
            imports.append(Import("", s.name, None))

    exports = [Export(s.name, s.value) for s in mo.exported_symbols if s.name and s.value]
    symbols: list[Symbol] = []
    code_ranges = [(s.va, s.end) for s in sections if s.executable]
    for s in mo.symbols:
        if not s.name or not s.value:
            continue
        kind = "function" if any(a <= s.value < b for a, b in code_ranges) else "object"
        symbols.append(Symbol(s.name, s.value, 0, kind))

    hints: list[tuple[int, str]] = []
    entry = None
    try:
        if mo.has_main_command:
            entry = image_base + mo.main_command.entrypoint
        elif mo.has_thread_command:
            entry = mo.thread_command.pc
    except Exception:  # pragma: no cover
        entry = None
    if entry:
        hints.append((entry, "entry"))
    if mo.has_function_starts:
        for off in mo.function_starts.functions:
            hints.append((image_base + off, "function_starts"))
    for s in symbols:
        if s.kind == "function":
            hints.append((s.va, "symbol"))
    for e in exports:
        hints.append((e.va, "export"))

    info: dict[str, Any] = {
        "kind": _enum_name(mo.header.file_type),
        "libraries": [lib.name for lib in mo.libraries],
        "pie": mo.is_pie,
        "has_code_signature": mo.has_code_signature,
        "encrypted": bool(mo.has_encryption_info and mo.encryption_info.crypt_id),
        "uuid": bytes(mo.uuid.uuid).hex() if mo.has_uuid else None,
        "flags": [_enum_name(f) for f in mo.header.flags_list],
        "rpaths": [r.path for r in mo.rpaths] if hasattr(mo, "rpaths") else [],
    }
    return Binary(path, data, "MachO", arch, bits, "little", image_base, entry, sections, imports, exports, symbols, hints, info, mo)


def iter_strings_regions(binary: Binary) -> Iterable[tuple[int, bytes, Section | None]]:
    """Yield (file_offset, bytes, section) regions for string extraction."""
    covered = False
    for s in binary.sections:
        if s.raw_size:
            covered = True
            yield s.offset, binary.data[s.offset : s.offset + s.raw_size], s
    if not covered:
        yield 0, binary.data, None
