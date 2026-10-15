"""Library function signatures: name statically linked code without symbols.

A signature is a function's bytes with every relocated or address-dependent
byte turned into a wildcard. Signatures come from three places:

* object archives (``.lib`` / ``.a``): exact, relocation-based wildcards;
* unstripped binaries ("learn"): wildcards from operand encodings;
* packs shipped with Antardrishti (permissively licensed libraries only).

Packs are gzip'd JSON files. Matching compares the masked bytes as big
integers, so thousands of signatures can be tested per function quickly.
"""

from __future__ import annotations

import gzip
import json
import os
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator

import lief

MAX_LEN = 2048  # bytes of each function kept in a signature
MIN_FIXED = 16  # signatures with fewer fixed bytes are too generic to trust
PACK_FORMAT = 1

_COFF_MACHINES = {0x8664: "x64", 0x14C: "x86", 0xAA64: "arm64", 0x1C4: "arm"}
_ELF_MACHINES = {62: "x64", 3: "x86", 183: "arm64", 40: "arm"}


@dataclass
class Sig:
    name: str
    lib: str
    data: bytes
    mask: bytes
    size: int

    @property
    def fixed(self) -> int:
        return sum(1 for m in self.mask if m)

    def to_row(self) -> list[Any]:
        return [self.name, self.lib, self.data.hex(), _rle(self.mask), self.size]

    @classmethod
    def from_row(cls, row: list[Any]) -> "Sig":
        data = bytes.fromhex(row[2])
        return cls(row[0], row[1], data, _unrle(row[3], len(data)), row[4])


@dataclass
class Pack:
    name: str
    arch: str
    source: str
    sigs: list[Sig] = field(default_factory=list)

    def save(self, path: str | Path) -> Path:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        doc = {"format": PACK_FORMAT, "name": self.name, "arch": self.arch, "source": self.source, "sigs": [s.to_row() for s in self.sigs]}
        with gzip.open(p, "wt", encoding="utf-8") as fh:
            json.dump(doc, fh, separators=(",", ":"))
        return p

    @classmethod
    def load(cls, path: str | Path) -> "Pack":
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            doc = json.load(fh)
        if doc.get("format") != PACK_FORMAT:
            raise ValueError(f"unsupported signature pack format in {path}")
        return cls(doc["name"], doc["arch"], doc.get("source", ""), [Sig.from_row(r) for r in doc["sigs"]])


# --------------------------------------------------------------------- run-length mask encoding
def _rle(mask: bytes) -> str:
    """Encode a 0x00/0xff mask as alternating run lengths, starting with fixed bytes."""
    runs: list[int] = []
    cur, n = 0xFF, 0
    for m in mask:
        if m == cur:
            n += 1
        else:
            runs.append(n)
            cur, n = m, 1
    runs.append(n)
    return ".".join(map(str, runs))


def _unrle(text: str, length: int) -> bytes:
    out = bytearray()
    fixed = True
    for part in text.split("."):
        out += (b"\xff" if fixed else b"\x00") * int(part)
        fixed = not fixed
    return bytes(out[:length]).ljust(length, b"\xff")


# --------------------------------------------------------------------- archives
def iter_archive(data: bytes) -> Iterator[tuple[str, bytes]]:
    """Members of a Unix ``ar`` archive (also the container for MSVC .lib files)."""
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("not an ar archive")
    off = 8
    longnames = b""
    while off + 60 <= len(data):
        hdr = data[off : off + 60]
        name = hdr[:16].decode("latin-1").rstrip()
        try:
            size = int(hdr[48:58].decode().strip())
        except ValueError:
            break
        body = data[off + 60 : off + 60 + size]
        off += 60 + size + (size & 1)
        if name == "//":
            longnames = body
            continue
        if name in ("/", "/SYM64/", "__.SYMDEF", "__.SYMDEF SORTED"):
            continue
        if name.startswith("/") and name[1:].isdigit():
            start = int(name[1:])
            ends = [e for e in (longnames.find(b"\n", start), longnames.find(b"\x00", start)) if e != -1]
            name = longnames[start : min(ends) if ends else None].decode("latin-1").rstrip("/")
        elif name.startswith("#1/"):  # BSD long name stored in the body
            n = int(name[3:])
            name, body = body[:n].rstrip(b"\x00").decode("latin-1"), body[n:]
        yield name.rstrip("/"), body


def _wildcards(length: int, spans: Iterable[tuple[int, int]]) -> bytearray:
    mask = bytearray(b"\xff" * length)
    for start, width in spans:
        for i in range(max(0, start), min(length, start + width)):
            mask[i] = 0
    return mask


def _make_sig(name: str, lib: str, code: bytes, mask: bytes, size: int) -> Sig | None:
    data = bytes(b & m for b, m in zip(code[:MAX_LEN], mask[:MAX_LEN]))
    sig = Sig(name, lib, data, bytes(mask[:MAX_LEN]), size)
    return sig if sig.fixed >= MIN_FIXED and size >= 8 else None


_LOCAL_LABEL = re.compile(r"^(\$|\.L|L\$|\.text|\.rdata|__unnamed|\$LN)")


def from_coff_object(blob: bytes, lib: str) -> tuple[str | None, list[Sig]]:
    machine = int.from_bytes(blob[:2], "little")
    arch = _COFF_MACHINES.get(machine)
    if arch is None:
        return None, []
    obj = lief.COFF.parse(list(blob))
    if obj is None:
        return arch, []
    sections = list(obj.sections)
    by_section: dict[int, list[tuple[int, str]]] = defaultdict(list)
    for sym in obj.symbols:
        idx = sym.section_idx
        if idx <= 0 or idx > len(sections) or not sym.name or _LOCAL_LABEL.match(sym.name):
            continue
        storage = str(sym.storage_class).rsplit(".", 1)[-1]
        if storage not in ("EXTERNAL", "STATIC") or (storage == "STATIC" and not sym.is_function):
            continue
        if sym.auxiliary_symbols and not sym.is_function and storage == "STATIC":
            continue  # section-definition record
        by_section[idx - 1].append((sym.value, _demangle(sym)))
    sigs: list[Sig] = []
    for idx, syms in by_section.items():
        sec = sections[idx]
        if not sec.characteristics & 0x20:  # IMAGE_SCN_CNT_CODE
            continue
        code = bytes(sec.content)
        if not code:
            continue
        spans = [(r.address, 8 if "64" in str(r.type).rsplit(".", 1)[-1] and "ADDR64" in str(r.type) else 4) for r in sec.relocations]
        mask = _wildcards(len(code), spans)
        starts = sorted(set(syms))
        offsets = [o for o, _ in starts]
        for i, (off, name) in enumerate(starts):
            nxt = next((o for o in offsets if o > off), len(code))
            sig = _make_sig(_clean(name, arch), lib, code[off:nxt], mask[off:nxt], nxt - off)
            if sig is not None:
                sigs.append(sig)
    return arch, sigs


def from_elf_object(blob: bytes, lib: str) -> tuple[str | None, list[Sig]]:
    elf = lief.ELF.parse(list(blob))
    if elf is None:
        return None, []
    arch = _ELF_MACHINES.get(int(elf.header.machine_type.value) if hasattr(elf.header.machine_type, "value") else 0)
    if arch is None:
        arch = {"X86_64": "x64", "AARCH64": "arm64", "I386": "x86", "ARM": "arm"}.get(str(elf.header.machine_type).rsplit(".", 1)[-1])
    if arch is None:
        return None, []
    sections = list(elf.sections)
    relocs: dict[int, list[tuple[int, int]]] = defaultdict(list)
    for r in elf.object_relocations:
        sec = r.section
        if sec is None:
            continue
        width = max(4, (r.size or 32) // 8) if arch != "arm64" else 4
        relocs[sections.index(sec) if sec in sections else -1].append((r.address, width))
    sigs: list[Sig] = []
    for sym in elf.symtab_symbols:
        if not sym.name or str(sym.type).rsplit(".", 1)[-1] != "FUNC" or sym.shndx <= 0 or sym.shndx >= len(sections):
            continue
        sec = sections[sym.shndx]
        code = bytes(sec.content)
        off, size = sym.value, sym.size or (len(code) - sym.value)
        if not code or off >= len(code):
            continue
        mask = _wildcards(len(code), relocs.get(sym.shndx, []))
        sig = _make_sig(sym.name, lib, code[off : off + size], mask[off : off + size], size)
        if sig is not None:
            sigs.append(sig)
    return arch, sigs


_MSVC_SPECIAL = {"0": None, "1": None, "2": "operator new", "3": "operator delete", "4": "operator=", "_U": "operator new[]", "_V": "operator delete[]", "8": "operator==", "9": "operator!=", "A": "operator[]", "R": "operator()"}


def msvc_demangle(name: str) -> str:
    """Qualified function name from an MSVC decorated name (enough for display; not types)."""
    if not name.startswith("?"):
        return name
    body = name[1:]
    special = None
    if body.startswith("?$"):
        return body[2:].split("@", 1)[0]  # template function: ??$name@<args>...
    if body.startswith("?"):
        code = body[1:3] if body[1] == "_" else body[1]
        if code in _MSVC_SPECIAL:
            special = code
            body = body[1 + len(code):]
            if body.startswith("@") and _MSVC_SPECIAL[code]:
                return _MSVC_SPECIAL[code]  # type: ignore[return-value]  # global operator
        else:
            return name
    head = body.split("@@", 1)[0]
    parts = [p for p in head.split("@") if p and not p.startswith(("?A0x", "?$", "$")) and re.fullmatch(r"[\w~]+", p)]
    if not parts:
        return name
    if special is not None:
        cls = parts[0]
        scope = "::".join(reversed(parts))
        if special == "0":
            return f"{scope}::{cls}"
        if special == "1":
            return f"{scope}::~{cls}"
        return f"{scope}::{_MSVC_SPECIAL[special]}" if len(parts) else _MSVC_SPECIAL[special]  # type: ignore[return-value]
    return "::".join(reversed(parts))


def _demangle(sym: Any) -> str:
    """Readable name for MSVC-mangled symbols (?name@@...), else the raw name."""
    name = sym.name
    if not name.startswith("?"):
        return name
    try:
        full = sym.demangled_name or ""
    except Exception:
        full = ""
    if not full or full == name:
        return msvc_demangle(name)
    head = full.split("(", 1)[0].strip()
    for prefix in ("public: ", "private: ", "protected: ", "static ", "virtual "):
        head = head.replace(prefix, "")
    m = re.search(r"((?:[\w~<>]+::)*(?:operator\s*\S+|[\w~<>]+))$", head)
    return m.group(1) if m else name


def _clean(name: str, arch: str) -> str:
    """Drop the x86 cdecl underscore so names match imports and prototypes."""
    if arch == "x86" and name.startswith("_") and not name.startswith("__"):
        name = name[1:]
    return re.sub(r"@\d+$", "", name)


def build_from_archives(paths: Iterable[str | Path], name: str) -> list[Pack]:
    """One pack per architecture found in the given .lib/.a/.o files."""
    by_arch: dict[str, list[Sig]] = defaultdict(list)
    sources = []
    for path in paths:
        p = Path(path)
        data = p.read_bytes()
        members = iter_archive(data) if data.startswith(b"!<arch>\n") else [(p.name, data)]
        lib = p.name
        sources.append(str(p))
        for _member, blob in members:
            if blob[:4] == b"\x7fELF":
                arch, sigs = from_elf_object(blob, lib)
            elif len(blob) > 20 and int.from_bytes(blob[:2], "little") in _COFF_MACHINES:
                arch, sigs = from_coff_object(blob, lib)
            else:
                continue
            if arch:
                by_arch[arch].extend(sigs)
    return [Pack(name if len(by_arch) == 1 else f"{name}-{arch}", arch, "; ".join(sources), _dedupe(sigs)) for arch, sigs in by_arch.items()]


def learn_from_analysis(analysis: Any, name: str) -> Pack:
    """Signatures for every named function of an unstripped binary."""
    b = analysis.binary
    dis = analysis.disassembler
    sigs: list[Sig] = []
    for f in analysis.functions.values():
        if f.name.startswith("sub_") or f.is_thunk or f.name in ("entry",):
            continue
        size = min(f.end - f.start, MAX_LEN * 4)
        if size <= 0:
            continue
        code = b.read(f.start, size)
        spans = _operand_wildcards(dis, code, f.start, b.arch)
        mask = _wildcards(len(code), spans)
        sig = _make_sig(f.name, Path(b.path).name, code, mask, size)
        if sig is not None:
            sigs.append(sig)
    return Pack(name, b.arch, b.path, _dedupe(sigs))


def _operand_wildcards(dis: Any, code: bytes, base: int, arch: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    adrp_regs: set[str] = set()
    for insn in dis.disasm(code, base):
        off = insn.address - base
        if arch in ("x86", "x64"):
            ci = insn.detail
            enc = ci
            if getattr(enc, "disp_size", 0) and (insn.mem_ref is not None):
                spans.append((off + enc.disp_offset, enc.disp_size))
            if getattr(enc, "imm_size", 0) and (insn.target is not None or any(v >= 0x10000 for v in insn.imms)):
                spans.append((off + enc.imm_offset, enc.imm_size))
        elif arch == "arm64":
            mn = insn.mnemonic
            dest = insn.op_str.split(",", 1)[0].strip()
            if mn in ("bl", "b", "adrp", "adr") or (mn.startswith("ldr") and "[" not in insn.op_str):
                spans.append((off, 4))
                if mn == "adrp":
                    adrp_regs.add(dest)
            elif any(f"[{r}" in insn.op_str or f", {r}, #" in insn.op_str for r in adrp_regs) and mn.startswith(("add", "ldr", "str")):
                spans.append((off, 4))
    return spans


def _dedupe(sigs: list[Sig]) -> list[Sig]:
    seen: dict[tuple[bytes, bytes, str], Sig] = {}
    for s in sigs:
        seen.setdefault((s.data, s.mask, s.name), s)
    return list(seen.values())


# --------------------------------------------------------------------- matching
class Matcher:
    """Index of signatures for one architecture."""

    def __init__(self, packs: Iterable[Pack]):
        self.packs = list(packs)
        self.buckets: dict[bytes | None, list[tuple[Sig, int, int, int, str]]] = defaultdict(list)
        for pack in self.packs:
            for s in pack.sigs:
                length = len(s.data)
                key = s.data[:4] if s.mask[:4] == b"\xff\xff\xff\xff" else None
                self.buckets[key].append((s, length, int.from_bytes(s.mask, "little"), int.from_bytes(s.data, "little"), pack.name))

    def match(self, code: bytes) -> list[tuple[Sig, str]]:
        found = []
        for key in (code[:4], None):
            for s, length, mask, data, pack in self.buckets.get(key, ()):
                if len(code) < length:
                    continue
                if int.from_bytes(code[:length], "little") & mask == data:
                    found.append((s, pack))
        return found

    def best(self, code: bytes) -> tuple[str, str, list[str]] | None:
        """(name, pack, alternatives) for the most specific matching signature."""
        found = self.match(code)
        if not found:
            return None
        found.sort(key=lambda x: (-x[0].fixed, x[0].name))
        top = found[0][0].fixed
        names = sorted({s.name for s, _ in found if s.fixed == top}, key=lambda n: (len(n), n))
        if len(names) > 4:
            return None  # too ambiguous to be useful
        return names[0], found[0][1], names[1:]


def default_pack_dirs() -> list[Path]:
    dirs = [Path(__file__).resolve().parent / "sigdata"]
    home = Path(os.environ.get("ANTARDRISHTI_HOME") or Path.home() / ".antardrishti") / "sigs"
    dirs.append(home)
    return dirs


def load_packs(arch: str, dirs: Iterable[Path] | None = None) -> list[Pack]:
    packs = []
    for d in dirs or default_pack_dirs():
        if not d.is_dir():
            continue
        for p in sorted(d.glob("*.sig.gz")):
            try:
                pack = Pack.load(p)
            except Exception:
                continue
            if pack.arch == arch:
                packs.append(pack)
    return packs


# --------------------------------------------------------------------- toolchain discovery
def discover_libraries() -> dict[str, list[Path]]:
    """Static runtime libraries installed on this machine, grouped by pack name."""
    found: dict[str, list[Path]] = defaultdict(list)
    vs_roots = [Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Microsoft Visual Studio", Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Microsoft Visual Studio"]
    for root in vs_roots:
        for msvc in root.glob("*/*/VC/Tools/MSVC/*"):
            for arch in ("x64", "x86", "arm64"):
                libs = [msvc / "lib" / arch / n for n in ("libcmt.lib", "libvcruntime.lib")]
                libs = [p for p in libs if p.is_file()]
                if libs:
                    found[f"msvc-{msvc.name}-{arch}"].extend(libs)
    kits = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Windows Kits" / "10" / "Lib"
    for ver in sorted(kits.glob("10.*"), reverse=True)[:1]:
        for arch in ("x64", "x86", "arm64"):
            p = ver / "ucrt" / arch / "libucrt.lib"
            if p.is_file():
                found[f"ucrt-{ver.name}-{arch}"].append(p)
    for mingw in (Path(r"C:\MinGW"), Path(r"C:\msys64\mingw64"), Path(r"C:\msys64\mingw32"), Path("/usr/x86_64-w64-mingw32")):
        libdir = mingw / "lib"
        if libdir.is_dir():
            libs = [libdir / n for n in ("libmingwex.a", "libmingw32.a", "libmoldname.a") if (libdir / n).is_file()]
            libs += list(libdir.glob("gcc/*/*/libgcc.a"))
            if libs:
                found[f"mingw-{mingw.name}"].extend(libs)
    zig_cache = Path(os.environ.get("LOCALAPPDATA", Path.home() / ".cache")) / "zig" / "o"
    for p in zig_cache.glob("*/libc.a"):
        found["musl-zig"].append(p)
    for p in (Path("/usr/lib/x86_64-linux-gnu/libc.a"), Path("/usr/lib/aarch64-linux-gnu/libc.a"), Path("/usr/lib/musl/lib/libc.a")):
        if p.is_file():
            found[f"libc-{p.parent.name}"].append(p)
    return dict(found)
