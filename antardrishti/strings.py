"""String extraction (ASCII and UTF-16LE) with categories and code references."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable

from .binary import Binary, iter_strings_regions

_ASCII = re.compile(rb"[\x20-\x7e\t]{%d,}")
_WIDE = re.compile(rb"(?:[\x20-\x7e\t]\x00){%d,}")

CATEGORIES: list[tuple[str, re.Pattern[str]]] = [
    ("url", re.compile(r"\b(?:https?|ftp|wss?)://[^\s\"'<>]{3,}", re.I)),
    ("ipv4", re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?::\d{1,5})?\b")),
    ("email", re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]{2,}\b")),
    ("registry", re.compile(r"\b(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKU)\\|\\(?:Software|SYSTEM)\\[A-Za-z]", re.I)),
    ("windows_path", re.compile(r"\b[A-Za-z]:\\[^\s\"*?<>|]{2,}|%[A-Za-z_]+%\\")),
    ("unix_path", re.compile(r"(?<![\w.])/(?:usr|etc|bin|sbin|var|tmp|home|opt|proc|dev|lib|lib64|Library|Applications|System|Users)(?:/[\w.@+-]+)+")),
    ("guid", re.compile(r"\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b")),
    ("format_string", re.compile(r"%[-+ #0]*\d*(?:\.\d+)?(?:hh|h|ll|l|L|z|j|t|I64|I32)?[diouxXeEfgGcspn]")),
    ("source_path", re.compile(r"[\w/\\.-]+\.(?:c|cc|cpp|cxx|h|hpp|rs|go|swift|m|mm|pdb)\b")),
    ("version", re.compile(r"\b(?:v|version\s*)?\d+\.\d+(?:\.\d+){1,2}\b", re.I)),
    ("base64_blob", re.compile(r"^(?=[^+/]*[0-9+/])(?=.*[a-z])(?=.*[A-Z])(?:[A-Za-z0-9+/]{4}){6,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$")),
    ("domain", re.compile(r"\b(?:[a-z0-9-]{1,63}\.)+(?:com|net|org|io|dev|app|co|gov|edu|info|biz|ru|cn|de|uk|jp|in|xyz|cloud)\b", re.I)),
]


@dataclass(slots=True)
class FoundString:
    value: str
    offset: int
    va: int | None
    encoding: str  # ascii | utf16le
    section: str | None
    categories: list[str] = field(default_factory=list)
    xrefs: list[int] = field(default_factory=list)  # referencing instruction addresses

    def to_dict(self) -> dict:
        d = {
            "value": self.value,
            "va": self.va,
            "offset": self.offset,
            "encoding": self.encoding,
            "section": self.section,
            "categories": self.categories,
        }
        if self.xrefs:
            d["xrefs"] = self.xrefs
        return d


def categorize(value: str) -> list[str]:
    return [name for name, rx in CATEGORIES if rx.search(value)]


def extract_strings(binary: Binary, min_length: int = 5, include_code_sections: bool = False) -> list[FoundString]:
    ascii_rx = re.compile(_ASCII.pattern % min_length)
    wide_rx = re.compile(_WIDE.pattern % min_length)
    out: list[FoundString] = []
    seen: set[int] = set()
    for base_off, blob, section in iter_strings_regions(binary):
        if section is not None and section.executable and not include_code_sections and binary.format != "raw":
            continue
        sec_name = section.name if section else None
        for m in wide_rx.finditer(blob):
            off = base_off + m.start()
            value = m.group().decode("utf-16le", "replace")
            seen.update(range(off, off + len(m.group())))
            out.append(_make(binary, value, off, "utf16le", sec_name))
        for m in ascii_rx.finditer(blob):
            off = base_off + m.start()
            if off in seen:
                continue
            value = m.group().decode("ascii", "replace")
            out.append(_make(binary, value, off, "ascii", sec_name))
    out.sort(key=lambda s: s.offset)
    return out


def _make(binary: Binary, value: str, offset: int, encoding: str, section: str | None) -> FoundString:
    return FoundString(value, offset, binary.va_of_offset(offset), encoding, section, categorize(value))


def attach_xrefs(strings: Iterable[FoundString], data_refs_to: dict[int, list[int]]) -> None:
    """Attach referencing instructions; references into the middle of a string count too."""
    for s in strings:
        if s.va is None:
            continue
        refs = data_refs_to.get(s.va)
        if refs:
            s.xrefs = sorted(set(refs))
