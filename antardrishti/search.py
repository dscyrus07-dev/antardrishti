"""Search bytes, text, values and instructions across a binary."""

from __future__ import annotations

import re
import struct
from typing import Any

from .analysis import Analysis
from .binary import Binary

KINDS = ("hex", "text", "regex", "value", "insn")


class PatternError(ValueError):
    pass


def compile_hex(pattern: str) -> re.Pattern[bytes]:
    """Compile a hex pattern: ``48 8B ?? 05``, nibble wildcards ``4?``, and gaps ``[2-4]``."""
    tokens = re.findall(r"\[\d+(?:-\d+)?\]|[0-9A-Fa-f?]{2}", pattern.replace("0x", ""))
    cleaned = re.sub(r"\[\d+(?:-\d+)?\]|[0-9A-Fa-f?]{2}|\s|0x", "", pattern)
    if cleaned or not tokens:
        raise PatternError(f"invalid hex pattern {pattern!r}; use bytes like '48 8B ?? 05', nibbles like '4?', gaps like '[2-4]'")
    parts: list[bytes] = []
    for tok in tokens:
        if tok.startswith("["):
            lo, _, hi = tok[1:-1].partition("-")
            parts.append(b".{%d,%d}" % (int(lo), int(hi or lo)))
        elif tok == "??":
            parts.append(b".")
        elif "?" in tok:
            hi_n, lo_n = tok[0], tok[1]
            if hi_n == "?":
                chars = b"".join(re.escape(bytes([h << 4 | int(lo_n, 16)])) for h in range(16))
            else:
                chars = b"".join(re.escape(bytes([int(hi_n, 16) << 4 | l])) for l in range(16))
            parts.append(b"[" + chars + b"]")
        else:
            parts.append(re.escape(bytes([int(tok, 16)])))
    return re.compile(b"".join(parts), re.DOTALL)


def _text_patterns(text: str, nocase: bool) -> list[tuple[str, re.Pattern[bytes]]]:
    flags = re.IGNORECASE if nocase else 0
    ascii_rx = re.compile(re.escape(text.encode("utf-8")), flags)
    wide = b"".join(re.escape(c.encode("utf-16le")) for c in text)
    return [("ascii", ascii_rx), ("utf16le", re.compile(wide, flags))]


def _value_bytes(value: int) -> list[tuple[str, bytes]]:
    out = []
    for size, fmt in ((2, "H"), (4, "I"), (8, "Q")):
        if value < (1 << (size * 8)):
            if value >= (1 << ((size // 2) * 8)) or size == 2:
                out.append((f"u{size * 8}le", struct.pack("<" + fmt, value)))
                out.append((f"u{size * 8}be", struct.pack(">" + fmt, value)))
    return out


def search(binary: Binary, analysis: Analysis | None, pattern: str, kind: str = "hex", limit: int = 100, nocase: bool = False) -> dict[str, Any]:
    if kind not in KINDS:
        raise PatternError(f"kind must be one of {', '.join(KINDS)}")
    hits: list[dict[str, Any]] = []
    truncated = False

    def add(offset: int | None, va: int | None, label: str, length: int, extra: dict[str, Any] | None = None) -> bool:
        nonlocal truncated
        if len(hits) >= limit:
            truncated = True
            return False
        if va is None and offset is not None:
            va = binary.va_of_offset(offset)
        sec = binary.section_at(va) if va is not None else None
        item: dict[str, Any] = {"va": va, "offset": offset, "match": label, "section": sec.name if sec else None}
        if va is not None and analysis is not None and sec is not None and sec.executable:
            f = analysis.function_at(va)
            if f is not None:
                item["function"] = f.name
        if offset is not None:
            item["bytes"] = binary.data[offset : offset + min(length, 32)].hex(" ")
        if extra:
            item.update(extra)
        hits.append(item)
        return True

    if kind == "insn":
        if analysis is None:
            raise PatternError("instruction search needs analysis")
        try:
            rx = re.compile(pattern, re.IGNORECASE)
        except re.error as e:
            raise PatternError(f"invalid regex: {e}") from e
        for f in sorted(analysis.functions.values(), key=lambda x: x.start):
            for insn in analysis.instructions(f):
                if rx.search(insn.text):
                    if not add(binary.offset_of(insn.address), insn.address, insn.text, insn.size, {"function": f.name}):
                        break
            if truncated:
                break
        return {"kind": kind, "pattern": pattern, "hits": hits, "truncated": truncated}

    regexes: list[tuple[str, re.Pattern[bytes]]]
    if kind == "hex":
        regexes = [("hex", compile_hex(pattern))]
    elif kind == "text":
        regexes = _text_patterns(pattern, nocase)
    elif kind == "regex":
        try:
            regexes = [("regex", re.compile(pattern.encode("utf-8"), re.DOTALL | (re.IGNORECASE if nocase else 0)))]
        except re.error as e:
            raise PatternError(f"invalid regex: {e}") from e
    else:
        try:
            value = int(pattern, 0)
        except ValueError as e:
            raise PatternError("value search needs an integer such as 0xEDB88320 or 65521") from e
        regexes = [(label, re.compile(re.escape(raw))) for label, raw in _value_bytes(value)]

    seen: set[int] = set()
    for label, rx in regexes:
        for m in rx.finditer(binary.data):
            if m.start() in seen:
                continue
            seen.add(m.start())
            text = None
            if kind in ("text", "regex"):
                text = m.group()[:64].decode("utf-16le" if label == "utf16le" else "latin-1", "replace")
            if not add(m.start(), None, text or label, m.end() - m.start()):
                break
        if truncated:
            break
    hits.sort(key=lambda h: h["offset"] if h["offset"] is not None else -1)
    return {"kind": kind, "pattern": pattern, "hits": hits, "truncated": truncated}
