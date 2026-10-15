"""Generate tiny, deterministic ELF fixtures (x86-64 and AArch64) without a toolchain.

Each fixture has a .text section with a few known functions, a .rodata section
with a string and a CRC-32 lookup table, symbols, and a non-executable stack
header. Run: python make_elf.py  (writes tiny_x64.elf and tiny_arm64.elf here)
"""

from __future__ import annotations

import struct
from pathlib import Path

TEXT_VA = 0x401000
RODATA_VA = 0x402000
TEXT_OFF = 0x1000
RODATA_OFF = 0x2000

MESSAGE = b"Hello ELF fixture\x00"


def crc_table() -> bytes:
    out = bytearray()
    for i in range(256):
        c = i
        for _ in range(8):
            c = (0xEDB88320 ^ (c >> 1)) if c & 1 else (c >> 1)
        out += struct.pack("<I", c)
    return bytes(out)


def x64_text() -> tuple[bytes, dict[str, int]]:
    """Return x86-64 code and symbol offsets (relative to TEXT_VA)."""
    funcs: dict[str, bytes] = {
        # int add(int a, int b) { return a + b; }
        "add": bytes.fromhex("8d0437 c3"),
        # int max(int a, int b) { return a >= b ? a : b; }
        "max": bytes.fromhex("89f8 39f7 7d02 89f0 c3"),
        # int loop_sum(int n) { int t = 0; while (n) t += n--; return t; }
        "loop_sum": bytes.fromhex("31c0 85ff 7e06 01f8 ffcf 75fa c3"),
    }
    layout: dict[str, int] = {}
    start_size = 0x40
    cursor = start_size
    for name, code in funcs.items():
        layout[name] = cursor
        cursor += len(code)
        cursor = (cursor + 15) & ~15

    def rel32(src_end: int, dst: int) -> bytes:
        return struct.pack("<i", dst - src_end)

    start = bytearray()
    start += bytes.fromhex("bf03000000")  # mov edi, 3
    start += bytes.fromhex("be04000000")  # mov esi, 4
    start += b"\xe8" + rel32(len(start) + 5, layout["add"])  # call add
    start += bytes.fromhex("89c7")  # mov edi, eax
    start += bytes.fromhex("be0a000000")  # mov esi, 10
    start += b"\xe8" + rel32(len(start) + 5, layout["max"])  # call max
    start += bytes.fromhex("89c7")  # mov edi, eax
    start += b"\xe8" + rel32(len(start) + 5, layout["loop_sum"])  # call loop_sum
    lea_at = len(start)
    msg_rel = (RODATA_VA - TEXT_VA) - (lea_at + 7)
    start += bytes.fromhex("488d3d") + struct.pack("<i", msg_rel)  # lea rdi, [rip+msg]
    start += bytes.fromhex("b83c000000")  # mov eax, 60
    start += bytes.fromhex("31ff")  # xor edi, edi
    start += bytes.fromhex("0f05")  # syscall
    assert len(start) <= start_size
    text = bytearray(start.ljust(start_size, b"\xcc"))
    for name, code in funcs.items():
        text = text.ljust(layout[name], b"\xcc")
        text += code
    layout["_start"] = 0
    return bytes(text), layout


def arm64_text() -> tuple[bytes, dict[str, int]]:
    def w(*words: int) -> bytes:
        return b"".join(struct.pack("<I", x) for x in words)

    funcs = {
        "add": w(0x0B010000, 0xD65F03C0),  # add w0, w0, w1 ; ret
        "max": w(0x6B01001F, 0x1A81A000, 0xD65F03C0),  # cmp w0, w1 ; csel w0, w0, w1, ge ; ret
    }
    layout: dict[str, int] = {"_start": 0}
    cursor = 0x40
    for name, code in funcs.items():
        layout[name] = cursor
        cursor += 0x10

    def bl(at: int, target: int) -> int:
        return 0x94000000 | (((target - at) // 4) & 0x3FFFFFF)

    start_words = [
        0x52800060,  # mov w0, #3
        0x52800081,  # mov w1, #4
        bl(8, layout["add"]),  # bl add
        0x52800141,  # mov w1, #10
        bl(16, layout["max"]),  # bl max
        0xD2800BA8,  # mov x8, #93
        0xD4000001,  # svc #0
    ]
    text = bytearray(w(*start_words).ljust(0x40, b"\x00"))
    for name, code in funcs.items():
        text = text.ljust(layout[name], b"\x00")
        text += code
    return bytes(text), layout


def build_elf(machine: int, text: bytes, layout: dict[str, int]) -> bytes:
    rodata = MESSAGE.ljust(0x20, b"\x00") + crc_table()

    # String tables.
    shstr = b"\x00.text\x00.rodata\x00.symtab\x00.strtab\x00.shstrtab\x00"

    def shname(name: str) -> int:
        return shstr.index(name.encode() + b"\x00")

    names = ["_start", "add", "max", "loop_sum", "message", "crc_table"]
    strtab = b"\x00"
    name_off: dict[str, int] = {}
    for n in names:
        name_off[n] = len(strtab)
        strtab += n.encode() + b"\x00"

    STT_OBJECT, STT_FUNC, STB_GLOBAL = 1, 2, 1
    symbols = [struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0)]
    ordered = sorted(layout.items(), key=lambda kv: kv[1])
    for i, (name, off) in enumerate(ordered):
        end = ordered[i + 1][1] if i + 1 < len(ordered) else len(text)
        symbols.append(struct.pack("<IBBHQQ", name_off[name], (STB_GLOBAL << 4) | STT_FUNC, 0, 1, TEXT_VA + off, end - off))
    symbols.append(struct.pack("<IBBHQQ", name_off["message"], (STB_GLOBAL << 4) | STT_OBJECT, 0, 2, RODATA_VA, len(MESSAGE)))
    symbols.append(struct.pack("<IBBHQQ", name_off["crc_table"], (STB_GLOBAL << 4) | STT_OBJECT, 0, 2, RODATA_VA + 0x20, 1024))
    symtab = b"".join(symbols)

    symtab_off = RODATA_OFF + len(rodata)
    symtab_off = (symtab_off + 7) & ~7
    strtab_off = symtab_off + len(symtab)
    shstr_off = strtab_off + len(strtab)
    shoff = (shstr_off + len(shstr) + 7) & ~7

    PT_LOAD, PT_GNU_STACK = 1, 0x6474E551
    PF_X, PF_W, PF_R = 1, 2, 4
    phdrs = [
        struct.pack("<IIQQQQQQ", PT_LOAD, PF_R | PF_X, 0, 0x400000, 0x400000, TEXT_OFF + len(text), TEXT_OFF + len(text), 0x1000),
        struct.pack("<IIQQQQQQ", PT_LOAD, PF_R, RODATA_OFF, RODATA_VA, RODATA_VA, len(rodata), len(rodata), 0x1000),
        struct.pack("<IIQQQQQQ", PT_GNU_STACK, PF_R | PF_W, 0, 0, 0, 0, 0, 16),
    ]

    SHT_PROGBITS, SHT_SYMTAB, SHT_STRTAB = 1, 2, 3
    SHF_ALLOC, SHF_EXEC = 2, 4
    shdrs = [
        b"\x00" * 64,
        struct.pack("<IIQQQQIIQQ", shname(".text"), SHT_PROGBITS, SHF_ALLOC | SHF_EXEC, TEXT_VA, TEXT_OFF, len(text), 0, 0, 16, 0),
        struct.pack("<IIQQQQIIQQ", shname(".rodata"), SHT_PROGBITS, SHF_ALLOC, RODATA_VA, RODATA_OFF, len(rodata), 0, 0, 16, 0),
        struct.pack("<IIQQQQIIQQ", shname(".symtab"), SHT_SYMTAB, 0, 0, symtab_off, len(symtab), 4, 1, 8, 24),
        struct.pack("<IIQQQQIIQQ", shname(".strtab"), SHT_STRTAB, 0, 0, strtab_off, len(strtab), 0, 0, 1, 0),
        struct.pack("<IIQQQQIIQQ", shname(".shstrtab"), SHT_STRTAB, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0),
    ]

    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ET_EXEC = 2
    header = ident + struct.pack(
        "<HHIQQQIHHHHHH",
        ET_EXEC,
        machine,
        1,
        TEXT_VA + layout["_start"],
        64,
        shoff,
        0,
        64,
        56,
        len(phdrs),
        64,
        len(shdrs),
        5,
    )

    image = bytearray(header + b"".join(phdrs))
    image = image.ljust(TEXT_OFF, b"\x00") + text
    image = image.ljust(RODATA_OFF, b"\x00") + rodata
    image = image.ljust(symtab_off, b"\x00") + symtab
    image += strtab
    image += shstr
    image = image.ljust(shoff, b"\x00")
    image += b"".join(shdrs)
    return bytes(image)


def main() -> None:
    here = Path(__file__).resolve().parent
    text, layout = x64_text()
    (here / "tiny_x64.elf").write_bytes(build_elf(62, text, layout))
    text, layout = arm64_text()
    (here / "tiny_arm64.elf").write_bytes(build_elf(183, text, layout))


if __name__ == "__main__":
    main()
