"""Capstone wrapper that classifies control flow and data references per instruction."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterator

import capstone as cs
from capstone import arm64_const as A64
from capstone import arm_const as ARM
from capstone import x86_const as X86

# Flow kinds
SEQ, CALL, ICALL, JMP, IJMP, CJMP, RET, HALT = "seq", "call", "icall", "jmp", "ijmp", "cjmp", "ret", "halt"
TERMINATORS = frozenset({JMP, IJMP, CJMP, RET, HALT})


@dataclass(slots=True)
class Insn:
    address: int
    size: int
    mnemonic: str
    op_str: str
    flow: str = SEQ
    target: int | None = None  # direct branch or call destination
    mem_ref: int | None = None  # absolute address of a memory operand, when computable
    imms: tuple[int, ...] = ()
    raw: bytes = b""
    detail: Any = None  # capstone instruction, for lifting; never serialized

    @property
    def end(self) -> int:
        return self.address + self.size

    @property
    def text(self) -> str:
        return f"{self.mnemonic} {self.op_str}".strip()


_MODES: dict[str, tuple[int, int]] = {
    "x86": (cs.CS_ARCH_X86, cs.CS_MODE_32),
    "x64": (cs.CS_ARCH_X86, cs.CS_MODE_64),
    "arm64": (cs.CS_ARCH_ARM64, cs.CS_MODE_ARM),
    "arm": (cs.CS_ARCH_ARM, cs.CS_MODE_ARM),
    "thumb": (cs.CS_ARCH_ARM, cs.CS_MODE_THUMB),
    "mips": (cs.CS_ARCH_MIPS, cs.CS_MODE_MIPS32),
    "mips64": (cs.CS_ARCH_MIPS, cs.CS_MODE_MIPS64),
    "ppc": (cs.CS_ARCH_PPC, cs.CS_MODE_32),
    "ppc64": (cs.CS_ARCH_PPC, cs.CS_MODE_64),
    "riscv32": (cs.CS_ARCH_RISCV, cs.CS_MODE_RISCV32 | cs.CS_MODE_RISCVC),
    "riscv64": (cs.CS_ARCH_RISCV, cs.CS_MODE_RISCV64 | cs.CS_MODE_RISCVC),
    "sparc": (cs.CS_ARCH_SPARC, 0),
}

_RIP_REF = re.compile(r"\[rip ([+-]) (0x[0-9a-f]+|\d+)\]")
_ABS_REF = re.compile(r"\[(?:ds:)?(0x[0-9a-f]+|\d+)\]")
_TABLE_REF = re.compile(r"\[[a-z0-9]+\*\d \+ 0x([0-9a-f]+)\]")
_ARM_IMM = re.compile(r"#-?(?:0x[0-9a-f]+|\d+)")
_ARM_MEM = re.compile(r"\[[^\]]*\]!?")
_ARM_SHIFT = re.compile(r"\b(?:lsl|lsr|asr|ror|msl|[us]xt[bhwx])\s+#-?(?:0x[0-9a-f]+|\d+)")
_X86_RET = frozenset({"ret", "retf", "retn", "iret", "iretd", "iretq", "sysret", "sysexit"})
_X86_CJMP = frozenset({"loop", "loope", "loopne", "jecxz", "jrcxz", "jcxz", "xbegin"})


def _parse_int(text: str) -> int | None:
    text = text.strip()
    neg = text.startswith("-")
    if neg:
        text = text[1:]
    try:
        v = int(text, 16) if text.startswith("0x") else int(text, 10)
    except ValueError:
        return None
    return -v if neg else v


def _is_bare_int(ops: str) -> bool:
    return ops.startswith("0x") or ops.isdigit()


DELAY_SLOT_ARCHES = frozenset({"mips", "mips64", "sparc"})
_HALT_MNEMONICS = frozenset({"hlt", "ud2", "int3", "brk", "udf", "hvc", "trap", "ebreak", "break"})
_GENERIC_UNCOND = frozenset({"j", "b", "jmp", "ba", "bra", "c.j"})


class Disassembler:
    """Disassembles bytes for one architecture and classifies each instruction."""

    def __init__(self, arch: str, endian: str = "little"):
        if arch not in _MODES:
            raise ValueError(f"unsupported architecture: {arch}")
        cs_arch, mode = _MODES[arch]
        if endian == "big":
            mode |= cs.CS_MODE_BIG_ENDIAN
        self.arch = arch
        self.family = "x86" if arch in ("x86", "x64") else "arm64" if arch == "arm64" else "arm" if arch in ("arm", "thumb") else "generic"
        self.bits = 64 if arch in ("x64", "arm64", "mips64", "ppc64", "riscv64") else 32
        self.mask = (1 << self.bits) - 1
        self.engine = cs.Cs(cs_arch, mode)
        self.engine.detail = True
        self.engine.skipdata = False
        self.lite = cs.Cs(cs_arch, mode)
        self.lite.detail = False
        self.has_delay_slot = arch in DELAY_SLOT_ARCHES
        self.has_fast_path = self.family in ("x86", "arm64")

    def disasm(self, code: bytes, address: int, count: int = 0) -> Iterator[Insn]:
        for ci in self.engine.disasm(code, address, count):
            yield self._classify(ci)

    def fast(self, code: bytes, address: int, count: int = 0) -> Iterator[Insn]:
        """Classify without capstone detail objects (several times faster).

        Flow kind, branch target, memory reference and immediates are parsed from
        the operand text. Instructions decoded this way have ``detail=None``; use
        :meth:`disasm` when operand structures are needed (lifting).
        """
        if not self.has_fast_path:
            yield from self.disasm(code, address, count)
            return
        classify = self._fast_x86 if self.family == "x86" else self._fast_arm64
        for addr, size, mn, ops in self.lite.disasm_lite(code, address, count):
            off = addr - address
            insn = Insn(addr, size, mn, ops, raw=code[off : off + size])
            classify(insn)
            yield insn

    # ------------------------------------------------------------ fast parsing
    def _fast_x86(self, insn: Insn) -> None:
        mn = insn.mnemonic
        base = mn.rsplit(" ", 1)[-1] if " " in mn else mn  # strip bnd/notrack/rep/lock prefixes
        ops = insn.op_str
        mask = self.mask
        imms: list[int] = []
        if ops:
            for part in ops.split(", "):
                if "[" in part:
                    m = _RIP_REF.search(part)
                    if m:
                        disp = _parse_int(m.group(2)) or 0
                        insn.mem_ref = (insn.address + insn.size + (disp if m.group(1) == "+" else -disp)) & mask
                    elif ":[" not in part or part.split(":[", 1)[0].endswith("ds"):
                        m = _ABS_REF.search(part)
                        if m:
                            insn.mem_ref = (_parse_int(m.group(1)) or 0) & mask
                        else:
                            m = _TABLE_REF.search(part)
                            if m and int(m.group(1), 16) > 0x1000:
                                insn.mem_ref = int(m.group(1), 16) & mask
                else:
                    v = _parse_int(part)
                    if v is not None:
                        imms.append(v & mask)
        insn.imms = tuple(imms)
        if base == "call":
            if imms and _is_bare_int(ops):
                insn.flow, insn.target = CALL, imms[0]
            else:
                insn.flow = ICALL
        elif base in _X86_RET:
            insn.flow = RET
        elif base == "jmp":
            if imms and _is_bare_int(ops):
                insn.flow, insn.target = JMP, imms[0]
            else:
                insn.flow = IJMP
        elif base in _X86_CJMP or (base.startswith("j") and base != "jmp"):
            insn.flow = CJMP
            if imms:
                insn.target = imms[0]
        elif base in _HALT_MNEMONICS or base in ("ud0", "ud1") or (base == "int" and imms and imms[0] == 0x29):
            insn.flow = HALT

    def _fast_arm64(self, insn: Insn) -> None:
        mn = insn.mnemonic
        ops = insn.op_str
        mask = self.mask
        visible = _ARM_SHIFT.sub("", _ARM_MEM.sub("", ops))
        imms = [v & mask for v in (_parse_int(t[1:]) for t in _ARM_IMM.findall(visible)) if v is not None]
        insn.imms = tuple(imms)
        if mn in ("ldr", "ldrsw", "prfm") and imms and "[" not in ops:
            insn.mem_ref = imms[-1]
        if mn in ("adr", "adrp"):
            insn.imms = tuple(imms)
        if mn == "bl":
            insn.flow, insn.target = CALL, imms[-1] if imms else None
        elif mn in ("blr", "blraa", "blrab", "blraaz", "blrabz"):
            insn.flow = ICALL
        elif mn == "b":
            insn.flow, insn.target = JMP, imms[-1] if imms else None
        elif mn.startswith("b.") or mn in ("cbz", "cbnz", "tbz", "tbnz"):
            insn.flow, insn.target = CJMP, imms[-1] if imms else None
        elif mn in ("br", "braa", "brab", "braaz", "brabz"):
            insn.flow = IJMP
        elif mn in ("ret", "retaa", "retab", "eret"):
            insn.flow = RET
        elif mn in _HALT_MNEMONICS:
            insn.flow = HALT

    def one(self, code: bytes, address: int) -> Insn | None:
        for insn in self.disasm(code, address, 1):
            return insn
        return None

    # ----------------------------------------------------------- classification
    def _classify(self, ci: Any) -> Insn:
        insn = Insn(ci.address, ci.size, ci.mnemonic, ci.op_str, raw=bytes(ci.bytes), detail=ci)
        if self.family == "x86":
            self._x86(ci, insn)
        elif self.family == "arm64":
            self._arm64(ci, insn)
        elif self.family == "arm":
            self._arm(ci, insn)
        else:
            self._generic(ci, insn)
        return insn

    def _x86(self, ci: Any, insn: Insn) -> None:
        groups = ci.groups
        imms: list[int] = []
        for op in ci.operands:
            if op.type == X86.X86_OP_IMM:
                imms.append(op.imm & self.mask)
            elif op.type == X86.X86_OP_MEM:
                m = op.mem
                if m.base == X86.X86_REG_RIP:
                    insn.mem_ref = (ci.address + ci.size + m.disp) & self.mask
                elif m.base == 0 and m.index == 0 and m.segment in (0, X86.X86_REG_DS):
                    insn.mem_ref = m.disp & self.mask
                elif m.base == 0 and m.index != 0 and m.disp > 0x1000:
                    insn.mem_ref = m.disp & self.mask  # table[index*scale]
        insn.imms = tuple(imms)
        mn = ci.mnemonic
        if cs.CS_GRP_CALL in groups:
            if ci.operands and ci.operands[0].type == X86.X86_OP_IMM:
                insn.flow, insn.target = CALL, ci.operands[0].imm & self.mask
            else:
                insn.flow = ICALL
        elif cs.CS_GRP_RET in groups or cs.CS_GRP_IRET in groups:
            insn.flow = RET
        elif cs.CS_GRP_JUMP in groups:
            direct = bool(ci.operands) and ci.operands[0].type == X86.X86_OP_IMM
            if mn == "jmp":
                insn.flow = JMP if direct else IJMP
            else:
                insn.flow = CJMP
            if direct:
                insn.target = ci.operands[0].imm & self.mask
        elif mn in _HALT_MNEMONICS or (mn == "int" and imms and imms[0] == 0x29):
            insn.flow = HALT

    def _arm64(self, ci: Any, insn: Insn) -> None:
        mn = ci.mnemonic
        imms = [op.imm & self.mask for op in ci.operands if op.type == A64.ARM64_OP_IMM]
        for op in ci.operands:
            if op.type == A64.ARM64_OP_MEM and op.mem.base == 0 and op.mem.disp:
                insn.mem_ref = op.mem.disp & self.mask
        if mn in ("ldr", "ldrsw", "prfm") and imms and "[" not in ci.op_str:
            insn.mem_ref = imms[-1]  # PC-relative literal load
        insn.imms = tuple(imms)
        if mn == "bl":
            insn.flow, insn.target = CALL, imms[-1] if imms else None
        elif mn in ("blr", "blraa", "blrab", "blraaz", "blrabz"):
            insn.flow = ICALL
        elif mn == "b":
            insn.flow, insn.target = JMP, imms[-1] if imms else None
        elif mn.startswith("b.") or mn in ("cbz", "cbnz", "tbz", "tbnz"):
            insn.flow, insn.target = CJMP, imms[-1] if imms else None
        elif mn in ("br", "braa", "brab", "braaz", "brabz"):
            insn.flow = IJMP
        elif mn in ("ret", "retaa", "retab", "eret"):
            insn.flow = RET
        elif mn in _HALT_MNEMONICS:
            insn.flow = HALT

    def _arm(self, ci: Any, insn: Insn) -> None:
        mn = ci.mnemonic
        imms = [op.imm & self.mask for op in ci.operands if op.type == ARM.ARM_OP_IMM]
        for op in ci.operands:
            if op.type == ARM.ARM_OP_MEM and op.mem.base == ARM.ARM_REG_PC:
                pc = (ci.address + (4 if self.arch == "thumb" else 8)) & ~3
                insn.mem_ref = (pc + op.mem.disp) & self.mask
        insn.imms = tuple(imms)
        conditional = ci.cc not in (ARM.ARM_CC_AL, ARM.ARM_CC_INVALID)
        regs_written = ci.op_str
        base = mn.split(".")[0]
        if base in ("bl", "blx") or base.startswith("bl") and len(base) == 4:
            if imms:
                insn.flow, insn.target = CALL, imms[-1]
            else:
                insn.flow = ICALL
        elif base in ("bx",) and "lr" in ci.op_str:
            insn.flow = RET
        elif base in ("bx",):
            insn.flow = IJMP
        elif base in ("b",) or (base.startswith("b") and len(base) == 3 and conditional):
            insn.flow = CJMP if conditional else JMP
            insn.target = imms[-1] if imms else None
        elif base in ("cbz", "cbnz"):
            insn.flow, insn.target = CJMP, imms[-1] if imms else None
        elif base in ("pop", "ldm", "ldmia", "ldmfd") and "pc" in regs_written:
            insn.flow = RET
        elif base in ("mov",) and ci.op_str.startswith("pc, lr"):
            insn.flow = RET
        elif mn in _HALT_MNEMONICS:
            insn.flow = HALT

    def _generic(self, ci: Any, insn: Insn) -> None:
        groups = ci.groups
        imms: list[int] = []
        try:
            for op in ci.operands:
                if getattr(op, "type", None) == 2 and hasattr(op, "imm"):  # *_OP_IMM == 2 for mips/ppc/riscv/sparc
                    imms.append(op.imm & self.mask)
        except Exception:
            pass
        insn.imms = tuple(imms)
        mn = ci.mnemonic
        if cs.CS_GRP_RET in groups or mn in ("jr", "c.jr") and ("ra" in ci.op_str) or mn in ("ret", "blr", "retl"):
            insn.flow = RET
        elif cs.CS_GRP_CALL in groups or mn in ("jal", "bal", "bl", "call", "jalr", "c.jal", "c.jalr"):
            if imms and mn not in ("jalr", "c.jalr"):
                insn.flow, insn.target = CALL, imms[-1]
            else:
                insn.flow = ICALL
        elif cs.CS_GRP_JUMP in groups or cs.CS_GRP_BRANCH_RELATIVE in groups:
            if mn in _GENERIC_UNCOND:
                insn.flow = JMP if imms else IJMP
            elif mn in ("jr", "c.jr", "bctr"):
                insn.flow = IJMP
            else:
                insn.flow = CJMP
            if imms:
                insn.target = imms[-1]
        elif mn in _HALT_MNEMONICS:
            insn.flow = HALT


def make_disassembler(arch: str, endian: str = "little") -> Disassembler:
    return Disassembler(arch, endian)
