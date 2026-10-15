"""Lift AArch64 (ARM64) instructions into the decompiler IR."""

from __future__ import annotations

from collections import deque
from typing import Any

from capstone import arm64_const as A

from ..analysis import Analysis, Function
from ..disasm import Insn
from .ir import (
    AddrConst, AddrOf, Assign, Bin, Block, Branch, Call, Cast, Const, Expr, ExprStmt, Load, Return, Stmt, Store,
    Sym, Ternary, Un, Var, simplify, stmt_defs, stmt_uses,
)
from .lift_common import CommonLifter, FlagRec, FrameState, LiftResult

OP_REG, OP_IMM, OP_MEM, OP_FP = A.ARM64_OP_REG, A.ARM64_OP_IMM, A.ARM64_OP_MEM, A.ARM64_OP_FP

ARGS = tuple(f"x{i}" for i in range(8))
CALLER_SAVED = frozenset({f"x{i}" for i in range(19)} | {"x30"} | {f"v{i}" for i in range(8)} | {f"v{i}" for i in range(16, 32)})
CALLEE_SAVED = frozenset({f"x{i}" for i in range(19, 31)} | {f"v{i}" for i in range(8, 16)})

_CC = {
    A.ARM64_CC_EQ: "eq", A.ARM64_CC_NE: "ne", A.ARM64_CC_HS: "uge", A.ARM64_CC_LO: "ult", A.ARM64_CC_MI: "neg",
    A.ARM64_CC_PL: "nneg", A.ARM64_CC_HI: "ugt", A.ARM64_CC_LS: "ule", A.ARM64_CC_GE: "ge", A.ARM64_CC_LT: "lt",
    A.ARM64_CC_GT: "gt", A.ARM64_CC_LE: "le", A.ARM64_CC_AL: "always", A.ARM64_CC_NV: "always",
}
_EXT = {
    A.ARM64_EXT_UXTB: "uint8_t", A.ARM64_EXT_UXTH: "uint16_t", A.ARM64_EXT_UXTW: "uint32_t", A.ARM64_EXT_UXTX: None,
    A.ARM64_EXT_SXTB: "int8_t", A.ARM64_EXT_SXTH: "int16_t", A.ARM64_EXT_SXTW: "int32_t", A.ARM64_EXT_SXTX: None,
}
_NOOPS = frozenset({
    "nop", "hint", "bti", "paciasp", "autiasp", "pacibsp", "autibsp", "paciaz", "autiaz", "pacibz", "autibz", "xpaclri",
    "isb", "dmb", "dsb", "prfm", "prfum", "clrex", "sev", "sevl", "wfe", "wfi", "yield", "csdb", "esb", "ssbb", "pssbb",
})
_LOAD_SIZE = {"ldrb": 1, "ldurb": 1, "ldrsb": 1, "ldursb": 1, "ldrh": 2, "ldurh": 2, "ldrsh": 2, "ldursh": 2, "ldrsw": 4, "ldursw": 4, "ldpsw": 4, "ldarb": 1, "ldarh": 2, "ldxrb": 1, "ldxrh": 2, "ldaxrb": 1, "ldaxrh": 2}
_STORE_SIZE = {"strb": 1, "sturb": 1, "strh": 2, "sturh": 2, "stlrb": 1, "stlrh": 2}


class Arm64Lifter(CommonLifter):
    ret_reg = "x0"

    def __init__(self, analysis: Analysis, function: Function):
        self.a = analysis
        self.b = analysis.binary
        self.f = function
        self.bits = 64
        self.ptr = 8
        self.mask = (1 << 64) - 1
        self.conv = "aapcs64"
        self.apple = self.b.format == "MachO"
        self.caller_saved = CALLER_SAVED
        self.widths: dict[str, int] = {}
        self.slot_sizes: dict[int, int] = {}
        self.temp_n = 0
        self.notes: list[str] = []
        self.insns: dict[int, list[Insn]] = {}
        self.frames_in: dict[int, FrameState] = {}
        self.escaped_from: int | None = None
        self.saved_slots: dict[int, str] = {}
        self.cookie = None

    # ================================================================ driver
    def lift(self) -> LiftResult:
        for start, blk in self.f.blocks.items():
            self.insns[start] = self.a.block_instructions(blk)
        self._compute_frames()
        self._find_escapes()
        preds: dict[int, list[int]] = {s: [] for s in self.f.blocks}
        for s, blk in self.f.blocks.items():
            for t in blk.succs:
                if t in preds:
                    preds[t].append(s)
        out: dict[int, Block] = {}
        flags_out: dict[int, FlagRec | None] = {}
        for start in self._rpo():
            ps = preds.get(start, [])
            inherited = flags_out.get(ps[0]) if len(ps) == 1 and ps[0] in flags_out else None
            lb, fl = self._lift_block(self.f.blocks[start], inherited)
            out[start] = lb
            flags_out[start] = fl
        return self._finish_result(LiftResult(out, self._params(out), self.slot_sizes, self.escaped_from, self.widths, self.conv, self.notes))

    # ================================================================ registers
    def reg(self, insn: Insn, regid: int) -> tuple[str, int]:
        name = insn.detail.reg_name(regid) or "?"
        if name in ("xzr", "wzr"):
            return "zr", 8 if name == "xzr" else 4
        if name == "fp":
            return "x29", 8
        if name == "lr":
            return "x30", 8
        if name in ("sp", "wsp"):
            return "sp", 8
        if name[0] in "xw" and name[1:].isdigit():
            return "x" + name[1:], 8 if name[0] == "x" else 4
        if name[0] in "bhsdqv" and name[1:].isdigit():
            return "v" + name[1:], {"b": 1, "h": 2, "s": 4, "d": 8, "q": 16, "v": 16}[name[0]]
        return name, 8

    def _note_width(self, fam: str, size: int) -> None:
        if size > self.widths.get(fam, 0):
            self.widths[fam] = size

    # ================================================================ frames
    def _compute_frames(self) -> None:
        if self.f.start not in self.f.blocks:
            return
        self.frames_in[self.f.start] = FrameState(0, None)
        work = deque([self.f.start])
        while work:
            s = work.popleft()
            st = self.frames_in[s].copy()
            for insn in self.insns[s]:
                self._frame_step(insn, st)
            for t in self.f.blocks[s].succs:
                if t in self.f.blocks and t not in self.frames_in:
                    self.frames_in[t] = st.copy()
                    work.append(t)

    def _imm_value(self, op: Any) -> int:
        v = op.imm
        if op.shift.type == A.ARM64_SFT_LSL and op.shift.value:
            v <<= op.shift.value
        return v

    def _frame_step(self, insn: Insn, st: FrameState) -> None:
        ci = insn.detail
        ops = ci.operands
        mn = insn.mnemonic
        # Writeback addressing on sp moves the stack pointer.
        if ci.writeback:
            for op in ops:
                if op.type == OP_MEM and self.reg(insn, op.mem.base)[0] == "sp" and st.sp is not None:
                    if ci.post_index:
                        inc = next((o.imm for o in ops if o.type == OP_IMM), 0)
                        st.sp += inc
                    else:
                        st.sp += op.mem.disp
            return
        if mn in ("add", "sub") and len(ops) == 3 and ops[0].type == OP_REG:
            dst, src = self.reg(insn, ops[0].reg)[0], self.reg(insn, ops[1].reg)[0] if ops[1].type == OP_REG else None
            amount = self._imm_value(ops[2]) if ops[2].type == OP_IMM else None
            sign = 1 if mn == "add" else -1
            if dst == "sp" and src == "sp":
                st.sp = None if amount is None or st.sp is None else st.sp + sign * amount
            elif dst == "sp" and src == "x29":
                st.sp = None if amount is None or st.fp is None else st.fp + sign * amount
            elif dst == "x29" and src == "sp":
                st.fp = None if amount is None or st.sp is None else st.sp + sign * amount
            elif dst == "sp":
                st.sp = None
            return
        if mn == "mov" and len(ops) == 2 and ops[0].type == OP_REG and ops[1].type == OP_REG:
            dst, src = self.reg(insn, ops[0].reg)[0], self.reg(insn, ops[1].reg)[0]
            if dst == "x29" and src == "sp":
                st.fp = st.sp
            elif dst == "sp" and src == "x29":
                st.sp = st.fp
            elif dst == "sp":
                st.sp = None

    def _slot_offset(self, insn: Insn, op: Any, st: FrameState, addr_disp: int) -> int | None:
        m = op.mem
        if m.index:
            return None
        base = self.reg(insn, m.base)[0]
        if base == "sp" and st.sp is not None:
            return st.sp + addr_disp
        if base == "x29" and st.fp is not None:
            return st.fp + addr_disp
        return None

    def _find_escapes(self) -> None:
        lowest: int | None = None
        for start, insns in self.insns.items():
            st = self.frames_in.get(start, FrameState(None, None)).copy()
            for insn in insns:
                ops = insn.detail.operands
                off = None
                if insn.mnemonic in ("add", "sub", "mov") and len(ops) >= 2 and ops[1].type == OP_REG and self.reg(insn, ops[1].reg)[0] in ("sp", "x29"):
                    dst = self.reg(insn, ops[0].reg)[0] if ops[0].type == OP_REG else None
                    if dst not in ("sp", "x29"):
                        base = st.sp if self.reg(insn, ops[1].reg)[0] == "sp" else st.fp
                        amount = self._imm_value(ops[2]) if len(ops) == 3 and ops[2].type == OP_IMM else 0
                        if base is not None:
                            off = base + (amount if insn.mnemonic != "sub" else -amount)
                for op in ops:
                    if op.type == OP_MEM and op.mem.index and self.reg(insn, op.mem.base)[0] in ("sp", "x29"):
                        base = st.sp if self.reg(insn, op.mem.base)[0] == "sp" else st.fp
                        if base is not None:
                            off = base + op.mem.disp
                if off is not None and off < 0 and (lowest is None or off < lowest):
                    lowest = off
                self._frame_step(insn, st)
        self.escaped_from = lowest

    def _slot_var(self, off: int, size: int) -> Var:
        self.slot_sizes[off] = max(self.slot_sizes.get(off, 0), size)
        return Var(f"stk{off}")

    def _is_memory_slot(self, off: int) -> bool:
        return self.escaped_from is not None and self.escaped_from <= off < 0

    # ================================================================ operands
    def _shifted(self, e: Expr, op: Any, size: int) -> Expr:
        ctype = _EXT.get(op.ext)
        if ctype:
            e = Cast(ctype, e)
        sv = op.shift.value
        st = op.shift.type
        if st and sv:
            if st == A.ARM64_SFT_LSL:
                e = Bin("<<", e, Const(sv))
            elif st == A.ARM64_SFT_LSR:
                e = Bin(">>", Cast(f"uint{size * 8}_t", e), Const(sv))
            elif st == A.ARM64_SFT_ASR:
                e = Bin(">>", Cast(f"int{size * 8}_t", e), Const(sv))
            elif st == A.ARM64_SFT_ROR:
                e = Call(Sym(f"__ror{size * 8}"), (e, Const(sv)))
        return e

    def read(self, insn: Insn, op: Any, st: FrameState, size_hint: int = 8) -> Expr:
        if op.type == OP_REG:
            fam, size = self.reg(insn, op.reg)
            if fam == "zr":
                return Const(0, size)
            if fam == "sp" and st.sp is not None:
                return AddrOf(self._slot_var(st.sp, 8))
            self._note_width(fam, size)
            self._note_read(fam, size)
            return self._shifted(Var(fam), op, size)
        if op.type == OP_IMM:
            return Const(self._imm_value(op) & self.mask, size_hint)
        if op.type == OP_FP:
            return Sym(repr(op.fp))
        if op.type == OP_MEM:
            addr, slot, _wb = self._mem(insn, op, st)
            if slot is not None:
                v = self._slot_var(slot, size_hint)
                return Load(AddrOf(v), size_hint) if self._is_memory_slot(slot) else v
            return Load(addr, size_hint)
        return Sym("?")

    def _mem(self, insn: Insn, op: Any, st: FrameState) -> tuple[Expr, int | None, tuple[str, int] | None]:
        """Address expression, stack slot offset, and (base register, increment) for writeback."""
        ci = insn.detail
        m = op.mem
        base_fam = self.reg(insn, m.base)[0]
        post = bool(ci.post_index)
        inc = None
        if ci.writeback:
            inc = next((o.imm for o in ci.operands if o.type == OP_IMM), 0) if post else m.disp
        addr_disp = 0 if post else m.disp
        slot = self._slot_offset(insn, op, st, addr_disp)
        if base_fam == "sp" and st.sp is not None and not m.index:
            addr: Expr = AddrOf(self._slot_var(st.sp + addr_disp, 8))
        else:
            addr = Var(base_fam)
        if m.index:
            idx_fam, idx_size = self.reg(insn, m.index)
            idx: Expr = Var(idx_fam)
            ctype = _EXT.get(op.ext)
            if ctype:
                idx = Cast(ctype, idx)
            if op.shift.value:
                idx = Bin("<<", idx, Const(op.shift.value))
            addr = Bin("+", addr, idx)
        if addr_disp:
            addr = simplify(Bin("+", addr, Const(addr_disp & self.mask, 8)))
        wb = (base_fam, inc) if inc is not None and base_fam not in ("sp",) else None
        return addr, slot, wb

    def write_reg(self, insn: Insn, op: Any, value: Expr, clobbers: frozenset[str] = frozenset()) -> Stmt | None:
        fam, size = self.reg(insn, op.reg)
        if fam in ("zr", "sp"):
            return None
        self._note_width(fam, size)
        self._note_write(fam, size)
        return Assign(Var(fam), simplify(value), clobbers, insn.address)

    def new_temp(self) -> Var:
        self.temp_n += 1
        return Var(f"t{self.temp_n}")

    # ================================================================ blocks
    def _lift_block(self, blk: Any, inherited: FlagRec | None) -> tuple[Block, FlagRec | None]:
        st = self.frames_in.get(blk.start, FrameState(None, None)).copy()
        out = Block(blk.start, succs=list(blk.succs))
        stmts = out.stmts
        flags = inherited
        defined: set[str] = set()
        reg_values: dict[str, Expr] = {}
        pending: dict[int, int] = {}
        is_entry = blk.start == self.f.start
        exits_with_ret = blk.term == "ret"
        self._begin_block()
        for insn in self.insns[blk.start]:
            before = st.copy()
            n_before = len(stmts)
            mn = insn.mnemonic
            ci = insn.detail
            ops = ci.operands
            if mn in _NOOPS:
                continue
            if insn.flow in ("call", "icall"):
                stmts.append(self._lift_call(insn, before, stmts, defined, reg_values, pending))
                defined = {"x0"}
                reg_values = {}
                pending.clear()
                flags = None
                self._frame_step(insn, st)
                tgt = insn.target
                if tgt is not None and tgt in self.a.functions and self.a.functions[tgt].noreturn:
                    out.noreturn = True
                continue
            if insn.flow == "ret":
                stmts.append(Return(Var("x0"), insn.address))
                out.returns = True
                continue
            if insn.flow == "cjmp":
                stmts.append(Branch(self._branch_cond(insn, before, flags, stmts), insn.address))
                continue
            if insn.flow == "jmp":
                if insn.target is not None and insn.target not in self.f.blocks:
                    name = self.a.name_of(insn.target) or f"sub_{insn.target:x}"
                    stmts.append(Return(Call(Sym(name, insn.target), self._reg_args(defined, name, reg_values)), insn.address))
                    out.returns = True
                continue
            if insn.flow == "ijmp":
                if len(blk.succs) > 1:
                    stmts.append(self._switch_stmt(insn.address, flags, stmts, None, insn.op_str))
                else:
                    tgt_expr = self.read(insn, ops[0], before) if ops else Sym("?")
                    stmts.append(Return(Call(tgt_expr, self._reg_args(defined, "", reg_values)), insn.address))
                    out.returns = True
                continue
            if insn.flow == "halt":
                stmts.append(ExprStmt(Call(Sym(f"__{mn}")), addr=insn.address))
                out.noreturn = True
                continue
            if self._is_frame_noise(insn, before, is_entry, exits_with_ret, defined):
                self._frame_step(insn, st)
                continue
            new_flags = self._lift_insn(insn, before, stmts, flags, pending)
            if new_flags is not False:
                flags = self._chain_flags(flags, new_flags)  # type: ignore[arg-type]
            self._frame_step(insn, st)
            for s in stmts[n_before:]:
                if isinstance(s, Assign):
                    defined.add(s.dst.name)
                    reg_values[s.dst.name] = s.src
                    for k in list(reg_values):
                        if k != s.dst.name and s.dst.name in reg_values[k].vars():
                            reg_values.pop(k, None)
        self._end_block(out.returns)
        return out, flags

    def _is_frame_noise(self, insn: Insn, st: FrameState, is_entry: bool, exits_with_ret: bool, defined: set[str]) -> bool:
        mn = insn.mnemonic
        ops = insn.detail.operands
        if mn in ("add", "sub", "mov") and ops and ops[0].type == OP_REG and self.reg(insn, ops[0].reg)[0] in ("sp", "x29"):
            src = self.reg(insn, ops[1].reg)[0] if len(ops) > 1 and ops[1].type == OP_REG else None
            if src in ("sp", "x29"):
                return True
        if mn in ("stp", "str", "stur") and is_entry:
            regs = [self.reg(insn, o.reg)[0] for o in ops if o.type == OP_REG]
            mem = next((o for o in ops if o.type == OP_MEM), None)
            if mem is not None and self.reg(insn, mem.mem.base)[0] in ("sp", "x29") and regs and all(r in CALLEE_SAVED and r not in defined for r in regs):
                return True
        if mn in ("ldp", "ldr", "ldur") and exits_with_ret:
            regs = [self.reg(insn, o.reg)[0] for o in ops if o.type == OP_REG]
            mem = next((o for o in ops if o.type == OP_MEM), None)
            if mem is not None and self.reg(insn, mem.mem.base)[0] in ("sp", "x29") and regs and all(r in CALLEE_SAVED for r in regs):
                return True
        return False

    # ================================================================ branches
    def _branch_cond(self, insn: Insn, st: FrameState, flags: FlagRec | None, stmts: list[Stmt]) -> Expr:
        mn = insn.mnemonic
        ops = insn.detail.operands
        if mn in ("cbz", "cbnz"):
            v = self.read(insn, ops[0], st)
            return Bin("==" if mn == "cbz" else "!=", v, Const(0))
        if mn in ("tbz", "tbnz"):
            v = self.read(insn, ops[0], st)
            bit = ops[1].imm
            test = Bin("&", v, Const(1 << bit, 8)) if bit < 63 else Bin("<", v, Const(0))
            if bit >= 63:
                return test if mn == "tbnz" else Bin(">=", v, Const(0))
            return Bin("==" if mn == "tbz" else "!=", test, Const(0))
        return self._cond(flags, _CC.get(insn.detail.cc), stmts)

    # ================================================================ calls
    def _call_target(self, insn: Insn, st: FrameState) -> tuple[Expr, str]:
        if insn.target is not None:
            name = self.a.name_of(insn.target) or f"sub_{insn.target:x}"
            return Sym(name, insn.target), name
        ops = insn.detail.operands
        return (self.read(insn, ops[0], st) if ops else Sym("?")), ""

    def _reg_args(self, defined: set[str], name: str, reg_values: dict[str, Expr]) -> tuple[Expr, ...]:
        plan, _ = self._plan_call(name, reg_values, defined)
        return tuple(Var(loc) for kind, loc in plan if kind == "reg")  # type: ignore[arg-type]

    def _lift_call(self, insn: Insn, st: FrameState, stmts: list[Stmt], defined: set[str], reg_values: dict[str, Expr], pending: dict[int, int]) -> Stmt:
        target, name = self._call_target(insn, st)
        # Apple's ARM64 ABI passes the anonymous arguments of variadic calls on the stack.
        plan, proto = self._plan_call(name, reg_values, defined, apple_variadic=self.apple)
        if self.apple and proto is not None and proto.variadic and st.sp is not None:
            count = 0
            while st.sp + 8 * count in pending:
                count += 1
            plan = plan[: len(proto.params)] + [("stack", i) for i in range(count)]
        args: list[Expr] = []
        for kind, loc in plan:
            if kind == "reg":
                args.append(Var(loc))  # type: ignore[arg-type]
            elif st.sp is not None and st.sp + 8 * loc in pending:  # type: ignore[operator]
                off = st.sp + 8 * loc  # type: ignore[operator]
                s = stmts[pending[off]]
                t = self.new_temp()
                value = s.src if isinstance(s, Assign) else s.value if isinstance(s, Store) else Sym("?")
                stmts[pending.pop(off)] = Assign(t, value, addr=getattr(s, "addr", None))
                args.append(t)
            else:
                break
        return self._call_stmt(target, args, proto, insn.address, "x0", "v0")

    # ================================================================ data
    def _lift_insn(self, insn: Insn, st: FrameState, stmts: list[Stmt], flags: FlagRec | None, pending: dict[int, int]) -> FlagRec | None | bool:
        mn = insn.mnemonic
        ci = insn.detail
        ops = ci.operands
        n = len(ops)

        def size0() -> int:
            return self.reg(insn, ops[0].reg)[1] if ops and ops[0].type == OP_REG else 8

        def rd(i: int) -> Expr:
            return self.read(insn, ops[i], st, size0())

        def put(value: Expr) -> None:
            s = self.write_reg(insn, ops[0], value)
            if s is not None:
                stmts.append(s)

        def rec(kind: str, a: Expr, b: Expr | None) -> FlagRec:
            return FlagRec(kind, a, b, stmts, len(stmts))

        def dst_var() -> Expr:
            fam = self.reg(insn, ops[0].reg)[0]
            return Const(0) if fam == "zr" else Var(fam)

        # ---- moves and constants
        if mn in ("mov", "movz") and n == 2:
            if ops[1].type == OP_IMM:
                put(Const(self._imm_value(ops[1]) & ((1 << (size0() * 8)) - 1), size0()))
            else:
                put(rd(1))
            return False
        if mn == "movn" and n == 2:
            put(Un("~", Const(self._imm_value(ops[1]), size0())))
            return False
        if mn == "movk" and n == 2:
            sh = ops[1].shift.value
            keep = ((1 << (size0() * 8)) - 1) & ~(0xFFFF << sh)
            put(Bin("|", Bin("&", dst_var(), Const(keep, size0())), Const(ops[1].imm << sh, size0())))
            return False
        if mn in ("adr", "adrp") and n == 2:
            put(AddrConst(ops[1].imm & self.mask, 8))
            return False
        # ---- arithmetic and logic
        binops = {"add": "+", "adds": "+", "sub": "-", "subs": "-", "and": "&", "ands": "&", "orr": "|", "eor": "^", "lsl": "<<", "lsr": ">>", "asr": ">>", "mul": "*", "sdiv": "/", "udiv": "u/", "adc": "+", "sbc": "-"}
        if mn in ("add", "sub") and n == 3 and ops[1].type == OP_REG and ops[2].type == OP_IMM and self.reg(insn, ops[1].reg)[0] in ("sp", "x29"):
            base = st.sp if self.reg(insn, ops[1].reg)[0] == "sp" else st.fp
            if base is not None:
                amount = self._imm_value(ops[2])
                put(AddrOf(self._slot_var(base + (amount if mn == "add" else -amount), 8)))
                return False
        if mn in binops and n == 3:
            a, b = rd(1), rd(2)
            if mn == "lsr":
                a = Cast(f"uint{size0() * 8}_t", a)
            elif mn == "asr":
                a = Cast(f"int{size0() * 8}_t", a)
            if mn == "subs":
                pos = len(stmts)
                put(Bin("-", a, b))
                fr = FlagRec("cmp", a, b, stmts, pos)
                fr.alt = FlagRec("res", dst_var(), None, stmts, len(stmts))
                return fr
            put(Bin(binops[mn], a, b))
            if mn in ("adds", "ands"):
                return rec("res", dst_var(), None)
            return False
        if mn in ("bic", "bics", "orn", "eon") and n == 3:
            op = {"bic": "&", "bics": "&", "orn": "|", "eon": "^"}[mn]
            put(Bin(op, rd(1), Un("~", rd(2))))
            return rec("res", dst_var(), None) if mn == "bics" else False
        if mn in ("mvn", "neg", "negs") and n == 2:
            put(Un("~" if mn == "mvn" else "-", rd(1)))
            return rec("res", dst_var(), None) if mn == "negs" else False
        if mn == "ror" and n == 3:
            put(Call(Sym(f"__ror{size0() * 8}"), (rd(1), rd(2))))
            return False
        if mn in ("madd", "msub", "smaddl", "umaddl", "smsubl", "umsubl") and n == 4:
            prod = Bin("*", rd(1), rd(2))
            put(Bin("+", prod, rd(3)) if "add" in mn else Bin("-", rd(3), prod))
            return False
        if mn in ("mneg", "smnegl", "umnegl") and n == 3:
            put(Un("-", Bin("*", rd(1), rd(2))))
            return False
        if mn in ("smull", "umull") and n == 3:
            put(Bin("*", Cast("int64_t" if mn == "smull" else "uint64_t", rd(1)), rd(2)))
            return False
        if mn in ("smulh", "umulh") and n == 3:
            put(Call(Sym("__mulh64" if mn == "smulh" else "__umulh64"), (rd(1), rd(2))))
            return False
        if mn in ("sxtb", "sxth", "sxtw", "uxtb", "uxth", "uxtw") and n == 2:
            put(Cast({"sxtb": "int8_t", "sxth": "int16_t", "sxtw": "int32_t", "uxtb": "uint8_t", "uxth": "uint16_t", "uxtw": "uint32_t"}[mn], rd(1)))
            return False
        if mn in ("ubfx", "sbfx", "ubfiz", "sbfiz") and n == 4:
            lsb, width = ops[2].imm, ops[3].imm
            mask = Const((1 << width) - 1, size0())
            if mn == "ubfx":
                put(Bin("&", Bin(">>", Cast(f"uint{size0() * 8}_t", rd(1)), Const(lsb)), mask))
            elif mn == "sbfx":
                put(Cast(f"int{width}_t" if width in (8, 16, 32) else f"int{size0() * 8}_t", Bin(">>", rd(1), Const(lsb))))
            elif mn == "ubfiz":
                put(Bin("<<", Bin("&", rd(1), mask), Const(lsb)))
            else:
                put(Bin("<<", Cast(f"int{width}_t" if width in (8, 16, 32) else f"int{size0() * 8}_t", rd(1)), Const(lsb)))
            return False
        if mn in ("bfi", "bfxil", "bfc") and n >= 3:
            put(Call(Sym(f"__{mn}"), tuple(rd(i) for i in range(n))))
            return False
        if mn in ("clz", "cls", "rbit", "rev", "rev16", "rev32") and n == 2:
            put(Call(Sym(f"__{mn}"), (rd(1),)))
            return False
        # ---- flags
        if mn == "cmp" and n == 2:
            return rec("cmp", rd(0), rd(1))
        if mn == "cmn" and n == 2:
            return rec("cmp", rd(0), Un("-", rd(1)))
        if mn == "tst" and n == 2:
            return rec("test", rd(0), rd(1))
        if mn in ("fcmp", "fcmpe") and n == 2:
            return rec("cmp", rd(0), rd(1))
        if mn in ("ccmp", "ccmn", "fccmp", "fccmpe") and n in (3, 4):
            b = rd(1) if mn != "ccmn" else Un("-", rd(1))
            fr = FlagRec("ccmp", rd(0), b, stmts, len(stmts))
            fr.prev, fr.prev_cc, fr.nzcv = flags, _CC.get(ci.cc), [o.imm for o in ops[2:] if o.type == OP_IMM][-1]
            return fr
        # ---- conditional selects
        cc = _CC.get(ci.cc)
        if mn in ("csel", "fcsel") and n == 3:
            put(Ternary(self._cond(flags, cc, stmts), rd(1), rd(2)))
            return False
        if mn in ("csinc", "csinv", "csneg") and n == 3:
            other = {"csinc": Bin("+", rd(2), Const(1)), "csinv": Un("~", rd(2)), "csneg": Un("-", rd(2))}[mn]
            put(Ternary(self._cond(flags, cc, stmts), rd(1), other))
            return False
        if mn in ("cset", "csetm") and n == 1:
            c = self._cond(flags, cc, stmts)
            put(c if mn == "cset" else Un("-", c))
            return False
        if mn in ("cinc", "cinv", "cneg") and n == 2:
            v = rd(1)
            changed = {"cinc": Bin("+", v, Const(1)), "cinv": Un("~", v), "cneg": Un("-", v)}[mn]
            put(Ternary(self._cond(flags, cc, stmts), changed, v))
            return False
        # ---- floating point (values only; no FP flags model beyond fcmp)
        fbin = {"fadd": "+", "fsub": "-", "fmul": "*", "fdiv": "/"}
        if mn in fbin and n == 3:
            put(Bin(fbin[mn], rd(1), rd(2)))
            return False
        if mn in ("fmov",) and n == 2:
            put(rd(1))
            return False
        if mn in ("scvtf", "ucvtf", "fcvtzs", "fcvtzu", "fcvt", "fcvtas", "fcvtau", "fcvtms", "fcvtns") and n >= 2:
            target = {"scvtf": "double", "ucvtf": "double", "fcvt": "double"}.get(mn, "int64_t")
            put(Cast(target, rd(1)))
            return False
        if mn in ("fneg", "fabs", "fsqrt") and n == 2:
            put(Un("-", rd(1)) if mn == "fneg" else Call(Sym(mn[1:]), (rd(1),)))
            return False
        # ---- memory
        if mn.startswith(("ld", "st")) and any(o.type == OP_MEM for o in ops) or (mn in ("ldr", "ldrsw") and n == 2 and ops[1].type == OP_IMM):
            return self._lift_mem(insn, st, stmts, pending)
        if mn == "svc":
            stmts.append(ExprStmt(Call(Sym("__syscall"), (Var("x8"), Var("x0"), Var("x1"), Var("x2"))), frozenset({"x0"}), insn.address))
            return None
        if mn == "extr" and n == 4:
            lsb = ops[3].imm
            bits = size0() * 8
            if ops[1].reg == ops[2].reg:
                put(Call(Sym(f"__ror{bits}"), (rd(1), Const(lsb))))
            else:
                put(Bin("|", Bin("<<", rd(1), Const(bits - lsb)), Bin(">>", Cast(f"uint{bits}_t", rd(2)), Const(lsb))))
            return False
        if mn == "mls" and n == 4:
            put(Bin("-", rd(3), Bin("*", rd(1), rd(2))))
            return False
        if mn in ("adc", "adcs", "sbc", "sbcs") and n == 3:
            # Multi-word arithmetic: the carry is shown explicitly.
            op = "+" if mn.startswith("adc") else "-"
            put(Bin(op, Bin(op, rd(1), rd(2)), Call(Sym("__carry" if op == "+" else "__borrow"))))
            return None
        if mn in ("ngc", "ngcs") and n == 2:
            put(Un("-", Bin("+", rd(1), Call(Sym("__borrow")))))
            return None
        if mn == "mrs" and n == 2:
            put(Call(Sym("__mrs"), (Sym(insn.op_str.split(",", 1)[1].strip()),)))
            return False
        if mn == "msr" and n == 2:
            stmts.append(ExprStmt(Call(Sym("__msr"), (Sym(insn.op_str.split(",", 1)[0].strip()), rd(1))), addr=insn.address))
            return None
        return self._intrinsic(insn, st, stmts)

    def _intrinsic(self, insn: Insn, st: FrameState, stmts: list[Stmt]) -> None:
        """Any other instruction becomes ``dst = __mnemonic(sources)`` with its real definitions."""
        ci = insn.detail
        ops = ci.operands
        try:
            _reads, writes = ci.regs_access()
        except Exception:  # pragma: no cover
            writes = []
        srcs = tuple(self.read(insn, o, st) for o in ops if o.type in (OP_IMM, OP_FP) or getattr(o, "access", 1) & 1)
        dst = next((o for o in ops if o.type == OP_REG and getattr(o, "access", 0) & 2), None)
        dst_fam = self.reg(insn, dst.reg)[0] if dst is not None else ""
        implicit = frozenset(f for f in (self.reg(insn, r)[0] for r in writes) if f not in ("sp", "zr", "nzcv", dst_fam) and (f.startswith("x") or f.startswith("v")))
        call = Call(Sym("__" + insn.mnemonic.replace(".", "_")), srcs)
        if dst is not None:
            s = self.write_reg(insn, dst, call, implicit)
            if s is not None:
                stmts.append(s)
        else:
            stmts.append(ExprStmt(call, implicit, insn.address))
        return None

    def _lift_mem(self, insn: Insn, st: FrameState, stmts: list[Stmt], pending: dict[int, int]) -> FlagRec | None | bool:
        mn = insn.mnemonic
        ci = insn.detail
        ops = ci.operands
        regs = [o for o in ops if o.type == OP_REG]
        mem = next((o for o in ops if o.type == OP_MEM), None)
        is_load = mn.startswith("ld")
        if mem is None:  # literal load: ldr x0, #label
            addr: Expr = AddrConst(ops[1].imm & self.mask, 8)
            slot, wb = None, None
        else:
            addr, slot, wb = self._mem(insn, mem, st)
        pair = mn.startswith(("ldp", "stp", "ldnp", "stnp", "ldxp", "stxp", "ldaxp", "stlxp"))
        exclusive_status = None
        if mn.startswith(("stxr", "stlxr", "stxp", "stlxp")) and regs:
            exclusive_status, regs = regs[0], regs[1:]
        data_regs = regs[:2] if pair else regs[:1]
        for k, rop in enumerate(data_regs):
            fam, rsize = self.reg(insn, rop.reg)
            size = _LOAD_SIZE.get(mn, _STORE_SIZE.get(mn, rsize)) if not pair or mn == "ldpsw" else (4 if mn == "ldpsw" else rsize)
            off = k * size
            if slot is not None:
                v = self._slot_var(slot + off, size)
                if is_load:
                    value: Expr = Load(AddrOf(v), size) if self._is_memory_slot(slot + off) else v
                else:
                    value = Const(0, size) if fam == "zr" else Var(fam)
            else:
                a = simplify(Bin("+", addr, Const(off, 8))) if off else addr
                value = Load(a, size)
            if is_load:
                if mn.startswith(("ldrs", "ldurs", "ldpsw")):
                    value = Cast(f"int{size * 8}_t", value)
                elif size < 4:
                    value = Cast(f"uint{size * 8}_t", value)
                s = self.write_reg(insn, rop, value)
                if s is not None:
                    stmts.append(s)
            else:
                stored = Const(0, size) if fam == "zr" else Var(fam)
                if fam != "zr":
                    self._note_width(fam, rsize)
                if slot is not None:
                    v = self._slot_var(slot + off, size)
                    if self._is_memory_slot(slot + off):
                        stmts.append(Store(AddrOf(v), size, stored, insn.address))
                    else:
                        stmts.append(Assign(v, stored, addr=insn.address))
                    if st.sp is not None and slot + off >= st.sp:
                        pending[slot + off] = len(stmts) - 1
                else:
                    a = simplify(Bin("+", addr, Const(off, 8))) if off else addr
                    stmts.append(Store(a, size, stored, insn.address))
        if exclusive_status is not None:
            s = self.write_reg(insn, exclusive_status, Const(0, 4))
            if s is not None:
                stmts.append(s)
        if wb is not None:
            base, inc = wb
            stmts.append(Assign(Var(base), simplify(Bin("+", Var(base), Const(inc & self.mask, 8))), addr=insn.address))
        return False

    # ================================================================ params
    def _params(self, blocks: dict[int, Block]) -> list[str]:
        used: set[str] = set()
        defined_in: dict[int, set[str]] = {}
        preds: dict[int, list[int]] = {s: [] for s in blocks}
        for s, b in blocks.items():
            for t in b.succs:
                if t in preds:
                    preds[t].append(s)
        for start in self._rpo():
            if start not in blocks:
                continue
            incoming = [defined_in[p] for p in preds.get(start, []) if p in defined_in]
            cur = set.intersection(*incoming) if incoming else set()
            for s in blocks[start].stmts:
                if isinstance(s, Assign) and isinstance(s.src, Call):
                    used |= {a.name for a in s.src.args if isinstance(a, Var)} - cur
                used |= stmt_uses(s) - cur
                cur |= stmt_defs(s)
            defined_in[start] = cur
        highest = max((i for i, r in enumerate(ARGS) if r in used), default=-1)
        params = list(ARGS[: highest + 1])
        params += [f"stk{o}" for o in sorted(int(n[3:]) for n in used if n.startswith("stk") and int(n[3:]) >= 0)]
        return params
