"""Lift x86 / x86-64 instructions into the decompiler IR."""

from __future__ import annotations

import re
from collections import deque
from typing import Any

from capstone import x86_const as X

from ..analysis import Analysis, Function
from ..disasm import Insn
from .lift_common import _FMT_SPEC, _PRINTF_FIXED, KNOWN_ARITY, CommonLifter, FlagRec, FrameState, LiftResult, _c_literal, _literal_text  # noqa: F401
from .ir import (
    AddrOf, Assign, Bin, Block, Branch, Call, Cast, Const, Expr, ExprStmt, Load, Return, Stmt, Store, Sym,
    Ternary, Un, Var, simplify, stmt_defs, stmt_uses,
)

OP_REG, OP_IMM, OP_MEM = 1, 2, 3

_FAMILY: dict[str, tuple[str, int]] = {}
for _b in "abcd":
    _FAMILY.update({f"r{_b}x": (f"r{_b}x", 8), f"e{_b}x": (f"r{_b}x", 4), f"{_b}x": (f"r{_b}x", 2), f"{_b}l": (f"r{_b}x", 1), f"{_b}h": (f"r{_b}x", 1)})
for _n in ("si", "di", "bp", "sp"):
    _FAMILY.update({f"r{_n}": (f"r{_n}", 8), f"e{_n}": (f"r{_n}", 4), _n: (f"r{_n}", 2), f"{_n}l": (f"r{_n}", 1)})
for _i in range(8, 16):
    _FAMILY.update({f"r{_i}": (f"r{_i}", 8), f"r{_i}d": (f"r{_i}", 4), f"r{_i}w": (f"r{_i}", 2), f"r{_i}b": (f"r{_i}", 1)})
for _i in range(32):
    _FAMILY.update({f"xmm{_i}": (f"xmm{_i}", 16), f"ymm{_i}": (f"xmm{_i}", 32), f"zmm{_i}": (f"xmm{_i}", 64)})

WIN64_ARGS = ("rcx", "rdx", "r8", "r9")
SYSV_ARGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
CALLEE_SAVED = {
    "win64": {"rbx", "rbp", "rdi", "rsi", "r12", "r13", "r14", "r15"},
    "sysv": {"rbx", "rbp", "r12", "r13", "r14", "r15"},
    "cdecl": {"rbx", "rbp", "rsi", "rdi"},
}
CALLER_SAVED = {
    "win64": frozenset({"rax", "rcx", "rdx", "r8", "r9", "r10", "r11"} | {f"xmm{i}" for i in range(6)}),
    "sysv": frozenset({"rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"} | {f"xmm{i}" for i in range(16)}),
    "cdecl": frozenset({"rax", "rcx", "rdx"}),
}
_CDECL_LIBS = re.compile(r"^(msvcrt|ucrtbase|msvcr\d+|api-ms-win-crt-|vcruntime|libgcc|libstdc|libc|cygwin1)", re.I)

_CC = {
    "e": "eq", "z": "eq", "ne": "ne", "nz": "ne", "l": "lt", "nge": "lt", "le": "le", "ng": "le", "g": "gt", "nle": "gt",
    "ge": "ge", "nl": "ge", "b": "ult", "c": "ult", "nae": "ult", "be": "ule", "na": "ule", "a": "ugt", "nbe": "ugt",
    "ae": "uge", "nb": "uge", "nc": "uge", "s": "neg", "ns": "nneg",
}


class X86Lifter(CommonLifter):
    def __init__(self, analysis: Analysis, function: Function):
        self.a = analysis
        self.b = analysis.binary
        self.f = function
        self.bits = self.b.bits
        self.ptr = self.bits // 8
        self.mask = (1 << self.bits) - 1
        if self.bits == 64:
            self.conv = "win64" if self.b.format == "PE" else "sysv"
        else:
            self.conv = "cdecl"
        self.caller_saved = CALLER_SAVED[self.conv]
        self.callee_saved = CALLEE_SAVED[self.conv]
        self.widths: dict[str, int] = {}
        self.slot_sizes: dict[int, int] = {}
        self.temp_n = 0
        self.notes: list[str] = []
        self.insns: dict[int, list[Insn]] = {}
        self.frames_in: dict[int, FrameState] = {}
        self.escaped_from: int | None = None
        self.saved_slots: dict[int, str] = {}
        self.cookie = self.b.info.get("security_cookie") or None
        self._ret_pop_cache: dict[int, int] = {}

    # =============================================================== driver
    def lift(self) -> LiftResult:
        for start, blk in self.f.blocks.items():
            self.insns[start] = self.a.block_instructions(blk)
        self._compute_frames()
        self._find_escapes()
        out: dict[int, Block] = {}
        flags_out: dict[int, FlagRec | None] = {}
        preds: dict[int, list[int]] = {s: [] for s in self.f.blocks}
        for s, blk in self.f.blocks.items():
            for t in blk.succs:
                if t in preds:
                    preds[t].append(s)
        for start in self._rpo():
            blk = self.f.blocks[start]
            inherited = None
            ps = preds.get(start, [])
            if len(ps) == 1 and ps[0] in flags_out:
                inherited = flags_out[ps[0]]
            lb, fl = self._lift_block(blk, inherited)
            out[start] = lb
            flags_out[start] = fl
        params = self._params(out)
        return self._finish_result(LiftResult(out, params, self.slot_sizes, self.escaped_from, self.widths, self.conv, self.notes))

    # ======================================================== stack tracking
    def _compute_frames(self) -> None:
        if self.f.start not in self.f.blocks:
            return
        self.frames_in[self.f.start] = FrameState(0, None)
        work = deque([self.f.start])
        while work:
            s = work.popleft()
            st = self.frames_in[s].copy()
            pushed = 0
            for insn in self.insns[s]:
                pushed = self._frame_step(insn, st, pushed)
            for t in self.f.blocks[s].succs:
                if t in self.f.blocks and t not in self.frames_in:
                    self.frames_in[t] = st.copy()
                    work.append(t)

    def _reg(self, insn: Insn, op: Any) -> str:
        return _FAMILY.get(insn.detail.reg_name(op.reg), ("?", 0))[0]

    def _frame_step(self, insn: Insn, st: FrameState, pushed: int) -> int:
        """Advance the stack model, including registers that alias the stack (mov rax, rsp)."""
        ops = insn.detail.operands
        mn = insn.mnemonic
        dst = self._reg(insn, ops[0]) if ops and ops[0].type == OP_REG else None
        new_alias = None
        if mn == "mov" and len(ops) == 2 and dst and ops[1].type == OP_REG:
            src = self._reg(insn, ops[1])
            new_alias = st.sp if src == "rsp" else st.alias.get(src)
        elif mn == "lea" and dst and len(ops) == 2 and ops[1].type == OP_MEM and not ops[1].mem.index and ops[1].mem.base:
            base = _FAMILY.get(insn.detail.reg_name(ops[1].mem.base), ("?", 0))[0]
            off = st.sp if base == "rsp" else st.fp if base == "rbp" else st.alias.get(base)
            if off is not None:
                new_alias = off + ops[1].mem.disp
        result = self._frame_core(insn, st, pushed)
        if dst and dst not in ("rsp", "rbp"):
            if mn not in ("cmp", "test", "push", "bt"):
                st.alias.pop(dst, None)
            if new_alias is not None:
                st.alias[dst] = new_alias
        if insn.flow in ("call", "icall"):
            for r in self.caller_saved:
                st.alias.pop(r, None)
        return result

    def _frame_core(self, insn: Insn, st: FrameState, pushed: int) -> int:
        ops = insn.detail.operands
        mn = insn.mnemonic
        sp_name, fp_name = "rsp", "rbp"
        if mn == "push":
            if st.sp is not None:
                st.sp -= ops[0].size if ops and ops[0].type == OP_REG else self.ptr
            return pushed + self.ptr
        if mn == "pop":
            if ops and ops[0].type == OP_REG and self._reg(insn, ops[0]) == fp_name:
                st.fp = None
            if st.sp is not None:
                st.sp += self.ptr
            return pushed
        if mn in ("sub", "add") and len(ops) == 2 and ops[0].type == OP_REG and self._reg(insn, ops[0]) == sp_name:
            if ops[1].type == OP_IMM and st.sp is not None:
                st.sp += -ops[1].imm if mn == "sub" else ops[1].imm
            elif ops[1].type != OP_IMM:
                st.sp = None  # dynamic allocation (alloca)
            return pushed
        if mn == "mov" and len(ops) == 2 and ops[0].type == OP_REG and ops[1].type == OP_REG:
            dst, src = self._reg(insn, ops[0]), self._reg(insn, ops[1])
            if dst == fp_name and src == sp_name:
                st.fp = st.sp
            elif dst == sp_name and src == fp_name:
                st.sp = st.fp
            return pushed
        if mn == "lea" and len(ops) == 2 and ops[0].type == OP_REG and ops[1].type == OP_MEM:
            dst = self._reg(insn, ops[0])
            m = ops[1].mem
            base = _FAMILY.get(insn.detail.reg_name(m.base), ("?", 0))[0] if m.base else None
            if dst == fp_name and base == sp_name and not m.index and st.sp is not None:
                st.fp = st.sp + m.disp
            elif dst == sp_name and base == fp_name and not m.index and st.fp is not None:
                st.sp = st.fp + m.disp
            elif dst == sp_name and base == sp_name and not m.index and st.sp is not None:
                st.sp += m.disp
            return pushed
        if mn == "leave":
            st.sp = None if st.fp is None else st.fp + self.ptr
            st.fp = None
            return pushed
        if insn.flow in ("call", "icall"):
            popped = self._callee_pops(insn, pushed)
            if st.sp is not None:
                st.sp += popped
            return 0
        if mn == "and" and len(ops) == 2 and ops[0].type == OP_REG and self._reg(insn, ops[0]) == sp_name:
            return pushed  # stack alignment; frame-pointer references remain exact
        return pushed

    def _callee_pops(self, insn: Insn, pushed: int) -> int:
        if self.bits != 32:
            return 0
        target = insn.target
        if target is not None and target in self.a.functions:
            fn = self.a.functions[target]
            if fn.is_thunk and fn.thunk_to and "!" in fn.thunk_to:
                lib = fn.thunk_to.split("!", 1)[0]
                return 0 if _CDECL_LIBS.match(lib) else pushed
            return self._ret_pop(fn)
        slot = insn.mem_ref
        imp = self.b.import_by_slot.get(slot) if slot is not None else None
        if imp is not None:
            return 0 if _CDECL_LIBS.match(imp.library) or imp.name in _PRINTF_FIXED else pushed
        return 0

    def _ret_pop(self, fn: Function) -> int:
        if fn.start in self._ret_pop_cache:
            return self._ret_pop_cache[fn.start]
        pop = 0
        for blk in fn.blocks.values():
            if blk.term == "ret":
                last = self.a.block_instructions(blk, detail=False)[-1]
                if last.imms:
                    pop = last.imms[0]
                break
        self._ret_pop_cache[fn.start] = pop
        return pop

    def _find_escapes(self) -> None:
        lowest: int | None = None
        for start, insns in self.insns.items():
            st = self.frames_in.get(start, FrameState(None, None)).copy()
            pushed = 0
            for insn in insns:
                for op in insn.detail.operands:
                    if op.type != OP_MEM:
                        continue
                    off = self._slot_offset(insn, op, st)
                    if off is None:
                        continue
                    if insn.mnemonic == "lea" or op.mem.index:
                        if off < 0 and (lowest is None or off < lowest):
                            lowest = off
                pushed = self._frame_step(insn, st, pushed)
        self.escaped_from = lowest

    # ======================================================== operand helpers
    def _note_width(self, fam: str, size: int) -> None:
        if size > self.widths.get(fam, 0):
            self.widths[fam] = size

    def _slot_offset(self, insn: Insn, op: Any, st: FrameState) -> int | None:
        m = op.mem
        if not m.base or m.segment not in (0, X.X86_REG_SS, X.X86_REG_DS):
            return None
        base = _FAMILY.get(insn.detail.reg_name(m.base), ("?", 0))[0]
        if base == "rsp" and st.sp is not None:
            return st.sp + m.disp
        if base == "rbp" and st.fp is not None:
            return st.fp + m.disp
        if base in st.alias and not m.index:
            return st.alias[base] + m.disp
        return None

    def _slot_var(self, off: int, size: int) -> Var:
        self.slot_sizes[off] = max(self.slot_sizes.get(off, 0), size)
        return Var(f"stk{off}")

    def _is_memory_slot(self, off: int) -> bool:
        return self.escaped_from is not None and self.escaped_from <= off < 0

    def _addr_expr(self, insn: Insn, op: Any, st: FrameState) -> Expr:
        m = op.mem
        ci = insn.detail
        if m.base == X.X86_REG_RIP:
            return self.const_expr(insn.address + insn.size + m.disp, op.size)
        parts: list[Expr] = []
        if m.base:
            fam = _FAMILY.get(ci.reg_name(m.base), ("?", 0))[0]
            off = self._slot_offset(insn, op, st) if fam in ("rsp", "rbp") or fam in st.alias else None
            if off is not None:
                parts.append(AddrOf(self._slot_var(off, op.size)))
                if m.index:
                    idx: Expr = Var(_FAMILY.get(ci.reg_name(m.index), ("?", 0))[0])
                    if m.scale > 1:
                        idx = Bin("*", idx, Const(m.scale))
                    return Bin("+", parts[0], idx)
                return parts[0]
            parts.append(Var(fam))
        if m.index:
            idx = Var(_FAMILY.get(ci.reg_name(m.index), ("?", 0))[0])
            if m.scale > 1:
                idx = Bin("*", idx, Const(m.scale))
            parts.append(idx)
        disp = m.disp & self.mask
        if not parts:
            return self.const_expr(disp, op.size)
        expr = parts[0]
        for p in parts[1:]:
            expr = Bin("+", expr, p)
        if m.disp:
            if self.b.is_mapped(disp) and disp >= 0x1000:
                expr = Bin("+", self.const_expr(disp, op.size), expr)
            else:
                expr = simplify(Bin("+", expr, Const(m.disp if m.disp > 0 else m.disp & self.mask, self.ptr)))
        return expr

    def read(self, insn: Insn, op: Any, st: FrameState) -> Expr:
        ci = insn.detail
        if op.type == OP_REG:
            fam, size = _FAMILY.get(ci.reg_name(op.reg), (ci.reg_name(op.reg), op.size))
            if fam == "rsp" and st.sp is not None and size == self.ptr:
                return AddrOf(self._slot_var(st.sp, self.ptr))
            if fam in st.alias and size == self.ptr:
                return AddrOf(self._slot_var(st.alias[fam], self.ptr))
            self._note_width(fam, size)
            self._note_read(fam, size)
            return Var(fam)
        if op.type == OP_IMM:
            return self.const_expr(op.imm, op.size)
        if op.type == OP_MEM:
            m = op.mem
            if m.segment in (X.X86_REG_FS, X.X86_REG_GS):
                seg = "fs" if m.segment == X.X86_REG_FS else "gs"
                width = {1: "byte", 2: "word", 4: "dword", 8: "qword"}.get(op.size, "qword")
                return Call(Sym(f"__read{seg}{width}"), (Const(m.disp & self.mask),))
            off = self._slot_offset(insn, op, st)
            if off is not None and not m.index:
                v = self._slot_var(off, op.size)
                return Load(AddrOf(v), op.size) if self._is_memory_slot(off) else v
            return Load(self._addr_expr(insn, op, st), op.size)
        return Sym("?")

    def write(self, insn: Insn, op: Any, value: Expr, st: FrameState, clobbers: frozenset[str] = frozenset()) -> Stmt:
        ci = insn.detail
        value = simplify(value)
        if op.type == OP_REG:
            fam, size = _FAMILY.get(ci.reg_name(op.reg), (ci.reg_name(op.reg), op.size))
            self._note_width(fam, size)
            self._note_write(fam, size)
            return Assign(Var(fam), value, clobbers, insn.address)
        off = self._slot_offset(insn, op, st)
        if off is not None and not op.mem.index:
            v = self._slot_var(off, op.size)
            if self._is_memory_slot(off):
                return Store(AddrOf(v), op.size, value, insn.address)
            return Assign(v, value, clobbers, insn.address)
        return Store(self._addr_expr(insn, op, st), op.size, value, insn.address)

    # ============================================================ block lift
    def _lift_block(self, blk: Any, inherited: FlagRec | None) -> tuple[Block, FlagRec | None]:
        st = self.frames_in.get(blk.start, FrameState(None, None)).copy()
        out = Block(blk.start, succs=list(blk.succs))
        stmts = out.stmts
        flags = inherited
        pending_args: dict[int, int] = {}  # outgoing stack slot offset -> index of its temp assignment
        defined_regs: set[str] = set()
        reg_values: dict[str, Expr] = {}
        pushed = 0
        is_entry = blk.start == self.f.start
        exits_with_ret = blk.term == "ret"
        insns = self.insns[blk.start]
        self._begin_block()

        for idx, insn in enumerate(insns):
            ci = insn.detail
            ops = ci.operands
            mn = insn.mnemonic
            before = st.copy()
            n_before = len(stmts)

            # ---- frame management and register save/restore noise
            if self._is_frame_noise(insn, before, is_entry, exits_with_ret, defined_regs, idx, insns):
                pushed = self._frame_step(insn, st, pushed)
                continue

            if mn == "push":
                val = self.read(insn, ops[0], before)
                pushed = self._frame_step(insn, st, pushed)
                t = self.new_temp()
                stmts.append(Assign(t, val, addr=insn.address))
                if st.sp is not None:
                    pending_args[st.sp] = len(stmts) - 1
                continue
            if mn == "pop":
                pushed = self._frame_step(insn, st, pushed)
                if before.sp is not None:
                    if before.sp in pending_args:
                        src = stmts[pending_args.pop(before.sp)]
                        value: Expr = src.dst if isinstance(src, Assign) else self._slot_var(before.sp, self.ptr)
                    else:
                        value = self._slot_var(before.sp, self.ptr)
                    stmts.append(self.write(insn, ops[0], value, before))
                continue

            if insn.flow in ("call", "icall"):
                call_stmt = self._lift_call(insn, before, stmts, pending_args, defined_regs, reg_values)
                stmts.append(call_stmt)
                pending_args.clear()
                defined_regs = {"rax"}
                reg_values = {}
                flags = None
                pushed = self._frame_step(insn, st, pushed)
                if insn.flow == "call" and self._is_noreturn_call(insn):
                    out.noreturn = True
                continue

            if insn.flow == "ret":
                stmts.append(Return(Var("rax"), insn.address))
                out.returns = True
                continue
            if insn.flow == "cjmp":
                cc = _CC.get(mn[1:])
                if mn in ("jecxz", "jrcxz", "jcxz"):
                    cond: Expr = Bin("==", Var("rcx"), Const(0))
                elif mn.startswith("loop"):
                    stmts.append(Assign(Var("rcx"), Bin("-", Var("rcx"), Const(1)), addr=insn.address))
                    cond = Bin("!=", Var("rcx"), Const(0))
                else:
                    cond = self._cond(flags, cc, stmts)
                stmts.append(Branch(cond, insn.address))
                continue
            if insn.flow == "jmp":
                if insn.target is not None and insn.target not in self.f.blocks:
                    # Tail call to another function.
                    name = self.a.name_of(insn.target) or f"sub_{insn.target:x}"
                    stmts.append(Return(Call(Sym(name, insn.target), self._reg_args(defined_regs, name, reg_values)), insn.address))
                    out.returns = True
                continue
            if insn.flow == "ijmp":
                if len(blk.succs) > 1:
                    fallback = None
                    if ops and ops[0].type == OP_MEM and ops[0].mem.index:
                        fallback = Var(_FAMILY.get(ci.reg_name(ops[0].mem.index), ("?", 0))[0])
                    stmts.append(self._switch_stmt(insn.address, flags, stmts, fallback, insn.op_str))
                else:
                    label = None
                    if insn.mem_ref is not None and insn.mem_ref in self.b.import_by_slot:
                        label = self.b.import_by_slot[insn.mem_ref].name
                    tgt: Expr = Sym(label) if label else (self.read(insn, ops[0], before) if ops else Sym("?"))
                    stmts.append(Return(Call(tgt, self._reg_args(defined_regs, label or "", reg_values)), insn.address))
                    out.returns = True
                continue
            if insn.flow == "halt":
                stmts.append(ExprStmt(Call(Sym("__halt" if mn == "hlt" else f"__{mn}")), addr=insn.address))
                out.noreturn = True
                continue

            new_flags = self._lift_data(insn, ops, before, stmts, flags)
            if new_flags is not False:
                flags = self._chain_flags(flags, new_flags)  # type: ignore[arg-type]
            pushed = self._frame_step(insn, st, pushed)

            for s in stmts[n_before:]:
                if isinstance(s, Assign):
                    defined_regs.add(s.dst.name)
                    reg_values[s.dst.name] = s.src
                    for v in list(reg_values):
                        if v != s.dst.name and s.dst.name in reg_values[v].vars():
                            reg_values.pop(v, None)
                    if s.dst.name.startswith("stk") and st.sp is not None:
                        off = int(s.dst.name[3:])
                        if off >= (st.sp if st.sp is not None else off + 1):
                            pending_args[off] = stmts.index(s)
                elif isinstance(s, Store) and isinstance(s.addr, AddrOf) and s.addr.var.name.startswith("stk"):
                    off = int(s.addr.var.name[3:])
                    if st.sp is not None and off >= st.sp:
                        pending_args[off] = stmts.index(s)

        self._end_block(out.returns)
        return out, flags

    def _is_frame_noise(self, insn: Insn, st: FrameState, is_entry: bool, exits_with_ret: bool, defined: set[str], idx: int, insns: list[Insn]) -> bool:
        ops = insn.detail.operands
        mn = insn.mnemonic
        if mn in ("nop", "endbr64", "endbr32", "int3", "pause", "lfence", "mfence", "sfence", "prefetcht0", "prefetchnta") or mn.startswith("nop"):
            return mn != "int3" or insn.flow != "halt"
        if mn == "leave":
            return True
        if mn in ("push", "pop") and ops and ops[0].type == OP_REG:
            fam = self._reg(insn, ops[0])
            if fam == "rbp" and (st.fp is not None or mn == "push" and is_entry or mn == "pop" and exits_with_ret):
                return True
            if fam in self.callee_saved and ((mn == "push" and is_entry and fam not in defined) or (mn == "pop" and exits_with_ret)):
                return True
        if mn in ("sub", "add", "and") and len(ops) == 2 and ops[0].type == OP_REG and self._reg(insn, ops[0]) == "rsp":
            return True
        if mn == "mov" and len(ops) == 2 and ops[0].type == OP_REG and ops[1].type == OP_REG:
            d, s = self._reg(insn, ops[0]), self._reg(insn, ops[1])
            if {d, s} == {"rsp", "rbp"}:
                return True
        if mn == "lea" and ops and ops[0].type == OP_REG and self._reg(insn, ops[0]) in ("rsp", "rbp") and ops[1].type == OP_MEM:
            base = _FAMILY.get(insn.detail.reg_name(ops[1].mem.base), ("?", 0))[0] if ops[1].mem.base else None
            if base in ("rsp", "rbp"):
                return True
        # x64 prologue spills of callee-saved registers into home/stack slots, and their reloads.
        if self.bits == 64 and mn == "mov" and len(ops) == 2:
            if ops[0].type == OP_MEM and ops[1].type == OP_REG and is_entry:
                fam = self._reg(insn, ops[1])
                off = self._slot_offset(insn, ops[0], st)
                if off is not None and fam in self.callee_saved and fam not in defined:
                    self.saved_slots[off] = fam
                    return True
            if ops[0].type == OP_REG and ops[1].type == OP_MEM and exits_with_ret:
                fam = self._reg(insn, ops[0])
                off = self._slot_offset(insn, ops[1], st)
                if off is not None and self.saved_slots.get(off) == fam:
                    return True
        return False

    # ============================================================== calls
    def _call_target(self, insn: Insn, st: FrameState) -> tuple[Expr, str]:
        if insn.target is not None:
            name = self.a.name_of(insn.target) or f"sub_{insn.target:x}"
            return Sym(name, insn.target), name
        slot = insn.mem_ref
        if slot is not None and slot in self.b.import_by_slot:
            name = self.b.import_by_slot[slot].name
            return Sym(name, slot), name
        ops = insn.detail.operands
        tgt = self.read(insn, ops[0], st) if ops else Sym("?")
        if isinstance(tgt, Load) and isinstance(tgt.addr, Sym) and tgt.addr.text.startswith("&"):
            return Sym(tgt.addr.text[1:]), tgt.addr.text[1:]
        return tgt, ""

    def _reg_args(self, defined: set[str], name: str, reg_values: dict[str, Expr]) -> tuple[Expr, ...]:
        if self.bits != 64:
            return ()
        plan, _ = self._plan_call(name, reg_values, defined)
        return tuple(Var(loc) for kind, loc in plan if kind == "reg")  # type: ignore[arg-type]

    def _lift_call(self, insn: Insn, st: FrameState, stmts: list[Stmt], pending: dict[int, int], defined: set[str], reg_values: dict[str, Expr]) -> Stmt:
        from ..prototypes import format_kinds, lookup

        target, name = self._call_target(insn, st)
        args: list[Expr] = []
        proto = lookup(name)
        if self.bits == 64:
            plan, proto = self._plan_call(name, reg_values, defined)
            base = None if st.sp is None else st.sp + (0x20 if self.conv == "win64" else 0)
            for kind, loc in plan:
                if kind == "reg":
                    args.append(Var(loc))  # type: ignore[arg-type]
                elif base is not None and base + 8 * loc in pending:  # type: ignore[operator]
                    args.append(self._take_pending(stmts, pending, base + 8 * loc))  # type: ignore[operator]
                else:
                    break
        elif st.sp is not None:
            # cdecl/stdcall: consecutive stack slots from the stack pointer; doubles take 8 bytes.
            values: list[tuple[int, Expr]] = []
            off = st.sp
            while off in pending:
                values.append((off, self._pending_value(stmts, pending[off])))
                off += max(4, self.slot_sizes.get(off, 4))
            if proto is not None:
                count = len(proto.params)
                if proto.variadic:
                    fmt_pos = next((i for i, (_t, n) in enumerate(proto.params) if n == "format"), len(proto.params) - 1)
                    text = _literal_text(values[fmt_pos][1]) if 0 <= fmt_pos < len(values) else None
                    count = count + len(format_kinds(text)) if text is not None else len(values)
                values = values[:count]
            for at, _ in values:
                args.append(self._take_pending(stmts, pending, at))
        return self._call_stmt(target, args, proto, insn.address, "rax", "xmm0" if self.bits == 64 else "st0")

    def _pending_value(self, stmts: list[Stmt], index: int) -> Expr:
        s = stmts[index]
        if isinstance(s, Assign):
            return s.src
        if isinstance(s, Store):
            return s.value
        return Sym("?")

    def _take_pending(self, stmts: list[Stmt], pending: dict[int, int], off: int) -> Expr:
        index = pending.pop(off)
        s = stmts[index]
        value = self._pending_value(stmts, index)
        t = s.dst if isinstance(s, Assign) and s.dst.name.startswith("t") else self.new_temp()
        stmts[index] = Assign(t, value, addr=getattr(s, "addr", None) or getattr(s, "at", None))
        return t

    def _is_noreturn_call(self, insn: Insn) -> bool:
        t = insn.target
        return t is not None and t in self.a.functions and self.a.functions[t].noreturn

    # ============================================================== flags
    # ======================================================= data movement
    def _wide_multiply(self, insn: Insn, operand: Expr, size: int, signed: bool, stmts: list[Stmt]) -> None:
        """One-operand mul/imul: rdx:rax = rax * operand (the high half matters for division idioms)."""
        t = self.new_temp()
        bits = 64 if size == 8 else 32
        stmts.append(Assign(t, Var("rax"), addr=insn.address))
        if size >= 4:
            stmts.append(Assign(Var("rdx"), Call(Sym(f"__{'mulh' if signed else 'umulh'}{bits}"), (t, operand)), addr=insn.address))
        stmts.append(Assign(Var("rax"), Bin("*", t, operand), addr=insn.address))

    def _lift_data(self, insn: Insn, ops: Any, st: FrameState, stmts: list[Stmt], flags: FlagRec | None) -> FlagRec | None | bool:
        """Lift a non-control-flow instruction. Returns the new flag state, or False if unchanged."""
        mn = insn.mnemonic
        if mn.startswith("lock "):
            mn = mn[5:]
        rd = lambda i: self.read(insn, ops[i], st)  # noqa: E731
        wr = lambda i, v: stmts.append(self.write(insn, ops[i], v, st))  # noqa: E731
        size = ops[0].size if ops else self.ptr

        def rec(kind: str, a: Expr, b: Expr | None, pos: int | None = None) -> FlagRec:
            return FlagRec(kind, a, b, stmts, len(stmts) if pos is None else pos)

        if mn in ("mov", "movabs", "movaps", "movups", "movdqa", "movdqu", "movapd", "movupd", "movq", "movd", "movss", "movsd", "movnti") and len(ops) == 2:
            if mn in ("movsd", "movss") and not ops[0].type:
                return False
            wr(0, rd(1))
            return False
        if mn in ("movzx", "movsx", "movsxd"):
            src = rd(1)
            signed = mn != "movzx"
            ctype = ("int" if signed else "uint") + f"{ops[1].size * 8}_t"
            wr(0, Cast(ctype, src))
            return False
        if mn == "lea":
            addr = self._addr_expr(insn, ops[1], st)
            wr(0, addr)
            return False
        if mn in ("xor", "pxor", "xorps", "xorpd") and len(ops) == 2 and ops[0].type == OP_REG and ops[1].type == OP_REG and ops[0].reg == ops[1].reg:
            wr(0, Const(0, size))
            return rec("res", Const(0, size), None)
        binops = {"add": "+", "sub": "-", "and": "&", "or": "|", "xor": "^", "shl": "<<", "sal": "<<", "shr": ">>", "sar": ">>", "adc": "+", "sbb": "-", "andps": "&", "orps": "|", "xorps": "^", "pand": "&", "por": "|", "paddd": "+", "psubd": "-"}
        if mn in binops and len(ops) == 2:
            a = rd(0)
            b = rd(1)
            if mn == "sub":
                # Keep the pre-subtraction operands for ordered comparisons.
                pos = len(stmts)
                result = Bin("-", a, b)
                wr(0, result)
                fr = FlagRec("cmp", a, b, stmts, pos)
                if ops[0].type == OP_REG:
                    fr.alt = FlagRec("res", self.read(insn, ops[0], st), None, stmts, len(stmts))
                return fr
            if mn == "sar":
                expr: Expr = Bin(">>", Cast("int" + str(size * 8) + "_t", a), b)
            elif mn == "shr":
                expr = Bin(">>", Cast("uint" + str(size * 8) + "_t", a), b) if size >= 4 else Bin(">>", a, b)
            else:
                expr = Bin(binops[mn], a, b)
            wr(0, expr)
            dst = self.read(insn, ops[0], st) if ops[0].type == OP_REG else simplify(expr)
            return rec("res", dst, None)
        if mn in ("shl", "shr", "sar", "sal") and len(ops) == 1:
            wr(0, Bin("<<" if mn in ("shl", "sal") else ">>", rd(0), Const(1)))
            return rec("res", rd(0), None)
        if mn in ("inc", "dec"):
            wr(0, Bin("+" if mn == "inc" else "-", rd(0), Const(1)))
            return rec("res", self.read(insn, ops[0], st) if ops[0].type == OP_REG else Sym("?"), None)
        if mn in ("neg", "not"):
            wr(0, Un("-" if mn == "neg" else "~", rd(0)))
            return rec("res", self.read(insn, ops[0], st), None) if mn == "neg" else False
        if mn == "cmp":
            return rec("cmp", rd(0), rd(1))
        if mn == "test":
            return rec("test", rd(0), rd(1))
        if mn == "bt":
            return rec("bt", rd(0), rd(1))
        if mn in ("ucomiss", "ucomisd", "comiss", "comisd"):
            return rec("cmp", rd(0), rd(1))
        if mn == "imul":
            if len(ops) == 3:
                wr(0, Bin("*", rd(1), rd(2)))
            elif len(ops) == 2:
                wr(0, Bin("*", rd(0), rd(1)))
            else:
                self._wide_multiply(insn, rd(0), size, signed=True, stmts=stmts)
                return None
            return rec("res", self.read(insn, ops[0], st) if ops[0].type == OP_REG else Var("rax"), None)
        if mn == "mul" and len(ops) == 1:
            self._wide_multiply(insn, rd(0), size, signed=False, stmts=stmts)
            return None
        if mn in ("div", "idiv") and len(ops) == 1:
            t = self.new_temp()
            divisor = rd(0)
            stmts.append(Assign(t, Var("rax"), addr=insn.address))
            dop, mop = ("/", "%") if mn == "idiv" else ("u/", "u%")
            stmts.append(Assign(Var("rax"), Bin(dop, t, divisor), addr=insn.address))
            stmts.append(Assign(Var("rdx"), Bin(mop, t, divisor), addr=insn.address))
            return None
        if mn in ("cdq", "cqo", "cwd"):
            stmts.append(Assign(Var("rdx"), Bin(">>", Cast("int32_t" if mn == "cdq" else "int64_t", Var("rax")), Const(31 if mn == "cdq" else 63)), addr=insn.address))
            return False
        if mn in ("cdqe", "cwde", "cbw"):
            stmts.append(Assign(Var("rax"), Cast({"cdqe": "int32_t", "cwde": "int16_t", "cbw": "int8_t"}[mn], Var("rax")), addr=insn.address))
            return False
        if mn.startswith("set") and len(ops) == 1:
            cc = _CC.get(mn[3:])
            wr(0, self._cond(flags, cc, stmts))
            return False
        if mn.startswith("cmov") and len(ops) == 2:
            cc = _CC.get(mn[4:])
            wr(0, Ternary(self._cond(flags, cc, stmts), rd(1), rd(0)))
            return False
        if mn == "xchg" and len(ops) == 2:
            if ops[0].type == OP_REG and ops[1].type == OP_REG and ops[0].reg == ops[1].reg:
                return False
            t = self.new_temp()
            stmts.append(Assign(t, rd(0), addr=insn.address))
            wr(0, rd(1))
            wr(1, t)
            return False
        if mn in ("bswap",):
            wr(0, Call(Sym("__builtin_bswap%d" % (size * 8)), (rd(0),)))
            return False
        if mn in ("rol", "ror") and len(ops) == 2:
            wr(0, Call(Sym(f"__{mn}{size * 8}"), (rd(0), rd(1))))
            return None
        if mn in ("rep stosb", "rep stosd", "rep stosq", "rep stosw"):
            unit = {"b": 1, "w": 2, "d": 4, "q": 8}[mn[-1]]
            count = Var("rcx") if unit == 1 else Bin("*", Var("rcx"), Const(unit))
            stmts.append(ExprStmt(Call(Sym("memset"), (Var("rdi"), Var("rax"), count)), addr=insn.address))
            return False
        if mn in ("rep movsb", "rep movsd", "rep movsq", "rep movsw"):
            unit = {"b": 1, "w": 2, "d": 4, "q": 8}[mn[-1]]
            count = Var("rcx") if unit == 1 else Bin("*", Var("rcx"), Const(unit))
            stmts.append(ExprStmt(Call(Sym("memcpy"), (Var("rdi"), Var("rsi"), count)), addr=insn.address))
            return False
        if mn in ("cvtsi2sd", "cvtsi2ss", "cvttsd2si", "cvttss2si", "cvtss2sd", "cvtsd2ss") and len(ops) == 2:
            ctype = {"cvtsi2sd": "double", "cvtsi2ss": "float", "cvttsd2si": "int", "cvttss2si": "int", "cvtss2sd": "double", "cvtsd2ss": "float"}[mn]
            wr(0, Cast(ctype, rd(1)))
            return False
        if mn in ("addsd", "addss", "subsd", "subss", "mulsd", "mulss", "divsd", "divss") and len(ops) == 2:
            wr(0, Bin({"add": "+", "sub": "-", "mul": "*", "div": "/"}[mn[:3]], rd(0), rd(1)))
            return False
        if mn == "cmpxchg" and len(ops) == 2:
            expected = self.new_temp()
            stmts.append(Assign(expected, Var("rax"), addr=insn.address))
            target = self._addr_expr(insn, ops[0], st) if ops[0].type == OP_MEM else rd(0)
            stmts.append(Assign(Var("rax"), Call(Sym("_InterlockedCompareExchange"), (target, rd(1), expected)), addr=insn.address))
            return FlagRec("cmp", Var("rax"), expected, stmts, len(stmts))
        if mn == "xadd" and len(ops) == 2:
            target = self._addr_expr(insn, ops[0], st) if ops[0].type == OP_MEM else rd(0)
            wr(1, Call(Sym("_InterlockedExchangeAdd"), (target, rd(1))))
            return None
        if mn == "repne scasb":
            # strlen idiom: ecx starts at -1, so afterwards ecx == ~(strlen(edi) + 1).
            stmts.append(Assign(Var("rcx"), Un("~", Bin("+", Call(Sym("strlen"), (Var("rdi"),)), Const(1))), addr=insn.address))
            return None
        if mn in ("cld", "std", "clc", "stc", "cmc", "fwait", "wait", "vzeroupper", "vzeroall", "emms", "femms"):
            return False
        if mn in ("bts", "btr", "btc") and len(ops) == 2:
            bit = Bin("<<", Const(1, size), rd(1))
            new = Bin("|", rd(0), bit) if mn == "bts" else Bin("&", rd(0), Un("~", bit)) if mn == "btr" else Bin("^", rd(0), bit)
            fr = rec("bt", rd(0), rd(1))
            wr(0, new)
            return fr
        if mn in ("bsr", "bsf", "lzcnt", "tzcnt", "popcnt") and len(ops) == 2:
            wr(0, Call(Sym(f"__{mn}"), (rd(1),)))
            return rec("res", rd(1), None)
        if mn == "rdtsc":
            stmts.append(Assign(Var("rax"), Call(Sym("__rdtsc")), frozenset({"rdx"}), insn.address))
            return False
        if mn == "syscall":
            args = tuple(Var(r) for r in ("rax", "rdi", "rsi", "rdx", "r10", "r8", "r9"))
            stmts.append(Assign(Var("rax"), Call(Sym("__syscall"), args), frozenset({"rcx", "r11"}), insn.address))
            return None
        if mn in ("vmovdqu", "vmovdqa", "vmovups", "vmovaps", "vmovupd", "vmovapd", "vmovq", "vmovd", "vmovdqu8", "vmovdqu64", "vmovntdq", "movntdq", "movntps", "vmovss", "vmovsd", "vmovsh", "lddqu", "vlddqu") and len(ops) == 2:
            wr(0, rd(1))
            return False
        if mn in ("vpxor", "vxorps", "vxorpd") and len(ops) == 3 and all(o.type == OP_REG for o in ops) and ops[1].reg == ops[2].reg:
            wr(0, Const(0, size))
            return False
        return self._intrinsic(insn, ops, st, stmts, mn)

    def _intrinsic(self, insn: Insn, ops: Any, st: FrameState, stmts: list[Stmt], mn: str) -> None:
        """Any other instruction becomes ``dst = __mnemonic(sources)``.

        Destinations and implicit register writes come from capstone's operand
        access flags, so dataflow still sees what the instruction defines.
        """
        ci = insn.detail
        try:
            _reads, writes = ci.regs_access()
        except Exception:  # pragma: no cover - capstone without access info
            writes = []
        srcs = tuple(self.read(insn, o, st) for o in ops if o.type == OP_IMM or getattr(o, "access", 1) & 1)
        dst = next((o for o in ops if getattr(o, "access", 0) & 2), None)
        dst_fam = _FAMILY.get(ci.reg_name(dst.reg), ("", 0))[0] if dst is not None and dst.type == OP_REG else ""
        implicit = frozenset(
            fam for fam in (_FAMILY.get(ci.reg_name(r), (None, 0))[0] for r in writes) if fam and fam not in ("rsp", dst_fam)
        )
        call = Call(Sym("__" + mn.replace(" ", "_").replace(".", "_")), srcs)
        if dst is not None:
            stmts.append(self.write(insn, dst, call, st, implicit))
        else:
            stmts.append(ExprStmt(call, implicit, insn.address))
        return None

    # ============================================================= params
    def _params(self, blocks: dict[int, Block]) -> list[str]:
        """Registers and stack slots read before written on some path from entry."""
        used_before_def: set[str] = set()
        order = self._rpo()
        defined_in: dict[int, set[str]] = {}
        # Simple forward must-define analysis over the RPO (conservative intersection at merges).
        preds: dict[int, list[int]] = {s: [] for s in blocks}
        for s, b in blocks.items():
            for t in b.succs:
                if t in preds:
                    preds[t].append(s)
        for start in order:
            incoming = [defined_in[p] for p in preds.get(start, []) if p in defined_in]
            cur = set.intersection(*incoming) if incoming else set()
            for s in blocks[start].stmts:
                if isinstance(s, Assign) and isinstance(s.src, Call):
                    used_before_def |= {a.name for a in s.src.args if isinstance(a, Var)} - cur
                used_before_def |= stmt_uses(s) - cur
                cur |= stmt_defs(s)
            defined_in[start] = cur
        params: list[str] = []
        if self.bits == 64:
            regs = WIN64_ARGS if self.conv == "win64" else SYSV_ARGS
            # Arguments are positional: reading the third register proves the first two exist too.
            highest = max((i for i, r in enumerate(regs) if r in used_before_def), default=-1)
            params = list(regs[: highest + 1])
            # Home-slot spills (mov [rsp+8], rcx) also prove a register parameter.
            stack_params = sorted(int(n[3:]) for n in used_before_def if n.startswith("stk") and int(n[3:]) > 0)
            if self.conv == "win64":
                # Home slots (rsp+8..+32) mirror rcx/rdx/r8/r9; reading one proves that register parameter.
                homes = {8: 0, 16: 1, 24: 2, 32: 3}
                needed = max((homes[o] for o in stack_params if o in homes), default=-1)
                for i in range(needed + 1):
                    if regs[i] not in params:
                        params.append(regs[i])
                params.sort(key=lambda r: regs.index(r) if r in regs else 99)
                stack_params = [o for o in stack_params if o not in homes]
            params += [f"stk{o}" for o in stack_params]
        else:
            stack_params = sorted(int(n[3:]) for n in used_before_def | {f"stk{o}" for o in self.slot_sizes if o > 0} if n.startswith("stk") and int(n[3:]) > 0)
            params = [f"stk{o}" for o in stack_params]
            for r in ("rcx", "rdx"):
                if r in used_before_def:
                    self.notes.append(f"{r} read before written (fastcall/thiscall argument?)")
        return params
