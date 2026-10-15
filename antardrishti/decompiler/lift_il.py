"""Decompile .NET IL to C#-like pseudocode with the shared IR pipeline.

The evaluation stack is simulated per basic block. Calls and memory reads go
through temporaries so later optimization can fold them back without
reordering side effects; values still on the stack at a block boundary are
spilled to ``stk0``, ``stk1``... and picked up by the successors.
"""

from __future__ import annotations

import struct
from typing import Any

from ..dotnet import Assembly, MethodInfo, _compressed, _SigReader
from .dataflow import coalesce_copies, compact_web_names, optimize, split_webs
from .emit import render
from .ir import (
    AddrOf, Assign, Bin, Block, Branch, Call, Cast, Comment, Const, Expr, ExprStmt, Load, Member, Return, Store, Sym, SwitchStmt, Un, Var,
    is_bool, negate,
)
from .structure import CStmt, gotos_only, structure, wrap_try

_BIN = {"add": "+", "sub": "-", "mul": "*", "div": "/", "div.un": "u/", "rem": "%", "rem.un": "u%", "and": "&", "or": "|", "xor": "^", "shl": "<<", "shr": ">>", "shr.un": ">>",
        "add.ovf": "+", "add.ovf.un": "+", "sub.ovf": "-", "sub.ovf.un": "-", "mul.ovf": "*", "mul.ovf.un": "*"}
_CMP_BR = {"beq": "==", "bne.un": "!=", "bge": ">=", "bgt": ">", "ble": "<=", "blt": "<", "bge.un": "u>=", "bgt.un": "u>", "ble.un": "u<=", "blt.un": "u<"}
_CONV = {"i1": "sbyte", "u1": "byte", "i2": "short", "u2": "ushort", "i4": "int", "u4": "uint", "i8": "long", "u8": "ulong", "r4": "float", "r8": "double", "i": "IntPtr", "u": "UIntPtr", "r.un": "double"}
_TERMINAL = {"ret", "throw", "rethrow", "endfinally", "endfilter", "jmp"}
_PREFIXES = {"tail.", "volatile.", "unaligned.", "constrained.", "readonly.", "no."}
_NAMESPACE_TRIM = ("System.Collections.Generic.", "System.Text.", "System.IO.", "System.Runtime.InteropServices.", "System.")


def short_type(name: str) -> str:
    for prefix in _NAMESPACE_TRIM:
        if name.startswith(prefix):
            return name[len(prefix):]
    return name


class ILDecompiler:
    def __init__(self, asm: Assembly, method: MethodInfo):
        self.asm = asm
        self.m = method
        self.temp = 0
        mdef = asm.table("MethodDef")[method.row - 1]
        self.ret_type, self.param_types = _SigReader(asm, asm.blob(mdef["Signature"])).method()
        self.has_this = not method.is_static
        self.arg_names = (["this"] if self.has_this else []) + [p or f"arg{i}" for i, p in enumerate(method.params)]
        while len(self.arg_names) < len(self.param_types) + (1 if self.has_this else 0):
            self.arg_names.append(f"arg{len(self.arg_names)}")
        self.local_types = self._locals()
        self.own_type = method.type_name
        self.own_namespace = method.type_name.rsplit(".", 1)[0] + "." if "." in method.type_name else ""
        self.enums = _enum_values(asm)

    # ------------------------------------------------------------ metadata helpers
    def _locals(self) -> list[str]:
        if not self.m.rva:
            return []
        va = self.asm.b.image_base + self.m.rva
        first = self.asm.b.read(va, 1)[0]
        if first & 3 != 3:
            return []
        token = struct.unpack("<I", self.asm.b.read(va + 8, 4))[0]
        if token >> 24 != 0x11 or not token & 0xFFFFFF:
            return []
        sig = self.asm.blob(self.asm.table("StandAloneSig")[(token & 0xFFFFFF) - 1]["Signature"])
        reader = _SigReader(self.asm, sig)
        reader.byte()  # LOCAL_SIG
        return [reader.type() for _ in range(reader.u())]

    def _call_info(self, token: int) -> tuple[str, str, int, bool, str]:
        """(owner type, method name, parameter count, has this, return type)."""
        table, row = token >> 24, token & 0xFFFFFF
        asm = self.asm
        if table == 0x2B:
            ms = asm.table("MethodSpec")[row - 1]
            mt, mr = asm.decode_coded("MethodDefOrRef", ms["Method"])
            token = (0x06 if mt == "MethodDef" else 0x0A) << 24 | mr
            table, row = token >> 24, mr
        if table == 0x06:
            r = asm.table("MethodDef")[row - 1]
            sig = asm.blob(r["Signature"])
            owner = asm.type_name("TypeDef", asm._method_owner[row])
            name = asm.string(r["Name"])
        else:
            r = asm.table("MemberRef")[row - 1]
            sig = asm.blob(r["Signature"])
            ptable, prow = asm.decode_coded("MemberRefParent", r["Class"])
            owner = asm.type_name(ptable, prow) if ptable != "ModuleRef" else asm.string(asm.table("ModuleRef")[prow - 1]["Name"])
            name = asm.string(r["Name"])
        conv = sig[0] if sig else 0
        ret, params = _SigReader(asm, sig).method()
        return owner, name, len(params), bool(conv & 0x20), ret

    def _field_name(self, token: int) -> tuple[str, str]:
        full = self.asm.token_name(token)
        owner, _, name = full.rpartition("::")
        return self.shorten(owner), name

    def shorten(self, owner: str) -> str:
        """Type names relative to the method being decompiled."""
        if owner == self.own_type:
            return ""
        if self.own_namespace and owner.startswith(self.own_namespace):
            return owner[len(self.own_namespace):]
        return short_type(owner)

    def _qualified(self, owner: str, member: str) -> str:
        short = self.shorten(owner)
        return f"{short}.{member}" if short else member

    # ------------------------------------------------------------ driver
    def decompile(self) -> str:
        insns = self.asm.il(self.m)
        if not insns:
            return f"// {self.m.full_name}: no IL body (abstract, extern, P/Invoke or runtime-implemented)"
        _, _, clauses = self.asm.body(self.m)
        by_off = {i.offset: i for i in insns}
        leaders = {0}
        for i in insns:
            if i.targets:
                leaders.update(i.targets)
                leaders.add(i.offset + i.size)
            if i.name in _TERMINAL or i.name.startswith(("br", "leave")) or i.name == "switch":
                leaders.add(i.offset + i.size)
        handler_kind: dict[int, str] = {}
        for c in clauses:
            leaders.update({c["try"], c["handler"], c["handler_end"]})
            kind = {0: "catch", 1: "filter", 2: "finally", 4: "fault"}.get(c["kind"], "handler")
            what = f" ({short_type(self.asm.token_name(c['class_or_filter']))})" if kind == "catch" and c["class_or_filter"] else ""
            handler_kind[c["handler"]] = f"{kind}{what}"
        offsets = sorted(i.offset for i in insns)
        starts = sorted(o for o in leaders if o in by_off)
        blocks_insns: dict[int, list[Any]] = {}
        for idx, s in enumerate(starts):
            end = starts[idx + 1] if idx + 1 < len(starts) else offsets[-1] + 1
            blocks_insns[s] = [by_off[o] for o in offsets if s <= o < end]

        depth_in: dict[int, int] = {0: 0}
        for h, kind in handler_kind.items():
            depth_in[h] = 1 if kind.startswith(("catch", "filter")) else 0
        out: dict[int, Block] = {}
        order = [0] + [h for h in handler_kind if h in blocks_insns]
        queue = list(order)
        seen = set()
        while queue:
            s = queue.pop(0)
            if s in seen or s not in blocks_insns:
                continue
            seen.add(s)
            block, depth_out = self._lift_block(s, blocks_insns[s], depth_in.get(s, 0), handler_kind.get(s))
            out[s] = block
            for t in block.succs:
                depth_in.setdefault(t, depth_out)
                queue.append(t)
        for s in blocks_insns:
            if s not in out:  # unreachable without exception flow
                block, _ = self._lift_block(s, blocks_insns[s], depth_in.get(s, 0), handler_kind.get(s))
                out[s] = block

        memory = _address_taken(out)
        optimize(out, memory_vars=memory, entry=0)
        keep = memory | {v for b in out.values() for s in b.stmts if isinstance(s, Assign) for v in (s.dst.name,) if v.startswith("loc") or v in self.arg_names}
        created = split_webs(out, 0, keep=keep)
        if created:
            optimize(out, memory_vars=memory, entry=0)
            compact_web_names(out, created)
        if coalesce_copies(out, 0, memory):
            optimize(out, memory_vars=memory, entry=0)
        # Exception handlers are not reachable through normal control flow: structure each one
        # separately and wrap the protected statements in try { } (innermost clauses first).
        handler_blocks: dict[int, dict[int, Block]] = {}
        for c in clauses:
            handler_blocks[c["handler"]] = {s: b for s, b in out.items() if c["handler"] <= s < c["handler_end"]}
        main_blocks = {s: b for s, b in out.items() if not any(s in hb for hb in handler_blocks.values())}
        try:
            nodes = structure(main_blocks, 0)
        except RecursionError:
            nodes = gotos_only(main_blocks, 0)
        for c in sorted(clauses, key=lambda c: c["try_end"] - c["try"]):
            hb = handler_blocks.get(c["handler"], {})
            if c["handler"] not in hb:
                continue
            try:
                h_nodes = structure(dict(hb), c["handler"])
            except RecursionError:
                h_nodes = gotos_only(hb, c["handler"])
            header = handler_kind.get(c["handler"], "finally")
            if header.startswith("catch"):
                header = f"catch{header[5:]}"
            elif header.startswith("filter"):
                header = "catch when (/* filter */)"
            elif header.startswith("fault"):
                header = "fault"
            if not wrap_try(nodes, c["try"], c["try_end"], [(header, h_nodes)]):
                nodes.append(CStmt(Comment(f"{header} handler for IL_{c['try']:04x}..IL_{c['try_end']:04x}")))
                nodes.extend(h_nodes)
        params = [f"{t} {n}" for t, n in zip(self.param_types, self.arg_names[1:] if self.has_this else self.arg_names)]
        mods = "static " if self.m.is_static else ""
        signature = f"{mods}{self.ret_type} {self.m.name}({', '.join(params)})"
        decls = [f"{t} loc{i};" for i, t in enumerate(self.local_types) if f"loc{i}" in _names(out)]
        header = [f"{self.m.full_name}  (token 0x{self.m.token:08x}, {len(insns)} IL instructions)"]
        return render(nodes, signature, decls, header)

    def new_temp(self) -> Var:
        self.temp += 1
        return Var(f"t{self.temp}")

    # ------------------------------------------------------------ block lifting
    def _lift_block(self, start: int, insns: list[Any], depth: int, handler: str | None) -> tuple[Block, int]:
        block = Block(start)
        stmts = block.stmts
        if handler:
            stmts.append(Comment(f"{handler} handler"))
        stack: list[Expr] = [Var(f"stk{i}") for i in range(depth)]
        if handler and handler.startswith("catch") and stack:
            stack[-1] = Var("exception")

        def pop() -> Expr:
            return stack.pop() if stack else Sym("/* empty stack */")

        def push_temp(value: Expr) -> None:
            t = self.new_temp()
            stmts.append(Assign(t, value))
            stack.append(t)

        last = insns[-1]
        for insn in insns:
            before = len(stmts)
            self._lift_one(insn, stack, stmts, pop, push_temp, block)
            for s in stmts[before:]:
                if hasattr(s, "addr") and getattr(s, "addr", None) is None:
                    s.addr = insn.offset
                elif hasattr(s, "at") and getattr(s, "at", None) is None:
                    s.at = insn.offset
        return self._finish_block(block, stmts, stack, insns)

    def _lift_one(self, insn: Any, stack: list[Expr], stmts: list[Any], pop: Any, push_temp: Any, block: Block) -> None:
        if True:
            name = insn.name
            op = insn.operand
            if name in _PREFIXES or name in ("nop", "break"):
                return
            if name.startswith("ldarg"):
                if name.startswith("ldarga"):
                    stack.append(AddrOf(Var(self._arg(insn))))
                else:
                    stack.append(Var(self._arg(insn)))
            elif name.startswith("starg"):
                stmts.append(Assign(Var(self._arg(insn)), pop()))
            elif name.startswith("ldloca"):
                stack.append(AddrOf(Var(f"loc{self._index(insn)}")))
            elif name.startswith("ldloc"):
                stack.append(Var(f"loc{self._index(insn)}"))
            elif name.startswith("stloc"):
                stmts.append(Assign(Var(f"loc{self._index(insn)}"), pop()))
            elif name == "ldnull":
                stack.append(Sym("null"))
            elif name.startswith("ldc.i4"):
                v = -1 if name == "ldc.i4.m1" else int(name[7:]) if len(name) > 7 and name[7:].isdigit() else op
                stack.append(Const(v & 0xFFFFFFFF, 4))
            elif name == "ldc.i8":
                stack.append(Const(op & 0xFFFFFFFFFFFFFFFF, 8))
            elif name in ("ldc.r4", "ldc.r8"):
                stack.append(Sym(repr(op)))
            elif name == "ldstr":
                stack.append(Sym(insn.text))
            elif name == "dup":
                v = pop()
                if not isinstance(v, (Var, Const, Sym)):
                    t = self.new_temp()
                    stmts.append(Assign(t, v))
                    v = t
                stack += [v, v]
            elif name == "pop":
                v = pop()
                if v.has(Call):
                    stmts.append(ExprStmt(v))
            elif name in _BIN:
                b, a = pop(), pop()
                if name == "shr.un":
                    a = Cast("uint", a)
                stack.append(Bin(_BIN[name], a, b))
            elif name in ("neg", "not"):
                stack.append(Un("-" if name == "neg" else "~", pop()))
            elif name.startswith("conv."):
                kind = name[5:].replace("ovf.", "").replace(".un", "") if name != "conv.r.un" else "r.un"
                stack.append(Cast(_CONV.get(kind, kind), pop()))
            elif name in ("ceq", "cgt", "cgt.un", "clt", "clt.un"):
                b, a = pop(), pop()
                opmap = {"ceq": "==", "cgt": ">", "cgt.un": "u>", "clt": "<", "clt.un": "u<"}
                cmp = opmap[name]
                if name == "cgt.un" and b == Sym("null"):
                    cmp = "!="
                stack.append(Bin(cmp, a, b))
            elif name in ("brtrue", "brtrue.s", "brfalse", "brfalse.s"):
                v = pop()
                cond = v if is_bool(v) else Bin("!=", v, Sym("null") if _looks_ref(v) else Const(0))
                if name.startswith("brfalse"):
                    cond = negate(cond)
                stmts.append(Branch(cond))
            elif name.rstrip(".s") in _CMP_BR or name[:-2] in _CMP_BR:
                key = name[:-2] if name.endswith(".s") else name
                b, a = pop(), pop()
                stmts.append(Branch(Bin(_CMP_BR[key], a, b)))
            elif name in ("br", "br.s", "leave", "leave.s"):
                if name.startswith("leave"):
                    stack.clear()
            elif name == "switch":
                v = pop()
                cases: dict[int, list[int]] = {}
                for value, target in enumerate(insn.targets):
                    cases.setdefault(target, []).append(value)
                stmts.append(SwitchStmt(v, cases))
            elif name == "ret":
                stmts.append(Return(pop() if self.ret_type != "void" and stack else None))
                block.returns = True
            elif name in ("throw", "rethrow"):
                stmts.append(ExprStmt(Call(Sym("throw"), (pop(),) if name == "throw" else ())))
                block.noreturn = True
            elif name in ("endfinally", "endfilter"):
                if name == "endfilter":
                    pop()
            elif name in ("call", "callvirt", "newobj", "jmp"):
                self._call(insn, stack, stmts, push_temp, pop)
            elif name in ("ldfld", "ldflda", "stfld", "ldsfld", "ldsflda", "stsfld"):
                owner, fname = self._field_name(op)
                if name == "stfld":
                    v, obj = pop(), pop()
                    stmts.append(Store(Member(obj, fname), 8, v))
                elif name == "stsfld":
                    stmts.append(Store(Sym("&" + (f"{owner}.{fname}" if owner else fname)), 8, pop()))
                elif name == "ldfld":
                    push_temp(Load(Member(pop(), fname), 8))
                elif name == "ldsfld":
                    push_temp(Load(Sym("&" + (f"{owner}.{fname}" if owner else fname)), 8))
                elif name == "ldflda":
                    stack.append(Un("&", Member(pop(), fname)))
                else:
                    stack.append(Sym(f"&{owner}.{fname}"))
            elif name.startswith("ldelema"):
                idx, arr = pop(), pop()
                stack.append(Un("&", Member(arr, index=idx)))
            elif name.startswith("ldelem"):
                idx, arr = pop(), pop()
                push_temp(Load(Member(arr, index=idx), 8))
            elif name.startswith("stelem"):
                v, idx, arr = pop(), pop(), pop()
                stmts.append(Store(Member(arr, index=idx), 8, v))
            elif name == "ldlen":
                push_temp(Load(Member(pop(), "Length"), 8))
            elif name == "newarr":
                push_temp(Call(Sym(f"new[]:{short_type(insn.text)}"), (pop(),)))
            elif name == "box":
                pass  # boxing is implicit in C#
            elif name in ("unbox.any", "castclass", "unbox"):
                stack.append(Cast(short_type(insn.text), pop()))
            elif name == "isinst":
                stack.append(Call(Sym(f"as:{short_type(insn.text)}"), (pop(),)))
            elif name == "ldtoken":
                stack.append(Sym(f"typeof({short_type(insn.text)})"))
            elif name in ("ldftn", "ldvirtftn"):
                if name == "ldvirtftn":
                    pop()
                stack.append(Sym(short_type(insn.text)))
            elif name == "initobj":
                addr = pop()
                target = addr.var if isinstance(addr, AddrOf) else None
                if target is not None:
                    stmts.append(Assign(target, Sym(f"default({short_type(insn.text)})")))
                else:
                    stmts.append(ExprStmt(Call(Sym("initobj"), (addr,))))
            elif name.startswith("ldind"):
                push_temp(Load(pop(), 8))
            elif name.startswith("stind"):
                v, addr = pop(), pop()
                stmts.append(Store(addr, 8, v))
            elif name == "ldobj":
                push_temp(Load(pop(), 8))
            elif name == "stobj":
                v, addr = pop(), pop()
                stmts.append(Store(addr, 8, v))
            elif name in ("localloc", "sizeof", "ckfinite", "mkrefany", "refanyval", "refanytype", "arglist"):
                args = () if name in ("sizeof", "arglist") else (pop(),)
                push_temp(Call(Sym(f"__{name}"), args))
            elif name in ("cpblk", "initblk", "cpobj"):
                n = 2 if name == "cpobj" else 3
                args = tuple(reversed([pop() for _ in range(n)]))
                stmts.append(ExprStmt(Call(Sym(f"__{name}"), args)))
            else:
                stmts.append(Comment(f"unhandled IL: {name} {insn.text}"))

    def _finish_block(self, block: Block, stmts: list[Any], stack: list[Expr], insns: list[Any]) -> tuple[Block, int]:
        last = insns[-1]
        nxt = last.offset + last.size
        if last.name in _TERMINAL:
            block.succs = []
        elif last.name in ("br", "br.s", "leave", "leave.s"):
            block.succs = list(last.targets)
        elif last.name == "switch":
            block.succs = list(dict.fromkeys(last.targets + [nxt]))
            stmts[-1].default = nxt  # type: ignore[union-attr]
        elif last.targets:
            block.succs = [last.targets[0], nxt] if last.targets[0] != nxt else [nxt]
            if last.targets[0] == nxt and stmts and isinstance(stmts[-1], Branch):
                stmts.pop()
        else:
            block.succs = [nxt]
        # Spill what is left on the stack for the successors.
        for i, v in enumerate(stack):
            if v != Var(f"stk{i}"):
                stmts.insert(len(stmts) - (1 if stmts and isinstance(stmts[-1], (Branch, SwitchStmt)) else 0), Assign(Var(f"stk{i}"), v))
        return block, len(stack)

    def _enum_args(self, token: int, args: list[Expr]) -> list[Expr]:
        if not self.enums:
            return args
        table, row = token >> 24, token & 0xFFFFFF
        if table == 0x06:
            sig = self.asm.blob(self.asm.table("MethodDef")[row - 1]["Signature"])
        elif table == 0x0A:
            sig = self.asm.blob(self.asm.table("MemberRef")[row - 1]["Signature"])
        else:
            return args
        _ret, ptypes = _SigReader(self.asm, sig).method()
        out = []
        for a, t in zip(args, ptypes):
            values = self.enums.get(t)
            if values and isinstance(a, Const) and a.value in values:
                a = Sym(values[a.value])
            out.append(a)
        return out + args[len(out):]

    def _arg(self, insn: Any) -> str:
        n = int(insn.name[-1]) if insn.name[-1].isdigit() and "." in insn.name and insn.operand is None else insn.operand
        return self.arg_names[n] if n is not None and n < len(self.arg_names) else f"arg{n}"

    @staticmethod
    def _index(insn: Any) -> int:
        if insn.operand is not None:
            return insn.operand
        return int(insn.name.rsplit(".", 1)[1])

    def _call(self, insn: Any, stack: list[Expr], stmts: list[Any], push_temp: Any, pop: Any) -> None:
        owner, name, nparams, has_this, ret = self._call_info(insn.operand)
        args = [pop() for _ in range(nparams)][::-1]
        args = self._enum_args(insn.operand, args)
        owner_short = self.shorten(owner) or owner.rsplit(".", 1)[-1]
        if insn.name == "newobj":
            push_temp(Call(Sym(f"new {owner_short}"), tuple(args)))
            return
        this = pop() if has_this else None
        if this is not None and name.startswith("get_") and nparams == 0:
            push_temp(Load(Member(this, name[4:]), 8))
            return
        if this is not None and name.startswith("set_") and nparams == 1:
            stmts.append(Store(Member(this, name[4:]), 8, args[0]))
            return
        if this is not None and name in ("get_Item", "get_Chars") and nparams == 1:
            push_temp(Load(Member(this, index=args[0]), 8))
            return
        if this is not None and name == "set_Item" and nparams == 2:
            stmts.append(Store(Member(this, index=args[0]), 8, args[1]))
            return
        if this is not None and name == ".ctor":
            call = Call(Sym("base" if this == Var("this") else f"{owner_short}"), tuple(args))
        elif this is not None:
            call = Call(Member(this, name), tuple(args))
        elif name.startswith("get_") and nparams == 0:
            push_temp(Load(Sym("&" + self._qualified(owner, name[4:])), 8))
            return
        else:
            call = Call(Sym(self._qualified(owner, name)), tuple(args))
        if ret != "void":
            push_temp(call)
        else:
            stmts.append(ExprStmt(call))


def _address_taken(blocks: dict[int, Block]) -> set[str]:
    from .ir import stmt_exprs

    out: set[str] = set()
    for b in blocks.values():
        for s in b.stmts:
            for e in stmt_exprs(s):
                for x in e.walk():
                    if isinstance(x, AddrOf):
                        out.add(x.var.name)
    return out


def _enum_values(asm: Assembly) -> dict[str, dict[int, str]]:
    """Enum type name -> {value: "Enum.Member"} from the Constant table."""
    enums: dict[str, dict[int, str]] = {}
    fields = asm.table("Field")
    constants = {}
    for c in asm.table("Constant"):
        table, row = asm.decode_coded("HasConstant", c["Parent"])
        if table == "Field":
            raw = asm.blob(c["Value"])
            constants[row] = int.from_bytes(raw[:8], "little", signed=True) if raw else 0
    types = asm.table("TypeDef")
    for t_row, t in enumerate(types, start=1):
        ext_table, ext_row = asm.decode_coded("TypeDefOrRef", t["Extends"])
        if not ext_row or asm.type_name(ext_table, ext_row) != "System.Enum":
            continue
        name = asm.type_name("TypeDef", t_row)
        start = t["FieldList"]
        end = types[t_row]["FieldList"] if t_row < len(types) else len(fields) + 1
        short = name.rsplit(".", 1)[-1]
        enums[name] = {constants[f]: f"{short}.{asm.string(fields[f - 1]['Name'])}" for f in range(start, min(end, len(fields) + 1)) if f in constants}
    return enums


def _looks_ref(e: Expr) -> bool:
    return isinstance(e, Sym) and e.text == "null"


def _names(blocks: dict[int, Block]) -> set[str]:
    from .ir import stmt_exprs

    out: set[str] = set()
    for b in blocks.values():
        for s in b.stmts:
            for e in stmt_exprs(s):
                out |= e.vars()
                for x in e.walk():
                    if isinstance(x, AddrOf):
                        out.add(x.var.name)
            if isinstance(s, Assign):
                out.add(s.dst.name)
    return out


def decompile_method(asm: Assembly, method: MethodInfo) -> str:
    return ILDecompiler(asm, method).decompile()


__all__ = ["decompile_method", "ILDecompiler", "short_type", "_compressed"]
