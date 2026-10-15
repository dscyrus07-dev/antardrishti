"""Decompile functions to C-like pseudocode without an external decompiler."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any

from ..analysis import Analysis, Function
from .dataflow import compact_web_names, optimize, simplify_deep, split_webs, strip_return_values
from .emit import render
from .idioms import recognize_division
from .ir import AddrConst, AddrOf, Assign, Bin, Block, Branch, Call, Expr, ExprStmt, Load, Return, Store, SwitchStmt, Sym, Var, map_stmt, stmt_exprs
from .structure import gotos_only, structure

SUPPORTED = ("x86", "x64", "arm64")


class UnsupportedArchitecture(Exception):
    pass


@dataclass
class DecompileResult:
    function: str
    address: int
    code: str
    params: list[str]
    returns_value: bool
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "function": self.function,
            "address": self.address,
            "params": self.params,
            "returns_value": self.returns_value,
            "warnings": self.warnings,
            "code": self.code,
        }


def _make_lifter(analysis: Analysis, function: Function) -> Any:
    if analysis.binary.arch == "arm64":
        from .lift_arm64 import Arm64Lifter

        return Arm64Lifter(analysis, function)
    from .lift_x86 import X86Lifter

    return X86Lifter(analysis, function)


def _ret_reg(analysis: Analysis) -> str:
    return "x0" if analysis.binary.arch == "arm64" else "rax"


def decompile(analysis: Analysis, function: Function, comments: dict[int, str] | None = None) -> DecompileResult:
    arch = analysis.binary.arch
    if arch not in SUPPORTED:
        raise UnsupportedArchitecture(f"pseudocode is available for {', '.join(SUPPORTED)}; {arch} functions can be read as annotated disassembly")
    warnings: list[str] = []
    lifter = _make_lifter(analysis, function)
    lifted = lifter.lift()
    warnings += lifted.notes
    if function.unresolved_jumps:
        warnings.append(f"{function.unresolved_jumps} indirect jump(s) could not be resolved; affected paths end early")

    returns_value = _returns_value(analysis, function, lifted.blocks)
    if not returns_value:
        strip_return_values(lifted.blocks)

    nodes, blocks, names = _build(analysis, function, lifter, lifted, comments, duplicate_tails=False)
    if _has_goto(nodes) and function.insn_count <= 4000:  # a second pass on giant functions costs more than it gains
        lifter = _make_lifter(analysis, function)
        lifted = lifter.lift()
        if not returns_value:
            strip_return_values(lifted.blocks)
        nodes, blocks, names = _build(analysis, function, lifter, lifted, comments, duplicate_tails=True)
    if _has_goto(nodes):
        warnings.append("irreducible or unusual control flow; some gotos remain")
    return _finish(analysis, function, lifter, lifted, nodes, blocks, names, returns_value, warnings, comments)


def _has_goto(nodes: list[Any]) -> bool:
    from .structure import CGoto, CIf, CLoop, CSwitch

    for n in nodes:
        if isinstance(n, CGoto):
            return True
        if isinstance(n, CIf) and (_has_goto(n.then) or _has_goto(n.els)):
            return True
        if isinstance(n, CLoop) and _has_goto(n.body):
            return True
        if isinstance(n, CSwitch) and any(_has_goto(b) for _, b in n.cases):
            return True
    return False


def _build(analysis: Analysis, function: Function, lifter: Any, lifted: Any, comments: dict[int, str] | None, duplicate_tails: bool) -> tuple[list[Any], dict[int, Block], dict[str, str]]:
    blocks = lifted.blocks
    lifted.split = _split_reused_params(blocks, lifted.params, function.start)
    optimize(blocks, memory_vars=set(), entry=function.start)
    if recognize_division(blocks):
        optimize(blocks, memory_vars=set(), entry=function.start)
    if duplicate_tails:
        _duplicate_return_tails(blocks, function.start)
        optimize(blocks, memory_vars=set(), entry=function.start)
    lifted.created = split_webs(blocks, function.start)
    if lifted.created:
        optimize(blocks, memory_vars=set(), entry=function.start)
        lifted.created = compact_web_names(blocks, lifted.created)
    _symbolize(blocks, lifter)
    _drop_cookie_checks(blocks)

    names = _display_names(lifter, lifted)
    for new, base in lifted.created.items():
        names[new] = _reg_display(lifter, lifted, base) + new[len(base):]
    _name_entry_params(names, lifted, function.name)
    ranges = {s: (s, blk.end) for s, blk in function.blocks.items()}
    lifted.used_before_types = None
    for start, b in blocks.items():
        b.stmts = [_rename_stmt(s, names) for s in b.stmts]
        if comments and start in ranges:
            _attach_comments(b, comments, ranges[start], function.start)

    from . import types as ctypes

    lifted.used_names = _used_names(blocks)
    display_params = [names.get(f"in_{p}" if p in getattr(lifted, "split", set()) else p, p) for p in lifted.params]
    lifted.tinfo = ctypes.infer(blocks, function.name, params=display_params)
    ctypes.rewrite(blocks, lifted.tinfo)
    try:
        nodes = structure(blocks, function.start) if function.start in blocks else gotos_only(blocks, function.start)
    except RecursionError:
        nodes = gotos_only(blocks, function.start)
    return nodes, blocks, names


# ----------------------------------------------------------------- symbolization
def _symbolize(blocks: dict[int, Block], lifter: Any) -> None:
    """Turn address constants (from adr/adrp/literal pools) into names, strings and globals."""

    def sym(e: Expr) -> Expr:
        if isinstance(e, AddrConst):
            return lifter.const_expr(e.value, 8)
        return e

    def walk(e: Expr) -> Expr:
        if isinstance(e, AddrConst):
            return sym(e)
        kids = e.children()
        if not kids:
            return e
        new = tuple(walk(k) for k in kids)
        if any(a is not b for a, b in zip(new, kids)):
            if isinstance(e, Load) and isinstance(new[0], Sym) and new[0].text.startswith("&"):
                return Load(_resize_global(new[0], e.size, lifter), e.size)
            return e.rebuild(new)
        return e

    for b in blocks.values():
        out = []
        for s in b.stmts:
            s = map_stmt(s, walk)
            if isinstance(s, Store) and isinstance(s.addr, Sym) and s.addr.text.startswith("&"):
                s = replace(s, addr=_resize_global(s.addr, s.size, lifter))
            out.append(s)
        b.stmts = out


def _resize_global(s: Sym, size: int, lifter: Any) -> Sym:
    """Name an unnamed global after the access width (dword_..., qword_...)."""
    if s.address is None or lifter.b.names_by_va.get(s.address):
        return s
    return Sym("&" + lifter._global_name(s.address, size), s.address)


# ------------------------------------------------------------------- parameters
def _split_reused_params(blocks: dict[int, Block], params: list[str], entry: int) -> set[str]:
    """Give parameters whose register/slot is later reused their own variable.

    Without this, every later write to (say) rcx would be displayed as a write to
    the first parameter. Parameters that are never reassigned keep the cheap,
    readable renaming of the register itself.
    """
    split: set[str] = set()
    if entry not in blocks:
        return split
    for p in params:
        if any(isinstance(s, Assign) and s.dst.name == p for b in blocks.values() for s in b.stmts):
            split.add(p)
    if split:
        blocks[entry].stmts[0:0] = [Assign(Var(p), Var(f"in_{p}")) for p in sorted(split)]
    return split


def _finish(analysis: Analysis, function: Function, lifter: Any, lifted: Any, nodes: list[Any], blocks: dict[int, Block], names: dict[str, str], returns_value: bool, warnings: list[str], comments: dict[int, str] | None = None) -> DecompileResult:
    split = getattr(lifted, "split", set())
    tinfo = getattr(lifted, "tinfo", None)
    var_types = tinfo.var_types if tinfo is not None else {}
    params = [names.get(f"in_{p}" if p in split else p, p) for p in lifted.params]
    param_types = []
    for p, pname in zip(lifted.params, params):
        if p.startswith("stk"):
            size = lifted.slot_sizes.get(int(p[3:]), lifter.ptr)
        else:
            size = lifted.param_widths.get(p) or lifted.widths.get(p, lifter.ptr)
        param_types.append(_decl(var_types.get(pname) or _type_name(size), pname))
    ret_size = lifted.ret_width or lifted.widths.get(_ret_reg(analysis), 4)
    ret_type = _type_name(ret_size) if returns_value else "void"
    returned = {s.value.name for b in blocks.values() for s in b.stmts if isinstance(s, Return) and isinstance(s.value, Var)}
    returned_types = {var_types[n] for n in returned if n in var_types}
    if returns_value and len(returned_types) == 1:
        ret_type = next(iter(returned_types))
    from .types import ENTRY_PROTOTYPES, entry_kind

    entry = entry_kind(function.name)
    if entry and returns_value:
        ret_type = ENTRY_PROTOTYPES[entry][0]
    signature = f"{_decl(ret_type, function.name)}({', '.join(param_types) or 'void'})"

    used = getattr(lifted, "used_names", None) or _used_names(blocks)
    declarations = []
    declared = set(params)
    for off in sorted(lifted.slot_sizes):
        if off < 0:
            name = names.get(f"stk{off}", f"var_{-off:x}")
            if name in used and name not in declared:
                declarations.append(_decl(var_types.get(name) or _type_name(lifted.slot_sizes[off]), name) + ";")
                declared.add(name)
    display_width = {names.get(fam, fam): w for fam, w in lifted.widths.items()}
    for new, base in getattr(lifted, "created", {}).items():
        if base in lifted.widths:
            display_width[names.get(new, new)] = lifted.widths[base]
    for name in sorted(used - declared):
        if name.startswith(("var_", "arg_", "retaddr", "in_")) or name in ("rsp", "esp", "sp"):
            continue
        ctype = var_types.get(name) or _register_type(name, display_width.get(name))
        declarations.append(_decl(ctype, name) + ";")
    header = [f"{function.name} @ 0x{function.start:x}  ({lifted.conv}, {len(function.blocks)} blocks, {function.insn_count} instructions)"]
    if comments and function.start in comments:
        header.append(comments[function.start])
    preamble = [st.definition() for st in tinfo.structs] if tinfo is not None else []
    code = render(nodes, signature, declarations, header, preamble)
    return DecompileResult(function.name, function.start, code, params, returns_value, warnings)


def _reg_display(lifter: Any, lifted: Any, fam: str) -> str:
    """Register display name by width, ignoring parameter names (for split webs)."""
    width = lifted.widths.get(fam, 8)
    if lifted.conv == "aapcs64":
        if fam.startswith("x") and fam[1:].isdigit() and width < 8:
            return "w" + fam[1:]
        return fam
    if lifter.bits == 32 and fam.startswith("r") and not fam[1:].isdigit():
        return "e" + fam[1:]
    if lifter.bits == 64 and width < 8 and fam.startswith("r"):
        return fam + "d" if fam[1:].isdigit() else "e" + fam[1:]
    return fam


def _name_entry_params(names: dict[str, str], lifted: Any, func_name: str) -> None:
    from .types import ENTRY_PARAM_NAMES, entry_kind

    entry = entry_kind(func_name)
    if not entry:
        return
    pretty = ENTRY_PARAM_NAMES[entry]
    generic = {f"a{i + 1}": pretty[i] for i in range(len(pretty))}
    for key, value in list(names.items()):
        if value in generic:
            names[key] = generic[value]


def _decl(ctype: str, name: str) -> str:
    return f"{ctype}{name}" if ctype.endswith("*") else f"{ctype} {name}"


def _register_type(name: str, width: int | None) -> str:
    if name[:1] == "d" and name[1:].isdigit():
        return "double"
    if name[:1] == "s" and name[1:].isdigit():
        return "float"
    if name.startswith(("xmm", "q")) and name.lstrip("xmmq").isdigit():
        return "__m128"
    if name == "st0":
        return "long double"
    return _type_name(width or 8)


def _type_name(size: int) -> str:
    return {1: "char", 2: "short", 4: "int", 8: "int64_t", 16: "__m128"}.get(size, f"uint{size * 8}_t")


# ------------------------------------------------------------- tail duplication
_TAIL_ID = 1 << 62


def _duplicate_return_tails(blocks: dict[int, Block], entry: int, max_stmts: int = 3) -> None:
    """Copy small return blocks into each predecessor so structuring needs no gotos.

    A block holding only ``return x`` (and a couple of statements) that is reached
    from several places is duplicated: unconditional predecessors absorb it, and
    conditional predecessors get a private copy. Then small terminal regions
    (error paths ending in return or a non-returning call) and short straight-line
    blocks shared by several paths are cloned too.
    """
    for _round in range(6):
        if not _duplicate_round(blocks, entry, max_stmts):
            break
    _duplicate_regions(blocks, entry)


def _reaches(blocks: dict[int, Block], start: int, targets: set[int], limit: int = 400) -> bool:
    seen: set[int] = set()
    stack = list(blocks[start].succs)
    while stack:
        x = stack.pop()
        if x in targets:
            return True
        if x in seen or x not in blocks or len(seen) > limit:
            continue
        seen.add(x)
        stack.extend(blocks[x].succs)
    return False


def _terminal_region(blocks: dict[int, Block], preds: dict[int, list[int]], root: int, max_blocks: int) -> list[int] | None:
    """Blocks reachable only through ``root`` that all end the function (no loops, no exits)."""
    region: list[int] = []
    seen: set[int] = set()
    stack = [root]
    while stack:
        x = stack.pop()
        if x in seen:
            continue
        if x not in blocks:
            return None
        seen.add(x)
        region.append(x)
        if len(region) > max_blocks:
            return None
        for t in blocks[x].succs:
            if t == root:
                return None
            stack.append(t)
    for x in region:
        if x != root and any(p not in seen for p in preds.get(x, [])):
            return None
    if any(not blocks[x].succs and not (blocks[x].returns or blocks[x].noreturn) for x in region):
        return None
    return region


def _duplicate_regions(blocks: dict[int, Block], entry: int, max_stmts: int = 12, max_blocks: int = 6) -> None:
    global _TAIL_ID
    for _round in range(12):
        preds: dict[int, list[int]] = {s: [] for s in blocks}
        for s, b in blocks.items():
            for t in b.succs:
                if t in preds:
                    preds[t].append(s)
        changed = False
        for root in sorted(blocks):
            ps = preds.get(root, [])
            if root == entry or len(ps) < 2 or root in ps:
                continue
            region = _terminal_region(blocks, preds, root, max_blocks)
            if region is None:
                b = blocks[root]
                straight = len(b.succs) == 1 and len(b.stmts) <= 3 and not any(isinstance(s, (Branch, SwitchStmt)) for s in b.stmts)
                if not straight or _reaches(blocks, root, {root}):
                    continue
                region = [root]
            if sum(len(blocks[x].stmts) for x in region) > max_stmts:
                continue
            for p in ps[1:]:
                mapping = {}
                for x in region:
                    _TAIL_ID += 1
                    mapping[x] = _TAIL_ID
                for x in region:
                    src = blocks[x]
                    blocks[mapping[x]] = Block(mapping[x], [replace(s) for s in src.stmts], [mapping.get(t, t) for t in src.succs], src.returns, src.noreturn)
                blocks[p].succs = [mapping[root] if t == root else t for t in blocks[p].succs]
            changed = True
            break
        if not changed:
            return


def _duplicate_round(blocks: dict[int, Block], entry: int, max_stmts: int) -> bool:
    global _TAIL_ID
    changed = False
    preds: dict[int, list[int]] = {s: [] for s in blocks}
    for s, b in blocks.items():
        for t in b.succs:
            if t in preds:
                preds[t].append(s)
    for start, blk in list(blocks.items()):
        if start not in blocks:
            continue
        if not blk.returns or len(preds[start]) < 2 or len(blk.stmts) > max_stmts or blk.succs:
            continue
        for p in preds[start]:
            pb = blocks[p]
            if pb.returns:
                continue
            if pb.succs == [start]:
                pb.stmts = pb.stmts + [replace(s) for s in blk.stmts]
                pb.succs = []
                pb.returns = True
                changed = True
            elif start in pb.succs:
                changed = True
                _TAIL_ID += 1
                clone = Block(_TAIL_ID, [replace(s) for s in blk.stmts], [], returns=True)
                blocks[_TAIL_ID] = clone
                pb.succs = [_TAIL_ID if t == start else t for t in pb.succs]
        remaining = [p for p in preds[start] if p in blocks and start in blocks[p].succs]
        if not remaining and start != entry:
            del blocks[start]
    return changed


# ---------------------------------------------------------------- return values
def _returns_value(analysis: Analysis, function: Function, blocks: dict[int, Block]) -> bool:
    """Decide whether a function returns a value.

    Evidence, strongest first: a returning block computes the return register
    itself (not by a call); callers read the return register after the call;
    otherwise any write to the return register.
    """
    ret = _ret_reg(analysis)
    for b in blocks.values():
        if not b.returns:
            continue
        last = None
        for s in b.stmts:
            if isinstance(s, Assign) and s.dst.name == ret:
                last = s
            elif isinstance(s, (Assign, ExprStmt)) and ret in getattr(s, "clobbers", ()):
                last = None
        if isinstance(last, Assign) and not isinstance(last.src, Call):
            return True
    callers = analysis.callers_of(function.start)
    if callers and not function.name.lstrip("_").startswith(("main", "WinMain", "wmain")):
        return _callers_use_result(analysis, function)
    return any(isinstance(s, Assign) and s.dst.name == ret for b in blocks.values() for s in b.stmts)


_ARM_NO_DEST = ("str", "stp", "stur", "cmp", "cmn", "tst", "cbz", "cbnz", "tbz", "tbnz", "ccmp", "ccmn", "fcmp")


def _callers_use_result(analysis: Analysis, function: Function) -> bool:
    arm = analysis.binary.arch == "arm64"
    regs = ("x0", "w0") if arm else ("eax", "rax", "al", "ax")
    for caller in analysis.callers_of(function.start)[:6]:
        for at, target, _ in caller.calls:
            if target != function.start:
                continue
            insn = analysis.disassembler.one(analysis.binary.read(at, 16), at)
            if insn is None:
                continue
            following = list(analysis.disassembler.fast(analysis.binary.read(insn.end, 48), insn.end, 8))
            for f in following:
                parts = [p.strip() for p in f.op_str.replace("[", " ").replace("]", " ").replace("!", " ").split(",")]
                first = parts[0].split()[0] if parts and parts[0] else ""
                reads = [p.split()[0] for p in parts[1:] if p]
                if arm and f.mnemonic.startswith(_ARM_NO_DEST):
                    reads.append(first)
                elif not arm and f.mnemonic in ("test", "cmp", "push"):
                    reads.append(first)
                if any(r in regs for r in reads):
                    return True
                if f.flow == "ret" or (arm and f.flow in ("call", "icall")):
                    return True  # passed straight back to our caller, or on as the next call's first argument
                if first in regs or f.flow in ("call", "icall", "jmp", "ijmp", "cjmp"):
                    break
    return False


# ---------------------------------------------------------------- noise removal
def _drop_cookie_checks(blocks: dict[int, Block]) -> None:
    tainted: set[str] = set()

    def mentions_cookie(e: Expr) -> bool:
        return any(isinstance(x, Sym) and ("__security_cookie" in x.text or "__stack_chk_guard" in x.text) for x in e.walk()) or bool(e.vars() & tainted)

    for _ in range(3):
        for b in blocks.values():
            kept = []
            for s in b.stmts:
                exprs = stmt_exprs(s)
                if isinstance(s, Assign) and mentions_cookie(s.src) and not isinstance(s.src, Call):
                    tainted.add(s.dst.name)
                    continue
                if isinstance(s, Store) and mentions_cookie(s.value):
                    if isinstance(s.addr, AddrOf):
                        tainted.add(s.addr.var.name)
                    continue
                if isinstance(s, (ExprStmt, Assign)) and any(isinstance(x, Call) and any(mentions_cookie(a) for a in x.args) for e in exprs for x in e.walk()):
                    call = next(x for e in exprs for x in e.walk() if isinstance(x, Call))
                    if isinstance(call.target, Sym) and (call.target.text.startswith("sub_") or "cookie" in call.target.text):
                        continue
                kept.append(s)
            b.stmts = kept


# -------------------------------------------------------------------- naming
def _display_names(lifter: Any, lifted: Any) -> dict[str, str]:
    if lifted.conv == "aapcs64":
        return _display_names_arm64(lifted)
    names: dict[str, str] = {}
    bits = lifter.bits
    for fam, width in lifted.widths.items():
        if fam.startswith("xmm"):
            continue
        if bits == 32:
            names[fam] = "e" + fam[1:] if fam.startswith("r") and not fam[1:].isdigit() else fam
        elif width < 8:
            names[fam] = (fam + "d") if fam[1:].isdigit() else "e" + fam[1:]
    for fam in ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp"):
        if bits == 32:
            names.setdefault(fam, "e" + fam[1:])
    param_names: dict[str, str] = {}
    if bits == 64:
        regs = ("rcx", "rdx", "r8", "r9") if lifted.conv == "win64" else ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
        for i, r in enumerate(regs):
            if r in lifted.params:
                param_names[r] = f"a{i + 1}"
        if lifted.conv == "win64":
            for i in range(4):
                param_names[f"stk{8 * (i + 1)}"] = f"a{i + 1}"
            for k in range(32):
                param_names[f"stk{0x28 + 8 * k}"] = f"a{5 + k}"
        else:
            for k in range(32):
                param_names[f"stk{8 + 8 * k}"] = f"a{7 + k}"
    else:
        for k in range(64):
            param_names[f"stk{4 + 4 * k}"] = f"a{k + 1}"
    _apply_params(names, param_names, lifted)
    names["stk0"] = "retaddr"
    return names


def _display_names_arm64(lifted: Any) -> dict[str, str]:
    names: dict[str, str] = {}
    for fam, width in lifted.widths.items():
        if fam.startswith("x") and fam[1:].isdigit() and width < 8:
            names[fam] = "w" + fam[1:]
        elif fam.startswith("v") and fam[1:].isdigit():
            names[fam] = {1: "b", 2: "h", 4: "s", 8: "d"}.get(width, "q") + fam[1:]
    param_names = {f"x{i}": f"a{i + 1}" for i in range(8) if f"x{i}" in lifted.params}
    for k in range(32):
        param_names[f"stk{8 * k}"] = f"a{9 + k}"
    _apply_params(names, param_names, lifted)
    return names


def _apply_params(names: dict[str, str], param_names: dict[str, str], lifted: Any) -> None:
    split = getattr(lifted, "split", set())
    for var, pname in param_names.items():
        if var in split:
            names[f"in_{var}"] = pname
            if var.startswith("stk"):
                names[var] = f"arg_{int(var[3:]):x}"
        else:
            names[var] = pname
    for off in lifted.slot_sizes:
        names.setdefault(f"stk{off}", f"var_{-off:x}" if off < 0 else f"arg_{off:x}")


def _rename(e: Expr, names: dict[str, str]) -> Expr:
    if isinstance(e, Var):
        n = names.get(e.name)
        if n is None and e.name.startswith("stk"):
            off = int(e.name[3:])
            n = f"var_{-off:x}" if off < 0 else f"arg_{off:x}"
        return Var(n) if n else e
    if isinstance(e, AddrOf):
        return AddrOf(_rename(e.var, names))  # type: ignore[arg-type]
    kids = e.children()
    if not kids:
        return e
    return e.rebuild(tuple(_rename(k, names) for k in kids))


def _rename_stmt(s: Any, names: dict[str, str]) -> Any:
    s = map_stmt(s, lambda e: _rename(e, names))
    if isinstance(s, Assign):
        s.dst = _rename(s.dst, names)  # type: ignore[assignment]
    return s


def _used_names(blocks: dict[int, Block]) -> set[str]:
    used: set[str] = set()
    for b in blocks.values():
        for s in b.stmts:
            for e in stmt_exprs(s):
                for x in e.walk():
                    if isinstance(x, Var):
                        used.add(x.name)
                    elif isinstance(x, AddrOf):
                        used.add(x.var.name)
            if isinstance(s, Assign):
                used.add(s.dst.name)
    return used


def _attach_comments(b: Block, comments: dict[int, str], span: tuple[int, int], fstart: int) -> None:
    """Place each instruction comment before the first surviving statement at or after it."""
    from .ir import Comment

    pending = sorted((a, t) for a, t in comments.items() if span[0] <= a < span[1] and a != fstart)
    if not pending:
        return
    out = []
    for s in b.stmts:
        addr = getattr(s, "addr", None) or getattr(s, "at", None)
        while pending and addr is not None and pending[0][0] <= addr:
            out.append(Comment(pending.pop(0)[1]))
        out.append(s)
    # Comments on instructions that left no statement go before the block's terminator.
    split = len(out) - 1 if out and isinstance(out[-1], (Branch, SwitchStmt, Return)) else len(out)
    b.stmts = out[:split] + [Comment(t) for _, t in pending] + out[split:]


__all__ = ["decompile", "DecompileResult", "UnsupportedArchitecture", "SUPPORTED", "Return", "Bin", "ExprStmt", "simplify_deep"]
