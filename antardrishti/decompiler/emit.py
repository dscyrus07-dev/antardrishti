"""Render structured IR as C-like pseudocode."""

from __future__ import annotations

from .ir import (
    AddrOf, Member, Assign, AsmStmt, Bin, Call, Cast, Comment, Const, Expr, ExprStmt, Load, Return, Stmt, Store, Sym, Ternary, Un, Var,
    _CTYPES, _PREC, fmt_const,
)
from .structure import CBreak, CContinue, CGoto, CIf, CLabel, CLoop, CStmt, CSwitch, Node

INDENT = "    "


def _ctype(size: int) -> str:
    return _CTYPES.get(size, f"uint{size * 8}_t")


def _index_form(addr: Expr, size: int) -> str | None:
    """Render ``*(T*)(base + i*size)`` as ``base[i]`` when the shape allows it."""
    if isinstance(addr, Bin) and addr.op == "+":
        base, off = addr.a, addr.b
        if isinstance(off, Sym) and not isinstance(base, Sym):
            base, off = off, base
        base_text = None
        if isinstance(base, Sym) and base.text.startswith("&"):
            base_text = base.text[1:]
        elif isinstance(base, (Var,)):
            base_text = f"(({_ctype(size)} *){base.name})"
        if base_text is None:
            return None
        if isinstance(off, Bin) and off.op == "*" and isinstance(off.b, Const) and off.b.value == size:
            return f"{base_text}[{fmt(off.a)}]"
        if size == 1 and not isinstance(off, Const):
            return f"{base_text}[{fmt(off)}]"
        if isinstance(off, Const) and off.value % size == 0 and isinstance(base, Sym):
            return f"{base_text}[{off.value // size}]"
    return None


_BITWISE = {"&", "|", "^"}


def fmt(e: Expr, prec: int = 0, parent: str | None = None) -> str:
    from .types import Place

    if isinstance(e, Var):
        return e.name
    if isinstance(e, Place):
        return e.text
    if isinstance(e, Const):
        return fmt_const(e)
    if isinstance(e, Sym):
        return e.text
    if isinstance(e, AddrOf):
        return "&" + e.var.name
    if isinstance(e, Member):
        return _member_text(e)
    if isinstance(e, Load):
        a = e.addr
        if isinstance(a, Member):
            return _member_text(a)
        if isinstance(a, AddrOf):
            return a.var.name
        if type(a).__name__ == "Place":
            return a.text  # type: ignore[attr-defined]
        if isinstance(a, Sym) and a.text.startswith("&"):
            return a.text[1:]
        idx = _index_form(a, e.size)
        if idx is not None:
            return idx
        inner = fmt(a, 12) if isinstance(a, (Var, Sym)) else f"({fmt(a)})"
        return f"*({_ctype(e.size)} *){inner}"
    if isinstance(e, Cast):
        if isinstance(e.a, Load) and e.ctype == f"uint{e.a.size * 8}_t":
            return fmt(e.a, prec, parent)  # the load already has this type
        return f"({e.ctype}){fmt(e.a, 12)}"
    if isinstance(e, Un):
        return f"{e.op}{fmt(e.a, 12)}"
    if isinstance(e, Ternary):
        s = f"{fmt(e.cond, 1)} ? {fmt(e.a, 1)} : {fmt(e.b, 1)}"
        return f"({s})" if prec > 0 else s
    if isinstance(e, Call):
        if isinstance(e.target, Sym) and e.target.text.startswith("new[]:"):
            return f"new {e.target.text[6:]}[{', '.join(fmt(a) for a in e.args)}]"
        if isinstance(e.target, Sym) and e.target.text.startswith("as:") and len(e.args) == 1:
            s = f"{fmt(e.args[0], 12)} as {e.target.text[3:]}"
            return f"({s})" if prec > 0 else s
        return f"{fmt(e.target, 12)}({', '.join(fmt(a) for a in e.args)})"
    if isinstance(e, Bin):
        p = _PREC.get(e.op, 9)
        op = e.op
        left = fmt(e.a, p, e.op)
        if op.startswith("u") and len(op) > 1:
            op = op[1:]
            left = f"(unsigned){fmt(e.a, 12)}"
        s = f"{left} {op} {fmt(e.b, p + 1, e.op)}"
        clarify = parent is not None and parent != e.op and (
            (parent in _BITWISE and (e.op in _BITWISE or e.op in ("<<", ">>", "+", "-")))
            or (parent in ("<<", ">>") and e.op in ("+", "-", "*"))
        )
        return f"({s})" if p < prec or clarify else s
    return "?"


def _member_text(m: Member) -> str:
    b = m.base
    if isinstance(b, AddrOf):
        base = b.var.name
    elif isinstance(b, Un) and b.op == "&":
        base = fmt(b.a, 12)
    else:
        base = fmt(b, 12)
    if m.index is not None:
        return f"{base}[{fmt(m.index)}]"
    return f"{base}.{m.name}" if base else m.name


def fmt_stmt(s: Stmt) -> str:
    if isinstance(s, Assign):
        src = s.src
        if isinstance(src, Bin) and src.a == s.dst and src.op in ("+", "-", "*", "&", "|", "^", "<<", ">>"):
            if isinstance(src.b, Const) and src.b.value == 1 and src.op in ("+", "-"):
                return f"{s.dst.name}{'++' if src.op == '+' else '--'};"
            return f"{s.dst.name} {src.op}= {fmt(src.b)};"
        return f"{s.dst.name} = {fmt(src)};"
    if isinstance(s, Store):
        a = s.addr
        if isinstance(a, Member):
            return f"{_member_text(a)} = {fmt(s.value)};"
        if type(a).__name__ == "Place":
            return f"{a.text} = {fmt(s.value)};"  # type: ignore[attr-defined]
        if isinstance(a, AddrOf):
            target = a.var.name
        elif isinstance(a, Sym) and a.text.startswith("&"):
            target = a.text[1:]
        else:
            target = _index_form(a, s.size) or (f"*({_ctype(s.size)} *){fmt(a, 12)}" if isinstance(a, (Var, Sym)) else f"*({_ctype(s.size)} *)({fmt(a)})")
        return f"{target} = {fmt(s.value)};"
    if isinstance(s, ExprStmt):
        return f"{fmt(s.expr)};"
    if isinstance(s, Return):
        return "return;" if s.value is None else f"return {fmt(s.value)};"
    if isinstance(s, AsmStmt):
        return f"__asm {{ {s.text} }}"
    if isinstance(s, Comment):
        return f"// {s.text}"
    return "/* ? */"


def _for_loops(nodes: list[Node]) -> list[Node]:
    """Fold ``v = init; while (cond(v)) { ...; v += step; }`` into a for loop."""
    out: list[Node] = []
    for n in nodes:
        if isinstance(n, CIf):
            n.then, n.els = _for_loops(n.then), _for_loops(n.els)
        elif isinstance(n, CSwitch):
            n.cases = [(c, _for_loops(b)) for c, b in n.cases]
        elif isinstance(n, CLoop):
            n.body = _for_loops(n.body)
            if n.kind == "while" and n.cond is not None and n.body and out and isinstance(out[-1], CStmt):
                init = out[-1].stmt
                last = n.body[-1]
                if isinstance(init, Assign) and isinstance(last, CStmt) and isinstance(last.stmt, Assign):
                    v = init.dst
                    step = last.stmt
                    if step.dst == v and v.name in n.cond.vars() and isinstance(step.src, Bin) and step.src.a == v and isinstance(step.src.b, Const):
                        out.pop()
                        n = CLoop("for", n.cond, n.body[:-1], init, step)
        out.append(n)
    return out


def _step_text(s: Stmt) -> str:
    return fmt_stmt(s).rstrip(";")


def emit_nodes(nodes: list[Node], depth: int = 1) -> list[str]:
    lines: list[str] = []
    pad = INDENT * depth
    for n in nodes:
        if isinstance(n, CStmt):
            lines.append(pad + fmt_stmt(n.stmt))
        elif isinstance(n, CIf):
            lines.extend(_emit_if(n, depth, pad))
        elif isinstance(n, CLoop):
            if n.kind == "do":
                lines.append(pad + "do {")
                lines.extend(emit_nodes(n.body, depth + 1))
                lines.append(pad + f"}} while ({fmt(n.cond) if n.cond is not None else '1'});")
            elif n.kind == "for":
                init = _step_text(n.init) if n.init else ""
                step = _step_text(n.step) if n.step else ""
                lines.append(pad + f"for ({init}; {fmt(n.cond) if n.cond is not None else ''}; {step}) {{")
                lines.extend(emit_nodes(n.body, depth + 1))
                lines.append(pad + "}")
            else:
                cond = "true" if n.cond is None or (isinstance(n.cond, Const) and n.cond.value == 1) else fmt(n.cond)
                lines.append(pad + f"while ({cond}) {{")
                lines.extend(emit_nodes(n.body, depth + 1))
                lines.append(pad + "}")
        elif isinstance(n, CSwitch):
            lines.append(pad + f"switch ({fmt(n.index) if n.index is not None else '/* jump table */'}) {{")
            for labels, body in n.cases:
                for label in labels:
                    lines.append(pad + f"{label}:")
                lines.extend(emit_nodes(body, depth + 1))
                if n.index is not None and not _ends_abruptly_text(body):
                    lines.append(pad + INDENT + "break;")
            lines.append(pad + "}")
        elif isinstance(n, CBreak):
            lines.append(pad + "break;")
        elif isinstance(n, CContinue):
            lines.append(pad + "continue;")
        elif isinstance(n, CGoto):
            lines.append(pad + f"goto label_{n.target:x};")
        elif isinstance(n, CLabel):
            lines.append(INDENT * max(0, depth - 1) + f"label_{n.block:x}:")
        elif type(n).__name__ == "CTry":
            lines.append(pad + "try {")
            lines.extend(emit_nodes(n.body, depth + 1))  # type: ignore[attr-defined]
            for header, body in n.handlers:  # type: ignore[attr-defined]
                lines.append(pad + f"}} {header} {{")
                lines.extend(emit_nodes(body, depth + 1))
            lines.append(pad + "}")
    return lines


def _ends_abruptly_text(nodes: list[Node]) -> bool:
    from .structure import _ends_abruptly

    return _ends_abruptly(nodes)


def _emit_if(n: CIf, depth: int, pad: str) -> list[str]:
    lines = [pad + f"if ({fmt(n.cond)}) {{"]
    lines.extend(emit_nodes(n.then, depth + 1))
    els = n.els
    while len(els) == 1 and isinstance(els[0], CIf):
        inner = els[0]
        lines.append(pad + f"}} else if ({fmt(inner.cond)}) {{")
        lines.extend(emit_nodes(inner.then, depth + 1))
        els = inner.els
    if els:
        lines.append(pad + "} else {")
        lines.extend(emit_nodes(els, depth + 1))
    lines.append(pad + "}")
    return lines


def render(nodes: list[Node], signature: str, declarations: list[str], header: list[str], preamble: list[str] | None = None) -> str:
    nodes = _for_loops(nodes)
    if nodes and isinstance(nodes[-1], CStmt) and isinstance(nodes[-1].stmt, Return) and nodes[-1].stmt.value is None:
        nodes = nodes[:-1]
    lines = [f"// {h}" for h in header]
    for block in preamble or []:
        lines.extend(block.splitlines())
        lines.append("")
    lines.append(signature)
    lines.append("{")
    for d in declarations:
        lines.append(INDENT + d)
    if declarations:
        lines.append("")
    lines.extend(emit_nodes(nodes, 1))
    lines.append("}")
    return "\n".join(lines)
