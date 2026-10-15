"""Recognize compiler idioms that hide simple source operations.

Division by a constant is compiled into a multiply by a "magic" reciprocal and
a shift (plus a sign correction for signed values). This pass turns those back
into ``x / d``; together with the simplifier's ``x - (x / d) * d -> x % d`` rule,
modulo comes back too.
"""

from __future__ import annotations

from dataclasses import replace

from .ir import Assign, Bin, Block, Call, Cast, Const, Expr, Sym, Var, map_stmt

_HIGH_MUL = {"__mulh32": (True, 32), "__umulh32": (False, 32), "__mulh64": (True, 64), "__umulh64": (False, 64)}


def _strip(e: Expr) -> tuple[Expr, bool | None]:
    signed = None
    while isinstance(e, Cast):
        if signed is None:
            signed = e.ctype.startswith("int")
        e = e.a
    return e, signed


def _magic_parts(e: Expr) -> tuple[Expr, int, int, bool] | None:
    """Return (x, magic, extra_shift, signed) for ``x * M`` or ``mulhi(x, M)``."""
    inner, signed = _strip(e)
    if isinstance(inner, Bin) and inner.op == "*" and isinstance(inner.b, Const):
        x, xs = _strip(inner.a)
        s = signed if signed is not None else xs
        return x, inner.b.value, 0, True if s is None else s
    if isinstance(inner, Call) and isinstance(inner.target, Sym) and inner.target.text in _HIGH_MUL and len(inner.args) == 2:
        a, c = inner.args
        if isinstance(a, Const) and not isinstance(c, Const):
            a, c = c, a
        if isinstance(c, Const):
            s, extra = _HIGH_MUL[inner.target.text]
            return _strip(a)[0], c.value, extra, s
    return None


def _divisor(magic: int, shift: int) -> int | None:
    """Divisor d with magic == ceil(2**shift / d) and a rounding error small enough to be exact for 32-bit values."""
    if magic <= 1 or shift < 32 or shift > 127:
        return None
    base = (1 << shift) // magic
    for d in (base, base + 1):
        if 2 <= d < (1 << 32) and -(-(1 << shift) // d) == magic:
            error = magic * d - (1 << shift)
            if 0 <= error <= (1 << (shift - 32)):
                return d
    return None


def _mul_core(e: Expr) -> Expr:
    """The multiplication underneath any casts and right shifts."""
    e, _ = _strip(e)
    while isinstance(e, Bin) and e.op == ">>" and isinstance(e.b, Const):
        e, _ = _strip(e.a)
    return e


def division_of(e: Expr) -> Expr | None:
    """``x / d`` if ``e`` is a magic-multiply division, else None."""
    if isinstance(e, Bin) and e.op == "+":
        # Signed form:  q + ((unsigned)q >> 31)  or  q + ((unsigned)t >> 63) with t the product, in either order.
        for quot, fix in ((e.a, e.b), (e.b, e.a)):
            if isinstance(fix, Bin) and fix.op == ">>" and isinstance(fix.b, Const) and fix.b.value in (31, 63):
                t2, _ = _strip(fix.a)
                if t2 == quot or _mul_core(fix.a) == _mul_core(quot):
                    q = division_of(quot)
                    if q is not None:
                        return q
    if isinstance(e, Bin) and e.op == ">>" and isinstance(e.b, Const):
        shift = e.b.value
        inner, _ = _strip(e.a)
        # (high32(x * M)) >> s  ==  (x * M) >> (32 + s)
        while isinstance(inner, Bin) and inner.op == ">>" and isinstance(inner.b, Const):
            shift += inner.b.value
            inner, _ = _strip(inner.a)
        parts = _magic_parts(inner)
        if parts is None:
            return None
        x, magic, extra, signed = parts
        outer_signed = _strip(e.a)[1]
        if outer_signed is not None and _strip(e.a)[0] is not inner:
            signed = signed or outer_signed
        d = _divisor(magic, shift + extra)
        if d is None:
            return None
        return Bin("/" if signed else "u/", x, Const(d))
    if isinstance(e, Call):
        parts = _magic_parts(e)
        if parts is not None:
            x, magic, extra, signed = parts
            d = _divisor(magic, extra)
            if d is not None:
                return Bin("/" if signed else "u/", x, Const(d))
    return None


def _is_sign_fix(s: object, name: str) -> bool:
    if not isinstance(s, Assign) or s.dst.name != name:
        return False
    e = s.src
    if isinstance(e, Bin) and e.op == "+" and e.a == Var(name) and isinstance(e.b, Bin) and e.b.op == ">>":
        inner, _ = _strip(e.b.a)
        return inner == Var(name) and isinstance(e.b.b, Const) and e.b.b.value in (31, 63)
    return False


def _rewrite(e: Expr) -> Expr:
    d = division_of(e)
    if d is not None:
        return d
    kids = e.children()
    if not kids:
        return e
    new = tuple(_rewrite(k) for k in kids)
    if any(a is not b for a, b in zip(new, kids)):
        return e.rebuild(new)
    return e


def _drop_sign_fix(e: Expr, name: str) -> Expr:
    """Inside later expressions, ``q + ((unsigned)q >> 31)`` is just ``q`` once q is a C division."""
    if isinstance(e, Bin) and e.op == "+" and e.a == Var(name) and isinstance(e.b, Bin) and e.b.op == ">>":
        inner, _ = _strip(e.b.a)
        if inner == Var(name) and isinstance(e.b.b, Const) and e.b.b.value in (31, 63):
            return Var(name)
    kids = e.children()
    if not kids:
        return e
    new = tuple(_drop_sign_fix(k, name) for k in kids)
    return e.rebuild(new) if any(a is not b for a, b in zip(new, kids)) else e


def _with_defs(e: Expr, defs: dict[str, Expr]) -> Expr:
    """Inline block-local magic multiplications (``t = x * M``) so their uses can be matched."""
    for name, value in defs.items():
        if name in e.vars():
            e = e.subst(name, value)
    return e


def recognize_division(blocks: dict[int, Block]) -> bool:
    changed = False
    for b in blocks.values():
        stmts = b.stmts
        mul_defs: dict[str, Expr] = {}
        i = 0
        while i < len(stmts):
            s = stmts[i]
            if isinstance(s, Assign):
                d = division_of(s.src) or division_of(_with_defs(s.src, mul_defs))
                if d is not None:
                    stmts[i] = replace(s, src=d)
                    changed = True
                    if i + 1 < len(stmts) and _is_sign_fix(stmts[i + 1], s.dst.name):
                        del stmts[i + 1]
                    for j in range(i + 1, len(stmts)):
                        stmts[j] = map_stmt(stmts[j], lambda x, n=s.dst.name: _drop_sign_fix(x, n))
                        if isinstance(stmts[j], Assign) and stmts[j].dst.name == s.dst.name:
                            break
                    i += 1
                    continue
            # A division hidden inside a larger expression, possibly through a block-local
            # magic multiplication; keep the inlined form only when it produced a division.
            inlined = map_stmt(s, lambda x: _with_defs(x, mul_defs)) if mul_defs else s
            rewritten = map_stmt(inlined, _rewrite)
            if any(a != b for a, b in zip(_exprs(rewritten), _exprs(inlined))):
                stmts[i] = rewritten
                s = rewritten
                changed = True
            if isinstance(s, Assign):
                for k in [k for k, v in mul_defs.items() if s.dst.name == k or s.dst.name in v.vars()]:
                    mul_defs.pop(k, None)
                src, _ = _strip(s.src)
                if isinstance(src, Bin) and src.op == "*" and isinstance(src.b, Const) and src.b.value > 0xFFFF:
                    mul_defs[s.dst.name] = s.src
            i += 1
    return changed


def _exprs(s: object) -> list[Expr]:
    from .ir import stmt_exprs

    return stmt_exprs(s)  # type: ignore[arg-type]
