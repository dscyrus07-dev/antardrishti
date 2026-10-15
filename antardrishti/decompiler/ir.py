"""Expression and statement IR for the decompiler, with simplification and printing."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Callable, Iterator, Union


_NO_VARS: frozenset[str] = frozenset()

_META = field(default=(), init=False, repr=False, compare=False, hash=False)


class Expr:
    __slots__ = ()

    def children(self) -> tuple["Expr", ...]:
        return ()

    def rebuild(self, children: tuple["Expr", ...]) -> "Expr":
        return self

    def __post_init__(self) -> None:
        # Expressions are immutable, so facts about the subtree are computed once:
        # (variables, flags: 1 = contains a Load, 2 = contains a Call, node count).
        kids = self.children()
        if isinstance(self, Var):
            meta = (frozenset((self.name,)), 0, 1)
        elif not kids:
            meta = (_NO_VARS, 0, 1)
        else:
            names: frozenset[str] = _NO_VARS
            flags = 0
            count = 1
            for k in kids:
                kv, kf, kc = k._m  # type: ignore[attr-defined]
                if kv:
                    names = names | kv if names else kv
                flags |= kf
                count += kc
            meta = (names, flags, count)
        if isinstance(self, Load):
            meta = (meta[0], meta[1] | 1, meta[2])
        elif isinstance(self, Call):
            meta = (meta[0], meta[1] | 2, meta[2])
        object.__setattr__(self, "_m", meta)

    def walk(self) -> Iterator["Expr"]:
        yield self
        for c in self.children():
            yield from c.walk()

    def vars(self) -> frozenset[str]:
        return self._m[0]  # type: ignore[attr-defined]

    def has(self, kind: type) -> bool:
        if kind is Load:
            return bool(self._m[1] & 1)  # type: ignore[attr-defined]
        if kind is Call:
            return bool(self._m[1] & 2)  # type: ignore[attr-defined]
        return any(isinstance(e, kind) for e in self.walk())

    def node_count(self) -> int:
        return self._m[2]  # type: ignore[attr-defined]

    def subst(self, name: str, value: "Expr") -> "Expr":
        if isinstance(self, Var) and self.name == name:
            return value
        kids = self.children()
        if not kids:
            return self
        new = tuple(k.subst(name, value) for k in kids)
        if all(a is b for a, b in zip(new, kids)):
            return self
        return self.rebuild(new)


@dataclass(frozen=True, slots=True)
class Var(Expr):
    name: str
    _m: tuple = _META


@dataclass(frozen=True, slots=True)
class Const(Expr):
    value: int
    size: int = 4
    _m: tuple = _META


@dataclass(frozen=True, slots=True)
class AddrConst(Const):
    """A constant known to be an address (from adr/adrp/literal loads).

    Address-ness survives ``+``/``-`` folding, so ``adrp`` + ``add`` pairs can be
    turned into symbols without mistaking ordinary integers for addresses.
    """


@dataclass(frozen=True, slots=True)
class Sym(Expr):
    """A named entity rendered verbatim (function, global, string literal)."""

    text: str
    address: int | None = None
    _m: tuple = _META


@dataclass(frozen=True, slots=True)
class Load(Expr):
    addr: Expr
    size: int
    _m: tuple = _META

    def children(self) -> tuple[Expr, ...]:
        return (self.addr,)

    def rebuild(self, c: tuple[Expr, ...]) -> Expr:
        return Load(c[0], self.size)


@dataclass(frozen=True, slots=True)
class Bin(Expr):
    op: str
    a: Expr
    b: Expr
    _m: tuple = _META

    def children(self) -> tuple[Expr, ...]:
        return (self.a, self.b)

    def rebuild(self, c: tuple[Expr, ...]) -> Expr:
        return simplify(Bin(self.op, c[0], c[1]))


@dataclass(frozen=True, slots=True)
class Un(Expr):
    op: str  # '-', '~', '!'
    a: Expr
    _m: tuple = _META

    def children(self) -> tuple[Expr, ...]:
        return (self.a,)

    def rebuild(self, c: tuple[Expr, ...]) -> Expr:
        return simplify(Un(self.op, c[0]))


@dataclass(frozen=True, slots=True)
class Cast(Expr):
    ctype: str
    a: Expr
    _m: tuple = _META

    def children(self) -> tuple[Expr, ...]:
        return (self.a,)

    def rebuild(self, c: tuple[Expr, ...]) -> Expr:
        return Cast(self.ctype, c[0])


@dataclass(frozen=True, slots=True)
class Ternary(Expr):
    cond: Expr
    a: Expr
    b: Expr
    _m: tuple = _META

    def children(self) -> tuple[Expr, ...]:
        return (self.cond, self.a, self.b)

    def rebuild(self, c: tuple[Expr, ...]) -> Expr:
        return Ternary(c[0], c[1], c[2])


@dataclass(frozen=True, slots=True)
class Call(Expr):
    target: Expr
    args: tuple[Expr, ...] = ()
    _m: tuple = _META

    def children(self) -> tuple[Expr, ...]:
        return (self.target, *self.args)

    def rebuild(self, c: tuple[Expr, ...]) -> Expr:
        return Call(c[0], tuple(c[1:]))


@dataclass(frozen=True, slots=True)
class AddrOf(Expr):
    var: Var
    _m: tuple = _META

    def children(self) -> tuple[Expr, ...]:
        return ()


@dataclass(frozen=True, slots=True)
class Member(Expr):
    """Managed member or element access: ``base.name`` or ``base[index]``.

    Used as the address of a Load/Store so dataflow treats it as memory.
    """

    base: Expr
    name: str = ""
    index: Expr | None = None
    _m: tuple = _META

    def children(self) -> tuple[Expr, ...]:
        return (self.base,) if self.index is None else (self.base, self.index)

    def rebuild(self, c: tuple[Expr, ...]) -> Expr:
        return Member(c[0], self.name, c[1] if len(c) > 1 else None)


# ------------------------------------------------------------------ statements
@dataclass(slots=True)
class Assign:
    dst: Var
    src: Expr
    clobbers: frozenset[str] = frozenset()
    addr: int | None = None


@dataclass(slots=True)
class Store:
    addr: Expr
    size: int
    value: Expr
    at: int | None = None


@dataclass(slots=True)
class ExprStmt:
    expr: Expr
    clobbers: frozenset[str] = frozenset()
    addr: int | None = None


@dataclass(slots=True)
class Return:
    value: Expr | None
    addr: int | None = None


@dataclass(slots=True)
class Branch:
    cond: Expr
    addr: int | None = None


@dataclass(slots=True)
class SwitchStmt:
    """Multi-way branch terminator: case values per target block, plus an optional default."""

    index: Expr
    cases: dict[int, list[int]]
    default: int | None = None
    addr: int | None = None


@dataclass(slots=True)
class AsmStmt:
    text: str
    addr: int | None = None


@dataclass(slots=True)
class Comment:
    text: str


Stmt = Union[Assign, Store, ExprStmt, Return, Branch, SwitchStmt, AsmStmt, Comment]


def stmt_exprs(s: Stmt) -> list[Expr]:
    if isinstance(s, Assign):
        return [s.src]
    if isinstance(s, Store):
        return [s.addr, s.value]
    if isinstance(s, ExprStmt):
        return [s.expr]
    if isinstance(s, Return):
        return [s.value] if s.value is not None else []
    if isinstance(s, Branch):
        return [s.cond]
    if isinstance(s, SwitchStmt):
        return [s.index]
    return []


_USES_CACHE: dict[int, tuple[object, frozenset[str]]] = {}


def stmt_uses(s: Stmt) -> frozenset[str]:
    """Variables a statement reads (cached; statements are replaced, not mutated, when their expressions change)."""
    hit = _USES_CACHE.get(id(s))
    if hit is not None and hit[0] is s:
        return hit[1]
    exprs = stmt_exprs(s)
    if not exprs:
        out: frozenset[str] = frozenset()
    elif len(exprs) == 1:
        out = exprs[0].vars()
    else:
        out = frozenset().union(*(e.vars() for e in exprs))
    if len(_USES_CACHE) > 200_000:
        _USES_CACHE.clear()
    _USES_CACHE[id(s)] = (s, out)
    return out


def stmt_defs(s: Stmt) -> set[str]:
    if isinstance(s, Assign):
        return {s.dst.name} | set(s.clobbers)
    if isinstance(s, ExprStmt):
        return set(s.clobbers)
    return set()


def has_side_effects(s: Stmt) -> bool:
    if isinstance(s, (Store, AsmStmt, Return, Branch, SwitchStmt)):
        return True
    if isinstance(s, ExprStmt):
        return True
    if isinstance(s, Assign):
        return s.src.has(Call)
    return False


def map_stmt(s: Stmt, fn: Callable[[Expr], Expr]) -> Stmt:
    if isinstance(s, Assign):
        return replace(s, src=fn(s.src))
    if isinstance(s, Store):
        return replace(s, addr=fn(s.addr), value=fn(s.value))
    if isinstance(s, ExprStmt):
        return replace(s, expr=fn(s.expr))
    if isinstance(s, Return):
        return replace(s, value=fn(s.value) if s.value is not None else None)
    if isinstance(s, Branch):
        return replace(s, cond=fn(s.cond))
    if isinstance(s, SwitchStmt):
        return replace(s, index=fn(s.index))
    return s


# --------------------------------------------------------------- simplification
_NEGATE = {"==": "!=", "!=": "==", "<": ">=", ">=": "<", ">": "<=", "<=": ">", "u<": "u>=", "u>=": "u<", "u>": "u<=", "u<=": "u>"}
_COMMUTATIVE = {"+", "*", "&", "|", "^", "==", "!="}
_MASK = {1: 0xFF, 2: 0xFFFF, 4: 0xFFFFFFFF, 8: 0xFFFFFFFFFFFFFFFF}


def is_cmp(e: Expr) -> bool:
    return isinstance(e, Bin) and e.op in _NEGATE


def is_bool(e: Expr) -> bool:
    """Expressions whose value is 0 or 1: comparisons and their logical combinations."""
    if is_cmp(e):
        return True
    if isinstance(e, Bin) and e.op in ("&&", "||"):
        return True
    return isinstance(e, Un) and e.op == "!"


def negate(e: Expr) -> Expr:
    if isinstance(e, Bin) and e.op in _NEGATE:
        return Bin(_NEGATE[e.op], e.a, e.b)
    if isinstance(e, Un) and e.op == "!":
        return e.a
    if isinstance(e, Bin) and e.op == "&&":
        return Bin("||", negate(e.a), negate(e.b))
    if isinstance(e, Bin) and e.op == "||":
        return Bin("&&", negate(e.a), negate(e.b))
    return Un("!", e)


def _signed(value: int, size: int) -> int:
    bits = size * 8
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


def simplify(e: Expr) -> Expr:
    if isinstance(e, Un):
        a = e.a
        if e.op == "!" and isinstance(a, Bin) and a.op in _NEGATE:
            return Bin(_NEGATE[a.op], a.a, a.b)
        if e.op == "!" and isinstance(a, Un) and a.op == "!":
            return a.a
        if e.op in ("~", "-") and isinstance(a, Un) and a.op == e.op:
            return a.a
        if e.op == "-" and isinstance(a, Const):
            return Const(-a.value, a.size)
        if e.op == "~" and isinstance(a, Const):
            return Const(~a.value & _MASK.get(a.size, 0xFFFFFFFF), a.size)
        return e
    if not isinstance(e, Bin):
        return e
    op, a, b = e.op, e.a, e.b
    if isinstance(a, Const) and isinstance(b, Const):
        folded = _fold(op, a, b)
        if folded is not None:
            return folded
    if op in _COMMUTATIVE and isinstance(a, Const) and not isinstance(b, Const):
        a, b = b, a
        e = Bin(op, a, b)
    if isinstance(b, Const):
        v = b.value
        if op in ("+", "-", "|", "^", "<<", ">>") and v == 0:
            return a
        if op == "*" and v == 1:
            return a
        if op == "+" and _signed(v, b.size) < 0 and b.size >= 4:
            return Bin("-", a, Const(-_signed(v, b.size), b.size))
        # (x + c1) + c2  ->  x + (c1 + c2)
        if op in ("+", "-") and isinstance(a, Bin) and a.op in ("+", "-") and isinstance(a.b, Const):
            c1 = a.b.value if a.op == "+" else -a.b.value
            c2 = v if op == "+" else -v
            total = c1 + c2
            if total == 0:
                return a.a
            return Bin("+", a.a, Const(total, b.size)) if total > 0 else Bin("-", a.a, Const(-total, b.size))
        if op == "u>" and v == 0:
            return Bin("!=", a, b)
        if op == "u<=" and v == 0:
            return Bin("==", a, b)
        # (a - b) == 0  ->  a == b
        if op in ("==", "!=") and v == 0 and isinstance(a, Bin) and a.op == "-":
            return Bin(op, a.a, a.b)
        # (cmp) != 0 -> cmp ; (cmp) == 0 -> !cmp
        if op == "!=" and v == 0 and is_bool(a):
            return a
        if op == "==" and v == 0 and is_bool(a):
            return negate(a)
    if op in ("|", "&") and is_bool(a) and is_bool(b):
        return Bin("||" if op == "|" else "&&", a, b)
    if op == "^" and a == b:
        return Const(0)
    if op == "-" and a == b:
        return Const(0)
    if op == "+" and isinstance(b, Un) and b.op == "-":
        return Bin("-", a, b.a)
    reduced = _undo_strength_reduction(op, a, b)
    if reduced is not None:
        return reduced
    return e


def _scale_of(e: Expr, base: Expr) -> int | None:
    """If ``e`` equals ``base * k`` (as base, base*k, or base<<k), return k."""
    if e == base:
        return 1
    if isinstance(e, Bin) and e.a == base and isinstance(e.b, Const) and not isinstance(e.b, AddrConst):
        if e.op == "*":
            return e.b.value
        if e.op == "<<" and e.b.value < 63:
            return 1 << e.b.value
    return None


def _base_of(e: Expr) -> Expr:
    if isinstance(e, Bin) and e.op in ("*", "<<") and isinstance(e.b, Const):
        return e.a
    return e


def _undo_strength_reduction(op: str, a: Expr, b: Expr) -> Expr | None:
    """Rewrite compiler multiply tricks back into multiplications.

    ``x + (x << 3)`` -> ``x * 9``, ``x + x`` -> ``x * 2``, ``(x * 5) << 3`` -> ``x * 40``,
    ``(x << 4) - x`` -> ``x * 15``, ``(x * 3) * 4`` -> ``x * 12``, and
    ``x - (x / d) * d`` -> ``x % d``. All are exact in modular arithmetic.
    """
    if op in ("+", "-"):
        base = _base_of(a) if not isinstance(_base_of(a), Const) else None
        for cand in (base, _base_of(b)):
            if cand is None or isinstance(cand, Const):
                continue
            ka, kb = _scale_of(a, cand), _scale_of(b, cand)
            if ka is not None and kb is not None and (ka > 1 or kb > 1 or op == "+"):
                k = ka + kb if op == "+" else ka - kb
                if k > 1:
                    return Bin("*", cand, Const(k))
        # x - (x / d) * d  ->  x % d
        if op == "-" and isinstance(b, Bin) and b.op == "*" and isinstance(b.b, Const) and isinstance(b.a, Bin) and b.a.op in ("/", "u/"):
            q = b.a
            if q.a == a and isinstance(q.b, Const) and q.b.value == b.b.value:
                return Bin("%" if q.op == "/" else "u%", a, q.b)
    if op == "*" and isinstance(b, Const) and isinstance(a, Bin) and a.op == "<<" and isinstance(a.b, Const) and a.b.value < 32:
        return Bin("*", a.a, Const(b.value << a.b.value, b.size))
    if op == "*" and isinstance(b, Const) and isinstance(a, Bin) and a.op == "*" and isinstance(a.b, Const):
        return Bin("*", a.a, Const(a.b.value * b.value, max(a.b.size, b.size)))
    if op == "<<" and isinstance(b, Const) and b.value < 32 and isinstance(a, Bin) and a.op == "*" and isinstance(a.b, Const):
        return Bin("*", a.a, Const(a.b.value << b.value, a.b.size))
    return None


def _fold(op: str, a: Const, b: Const) -> Expr | None:
    size = max(a.size, b.size)
    mask = _MASK.get(size, 0xFFFFFFFFFFFFFFFF)
    x, y = a.value, b.value
    addr_like = AddrConst if isinstance(a, AddrConst) or isinstance(b, AddrConst) else Const
    try:
        if op == "+":
            return addr_like((x + y) & mask, size)
        if op == "-":
            return addr_like((x - y) & mask, size)
        if op == "*":
            return Const((x * y) & mask, size)
        if op == "&":
            return Const(x & y, size)
        if op == "|":
            return Const(x | y, size)
        if op == "^":
            return Const(x ^ y, size)
        if op == "<<":
            return Const((x << y) & mask, size)
        if op == ">>":
            return Const(x >> y, size)
    except Exception:
        return None
    return None


# --------------------------------------------------------------------- printing
_PREC = {
    "||": 1, "&&": 2, "|": 3, "^": 4, "&": 5, "==": 6, "!=": 6,
    "<": 7, "<=": 7, ">": 7, ">=": 7, "u<": 7, "u<=": 7, "u>": 7, "u>=": 7,
    "<<": 8, ">>": 8, "+": 9, "-": 9, "*": 10, "/": 10, "%": 10, "u/": 10, "u%": 10,
}
_CTYPES = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t", 16: "uint128_t", 10: "long double"}


def fmt_const(c: Const) -> str:
    v = c.value
    sv = _signed(v, c.size) if c.size in (1, 2, 4, 8) else v
    if -10 <= sv <= 255 and not (c.size >= 4 and v in (0xFF,)):
        return str(sv)
    if sv < 0 and sv > -0x10000:
        return f"-0x{-sv:x}"
    return f"0x{v:x}"


def fmt(e: Expr, prec: int = 0) -> str:
    if isinstance(e, Var):
        return e.name
    if isinstance(e, Const):
        return fmt_const(e)
    if isinstance(e, Sym):
        return e.text
    if isinstance(e, AddrOf):
        return "&" + e.var.name
    if isinstance(e, Load):
        inner = e.addr
        ctype = _CTYPES.get(e.size, f"uint{e.size * 8}_t")
        return f"*({ctype} *)({fmt(inner)})" if not isinstance(inner, (Var, Sym)) else f"*({ctype} *){fmt(inner, 12)}"
    if isinstance(e, Cast):
        return f"({e.ctype}){fmt(e.a, 12)}"
    if isinstance(e, Un):
        return f"{e.op}{fmt(e.a, 12)}"
    if isinstance(e, Ternary):
        s = f"{fmt(e.cond, 1)} ? {fmt(e.a, 1)} : {fmt(e.b, 1)}"
        return f"({s})" if prec > 0 else s
    if isinstance(e, Call):
        return f"{fmt(e.target, 12)}({', '.join(fmt(a) for a in e.args)})"
    if isinstance(e, Bin):
        p = _PREC.get(e.op, 9)
        op = e.op
        left, right = fmt(e.a, p), fmt(e.b, p + 1)
        if op.startswith("u") and len(op) > 1:
            op = op[1:]
            left = f"(unsigned){fmt(e.a, 12)}"
        s = f"{left} {op} {right}"
        return f"({s})" if p < prec else s
    return "?"


def fmt_stmt(s: Stmt) -> str:
    if isinstance(s, Assign):
        if isinstance(s.src, Bin) and s.src.a == s.dst and s.src.op in ("+", "-", "*", "&", "|", "^", "<<", ">>"):
            if isinstance(s.src.b, Const) and s.src.b.value == 1 and s.src.op in ("+", "-"):
                return f"{s.dst.name}{'++' if s.src.op == '+' else '--'};"
            return f"{s.dst.name} {s.src.op}= {fmt(s.src.b)};"
        return f"{s.dst.name} = {fmt(s.src)};"
    if isinstance(s, Store):
        ctype = _CTYPES.get(s.size, f"uint{s.size * 8}_t")
        target = fmt(s.addr, 12) if isinstance(s.addr, (Var, Sym)) else f"({fmt(s.addr)})"
        return f"*({ctype} *){target} = {fmt(s.value)};"
    if isinstance(s, ExprStmt):
        return f"{fmt(s.expr)};"
    if isinstance(s, Return):
        return "return;" if s.value is None else f"return {fmt(s.value)};"
    if isinstance(s, Branch):
        return f"if ({fmt(s.cond)}) goto <taken>;"
    if isinstance(s, AsmStmt):
        return f"__asm {{ {s.text} }}"
    if isinstance(s, Comment):
        return f"// {s.text}"
    return "?"


@dataclass
class Block:
    """A lifted basic block: statements plus successor addresses."""

    start: int
    stmts: list[Stmt] = field(default_factory=list)
    succs: list[int] = field(default_factory=list)
    returns: bool = False
    noreturn: bool = False
