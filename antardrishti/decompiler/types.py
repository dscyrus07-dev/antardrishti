"""Light type recovery for decompiled functions.

Evidence, in order of trust:

* prototypes of called library functions (argument and return types);
* how a variable is dereferenced: several fixed offsets make a struct,
  stepping by a constant makes an array, a lone offset 0 a typed pointer;
* the width of each access.

Variables connected by plain copies share one type. The result is used to
declare variables, type the signature, define recovered structs, and print
memory accesses as ``p->field_8``, ``p[i]`` or ``*p``.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any, Iterable

from ..prototypes import is_pointer, lookup
from .ir import AddrOf, Assign, Bin, Block, Call, Cast, Const, Expr, Load, Store, Sym, Var, map_stmt, stmt_exprs

INT_NAMES = {1: "char", 2: "short", 4: "int", 8: "int64_t", 16: "__m128"}
GENERIC = {"void *", "LPVOID", "LPCVOID", "PVOID", "HANDLE", "void", "LPARAM", "WPARAM", "DWORD_PTR", "SIZE_T", "size_t"}


@dataclass(frozen=True, slots=True)
class Place(Expr):
    """A typed memory location rendered as C (``p->field_8``, ``p[i]``, ``*p``)."""

    text: str
    _m: tuple = field(default=(), init=False, repr=False, compare=False, hash=False)


@dataclass
class StructType:
    name: str
    fields: dict[int, tuple[int, str]] = field(default_factory=dict)  # offset -> (size, ctype)

    def definition(self) -> str:
        lines = [f"struct {self.name} {{"]
        pos = 0
        for off in sorted(self.fields):
            size, ctype = self.fields[off]
            if off > pos:
                lines.append(f"    char _pad_{pos:x}[{off - pos}];")
            lines.append(f"    {ctype}field_{off:x};" if ctype.endswith("*") else f"    {ctype} field_{off:x};")
            pos = off + size
        lines.append("};")
        return "\n".join(lines)


@dataclass
class TypeInfo:
    var_types: dict[str, str] = field(default_factory=dict)
    structs: list[StructType] = field(default_factory=list)
    kinds: dict[str, tuple[str, Any]] = field(default_factory=dict)  # var -> ("struct", StructType) | ("array", size) | ("ptr", size)


class _Groups:
    def __init__(self) -> None:
        self.parent: dict[str, str] = {}

    def find(self, x: str) -> str:
        self.parent.setdefault(x, x)
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[rb] = ra

    def members(self, names: Iterable[str]) -> dict[str, list[str]]:
        out: dict[str, list[str]] = defaultdict(list)
        for n in names:
            out[self.find(n)].append(n)
        return out


def _base_offset(addr: Expr) -> tuple[str, int] | None:
    """(variable, constant offset) for ``v``, ``v + k`` or ``v - k``."""
    if isinstance(addr, Var):
        return addr.name, 0
    if isinstance(addr, Bin) and isinstance(addr.a, Var) and isinstance(addr.b, Const) and addr.op in ("+", "-"):
        k = addr.b.value if addr.b.value < (1 << 63) else addr.b.value - (1 << 64)
        return addr.a.name, k if addr.op == "+" else -k
    return None


def _base_index(addr: Expr) -> tuple[str, Expr, int] | None:
    """(variable, index, scale) for ``v + i * s`` / ``v + (i << k)``."""
    if isinstance(addr, Bin) and addr.op == "+" and isinstance(addr.a, Var):
        idx = addr.b
        if isinstance(idx, Bin) and idx.op == "*" and isinstance(idx.b, Const):
            return addr.a.name, idx.a, idx.b.value
        if isinstance(idx, Bin) and idx.op == "<<" and isinstance(idx.b, Const) and idx.b.value < 4:
            return addr.a.name, idx.a, 1 << idx.b.value
    return None


def _all_exprs(blocks: dict[int, Block]) -> Iterable[tuple[Any, Expr]]:
    for b in blocks.values():
        for s in b.stmts:
            for e in stmt_exprs(s):
                for x in e.walk():
                    yield s, x


ENTRY_PROTOTYPES = {
    "main": ("int", ["int", "char **", "char **"]),
    "wmain": ("int", ["int", "wchar_t **", "wchar_t **"]),
    "WinMain": ("int", ["HINSTANCE", "HINSTANCE", "LPSTR", "int"]),
    "wWinMain": ("int", ["HINSTANCE", "HINSTANCE", "LPWSTR", "int"]),
    "DllMain": ("BOOL", ["HINSTANCE", "DWORD", "LPVOID"]),
}
ENTRY_PARAM_NAMES = {
    "main": ["argc", "argv", "envp"],
    "wmain": ["argc", "argv", "envp"],
    "WinMain": ["hInstance", "hPrevInstance", "lpCmdLine", "nShowCmd"],
    "wWinMain": ["hInstance", "hPrevInstance", "lpCmdLine", "nShowCmd"],
    "DllMain": ["hinstDLL", "fdwReason", "lpvReserved"],
}


def entry_kind(func_name: str) -> str | None:
    bare = func_name.lstrip("_")
    for name in ENTRY_PROTOTYPES:
        if bare == name or bare.startswith(name + "@"):
            return name
    return None


def infer(blocks: dict[int, Block], func_name: str, var_widths: dict[str, int] | None = None, params: list[str] | None = None) -> TypeInfo:
    groups = _Groups()
    evidence: dict[str, list[str]] = defaultdict(list)
    entry = entry_kind(func_name)
    if entry and params:
        for pname, ptype in zip(params, ENTRY_PROTOTYPES[entry][1]):
            evidence[pname].extend([ptype] * 4)  # outweighs anything inferred from use
    accesses: dict[str, list[tuple[int, int, bool]]] = defaultdict(list)  # var -> (offset, size, is_store)
    indexed: dict[str, list[int]] = defaultdict(list)  # var -> element sizes of indexed accesses
    stepped: set[str] = set()
    loaded_into: dict[tuple[str, int], set[str]] = defaultdict(set)  # (base, offset) -> vars receiving the value
    all_vars: set[str] = set()

    for b in blocks.values():
        for s in b.stmts:
            if isinstance(s, Assign):
                all_vars.add(s.dst.name)
                src = s.src
                if isinstance(src, Var):
                    groups.union(s.dst.name, src.name)
                if isinstance(src, Bin) and src.op in ("+", "-") and src.a == s.dst and isinstance(src.b, Const):
                    stepped.add(s.dst.name)
                if isinstance(src, Call):
                    proto = lookup(src.target.text if isinstance(src.target, Sym) else None)
                    if proto is not None and proto.returns_value:
                        evidence[s.dst.name].append(proto.ret)
                if isinstance(src, Load):
                    bo = _base_offset(src.addr)
                    if bo:
                        loaded_into[bo].add(s.dst.name)
            for e in stmt_exprs(s):
                for x in e.walk():
                    if isinstance(x, Var):
                        all_vars.add(x.name)
                    elif isinstance(x, AddrOf):
                        all_vars.add(x.var.name)
                    if isinstance(x, Call) and isinstance(x.target, Sym):
                        proto = lookup(x.target.text)
                        if proto is None:
                            continue
                        for i, arg in enumerate(x.args[: len(proto.params)]):
                            ptype = proto.params[i][0]
                            if isinstance(arg, Var):
                                evidence[arg.name].append(ptype)
                            elif isinstance(arg, AddrOf) and ptype.endswith("*"):
                                evidence[arg.var.name].append(ptype[:-1].strip().replace("const ", ""))
                    if isinstance(x, Load):
                        _note_access(x.addr, x.size, False, accesses, indexed)
            if isinstance(s, Store):
                _note_access(s.addr, s.size, True, accesses, indexed)

    members = groups.members(all_vars)
    info = TypeInfo()
    struct_n = 0
    for root, names in members.items():
        ev = [t for n in names for t in evidence.get(n, [])]
        acc = [a for n in names for a in accesses.get(n, [])]
        idx = [z for n in names for z in indexed.get(n, [])]
        is_stepped = any(n in stepped for n in names)
        chosen = _pick(ev)
        kind: tuple[str, Any] | None = None
        if acc or idx:
            sizes = Counter(sz for _, sz, _ in acc) + Counter(idx)
            elem = sizes.most_common(1)[0][0]
            offsets = {off for off, _, _ in acc}
            string_like = chosen is not None and ("char" in chosen or "CSTR" in chosen.upper() or "WSTR" in chosen.upper())
            if chosen is not None and chosen.endswith("**"):
                kind = ("ptr", 8)
            elif string_like or (chosen is not None and chosen not in GENERIC and is_pointer(chosen)):
                kind = ("ptr", elem)
            elif is_stepped or idx or any(off < 0 for off in offsets):
                kind = ("array", elem)
                chosen = f"{INT_NAMES.get(elem, 'char')} *"
            elif len(offsets) >= 2 or any(off > 0 for off in offsets):
                struct_n += 1
                st = StructType(f"{func_name.strip('_') or 'fn'}_s{struct_n}")
                for off, sz, _ in sorted(acc):
                    prev = st.fields.get(off)
                    if prev is None or sz > prev[0]:
                        st.fields[off] = (sz, INT_NAMES.get(sz, f"char[{sz}]"))
                info.structs.append(st)
                kind = ("struct", st)
                chosen = f"struct {st.name} *"
            else:
                kind = ("ptr", elem)
                if chosen is None or chosen in GENERIC:
                    chosen = f"{INT_NAMES.get(elem, 'char')} *"
        for n in names:
            if chosen:
                info.var_types[n] = chosen
            if kind:
                info.kinds[n] = kind

    # Fields that hold pointers to the same struct (linked structures), or to other recovered types.
    for (base, off), receivers in loaded_into.items():
        kind = info.kinds.get(base)
        if not kind or kind[0] != "struct":
            continue
        st: StructType = kind[1]
        for r in receivers:
            rk = info.kinds.get(r)
            if rk and rk[0] == "struct" and off in st.fields:
                st.fields[off] = (8, f"struct {rk[1].name} *")
                if rk[1] is not st and rk[1].fields.keys() <= st.fields.keys():
                    st.fields[off] = (8, f"struct {st.name} *")
    return info


def _note_access(addr: Expr, size: int, store: bool, accesses: dict, indexed: dict) -> None:
    bo = _base_offset(addr)
    if bo:
        accesses[bo[0]].append((bo[1], size, store))
        return
    bi = _base_index(addr)
    if bi and bi[2] == size:
        indexed[bi[0]].append(size)


def _pick(evidence: list[str]) -> str | None:
    if not evidence:
        return None
    specific = [t for t in evidence if t not in GENERIC]
    pool = specific or evidence
    return Counter(pool).most_common(1)[0][0]


# --------------------------------------------------------------------- rewriting
def _place_for(addr: Expr, size: int, info: TypeInfo) -> Place | None:
    bo = _base_offset(addr)
    if bo:
        var, off = bo
        kind = info.kinds.get(var)
        if not kind:
            return None
        if kind[0] == "struct":
            st: StructType = kind[1]
            if off in st.fields:
                return Place(f"{var}->field_{off:x}")
            return None
        elem = kind[1]
        if size == elem and off % elem == 0:
            return Place(f"*{var}" if off == 0 else f"{var}[{off // elem}]")
        return None
    bi = _base_index(addr)
    if bi:
        var, index, scale = bi
        kind = info.kinds.get(var)
        if kind and kind[0] in ("array", "ptr") and kind[1] == scale == size:
            from .emit import fmt

            return Place(f"{var}[{fmt(index)}]")
    return None


def _scale_steps(s: Any, info: TypeInfo) -> Any:
    """``p = p + 4`` on an ``int *`` is ``p = p + 1`` in C."""
    if isinstance(s, Assign) and isinstance(s.src, Bin) and s.src.op in ("+", "-") and isinstance(s.src.b, Const):
        kind = info.kinds.get(s.dst.name)
        src_var = s.src.a.name if isinstance(s.src.a, Var) else None
        if kind and kind[0] in ("array", "ptr") and src_var is not None and info.kinds.get(src_var) == kind:
            elem = kind[1]
            if elem > 1 and s.src.b.value % elem == 0:
                return Assign(s.dst, Bin(s.src.op, s.src.a, Const(s.src.b.value // elem, s.src.b.size)), s.clobbers, s.addr)
    return s


def rewrite(blocks: dict[int, Block], info: TypeInfo) -> None:
    """Replace raw memory accesses with typed places where the type is known."""
    if not info.kinds:
        return

    def walk(e: Expr) -> Expr:
        if isinstance(e, Load):
            place = _place_for(e.addr, e.size, info)
            if place is not None:
                return Load(place, e.size)
        kids = e.children()
        if not kids:
            return e
        new = tuple(walk(k) for k in kids)
        if any(a is not b for a, b in zip(new, kids)):
            return e.rebuild(new)
        return e

    for b in blocks.values():
        out = []
        for s in b.stmts:
            if isinstance(s, Store):
                place = _place_for(s.addr, s.size, info)
                s = Store(place if place is not None else walk(s.addr), s.size, walk(s.value), s.at)
            else:
                s = _scale_steps(map_stmt(s, walk), info)
            out.append(s)
        b.stmts = out


__all__ = ["infer", "rewrite", "TypeInfo", "StructType", "Place", "Cast"]
