"""Liveness, dead-code elimination and expression propagation over lifted blocks."""

from __future__ import annotations

from .ir import (
    AsmStmt, Assign, Block, Call, Expr, ExprStmt, Load, Return, Stmt, Store, Var, map_stmt, simplify, stmt_defs, stmt_uses,
)

MAX_EXPR_SIZE = 40


def liveness(blocks: dict[int, Block]) -> tuple[dict[int, set[str]], dict[int, set[str]]]:
    use: dict[int, set[str]] = {}
    defs: dict[int, set[str]] = {}
    for start, b in blocks.items():
        u: set[str] = set()
        d: set[str] = set()
        for s in b.stmts:
            u |= stmt_uses(s) - d
            d |= stmt_defs(s)
        use[start], defs[start] = u, d
    live_in = {s: set() for s in blocks}
    live_out = {s: set() for s in blocks}
    changed = True
    while changed:
        changed = False
        for start in sorted(blocks, reverse=True):
            out: set[str] = set()
            for t in blocks[start].succs:
                if t in live_in:
                    out |= live_in[t]
            new_in = use[start] | (out - defs[start])
            if out != live_out[start] or new_in != live_in[start]:
                live_out[start], live_in[start] = out, new_in
                changed = True
    return live_in, live_out


def _is_memory(name: str, memory_vars: set[str]) -> bool:
    return name in memory_vars


def dead_code(blocks: dict[int, Block], live_out: dict[int, set[str]], memory_vars: set[str]) -> bool:
    changed = False
    for start, b in blocks.items():
        live = set(live_out[start])
        kept: list[Stmt] = []
        for s in reversed(b.stmts):
            if isinstance(s, Assign) and s.dst.name not in live and not _is_memory(s.dst.name, memory_vars):
                if s.src.has(Call):
                    s = ExprStmt(s.src, s.clobbers, s.addr)
                else:
                    changed = True
                    continue
            if isinstance(s, Assign) and s.src == s.dst and not s.clobbers:
                changed = True
                continue
            live -= stmt_defs(s)
            live |= stmt_uses(s)
            kept.append(s)
        kept.reverse()
        if len(kept) != len(b.stmts):
            changed = True
        b.stmts = kept
    return changed


def _touches_memory(s: Stmt, memory_vars: set[str]) -> bool:
    if isinstance(s, (Store, ExprStmt, AsmStmt)):
        return True
    if isinstance(s, Assign):
        return s.src.has(Call) or s.dst.name in memory_vars
    return False


def _occurrences(e: Expr, name: str) -> int:
    return sum(1 for x in e.walk() if isinstance(x, Var) and x.name == name)


def propagate(blocks: dict[int, Block], live_out: dict[int, set[str]], memory_vars: set[str]) -> bool:
    changed = False
    for start, b in blocks.items():
        stmts = b.stmts
        i = 0
        while i < len(stmts):
            s = stmts[i]
            if not isinstance(s, Assign) or _is_memory(s.dst.name, memory_vars):
                i += 1
                continue
            v, e = s.dst.name, s.src
            uses: list[int] = []
            redefined = None
            for j in range(i + 1, len(stmts)):
                if v in stmt_uses(stmts[j]):
                    uses.append(j)
                if v in stmt_defs(stmts[j]):
                    redefined = j
                    break
            if redefined is None and v in live_out[start]:
                i += 1
                continue
            if not uses:
                i += 1
                continue
            if len(uses) != 1:
                i += 1
                continue
            j = uses[0]
            target = stmts[j]
            occ = sum(_occurrences(x, v) for x in _exprs(target))
            if occ != 1 and not isinstance(e, Var) and e.node_count() > 1:
                i += 1
                continue
            if e.node_count() * occ > MAX_EXPR_SIZE:
                i += 1
                continue
            evars = e.vars()
            reads_memory = e.has(Load) or bool(evars & memory_vars)
            has_call = e.has(Call)
            safe = True
            for k in range(i + 1, j):
                sk = stmts[k]
                if stmt_defs(sk) & evars:
                    safe = False
                    break
                if reads_memory and _touches_memory(sk, memory_vars):
                    safe = False
                    break
                if has_call and (_touches_memory(sk, memory_vars) or any(x.has(Load) for x in _exprs(sk))):
                    safe = False
                    break
            if s.clobbers and j != i + 1:
                safe = False  # a call result only moves into the very next statement
            if has_call and sum(1 for x in _exprs(target) for n in x.walk() if isinstance(n, Call)) >= 2:
                safe = False  # never place two nested calls in one statement: it would hide their order
            if not safe:
                i += 1
                continue
            new = map_stmt(target, lambda x: simplify_deep(x.subst(v, e)))
            if s.clobbers and isinstance(new, (Assign, ExprStmt)):
                new.clobbers = frozenset(new.clobbers | s.clobbers)
            stmts[j] = new
            del stmts[i]
            changed = True
        b.stmts = stmts
    return changed


def _exprs(s: Stmt) -> list[Expr]:
    from .ir import stmt_exprs

    return stmt_exprs(s)


def simplify_deep(e: Expr) -> Expr:
    kids = e.children()
    if kids:
        new = tuple(simplify_deep(k) for k in kids)
        if any(a is not b for a, b in zip(new, kids)):
            e = e.rebuild(new)
    return simplify(e)


def propagate_constants(blocks: dict[int, Block], entry: int, memory_vars: set[str]) -> bool:
    """Substitute variables that are assigned exactly once, to a constant, everywhere.

    Sound without SSA: with a single definition and the variable not live at the
    function entry, every use is reached only by that definition.
    """
    from .ir import Const, Sym

    if entry not in blocks:
        return False
    live_in, _ = liveness(blocks)
    defs: dict[str, int] = {}
    values: dict[str, Expr] = {}
    for b in blocks.values():
        for s in b.stmts:
            for d in stmt_defs(s):
                defs[d] = defs.get(d, 0) + 1
            if isinstance(s, Assign) and not s.clobbers and isinstance(s.src, (Const, Sym)):
                values[s.dst.name] = s.src
    # Copies of never-assigned variables (parameters' entry values) are as good as constants.
    for b in blocks.values():
        for s in b.stmts:
            if isinstance(s, Assign) and not s.clobbers and isinstance(s.src, Var) and defs.get(s.src.name, 0) == 0 and s.src.name not in memory_vars:
                values.setdefault(s.dst.name, s.src)
    targets = {n: v for n, v in values.items() if defs.get(n) == 1 and n not in live_in[entry] and n not in memory_vars and not n.startswith("in_")}
    if not targets:
        return False
    for b in blocks.values():
        kept = []
        for s in b.stmts:
            if isinstance(s, Assign) and s.dst.name in targets and not s.clobbers:
                continue
            for name, value in targets.items():
                if name in stmt_uses(s):
                    s = map_stmt(s, lambda x, n=name, v=value: simplify_deep(x.subst(n, v)))
            kept.append(s)
        b.stmts = kept
    return True


def copy_propagate_local(blocks: dict[int, Block], memory_vars: set[str]) -> bool:
    """After ``x = y``, read ``y`` instead of ``x`` until either is reassigned (within a block)."""
    changed = False
    for b in blocks.values():
        stmts = b.stmts
        for i, s in enumerate(stmts):
            if not isinstance(s, Assign) or s.clobbers or not isinstance(s.src, Var):
                continue
            x, y = s.dst.name, s.src.name
            if x == y or x in memory_vars or y in memory_vars:
                continue
            for j in range(i + 1, len(stmts)):
                t = stmts[j]
                if x in stmt_uses(t):
                    new = map_stmt(t, lambda e: e.subst(x, Var(y)))
                    if isinstance(t, Assign) and isinstance(new, Assign):
                        new.dst = t.dst
                    stmts[j] = new
                    changed = True
                if {x, y} & stmt_defs(stmts[j]):
                    break
    return changed


def optimize(blocks: dict[int, Block], memory_vars: set[str], rounds: int = 12, entry: int | None = None) -> None:
    for _outer in range(3):
        for _ in range(rounds):
            # A stale (larger) live-out set only makes propagation more conservative,
            # so one liveness computation serves the whole round.
            _, live_out = liveness(blocks)
            changed = dead_code(blocks, live_out, memory_vars)
            changed |= copy_propagate_local(blocks, memory_vars)
            changed |= propagate(blocks, live_out, memory_vars)
            if not changed:
                break
        if entry is None or not propagate_constants(blocks, entry, memory_vars):
            break
    for b in blocks.values():
        b.stmts = [map_stmt(s, simplify_deep) for s in b.stmts]


def split_webs(blocks: dict[int, Block], entry: int, keep: set[str] | None = None) -> dict[str, str]:
    """Give independent uses of one register their own variable (def-use webs).

    Definitions that reach a common use belong to one web. A variable with
    several webs keeps its name for the web that holds the function-entry
    value (or the earliest definition) and the others become ``name_2``,
    ``name_3``... Returns the new names mapped to their base names.
    """
    if entry not in blocks:
        return {}
    keep = keep or set()
    preds: dict[int, list[int]] = {s: [] for s in blocks}
    for s, b in blocks.items():
        for t in b.succs:
            if t in preds:
                preds[t].append(s)
    ENTRY = -1  # implicit definition at function entry
    parent: dict[int, int] = {}

    def find(x: int) -> int:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[max(ra, rb)] = min(ra, rb)

    defs: list[tuple[int, int, str]] = []  # def id -> (block, stmt index, var)
    def_id: dict[tuple[int, int, str], int] = {}
    order = sorted(blocks)
    for start in order:
        for i, s in enumerate(blocks[start].stmts):
            if isinstance(s, Assign):
                key = (start, i, s.dst.name)
                def_id[key] = len(defs)
                defs.append(key)
    entry_ids: dict[str, int] = {}

    def entry_def(var: str) -> int:
        if var not in entry_ids:
            entry_ids[var] = -(len(entry_ids) + 2)
        return entry_ids[var]

    # Reaching definitions (only for variables assigned in the function).
    assigned = {v for _, _, v in defs}
    gen: dict[int, dict[str, int]] = {}
    for start in order:
        g: dict[str, int] = {}
        for i, s in enumerate(blocks[start].stmts):
            if isinstance(s, Assign):
                g[s.dst.name] = def_id[(start, i, s.dst.name)]
            for c in getattr(s, "clobbers", ()):
                g.pop(c, None)
                g[c] = -1  # clobbered: unknown value, never renamed
        gen[start] = g
    reach_in: dict[int, dict[str, frozenset[int]]] = {s: {} for s in blocks}
    reach_in[entry] = {v: frozenset({entry_def(v)}) for v in assigned}
    changed = True
    out_cache: dict[int, dict[str, frozenset[int]]] = {}
    while changed:
        changed = False
        for start in order:
            if start != entry:
                merged: dict[str, set[int]] = {}
                for p in preds[start]:
                    for v, ds in out_cache.get(p, {}).items():
                        merged.setdefault(v, set()).update(ds)
                new_in = {v: frozenset(ds) for v, ds in merged.items()}
                if new_in != reach_in[start]:
                    reach_in[start] = new_in
                    changed = True
            out = dict(reach_in[start])
            for v, d in gen[start].items():
                out[v] = frozenset({d})
            if out != out_cache.get(start):
                out_cache[start] = out
                changed = True

    use_web: dict[tuple[int, int, str], int] = {}
    entry_used: set[str] = set()
    for start in order:
        cur = {v: set(ds) for v, ds in reach_in[start].items()}
        for i, s in enumerate(blocks[start].stmts):
            for v in stmt_uses(s):
                if v not in assigned:
                    continue
                ds = [d for d in cur.get(v, {entry_def(v)}) if d != -1] or [entry_def(v)]
                if any(d < -1 for d in ds):
                    entry_used.add(v)
                for d in ds[1:]:
                    union(ds[0], d)
                use_web[(start, i, v)] = ds[0]
            if isinstance(s, Assign):
                cur[s.dst.name] = {def_id[(start, i, s.dst.name)]}
            for c in getattr(s, "clobbers", ()):
                cur[c] = {-1}

    # Group webs per variable and choose new names.
    webs: dict[str, dict[int, list[int]]] = {}
    for d, (start, i, v) in enumerate(defs):
        webs.setdefault(v, {}).setdefault(find(d), []).append(d)
    for v, eid in entry_ids.items():
        if v in entry_used:  # an entry value nobody reads is not a web
            webs.setdefault(v, {}).setdefault(find(eid), []).append(eid)
    rename: dict[int, str] = {}
    created: dict[str, str] = {}
    for v, groups in webs.items():
        if len(groups) < 2 or v in keep or v.startswith(("stk", "in_")):
            continue
        roots = sorted(groups, key=lambda r: (0 if any(d < -1 for d in groups[r]) else 1, min(d if d >= 0 else -1 for d in groups[r])))
        for k, root in enumerate(roots[1:], start=2):
            new = f"{v}_{k}"
            rename[root] = new
            created[new] = v
    if not rename:
        return {}

    for start in order:
        b = blocks[start]
        out_stmts = []
        for i, s in enumerate(b.stmts):
            subs = {}
            for v in stmt_uses(s):
                web = use_web.get((start, i, v))
                if web is not None and find(web) in rename:
                    subs[v] = rename[find(web)]
            if subs:
                s = map_stmt(s, lambda e, m=subs: _rename_vars(e, m))
            if isinstance(s, Assign):
                d = def_id.get((start, i, b.stmts[i].dst.name))
                if d is not None and find(d) in rename:
                    s.dst = Var(rename[find(d)])
            out_stmts.append(s)
        b.stmts = out_stmts
    return created


def coalesce_copies(blocks: dict[int, Block], entry: int, memory_vars: set[str], temp_prefix: str = "t") -> bool:
    """``t = expr; ...; x = t`` with single definitions of both becomes ``x = expr; ...``."""
    if entry not in blocks:
        return False
    live_in, _ = liveness(blocks)
    defs: dict[str, int] = {}
    for b in blocks.values():
        for s in b.stmts:
            for d in stmt_defs(s):
                defs[d] = defs.get(d, 0) + 1
    renames: dict[str, str] = {}
    drop: set[int] = set()
    for b in blocks.values():
        for s in b.stmts:
            if not isinstance(s, Assign) or not isinstance(s.src, Var) or s.clobbers:
                continue
            t, x = s.src.name, s.dst.name
            if not (t.startswith(temp_prefix) and t[len(temp_prefix):].isdigit()):
                continue
            if defs.get(t) != 1 or defs.get(x) != 1 or x in live_in[entry] or t in memory_vars or x in memory_vars or t in renames or x in renames.values():
                continue
            renames[t] = x
            drop.add(id(s))
    if not renames:
        return False
    for b in blocks.values():
        out = []
        for s in b.stmts:
            if id(s) in drop:
                continue
            s = map_stmt(s, lambda e: _rename_vars(e, renames))
            if isinstance(s, Assign) and s.dst.name in renames:
                s.dst = Var(renames[s.dst.name])
            out.append(s)
        b.stmts = out
    return True


def compact_web_names(blocks: dict[int, Block], created: dict[str, str]) -> dict[str, str]:
    """After optimization removed some webs, renumber the survivors (x_3 -> x, x_4 -> x_2)."""
    if not created:
        return created
    used: set[str] = set()
    for b in blocks.values():
        for s in b.stmts:
            used |= stmt_uses(s) | stmt_defs(s)
    by_base: dict[str, list[str]] = {}
    for new, base in created.items():
        if new in used:
            by_base.setdefault(base, []).append(new)
    mapping: dict[str, str] = {}
    result: dict[str, str] = {}
    for base, news in by_base.items():
        news.sort(key=lambda n: int(n.rsplit("_", 1)[1]))
        k = 1 if base in used else 0
        for n in news:
            target = base if k == 0 else f"{base}_{k + 1}"
            k += 1
            if target != n:
                mapping[n] = target
            if target != base:
                result[target] = base
    if mapping:
        for b in blocks.values():
            out = []
            for s in b.stmts:
                s = map_stmt(s, lambda e: _rename_vars(e, mapping))
                if isinstance(s, Assign) and s.dst.name in mapping:
                    s.dst = Var(mapping[s.dst.name])
                out.append(s)
            b.stmts = out
    return result


def _rename_vars(e: Expr, mapping: dict[str, str]) -> Expr:
    if isinstance(e, Var) and e.name in mapping:
        return Var(mapping[e.name])
    kids = e.children()
    if not kids:
        return e
    new = tuple(_rename_vars(k, mapping) for k in kids)
    return e.rebuild(new) if any(a is not b for a, b in zip(new, kids)) else e


def strip_return_values(blocks: dict[int, Block]) -> None:
    for b in blocks.values():
        for i, s in enumerate(b.stmts):
            if isinstance(s, Return) and isinstance(s.value, Var):
                b.stmts[i] = Return(None, s.addr)
