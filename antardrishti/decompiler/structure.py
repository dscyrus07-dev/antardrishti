"""Recover structured control flow (if/else, loops, switch) from a lifted CFG."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Union

from .ir import Bin, Block, Branch, Const, Expr, Return, Stmt, Sym, SwitchStmt, negate

EXIT = -1


@dataclass
class CStmt:
    stmt: Stmt


@dataclass
class CIf:
    cond: Expr
    then: list["Node"]
    els: list["Node"] = field(default_factory=list)


@dataclass
class CLoop:
    kind: str  # while | do | forever | for
    cond: Expr | None
    body: list["Node"]
    init: Stmt | None = None
    step: Stmt | None = None


@dataclass
class CSwitch:
    index: Expr | None
    cases: list[tuple[list[str], list["Node"]]]  # labels ("case 3", "default") and body


@dataclass
class CBreak:
    pass


@dataclass
class CContinue:
    pass


@dataclass
class CGoto:
    target: int


@dataclass
class CLabel:
    block: int


@dataclass
class CTry:
    body: list["Node"]
    handlers: list[tuple[str, list["Node"]]]  # ("catch (IOException)", nodes) / ("finally", nodes)


Node = Union[CStmt, CIf, CLoop, CSwitch, CBreak, CContinue, CGoto, CLabel, CTry]


def node_span(n: Node) -> tuple[int, int] | None:
    """Smallest and largest statement address inside a structured node."""
    addrs: list[int] = []

    def visit(x: Node) -> None:
        if isinstance(x, CStmt):
            a = getattr(x.stmt, "addr", None) or getattr(x.stmt, "at", None)
            if a is not None:
                addrs.append(a)
        elif isinstance(x, CIf):
            for y in x.then + x.els:
                visit(y)
        elif isinstance(x, CLoop):
            for y in x.body:
                visit(y)
        elif isinstance(x, CSwitch):
            for _, body in x.cases:
                for y in body:
                    visit(y)
        elif isinstance(x, CTry):
            for y in x.body:
                visit(y)

    visit(n)
    return (min(addrs), max(addrs)) if addrs else None


def wrap_try(nodes: list[Node], start: int, end: int, handlers: list[tuple[str, list[Node]]]) -> bool:
    """Wrap the run of nodes whose statements lie in [start, end) in a try block (searching nested lists)."""
    spans = [node_span(n) for n in nodes]
    inside = [i for i, sp in enumerate(spans) if sp is not None and start <= sp[0] and sp[1] < end]
    if inside:
        first, last = inside[0], inside[-1]
        # Extend over statement-free nodes (labels) between the first and last protected node.
        if all(spans[i] is None or (start <= spans[i][0] and spans[i][1] < end) for i in range(first, last + 1)):
            nodes[first : last + 1] = [CTry(nodes[first : last + 1], handlers)]
            return True
    for n in nodes:
        children: list[list[Node]] = []
        if isinstance(n, CIf):
            children = [n.then, n.els]
        elif isinstance(n, CLoop):
            children = [n.body]
        elif isinstance(n, CSwitch):
            children = [b for _, b in n.cases]
        elif isinstance(n, CTry):
            children = [n.body]
        for child in children:
            if wrap_try(child, start, end, handlers):
                return True
    return False


@dataclass
class Loop:
    header: int
    body: set[int]
    exit: int | None
    parent: "Loop | None" = None


class Structurer:
    def __init__(self, blocks: dict[int, Block], entry: int):
        self.blocks = blocks
        self.entry = entry
        self.succs = {s: [t for t in b.succs if t in blocks] for s, b in blocks.items()}
        self.preds: dict[int, list[int]] = {s: [] for s in blocks}
        for s, ts in self.succs.items():
            for t in ts:
                self.preds[t].append(s)
        self.order = self._rpo()
        self.idom = self._dominators()
        self.ipdom = self._postdominators()
        self.loops = self._loops()
        self.emitted: set[int] = set()
        self.needed_labels: set[int] = set()
        self.ctx: list[tuple[str, object]] = []  # enclosing loops and switches, innermost last

    # ------------------------------------------------------------ graph basics
    def _rpo(self) -> list[int]:
        seen: set[int] = {self.entry}
        order: list[int] = []
        stack = [(self.entry, iter(self.succs.get(self.entry, [])))]
        while stack:
            node, it = stack[-1]
            nxt = next((s for s in it if s not in seen), None)
            if nxt is None:
                order.append(node)
                stack.pop()
            else:
                seen.add(nxt)
                stack.append((nxt, iter(self.succs[nxt])))
        order.reverse()
        return order

    def _dominators(self) -> dict[int, int]:
        index = {n: i for i, n in enumerate(self.order)}
        idom: dict[int, int] = {self.entry: self.entry}

        def intersect(a: int, b: int) -> int:
            while a != b:
                while index[a] > index[b]:
                    a = idom[a]
                while index[b] > index[a]:
                    b = idom[b]
            return a

        changed = True
        while changed:
            changed = False
            for n in self.order[1:]:
                ps = [p for p in self.preds[n] if p in idom and p in index]
                if not ps:
                    continue
                new = ps[0]
                for p in ps[1:]:
                    new = intersect(p, new)
                if idom.get(n) != new:
                    idom[n] = new
                    changed = True
        return idom

    def dominates(self, a: int, b: int) -> bool:
        while True:
            if a == b:
                return True
            parent = self.idom.get(b)
            if parent is None or parent == b:
                return False
            b = parent

    def _postdominators(self) -> dict[int, int]:
        nodes = list(self.order)
        rsucc: dict[int, list[int]] = {n: list(self.preds[n]) for n in nodes}
        rpred: dict[int, list[int]] = {n: list(self.succs[n]) for n in nodes}
        exits = [n for n in nodes if not self.succs[n]]
        rsucc[EXIT] = exits
        rpred[EXIT] = []
        for n in exits:
            rpred[n] = rpred[n] + [EXIT]
        # RPO on the reversed graph from EXIT.
        seen = {EXIT}
        order: list[int] = []
        stack = [(EXIT, iter(rsucc[EXIT]))]
        while stack:
            node, it = stack[-1]
            nxt = next((s for s in it if s not in seen), None)
            if nxt is None:
                order.append(node)
                stack.pop()
            else:
                seen.add(nxt)
                stack.append((nxt, iter(rsucc.get(nxt, []))))
        order.reverse()
        index = {n: i for i, n in enumerate(order)}
        ipdom: dict[int, int] = {EXIT: EXIT}

        def intersect(a: int, b: int) -> int:
            while a != b:
                while index[a] > index[b]:
                    a = ipdom[a]
                while index[b] > index[a]:
                    b = ipdom[b]
            return a

        changed = True
        while changed:
            changed = False
            for n in order[1:]:
                ps = [p for p in rpred.get(n, []) if p in ipdom and p in index]
                if not ps:
                    continue
                new = ps[0]
                for p in ps[1:]:
                    new = intersect(p, new)
                if ipdom.get(n) != new:
                    ipdom[n] = new
                    changed = True
        return ipdom

    def _loops(self) -> dict[int, Loop]:
        bodies: dict[int, set[int]] = {}
        for n in self.order:
            for h in self.succs[n]:
                if self.dominates(h, n):
                    body = bodies.setdefault(h, {h})
                    stack = [n]
                    while stack:
                        x = stack.pop()
                        if x not in body:
                            body.add(x)
                            stack.extend(self.preds[x])
        loops: dict[int, Loop] = {}
        for h, body in bodies.items():
            exits = []
            for b in sorted(body):
                for s in self.succs[b]:
                    if s not in body and s not in exits:
                        exits.append(s)
            exit_node = None
            # Exits that end the function (return/abort) can be inlined in the loop body;
            # prefer an exit through which control continues after the loop.
            pool = [e for e in exits if not self._terminal_from(e, body)] or exits
            if len(pool) == 1:
                exit_node = pool[0]
            elif pool:
                header_exits = [s for s in self.succs[h] if s in pool]
                cand = self.ipdom.get(h)
                if cand in pool:
                    exit_node = cand
                elif header_exits:
                    exit_node = header_exits[0]
                else:
                    exit_node = min(pool)
            loops[h] = Loop(h, body, exit_node)
        return loops

    def _terminal_from(self, n: int, forbidden: set[int], limit: int = 40) -> bool:
        """True when everything reachable from ``n`` is owned by ``n`` and never returns to ``forbidden``."""
        seen: set[int] = set()
        stack = [n]
        while stack:
            x = stack.pop()
            if x in seen:
                continue
            if x in forbidden or not self.dominates(n, x):
                return False
            seen.add(x)
            if len(seen) > limit:
                return False
            stack.extend(self.succs[x])
        return True

    # -------------------------------------------------------------- structuring
    def run(self) -> list[Node]:
        nodes = self.region(self.entry, None, None)
        leftovers = [n for n in self.order if n not in self.emitted]
        for n in leftovers:
            if n not in self.emitted:
                nodes += self.region(n, None, None)
        nodes = self._strip_labels(nodes)
        return self._refine(nodes)

    def region(self, n: int | None, stop: int | None, loop: Loop | None) -> list[Node]:
        out: list[Node] = []
        first = True
        while n is not None and n != stop:
            if loop is not None and n == loop.header and not first:
                out.append(CContinue())
                break
            if loop is not None and n not in loop.body:
                out.extend(self._leave_loop(n, loop))
                break
            first = False
            if n in self.emitted:
                out.append(CGoto(n))
                self.needed_labels.add(n)
                break
            if n in self.loops and (loop is None or loop.header != n):
                lp = self.loops[n]
                out.append(self._loop_node(lp, loop))
                n = lp.exit
                if n is None:
                    break
                continue
            self.emitted.add(n)
            out.append(CLabel(n))
            blk = self.blocks[n]
            branch = blk.stmts[-1] if blk.stmts and isinstance(blk.stmts[-1], Branch) else None
            switch = blk.stmts[-1] if blk.stmts and isinstance(blk.stmts[-1], SwitchStmt) else None
            out += [CStmt(s) for s in blk.stmts if not isinstance(s, (Branch, SwitchStmt))]
            if blk.returns or blk.noreturn or (blk.stmts and isinstance(blk.stmts[-1], Return)):
                break
            succs = self.succs[n]
            if not succs:
                break
            if branch is not None and len(succs) == 2:
                taken, fall = succs[0], succs[1]
                merge = self._merge(n, loop)
                then = self._branch(taken, merge, loop)
                els = self._branch(fall, merge, loop)
                cond = branch.cond
                if not then and els:
                    cond, then, els = negate(cond), els, []
                if then or els:
                    out.append(CIf(cond, then, els))
                n = merge
                continue
            if switch is not None:
                merge = self._merge(n, loop)
                out.append(self._switch_node(switch, merge, loop))
                n = merge
                continue
            if len(succs) > 2 or (len(succs) == 2 and branch is None):
                merge = self._merge(n, loop)
                self.ctx.append(("switch", None))
                cases = [([f"case_{s:x}"], self._branch(s, merge, loop)) for s in succs]
                self.ctx.pop()
                out.append(CSwitch(None, cases))
                n = merge
                continue
            n = succs[0]
        return out

    def _switch_node(self, sw: SwitchStmt, merge: int | None, loop: Loop | None) -> Node:
        index, offset = sw.index, 0
        # switch (x - 10) { case 0: } is switch (x) { case 10: }
        if isinstance(index, Bin) and index.op in ("-", "+") and isinstance(index.b, Const) and index.b.value < 0x10000:
            offset = index.b.value if index.op == "-" else -index.b.value
            index = index.a
        self.ctx.append(("switch", sw))
        cases: list[tuple[list[str], list[Node]]] = []
        for target, values in sorted(sw.cases.items(), key=lambda kv: min(kv[1])):
            if target not in self.blocks:
                continue
            labels = [f"case {v + offset}" for v in sorted(values)]
            if target == sw.default:
                labels.append("default")
            cases.append((labels, self._branch(target, merge, loop)))
        if sw.default is not None and sw.default not in sw.cases and sw.default in self.blocks:
            cases.append((["default"], self._branch(sw.default, merge, loop)))
        self.ctx.pop()
        return CSwitch(index, cases)

    def _leave_loop(self, n: int, loop: Loop) -> list[Node]:
        if n == loop.exit:
            # Inside a switch nested in this loop, C's break would leave the switch instead.
            for kind, obj in reversed(self.ctx):
                if kind == "loop" and obj is loop:
                    break
                if kind == "switch":
                    self.needed_labels.add(n)
                    return [CGoto(n)]
            return [CBreak()]
        if n not in self.emitted:
            forbidden: set[int] = set()
            lp: Loop | None = loop
            while lp is not None:
                forbidden |= lp.body
                if lp.exit is not None:
                    forbidden.add(lp.exit)
                lp = lp.parent
            if self._terminal_from(n, forbidden):
                return self.region(n, None, None)
        self.needed_labels.add(n)
        return [CGoto(n)]

    def _merge(self, n: int, loop: Loop | None) -> int | None:
        m = self.ipdom.get(n)
        if m is None or m == EXIT:
            return None
        if loop is not None and (m not in loop.body or m == loop.header):
            return None
        return m

    def _branch(self, s: int, merge: int | None, loop: Loop | None) -> list[Node]:
        if s == merge:
            return []
        if loop is not None and s == loop.header:
            return [CContinue()]
        if loop is not None and s not in loop.body:
            return self._leave_loop(s, loop)
        return self.region(s, merge, loop)

    def _loop_node(self, lp: Loop, parent: Loop | None) -> Node:
        lp.parent = parent
        self.ctx.append(("loop", lp))
        body = self.region(lp.header, None, lp)
        self.ctx.pop()
        return CLoop("forever", None, body)

    # ---------------------------------------------------------------- cleanup
    def _strip_labels(self, nodes: list[Node]) -> list[Node]:
        out: list[Node] = []
        for n in nodes:
            if isinstance(n, CLabel):
                if n.block in self.needed_labels:
                    out.append(n)
                continue
            if isinstance(n, CIf):
                n.then = self._strip_labels(n.then)
                n.els = self._strip_labels(n.els)
            elif isinstance(n, CLoop):
                n.body = self._strip_labels(n.body)
            elif isinstance(n, CSwitch):
                n.cases = [(c, self._strip_labels(b)) for c, b in n.cases]
            out.append(n)
        return out

    def _refine(self, nodes: list[Node]) -> list[Node]:
        out: list[Node] = []
        for n in nodes:
            if out and _ends_abruptly(out) and not isinstance(n, CLabel):
                continue  # unreachable: nothing jumps here without a label
            if isinstance(n, CIf):
                n.then = self._refine(n.then)
                n.els = self._refine(n.els)
                if not n.then and not n.els:
                    continue
                # if (c) { ...; return/break } else { rest }  ->  if (c) {...}  rest
                if n.els and n.then and _ends_abruptly(n.then):
                    out.append(CIf(n.cond, n.then, []))
                    out.extend(n.els)
                    continue
            elif isinstance(n, CLoop):
                n = self._refine_loop(n)
            elif isinstance(n, CSwitch):
                n.cases = [(c, self._refine(b)) for c, b in n.cases]
            out.append(n)
        return out

    def _refine_loop(self, lp: CLoop) -> CLoop:
        body = self._refine(lp.body)
        while body and isinstance(body[-1], CContinue):
            body.pop()
        # do { ... } while (c)  written as  "...; if (c) continue; break;"
        if len(body) >= 2 and isinstance(body[-1], CBreak) and isinstance(body[-2], CIf) and body[-2].then == [CContinue()] and not body[-2].els:
            return CLoop("do", body[-2].cond, body[:-2])
        if body and isinstance(body[-1], CIf):
            last = body[-1]
            if last.then == [CContinue()] and last.els in ([CBreak()],):
                return CLoop("do", last.cond, body[:-1])
            if last.then == [CBreak()] and last.els in ([], [CContinue()]):
                return CLoop("do", negate(last.cond), body[:-1])
        if len(body) == 2 and isinstance(body[0], CIf) and isinstance(body[1], CBreak) and not body[0].els and body[0].then and isinstance(body[0].then[-1], CContinue):
            return CLoop("while", body[0].cond, body[0].then[:-1])
        # while (c) { ... }
        if body and isinstance(body[0], CIf):
            first = body[0]
            if first.then == [CBreak()] and not first.els:
                return CLoop("while", negate(first.cond), body[1:])
            if first.els == [CBreak()] and len(body) == 1:
                inner = list(first.then)
                while inner and isinstance(inner[-1], CContinue):
                    inner.pop()
                return CLoop("while", first.cond, inner)
        return CLoop("while", Const(1), body)


def _ends_abruptly(nodes: list[Node]) -> bool:
    if not nodes:
        return False
    last = nodes[-1]
    if isinstance(last, (CBreak, CContinue, CGoto)):
        return True
    if isinstance(last, CStmt) and isinstance(last.stmt, Return):
        return True
    if isinstance(last, CIf):
        return bool(last.els) and _ends_abruptly(last.then) and _ends_abruptly(last.els)
    if isinstance(last, CSwitch):
        has_default = any("default" in labels for labels, _ in last.cases)
        return last.index is not None and has_default and all(_ends_abruptly(b) for _, b in last.cases)
    return False


def _never_falls_through(nodes: list[Node]) -> bool:
    return _ends_abruptly(nodes)


def merge_conditions(blocks: dict[int, Block], entry: int) -> int:
    """Fold short-circuit evaluation (``a && b``, ``a || b``) into single branches.

    A block that holds only a branch, has exactly one predecessor, and shares a
    successor with that predecessor is the second half of a compound condition.
    """
    merged = 0
    changed = True
    while changed:
        changed = False
        preds: dict[int, list[int]] = {s: [] for s in blocks}
        for s, b in blocks.items():
            for t in b.succs:
                if t in preds:
                    preds[t].append(s)
        for a_start, a in list(blocks.items()):
            if len(a.succs) != 2 or not a.stmts or not isinstance(a.stmts[-1], Branch):
                continue
            taken, fall = a.succs
            for b_start in (fall, taken):
                if b_start == a_start or b_start == entry or b_start not in blocks:
                    continue
                b = blocks[b_start]
                if preds.get(b_start) != [a_start] or len(b.stmts) != 1 or not isinstance(b.stmts[0], Branch) or len(b.succs) != 2:
                    continue
                c1, c2 = a.stmts[-1].cond, b.stmts[0].cond
                bt, bf = b.succs
                new = None
                if b_start == fall:
                    if bt == taken:
                        new = (Bin("||", c1, c2), [taken, bf])
                    elif bf == taken:
                        new = (Bin("||", c1, negate(c2)), [taken, bt])
                else:
                    if bf == fall:
                        new = (Bin("&&", c1, c2), [bt, fall])
                    elif bt == fall:
                        new = (Bin("&&", c1, negate(c2)), [bf, fall])
                if new is None or new[1][0] == new[1][1]:
                    continue
                a.stmts[-1] = Branch(new[0], a.stmts[-1].addr)
                a.succs = new[1]
                del blocks[b_start]
                merged += 1
                changed = True
                break
            if changed:
                break
    return merged


def fold_switch_defaults(blocks: dict[int, Block]) -> int:
    """Turn the range check in front of a jump table into the switch's default case."""
    preds: dict[int, list[int]] = {s: [] for s in blocks}
    for s, b in blocks.items():
        for t in b.succs:
            if t in preds:
                preds[t].append(s)
    folded = 0
    for start, b in blocks.items():
        if not b.stmts or not isinstance(b.stmts[-1], SwitchStmt) or b.stmts[-1].default is not None:
            continue
        sw = b.stmts[-1]
        ps = preds.get(start, [])
        if len(ps) != 1 or ps[0] == start:
            continue
        p = blocks[ps[0]]
        if len(p.succs) != 2 or not p.stmts or not isinstance(p.stmts[-1], Branch) or start not in p.succs:
            continue
        other = p.succs[0] if p.succs[1] == start else p.succs[1]
        if other == start or not (sw.index.vars() & p.stmts[-1].cond.vars()):
            continue
        p.stmts.pop()
        p.succs = [start]
        sw.default = other
        if other not in b.succs:
            b.succs.append(other)
        folded += 1
    return folded


def structure(blocks: dict[int, Block], entry: int) -> list[Node]:
    fold_switch_defaults(blocks)
    merge_conditions(blocks, entry)
    return Structurer(blocks, entry).run()


def gotos_only(blocks: dict[int, Block], entry: int) -> list[Node]:
    """Fallback: every block labelled, explicit gotos (always correct, never pretty)."""
    out: list[Node] = []
    for start in sorted(blocks):
        b = blocks[start]
        out.append(CLabel(start))
        for s in b.stmts:
            if isinstance(s, Branch):
                taken = b.succs[0] if b.succs else None
                if taken is not None:
                    out.append(CIf(s.cond, [CGoto(taken)]))
            elif isinstance(s, SwitchStmt):
                cases = [([f"case {v}" for v in sorted(vals)], [CGoto(t)]) for t, vals in s.cases.items()]
                if s.default is not None:
                    cases.append((["default"], [CGoto(s.default)]))
                out.append(CSwitch(s.index, cases))
            else:
                out.append(CStmt(s))
        fall = b.succs[-1] if b.succs else None
        if fall is not None and not b.returns:
            out.append(CGoto(fall))
    return out


__all__ = ["structure", "gotos_only", "CStmt", "CIf", "CLoop", "CSwitch", "CBreak", "CContinue", "CGoto", "CLabel", "Node", "Sym"]
