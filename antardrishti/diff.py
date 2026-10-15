"""Function-level binary diffing between two versions of a program."""

from __future__ import annotations

import hashlib
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from .analysis import Analysis


@dataclass
class Features:
    start: int
    name: str
    named: bool
    blocks: int
    edges: int
    insns: int
    exact: str  # hash of the mnemonic sequence (addresses and registers ignored)
    shape: str  # hash of mnemonic + operand kinds
    hist: Counter = field(default_factory=Counter)
    callees: frozenset[str] = frozenset()
    strings: frozenset[str] = frozenset()
    consts: frozenset[int] = frozenset()
    callee_starts: list[int] = field(default_factory=list)


def _operand_kinds(op_str: str) -> str:
    out = []
    for part in op_str.split(","):
        p = part.strip()
        if not p:
            continue
        if "[" in p:
            out.append("m")
        elif p.startswith(("0x", "#", "-")) or p.isdigit():
            out.append("i")
        else:
            out.append("r")
    return "".join(out)


def extract(analysis: Analysis, strings_by_va: dict[int, str]) -> dict[int, Features]:
    feats: dict[int, Features] = {}
    for f in analysis.functions.values():
        insns = analysis.instructions(f)
        mn = [i.mnemonic for i in insns]
        shape = [i.mnemonic + ":" + _operand_kinds(i.op_str) for i in insns]
        callees = set()
        callee_starts = []
        for _at, target, label in sorted(f.calls):
            if label and not label.startswith("sub_"):
                callees.add(label)
            elif target is not None and target in analysis.functions:
                tf = analysis.functions[target]
                if not tf.name.startswith("sub_"):
                    callees.add(tf.name)
                callee_starts.append(target)
        strs = {strings_by_va[r] for _, r in f.data_refs if r in strings_by_va}
        consts = {v for i in insns for v in i.imms if 0x100 < v < 0x100000000 and not analysis.binary.is_mapped(v)}
        feats[f.start] = Features(
            start=f.start,
            name=f.name,
            named=not f.name.startswith("sub_"),
            blocks=len(f.blocks),
            edges=f.edge_count,
            insns=len(insns),
            exact=hashlib.md5(" ".join(mn).encode()).hexdigest(),
            shape=hashlib.md5(" ".join(shape).encode()).hexdigest(),
            hist=Counter(mn),
            callees=frozenset(callees),
            strings=frozenset(strs),
            consts=frozenset(consts),
            callee_starts=callee_starts,
        )
    return feats


def _jaccard(a: frozenset, b: frozenset) -> float:
    if not a and not b:
        return 1.0
    return len(a & b) / len(a | b)


def similarity(a: Features, b: Features) -> float:
    if a.exact == b.exact:
        return 1.0
    keys = set(a.hist) | set(b.hist)
    mins = sum(min(a.hist[k], b.hist[k]) for k in keys)
    maxs = sum(max(a.hist[k], b.hist[k]) for k in keys) or 1
    hist = mins / maxs
    structure = 1 - abs(a.blocks - b.blocks) / max(a.blocks, b.blocks, 1)
    score = 0.5 * hist + 0.2 * structure + 0.15 * _jaccard(a.callees, b.callees) + 0.15 * _jaccard(a.strings, b.strings)
    return round(min(score, 0.999), 3)


def diff(old: Analysis, old_strings: dict[int, str], new: Analysis, new_strings: dict[int, str], limit: int = 200, threshold: float = 0.55) -> dict[str, Any]:
    fa = extract(old, old_strings)
    fb = extract(new, new_strings)
    matches: dict[int, tuple[int, str]] = {}  # old start -> (new start, method)
    used_b: set[int] = set()

    def link(a: int, b: int, method: str) -> None:
        matches[a] = (b, method)
        used_b.add(b)

    # 1. Unique meaningful names.
    by_name_b: dict[str, list[int]] = {}
    for s, f in fb.items():
        if f.named:
            by_name_b.setdefault(f.name, []).append(s)
    for s, f in fa.items():
        cands = by_name_b.get(f.name) if f.named else None
        if cands and len(cands) == 1 and cands[0] not in used_b:
            link(s, cands[0], "name")

    # 2. Unique exact instruction sequences, then unique operand shapes.
    for attr, method in (("exact", "identical_code"), ("shape", "code_shape")):
        idx_a: dict[str, list[int]] = {}
        idx_b: dict[str, list[int]] = {}
        for s, f in fa.items():
            if s not in matches and f.insns >= 4:
                idx_a.setdefault(getattr(f, attr), []).append(s)
        for s, f in fb.items():
            if s not in used_b and f.insns >= 4:
                idx_b.setdefault(getattr(f, attr), []).append(s)
        for key, la in idx_a.items():
            lb = idx_b.get(key)
            if lb and len(la) == 1 and len(lb) == 1:
                link(la[0], lb[0], method)

    # 3. Unique string-reference sets.
    idx_b2: dict[frozenset, list[int]] = {}
    for s, f in fb.items():
        if s not in used_b and len(f.strings) >= 2:
            idx_b2.setdefault(f.strings, []).append(s)
    idx_a2: dict[frozenset, list[int]] = {}
    for s, f in fa.items():
        if s not in matches and len(f.strings) >= 2:
            idx_a2.setdefault(f.strings, []).append(s)
    for key, la in idx_a2.items():
        lb = idx_b2.get(key)
        if lb and len(la) == 1 and len(lb) == 1:
            link(la[0], lb[0], "string_references")

    # 4. Call-graph propagation from matched pairs.
    for _round in range(3):
        progress = False
        for a, (b, _m) in list(matches.items()):
            ca = [c for c in fa[a].callee_starts if c not in matches]
            cb = [c for c in fb[b].callee_starts if c not in used_b]
            if not ca or not cb:
                continue
            for x in ca:
                best, best_s = None, threshold
                for y in cb:
                    if y in used_b:
                        continue
                    sc = similarity(fa[x], fb[y])
                    if sc > best_s:
                        best, best_s = y, sc
                if best is not None and x not in matches:
                    link(x, best, "call_graph")
                    progress = True
        if not progress:
            break

    # 5. Greedy best similarity among the rest (size-bucketed to stay fast).
    rest_a = [s for s in fa if s not in matches and fa[s].insns >= 6]
    rest_b = [s for s in fb if s not in used_b and fb[s].insns >= 6]
    rest_b.sort(key=lambda s: fb[s].insns)
    sizes_b = [fb[s].insns for s in rest_b]
    import bisect

    pairs: list[tuple[float, int, int]] = []
    for a in rest_a:
        n = fa[a].insns
        lo = bisect.bisect_left(sizes_b, int(n * 0.7))
        hi = bisect.bisect_right(sizes_b, int(n * 1.3) + 1)
        for b in rest_b[lo:hi][:400]:
            sc = similarity(fa[a], fb[b])
            if sc >= threshold:
                pairs.append((sc, a, b))
    pairs.sort(reverse=True)
    for sc, a, b in pairs:
        if a not in matches and b not in used_b:
            link(a, b, "similarity")

    identical, changed = [], []
    for a, (b, method) in matches.items():
        A, B = fa[a], fb[b]
        sc = similarity(A, B)
        entry = {"old": {"name": A.name, "address": a}, "new": {"name": B.name, "address": b}, "similarity": sc, "matched_by": method}
        if A.exact == B.exact and A.callees == B.callees and A.strings == B.strings and A.consts == B.consts:
            identical.append(entry)
            continue
        entry["delta"] = {
            "instructions": B.insns - A.insns,
            "blocks": B.blocks - A.blocks,
            "added_calls": sorted(B.callees - A.callees)[:20],
            "removed_calls": sorted(A.callees - B.callees)[:20],
            "added_strings": sorted(B.strings - A.strings)[:20],
            "removed_strings": sorted(A.strings - B.strings)[:20],
            "added_constants": [hex(c) for c in sorted(B.consts - A.consts)[:20]],
        }
        changed.append(entry)
    changed.sort(key=lambda e: e["similarity"])
    added = [{"name": fb[s].name, "address": s, "instructions": fb[s].insns} for s in sorted(fb) if s not in used_b]
    removed = [{"name": fa[s].name, "address": s, "instructions": fa[s].insns} for s in sorted(fa) if s not in matches]
    added.sort(key=lambda e: -e["instructions"])
    removed.sort(key=lambda e: -e["instructions"])
    return {
        "summary": {
            "old_functions": len(fa),
            "new_functions": len(fb),
            "matched": len(matches),
            "identical": len(identical),
            "changed": len(changed),
            "added": len(added),
            "removed": len(removed),
        },
        "changed": changed[:limit],
        "added": added[:limit],
        "removed": removed[:limit],
        "truncated": len(changed) > limit or len(added) > limit or len(removed) > limit,
    }
