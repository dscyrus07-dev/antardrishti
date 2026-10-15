"""Function discovery, control-flow graphs and cross-references.

The analyzer works in passes:

1. Seed function starts from every trustworthy source the format offers
   (entry point, exports, symbols, PE exception table, TLS callbacks,
   ELF init arrays, Mach-O LC_FUNCTION_STARTS).
2. Recursive descent per function, following direct calls to new functions,
   resolving import thunks, simple jump tables, and non-returning calls.
3. Non-returning functions are propagated to a fixed point so callers stop
   falling through into unrelated bytes.
4. Gaps in executable sections are scanned for known prologues and for code
   pointers found in data (vtables, callbacks).

Only block boundaries, edges, calls and references are retained; instructions
are re-disassembled on demand, which keeps memory flat for large binaries and
makes results trivially cacheable.
"""

from __future__ import annotations

import bisect
import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Iterator


from .binary import Binary
from .disasm import CALL, CJMP, HALT, ICALL, IJMP, JMP, RET, SEQ, TERMINATORS, Disassembler, Insn

NORETURN_IMPORTS = frozenset(
    {
        "ExitProcess", "ExitThread", "FatalExit", "FatalAppExitA", "FatalAppExitW", "RaiseFailFastException",
        "RtlExitUserProcess", "RtlExitUserThread", "RtlFailFast", "RtlRaiseStatus", "NtTerminateProcess",
        "exit", "_exit", "_Exit", "abort", "quick_exit", "__stack_chk_fail", "__stack_chk_fail_local",
        "__assert_fail", "__assert_rtn", "_assert", "_wassert", "__fortify_fail", "__chk_fail", "longjmp",
        "_longjmp", "siglongjmp", "__longjmp_chk", "_CxxThrowException", "__cxa_throw", "__cxa_rethrow",
        "__cxa_bad_cast", "__cxa_bad_typeid", "__cxa_pure_virtual", "_ZSt9terminatev", "__libc_start_main",
        "_invalid_parameter_noinfo_noreturn", "__report_gsfailure", "__fastfail", "pthread_exit", "err",
        "errx", "verr", "verrx", "_ZSt20__throw_length_errorPKc", "_ZSt17__throw_bad_allocv",
        "_ZSt19__throw_logic_errorPKc", "_ZSt20__throw_out_of_rangePKc", "_ZSt24__throw_out_of_range_fmtPKcz",
        "_ZSt16__throw_bad_castv", "objc_exception_throw", "swift_unexpectedError", "_Unwind_Resume",
    }
)

# Byte prologues used for gap scanning: (arch family, regex, alignment)
_PROLOGUES: dict[str, list[bytes]] = {
    "x64": [
        rb"\x48\x89\x5c\x24.", rb"\x48\x89\x4c\x24.", rb"\x48\x89\x54\x24.", rb"\x48\x83\xec.", rb"\x48\x81\xec",
        rb"\x40[\x53\x55\x56\x57]", rb"\x55\x48\x89\xe5", rb"\x48\x8b\xc4", rb"\xf3\x0f\x1e\xfa", rb"\x41[\x54-\x57]",
        rb"\x4c\x89\x44\x24.", rb"\x48\x89\x74\x24.", rb"\x48\x89\x6c\x24.",
    ],
    "x86": [rb"\x55\x8b\xec", rb"\x55\x89\xe5", rb"\x8b\xff\x55\x8b\xec", rb"\x83\xec.", rb"\x53\x56\x57"],
    "arm64": [rb"\xfd\x7b.\xa9", rb".[\x03-\x43]\x00\xd1", rb"\x7f\x23\x03\xd5", rb"\x3f\x23\x03\xd5", rb"\xfe\x0f\x1f\xf8"],
}


@dataclass(slots=True)
class Block:
    start: int
    end: int
    succs: list[int]
    term: str  # flow kind of the last instruction (or "fall" when split by a leader)
    insn_count: int = 0

    @property
    def size(self) -> int:
        return self.end - self.start


@dataclass
class Function:
    start: int
    name: str
    source: str
    blocks: dict[int, Block] = field(default_factory=dict)
    calls: list[tuple[int, int | None, str | None]] = field(default_factory=list)  # (insn, target, import label)
    data_refs: list[tuple[int, int]] = field(default_factory=list)  # (insn, referenced address)
    is_thunk: bool = False
    thunk_to: str | None = None
    noreturn: bool = False
    unresolved_jumps: int = 0
    switches: dict[int, list[int]] = field(default_factory=dict)  # table jump address -> target per case value

    @property
    def size(self) -> int:
        return sum(b.size for b in self.blocks.values())

    @property
    def end(self) -> int:
        return max((b.end for b in self.blocks.values()), default=self.start)

    @property
    def insn_count(self) -> int:
        return sum(b.insn_count for b in self.blocks.values())

    @property
    def edge_count(self) -> int:
        return sum(len(b.succs) for b in self.blocks.values())

    @property
    def cyclomatic(self) -> int:
        return max(1, self.edge_count - len(self.blocks) + 2)

    def contains(self, va: int) -> bool:
        for b in self.blocks.values():
            if b.start <= va < b.end:
                return True
        return False

    def to_dict(self) -> dict[str, Any]:
        return {
            "start": self.start,
            "name": self.name,
            "source": self.source,
            "blocks": [[b.start, b.end, b.succs, b.term, b.insn_count] for b in self.blocks.values()],
            "calls": [list(c) for c in self.calls],
            "data_refs": [list(r) for r in self.data_refs],
            "is_thunk": self.is_thunk,
            "thunk_to": self.thunk_to,
            "noreturn": self.noreturn,
            "unresolved_jumps": self.unresolved_jumps,
            "switches": {str(k): v for k, v in self.switches.items()},
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Function":
        f = cls(d["start"], d["name"], d["source"])
        f.blocks = {b[0]: Block(b[0], b[1], list(b[2]), b[3], b[4]) for b in d["blocks"]}
        f.calls = [tuple(c) for c in d["calls"]]  # type: ignore[misc]
        f.data_refs = [tuple(r) for r in d["data_refs"]]  # type: ignore[misc]
        f.is_thunk, f.thunk_to, f.noreturn = d["is_thunk"], d["thunk_to"], d["noreturn"]
        f.unresolved_jumps = d.get("unresolved_jumps", 0)
        f.switches = {int(k): v for k, v in d.get("switches", {}).items()}
        return f


@dataclass
class Xref:
    frm: int  # instruction address
    to: int
    kind: str  # call | jump | tail | data | string


class Analysis:
    """Results of analyzing one binary: functions, xrefs and lookups."""

    def __init__(self, binary: Binary, functions: dict[int, Function], stats: dict[str, Any]):
        self.binary = binary
        self.functions = functions
        self.stats = stats
        self.disassembler = Disassembler(binary.arch if binary.arch != "unknown" else "x64", binary.endian)
        self._index_built = False

    # ------------------------------------------------------------------ indexes
    def _build_index(self) -> None:
        if self._index_built:
            return
        ranges: list[tuple[int, int, int]] = []
        for f in self.functions.values():
            for b in f.blocks.values():
                ranges.append((b.start, b.end, f.start))
        ranges.sort()
        self._range_starts = [r[0] for r in ranges]
        self._ranges = ranges
        xrefs_to: dict[int, list[Xref]] = defaultdict(list)
        xrefs_from: dict[int, list[Xref]] = defaultdict(list)
        callers: dict[int, set[int]] = defaultdict(set)
        for f in self.functions.values():
            for at, target, _label in f.calls:
                if target is None:
                    continue
                x = Xref(at, target, "call")
                xrefs_to[target].append(x)
                xrefs_from[at].append(x)
                callers[target].add(f.start)
            for at, target in f.data_refs:
                x = Xref(at, target, "data")
                xrefs_to[target].append(x)
                xrefs_from[at].append(x)
        self.xrefs_to = xrefs_to
        self.xrefs_from = xrefs_from
        self.callers = callers
        self._name_index = {f.name: f.start for f in self.functions.values()}
        self._index_built = True

    def invalidate(self) -> None:
        self._index_built = False

    def function_at(self, va: int) -> Function | None:
        """Function whose body contains ``va`` (or starts there)."""
        if va in self.functions:
            return self.functions[va]
        self._build_index()
        i = bisect.bisect_right(self._range_starts, va) - 1
        # Blocks never exceed a few KiB, so a short backwards scan suffices.
        for j in range(i, max(-1, i - 64), -1):
            start, end, fstart = self._ranges[j]
            if start <= va < end:
                return self.functions.get(fstart)
        return None

    def resolve(self, ref: str | int) -> int | None:
        """Resolve a function name, hex/decimal address, or symbol to an address."""
        self._build_index()
        if isinstance(ref, int):
            return ref
        ref = ref.strip()
        if ref in self._name_index:
            return self._name_index[ref]
        for imp in self.binary.imports:
            if imp.name == ref and imp.slot is not None:
                return imp.slot
        for va, name in self.binary.names_by_va.items():
            if name == ref:
                return va
        m = re.fullmatch(r"(?:sub_|loc_|0x)?([0-9a-fA-F]+)h?", ref)
        if m:
            try:
                return int(m.group(1), 16)
            except ValueError:
                return None
        return None

    def callees(self, f: Function) -> list[tuple[int, int | None, str]]:
        out = []
        for at, target, label in f.calls:
            name = label
            if target is not None and target in self.functions:
                name = self.functions[target].name
            out.append((at, target, name or (f"sub_{target:x}" if target is not None else "<indirect>")))
        return out

    def callers_of(self, va: int) -> list[Function]:
        self._build_index()
        return [self.functions[s] for s in sorted(self.callers.get(va, ())) if s in self.functions]

    def instructions(self, f: Function, detail: bool = False) -> list[Insn]:
        out: list[Insn] = []
        for b in sorted(f.blocks.values(), key=lambda b: b.start):
            out.extend(self.block_instructions(b, detail))
        return out

    def block_instructions(self, b: Block, detail: bool = True) -> list[Insn]:
        """Instructions of a block; ``detail=True`` keeps capstone operand structures (for lifting)."""
        code = self.binary.read(b.start, b.end - b.start)
        if detail:
            return list(self.disassembler.disasm(code, b.start))
        return list(self.disassembler.fast(code, b.start))

    def name_of(self, va: int) -> str | None:
        f = self.functions.get(va)
        if f is not None:
            return f.name
        imp = self.binary.import_by_slot.get(va)
        if imp is not None:
            return imp.name
        return self.binary.names_by_va.get(va)

    def to_dict(self) -> dict[str, Any]:
        return {"functions": [f.to_dict() for f in self.functions.values()], "stats": self.stats}

    @classmethod
    def from_dict(cls, binary: Binary, d: dict[str, Any]) -> "Analysis":
        funcs = {fd["start"]: Function.from_dict(fd) for fd in d["functions"]}
        return cls(binary, funcs, d.get("stats", {}))


class Analyzer:
    """Builds an :class:`Analysis` for a binary."""

    def __init__(self, binary: Binary, *, max_functions: int = 200_000, gap_scan: bool = True, time_budget: float | None = None, signatures: Any = None):
        self.b = binary
        self.signatures = signatures  # antardrishti.signatures.Matcher, optional
        self.sig_names: dict[int, tuple[str, str, list[str]]] = {}
        arch = binary.arch if binary.arch != "unknown" else "x64"
        self.dis = Disassembler(arch, binary.endian)
        self.max_functions = max_functions
        self.gap_scan = gap_scan
        self.time_budget = time_budget
        self.functions: dict[int, Function] = {}
        self.known_starts: dict[int, str] = {}
        self.noreturn: set[int] = set()
        self.decode_cache: dict[int, Insn | None] = {}
        self._exec_ranges = sorted((s.va, s.end) for s in binary.sections if s.executable)
        self._exec_starts = [r[0] for r in self._exec_ranges]

    # ----------------------------------------------------------------- helpers
    def _is_exec(self, va: int) -> bool:
        i = bisect.bisect_right(self._exec_starts, va) - 1
        return i >= 0 and self._exec_ranges[i][0] <= va < self._exec_ranges[i][1]

    def _decode_run(self, va: int, limit: int = 48) -> Iterator[Insn]:
        """Decode instructions linearly from ``va`` until bytes run out.

        Capstone decodes a whole buffer at once, and most runs end after a few
        instructions, so the window starts small and grows only when needed.
        """
        while True:
            code = self.b.read(va, limit)
            if not code:
                return
            produced = False
            limit = min(limit * 4, 1024)
            for insn in self.dis.fast(code, va):
                produced = True
                yield insn
                va = insn.end
            if not produced:
                return

    def _import_for_slot(self, slot: int | None) -> str | None:
        if slot is None:
            return None
        imp = self.b.import_by_slot.get(slot)
        return imp.name if imp else None

    def _is_noreturn_target(self, target: int | None, label: str | None) -> bool:
        if label and (label in NORETURN_IMPORTS or label.lstrip("_") in NORETURN_IMPORTS):
            return True
        if target is None:
            return False
        if target in self.noreturn:
            return True
        # The callee may be an import stub (PLT, __stubs, jmp [IAT]) not explored yet:
        # peek at it so code after a call to exit()/abort() is not treated as reachable.
        name = self._stub_import(target)
        if name and (name in NORETURN_IMPORTS or name.lstrip("_") in NORETURN_IMPORTS):
            self.noreturn.add(target)
            return True
        return False

    def _stub_import(self, va: int) -> str | None:
        cache = self.__dict__.setdefault("_stub_cache", {})
        if va in cache:
            return cache[va]
        name = None
        adrp: dict[str, int] = {}
        for i, insn in enumerate(self.dis.fast(self.b.read(va, 24), va)):
            ref = self._arm64_ref(insn, adrp) if self.dis.family == "arm64" else insn.mem_ref
            if ref is not None and ref in self.b.import_by_slot:
                name = self.b.import_by_slot[ref].name
            if insn.flow != SEQ or i >= 4:
                if insn.flow != IJMP:
                    name = None
                break
        cache[va] = name
        return name

    # ------------------------------------------------------------------- driver
    def run(self) -> Analysis:
        t0 = time.perf_counter()
        source_rank = {"entry": 0, "export": 1, "symbol": 2, "exception_table": 3, "tls_callback": 3, "init_array": 3, "function_starts": 3}
        for va, source in sorted(self.b.function_hints, key=lambda h: source_rank.get(h[1], 9)):
            if self._is_exec(va) and va not in self.known_starts:
                self.known_starts[va] = source

        queue: deque[int] = deque(sorted(self.known_starts))
        self._drain(queue)
        self._apply_signatures()

        # Non-returning propagation to a fixed point.
        for _ in range(4):
            newly = {s for s, f in self.functions.items() if s not in self.noreturn and self._looks_noreturn(f)}
            if not newly:
                break
            self.noreturn |= newly
            for s in newly:
                self.functions[s].noreturn = True
            affected = [f.start for f in self.functions.values() if any(t in newly for _, t, _ in f.calls)]
            for s in affected:
                self._explore(s, self.functions[s].source, replace=True)

        scanned = 0
        if self.gap_scan and not self._over_budget(t0):
            scanned = self._scan_gaps(queue)
            self._apply_signatures()

        self._name_functions()
        self._name_stdio_wrappers()
        self._find_main()
        stats = {
            "functions": len(self.functions),
            "from_gap_scan": scanned,
            "instructions": sum(f.insn_count for f in self.functions.values()),
            "code_bytes_covered": self._covered().total(),
            "code_bytes_total": sum(s.raw_size for s in self.b.sections if s.executable),
            "seconds": round(time.perf_counter() - t0, 3),
            "truncated": len(self.functions) >= self.max_functions,
        }
        return Analysis(self.b, self.functions, stats)

    def _over_budget(self, t0: float) -> bool:
        return self.time_budget is not None and time.perf_counter() - t0 > self.time_budget

    def _drain(self, queue: deque[int]) -> None:
        while queue and len(self.functions) < self.max_functions:
            start = queue.popleft()
            if start in self.functions:
                continue
            f = self._explore(start, self.known_starts.get(start, "call"))
            if f is None:
                continue
            for _, target, _ in f.calls:
                if target is not None and target not in self.functions and self._is_exec(target):
                    if target not in self.known_starts:
                        self.known_starts[target] = "call"
                    queue.append(target)

    # --------------------------------------------------------------- explore
    def _explore(self, start: int, source: str, replace: bool = False) -> Function | None:
        if not self._is_exec(start):
            return None
        insns: dict[int, Insn] = {}
        self._cur_insns = insns
        self._cur_switches: dict[int, list[int]] = {}
        leaders: set[int] = {start}
        succ_override: dict[int, list[int]] = {}
        calls: list[tuple[int, int | None, str | None]] = []
        data_refs: list[tuple[int, int]] = []
        unresolved = 0
        stack = [start]
        budget = 200_000
        arm64 = self.dis.family == "arm64"

        while stack and budget > 0:
            addr = stack.pop()
            if addr in insns:
                continue
            history: deque[Insn] = deque(maxlen=12)
            adrp: dict[int, int] = {}
            pending_delay: Insn | None = None
            for insn in self._decode_run(addr):
                budget -= 1
                if insn.address in insns:
                    break
                if not self._is_exec(insn.address):
                    break
                insns[insn.address] = insn
                history.append(insn)
                ref = insn.mem_ref
                if arm64:
                    ref = self._arm64_ref(insn, adrp) or ref
                if ref is not None and self.b.is_mapped(ref):
                    data_refs.append((insn.address, ref))
                elif insn.flow == SEQ:
                    for imm in insn.imms:
                        if imm > 0x1000 and self.b.is_mapped(imm):
                            data_refs.append((insn.address, imm))
                            break

                if pending_delay is not None:
                    # Delay-slot instruction executed; now apply the branch decision.
                    insn, pending_delay = pending_delay, None
                    stop = self._apply_flow(insn, start, stack, leaders, calls, history, succ_override, ref_end=insns_end(insns, insn))
                    if stop:
                        break
                    continue
                if insn.flow != SEQ and self.dis.has_delay_slot:
                    pending_delay = insn
                    continue
                stop = self._apply_flow(insn, start, stack, leaders, calls, history, succ_override)
                if stop == "unresolved":
                    unresolved += 1
                if stop:
                    break

        if not insns:
            return None
        f = Function(start, "", source)
        f.calls = calls
        f.data_refs = data_refs
        f.unresolved_jumps = unresolved
        f.switches = dict(self._cur_switches)
        f.blocks = self._build_blocks(insns, leaders, succ_override)
        self._detect_thunk(f, insns)
        if replace or start not in self.functions:
            self.functions[start] = f
        return f

    def _apply_flow(self, insn: Insn, fstart: int, stack: list[int], leaders: set[int], calls: list, history: deque, succ_override: dict, ref_end: int | None = None) -> str | bool:
        nxt = ref_end if ref_end is not None else insn.end
        flow = insn.flow
        if flow == CALL:
            label = None
            target = insn.target
            calls.append((insn.address, target, label))
            if self._is_noreturn_target(target, label):
                return True
            return False
        if flow == ICALL:
            label = self._import_for_slot(insn.mem_ref)
            target = None if label or insn.mem_ref is None else self._static_pointer(insn.mem_ref)
            calls.append((insn.address, target, label))
            if label and self._is_noreturn_target(None, label):
                return True
            return False
        if flow == JMP:
            t = insn.target
            if t is None:
                return True
            if t != fstart and t in self.known_starts and t not in leaders:
                calls.append((insn.address, t, None))  # tail call
                return True
            if not self._is_exec(t):
                return True
            leaders.add(t)
            stack.append(t)
            return True
        if flow == CJMP:
            t = insn.target
            leaders.add(nxt)
            if t is not None and self._is_exec(t):
                leaders.add(t)
                stack.append(t)
            stack.append(nxt)
            return True
        if flow == IJMP:
            label = self._import_for_slot(insn.mem_ref)
            if label:
                calls.append((insn.address, None, label))  # tail call through import
                return True
            entries = self._jump_table(insn, history, self._cur_insns)
            if entries:
                targets = sorted(set(entries))
                self._cur_switches[insn.address] = entries
                succ_override[insn.address] = targets
                for t in targets:
                    leaders.add(t)
                    stack.append(t)
                return True
            if insn.mem_ref is not None:
                # Tail call through a stored pointer; the static value is reported when trustworthy.
                calls.append((insn.address, self._static_pointer(insn.mem_ref), None))
                return True
            return "unresolved"
        if flow in (RET, HALT):
            return True
        return False

    def _static_pointer(self, slot: int) -> int | None:
        """Code pointer stored at ``slot`` in read-only data, if any."""
        sec = self.b.section_at(slot)
        if sec is None or sec.writable:
            return None
        value = self.b.read_pointer(slot)
        return value if value and self._is_exec(value) else None

    def _arm64_ref(self, insn: Insn, adrp: dict[str, int]) -> int | None:
        """Track ``adrp`` page bases per register and resolve the address they form."""
        mn = insn.mnemonic
        ops = insn.op_str
        dest = ops.split(",", 1)[0].strip()
        if mn == "adrp":
            if insn.imms:
                adrp[_xreg(dest)] = insn.imms[-1]
            return None
        if mn == "adr":
            return insn.imms[-1] if insn.imms else None
        if mn == "add":
            m = _A64_ADD_IMM.match(ops)
            if m and _xreg(m.group(2)) in adrp:
                val = adrp[_xreg(m.group(2))] + (_int(m.group(3)) or 0)
                adrp[_xreg(m.group(1))] = val
                return val
        if mn.startswith(("ldr", "str", "ldp", "stp", "ldur", "stur")):
            m = _A64_MEM.search(ops)
            if m and _xreg(m.group(1)) in adrp:
                ref = adrp[_xreg(m.group(1))] + (_int(m.group(2)) or 0 if m.group(2) else 0)
                if not mn.startswith(("str", "stp", "stur")):
                    adrp.pop(_xreg(dest), None)
                return ref
        if dest and mn not in ("cmp", "cmn", "tst") and not mn.startswith(("str", "stp", "stur", "b", "cb", "tb")):
            adrp.pop(_xreg(dest), None)
        return None

    def _bound_before(self, addr: int, insns: dict[int, Insn]) -> int | None:
        """Case count from the range check (cmp idx, N; ja default) preceding a table jump."""
        prior = sorted(a for a in insns if addr - 64 <= a < addr)
        for a in reversed(prior):
            h = insns[a]
            if h.mnemonic == "cmp" and h.imms:
                nxt = insns.get(h.end)
                if nxt is not None and nxt.mnemonic in ("ja", "jae", "jbe", "jb", "jg", "jge"):
                    return h.imms[-1] + (0 if nxt.mnemonic in ("jae", "jb") else 1)
                return h.imms[-1] + 1
        return None

    def _jump_table(self, insn: Insn, history: deque, insns: dict[int, Insn] | None = None) -> list[int]:
        """Targets of a table jump, ordered by case value (entry i is case i)."""
        if self.dis.family == "arm64":
            return self._arm64_jump_table(insn, history, insns or {})
        if self.dis.family != "x86":
            return []
        ptr = self.b.pointer_size
        hist = list(history)
        bound = self._bound_before(insn.address, insns or {h.address: h for h in hist})
        limit = min(bound or 512, 2048)
        targets: list[int] = []

        def valid(t: int) -> bool:
            return self._is_exec(t)

        # x86-32: jmp dword ptr [reg*4 + table], optionally through a byte index table.
        if insn.mem_ref is not None and self.b.bits == 32:
            index_table = None
            for h in reversed(hist[:-1]):
                if h.mnemonic == "movzx" and "byte ptr" in h.op_str and h.mem_ref is not None:
                    index_table = h.mem_ref
                    break
            if index_table is not None and bound:
                for v in range(bound):
                    slot = self.b.read_uint(index_table + v, 1)
                    t = self.b.read_pointer(insn.mem_ref + (slot or 0) * ptr) if slot is not None else None
                    if t is None or not valid(t):
                        return targets
                    targets.append(t)
                return targets
            for i in range(limit):
                t = self.b.read_pointer(insn.mem_ref + i * ptr)
                if t is None or not valid(t):
                    break
                targets.append(t)
            return targets

        # x64: jmp reg, after a 32-bit table load relative to a base register.
        # Rare enough that re-decoding the window with full operand detail is cheap.
        hist = [d for h in hist if (d := self.dis.one(self.b.read(h.address, h.size), h.address)) is not None]
        if not hist:
            return []
        ci = hist[-1].detail
        if not ci.operands or ci.operands[0].type != 1:  # X86_OP_REG
            return []
        lea_values: dict[int, int] = {}
        load = None
        for h in hist[:-1]:
            hci = h.detail
            if h.mnemonic == "lea" and h.mem_ref is not None and hci.operands[0].type == 1:
                lea_values[hci.operands[0].reg] = h.mem_ref
            elif h.mnemonic in ("mov", "movsxd") and len(hci.operands) == 2 and hci.operands[1].type == 3:
                m = hci.operands[1].mem
                if m.index != 0 and m.scale == 4 and m.base in lea_values:
                    load = (lea_values[m.base], m.disp)
                elif m.index != 0 and m.scale == 4 and m.base != 0 and m.disp:
                    load = (self.b.image_base, m.disp)  # base register holds the image base
        if load is None:
            return []
        base, disp = load
        table = base + disp
        for i in range(limit):
            raw = self.b.read_uint(table + i * 4, 4)
            if raw is None:
                break
            if base == self.b.image_base and disp:
                t = self.b.image_base + raw
            else:
                t = table + (raw - (1 << 32) if raw & 0x80000000 else raw)
            if not valid(t):
                break
            targets.append(t)
        return targets

    def _arm64_jump_table(self, insn: Insn, history: deque, insns: dict[int, Insn]) -> list[int]:
        """AArch64 tables: ldr{b,h,sw} entry from an adrp/add table, scaled and added to an adr base."""
        hist = list(history)
        adrp: dict[str, int] = {}
        table = base = None
        entry_size = 0
        signed = False
        shift = 2
        for h in hist[:-1]:
            ref = self._arm64_ref(h, adrp)
            dest = h.op_str.split(",", 1)[0].strip()
            if h.mnemonic == "adr" and h.imms:
                base = h.imms[-1]
            elif h.mnemonic in ("ldrb", "ldrh", "ldrsw", "ldrsb", "ldrsh") and "[" in h.op_str:
                m = _A64_MEM_INDEX.search(h.op_str)
                if m and _xreg(m.group(1)) in adrp:
                    table = adrp[_xreg(m.group(1))]
                    entry_size = {"ldrb": 1, "ldrsb": 1, "ldrh": 2, "ldrsh": 2, "ldrsw": 4}[h.mnemonic]
                    signed = h.mnemonic.startswith("ldrs")
            elif h.mnemonic == "add" and ", lsl #" in h.op_str and base is not None:
                shift = _int(h.op_str.rsplit("#", 1)[1]) or 0
            elif ref is not None and h.mnemonic == "add":
                adrp[_xreg(dest)] = ref
        if table is None:
            return []
        bound = self._bound_before_arm64(insn.address, insns) or 0
        if not bound:
            return []
        targets = []
        for v in range(min(bound, 2048)):
            raw = self.b.read_uint(table + v * entry_size, entry_size)
            if raw is None:
                return []
            if signed and raw >> (entry_size * 8 - 1):
                raw -= 1 << (entry_size * 8)
            t = (base if base is not None and entry_size < 4 else table) + (raw << shift if entry_size < 4 else raw)
            if not self._is_exec(t):
                return []
            targets.append(t)
        return targets

    def _bound_before_arm64(self, addr: int, insns: dict[int, Insn]) -> int | None:
        prior = sorted(a for a in insns if addr - 96 <= a < addr)
        for a in reversed(prior):
            h = insns[a]
            if h.mnemonic == "cmp" and h.imms:
                nxt = insns.get(h.end)
                if nxt is not None and nxt.mnemonic in ("b.hs", "b.lo", "b.cs", "b.cc"):
                    return h.imms[-1]
                return h.imms[-1] + 1
        return None

    def _build_blocks(self, insns: dict[int, Insn], leaders: set[int], succ_override: dict[int, list[int]]) -> dict[int, Block]:
        addrs = sorted(insns)
        blocks: dict[int, Block] = {}
        cur_start: int | None = None
        count = 0
        delay = self.dis.has_delay_slot
        branch_pending: Insn | None = None
        for idx, a in enumerate(addrs):
            insn = insns[a]
            if cur_start is None:
                cur_start, count = a, 0
            count += 1
            nxt_addr = addrs[idx + 1] if idx + 1 < len(addrs) else None
            ender: Insn | None = None
            if delay and branch_pending is not None:
                ender, branch_pending = branch_pending, None
            elif delay and insn.flow in TERMINATORS:
                branch_pending = insn
            elif insn.flow in TERMINATORS:
                ender = insn
            contiguous = nxt_addr == insn.end
            if ender is not None or not contiguous or (nxt_addr in leaders):
                if ender is not None:
                    succs = self._succs(ender, insn.end, insns, succ_override)
                    term = ender.flow
                elif contiguous:
                    succs, term = [insn.end], "fall"
                else:
                    succs, term = [], insn.flow if insn.flow != SEQ else "stop"
                    if insn.flow == CALL:
                        term = "noreturn_call"
                blocks[cur_start] = Block(cur_start, insn.end, succs, term, count)
                cur_start = None
        return blocks

    def _succs(self, insn: Insn, fall: int, insns: dict[int, Insn], succ_override: dict[int, list[int]]) -> list[int]:
        if insn.address in succ_override:
            return list(succ_override[insn.address])
        if insn.flow == CJMP:
            out = []
            if insn.target is not None and insn.target in insns:
                out.append(insn.target)
            if fall in insns:
                out.append(fall)
            return out
        if insn.flow == JMP and insn.target is not None and insn.target in insns:
            return [insn.target]
        return []

    def _detect_thunk(self, f: Function, insns: dict[int, Insn]) -> None:
        if len(insns) > 4:
            return
        ordered = [insns[a] for a in sorted(insns)]
        last = ordered[-1]
        if last.flow == IJMP:
            slot = last.mem_ref
            if slot is None:
                for at, ref in f.data_refs:
                    if ref in self.b.import_by_slot:
                        slot = ref
            name = self._import_for_slot(slot)
            if name:
                f.is_thunk = True
                imp = self.b.import_by_slot[slot]  # type: ignore[index]
                f.thunk_to = f"{imp.library}!{name}" if imp.library else name
                if name in NORETURN_IMPORTS:
                    f.noreturn = True
                    self.noreturn.add(f.start)
        elif last.flow == JMP and len(ordered) == 1 and last.target is not None:
            f.is_thunk = True
            f.thunk_to = f"sub_{last.target:x}"

    def _looks_noreturn(self, f: Function) -> bool:
        if f.is_thunk:
            return f.noreturn
        if not f.blocks:
            return False
        for b in f.blocks.values():
            if b.term in (RET, IJMP, "stop"):
                return False
            if b.term == JMP and not b.succs:
                return False  # tail call: returns when the callee returns
        # Every exit is a halt or a call to a non-returning function.
        exits = [b for b in f.blocks.values() if not b.succs]
        return bool(exits) and all(b.term in (HALT, "noreturn_call") for b in exits)

    # ---------------------------------------------------------------- gap scan
    def _covered(self) -> "SpanSet":
        spans = SpanSet()
        for f in self.functions.values():
            for b in f.blocks.values():
                spans.add(b.start, b.end)
        return spans

    def _scan_gaps(self, queue: deque[int]) -> int:
        family = "x64" if self.b.arch == "x64" else "x86" if self.b.arch == "x86" else "arm64" if self.b.arch == "arm64" else None
        added = 0
        candidates: list[tuple[int, str]] = []
        # Code pointers stored in read-only data (vtables, dispatch tables, callbacks).
        ptr = self.b.pointer_size
        for s in self.b.sections:
            if s.executable or not s.raw_size or s.raw_size > 64 * 1024 * 1024:
                continue
            blob = self.b.data[s.offset : s.offset + s.raw_size]
            fmt = "little" if self.b.endian == "little" else "big"
            for i in range(0, len(blob) - ptr + 1, ptr):
                v = int.from_bytes(blob[i : i + ptr], fmt)
                if v and self._is_exec(v) and self._looks_like_start(v, family):
                    candidates.append((v, "data_pointer"))
        if family:
            pats = re.compile(b"|".join(b"(?:" + p + b")" for p in _PROLOGUES[family]), re.DOTALL)
            align = 4 if family == "arm64" else 16 if family == "x64" else 4
            for s in self.b.code_sections():
                blob = self.b.data[s.offset : s.offset + s.raw_size]
                for m in pats.finditer(blob):
                    va = s.va + m.start()
                    if va % align == 0:
                        candidates.append((va, "prologue"))
        covered = self._covered()
        seen: set[int] = set()
        for va, src in sorted(candidates):
            if va in seen or va in self.functions or len(self.functions) >= self.max_functions:
                continue
            seen.add(va)
            if covered.contains(va):
                continue
            self.known_starts.setdefault(va, src)
            before = set(self.functions)
            f = self._explore(va, src)
            if f is None or not self._plausible(f) or any(covered.contains(b.start) for b in f.blocks.values()):
                self.functions.pop(va, None)
                self.known_starts.pop(va, None)
                continue
            added += 1
            for _, target, _ in f.calls:
                if target is not None and target not in self.functions and self._is_exec(target):
                    self.known_starts.setdefault(target, "call")
                    queue.append(target)
            self._drain(queue)
            for start in set(self.functions) - before:
                for b in self.functions[start].blocks.values():
                    covered.add(b.start, b.end)
        return added

    def _looks_like_start(self, va: int, family: str | None) -> bool:
        if va in self.known_starts:
            return True
        if family is None:
            return False
        head = self.b.read(va, 8)
        for p in _PROLOGUES[family]:
            if re.match(p, head, re.DOTALL):
                return True
        prev = self.b.read(va - 1, 1)
        return family in ("x86", "x64") and prev in (b"\xcc", b"\x90", b"\xc3") and va % 16 == 0

    def _plausible(self, f: Function) -> bool:
        if not f.blocks:
            return False
        if f.insn_count < 2 and not f.is_thunk:
            return False
        return any(b.term in (RET, JMP, HALT, IJMP, "noreturn_call") for b in f.blocks.values())

    # ---------------------------------------------------------------- naming
    def _apply_signatures(self) -> None:
        """Name statically linked library code by signature; known non-returning ones stop fall-through."""
        if self.signatures is None:
            return
        names = self.b.names_by_va
        newly_noreturn = set()
        for f in self.functions.values():
            if f.start in names or f.is_thunk or f.start in self.sig_names:
                continue
            hit = self.signatures.best(self.b.read(f.start, 2048))
            if hit is None:
                continue
            self.sig_names[f.start] = hit
            if hit[0] in NORETURN_IMPORTS or hit[0].lstrip("_") in NORETURN_IMPORTS:
                f.noreturn = True
                newly_noreturn.add(f.start)
        # A jmp into code that matches a library signature is a tail call, not part of this function.
        split_callers: set[int] = set()
        new_starts: list[int] = []
        for f in list(self.functions.values()):
            for b in f.blocks.values():
                if b.term != JMP:
                    continue
                for t in b.succs:
                    if t == f.start or t in self.known_starts or t in self.sig_names:
                        continue
                    hit = self.signatures.best(self.b.read(t, 2048))
                    if hit is None:
                        continue
                    self.sig_names[t] = hit
                    self.known_starts[t] = "signature"
                    new_starts.append(t)
                    split_callers.add(f.start)
        for start in new_starts:
            nf = self._explore(start, "signature")
            if nf is not None and (self.sig_names[start][0] in NORETURN_IMPORTS or self.sig_names[start][0].lstrip("_") in NORETURN_IMPORTS):
                nf.noreturn = True
                newly_noreturn.add(start)
        for s in split_callers:
            if s in self.functions:
                self._explore(s, self.functions[s].source, replace=True)
        if newly_noreturn:
            self.noreturn |= newly_noreturn
            for f in list(self.functions.values()):
                if any(t in newly_noreturn for _, t, _ in f.calls):
                    self._explore(f.start, f.source, replace=True)

    def _name_functions(self) -> None:
        names = self.b.names_by_va
        for f in self.functions.values():
            if f.start in names:
                f.name = names[f.start]
            elif f.start in self.sig_names:
                name, pack, alternatives = self.sig_names[f.start]
                f.name = name
                f.source = f"{f.source}+signature:{pack}" + (f" (or {', '.join(alternatives)})" if alternatives else "")
            elif f.is_thunk and f.thunk_to and "!" in f.thunk_to:
                f.name = f.thunk_to.split("!", 1)[1]
            elif f.is_thunk and f.thunk_to and not f.thunk_to.startswith("sub_"):
                f.name = f.thunk_to
            elif f.start == self.b.entry:
                f.name = "entry"
            else:
                f.name = f"sub_{f.start:x}"
        # Resolve call labels for import calls and give thunks import labels.
        for f in self.functions.values():
            fixed = []
            for at, target, label in f.calls:
                if label is None and target is not None and target in self.functions and self.functions[target].is_thunk:
                    label = self.functions[target].name
                fixed.append((at, target, label))
            f.calls = fixed
        # Disambiguate duplicate names (e.g. several thunks to one import).
        seen: dict[str, int] = {}
        for f in sorted(self.functions.values(), key=lambda x: x.start):
            if f.name in seen:
                seen[f.name] += 1
                f.name = f"{f.name}_{seen[f.name]}"
            else:
                seen[f.name] = 0

    # Header-inline stdio functions (MSVC UCRT) compile into the program itself, so no
    # library signature can match them; recognize them by what they call instead.
    _STREAM_WRAPPERS = {
        "_vfprintf_l": {1: "printf", 2: "fprintf_stderr"},
        "_vfwprintf_l": {1: "wprintf", 2: "fwprintf_stderr"},
        "_vfscanf_l": {0: "scanf"},
        "_vfwscanf_l": {0: "wscanf"},
    }
    _BUFFER_WRAPPERS = {
        "_vsprintf_l": "sprintf", "_vsnprintf_l": "_snprintf", "_vswprintf_l": "swprintf", "_vsprintf_s_l": "sprintf_s",
        "_vsnprintf_s_l": "_snprintf_s", "_vsscanf_l": "sscanf", "_vswscanf_l": "swscanf", "_vfprintf_l": "fprintf", "_vfwprintf_l": "fwprintf",
    }

    def _name_stdio_wrappers(self) -> None:
        taken = {f.name for f in self.functions.values()}
        for f in self.functions.values():
            if not f.name.startswith("sub_") or f.insn_count > 48 or not f.calls:
                continue
            callee_names = [self.functions[t].name if t in self.functions else lab for _, t, lab in sorted(f.calls)]
            inner = next((n for n in callee_names if n in self._BUFFER_WRAPPERS or n in self._STREAM_WRAPPERS), None)
            if inner is None:
                continue
            name = None
            if inner in self._STREAM_WRAPPERS and len(f.calls) >= 2:
                first_at, first_target, _ = sorted(f.calls)[0]
                stream = self._small_arg_before(f, first_at)
                name = self._STREAM_WRAPPERS[inner].get(stream) if stream is not None else None
                if name and first_target in self.functions and self.functions[first_target].name.startswith("sub_") and "__acrt_iob_func" not in taken:
                    self.functions[first_target].name = "__acrt_iob_func"
                    taken.add("__acrt_iob_func")
            elif len(f.calls) == 1 or inner in self._BUFFER_WRAPPERS:
                name = self._BUFFER_WRAPPERS.get(inner)
            if name and name not in taken:
                f.name = name
                f.source += "+stdio_wrapper"
                taken.add(name)

    def _small_arg_before(self, f: Function, call_at: int) -> int | None:
        """The small constant passed as first argument to the call at ``call_at`` (ecx/edi/w0 or a push)."""
        block = next((b for b in f.blocks.values() if b.start <= call_at < b.end), None)
        if block is None:
            return None
        value = None
        for insn in self.dis.fast(self.b.read(block.start, call_at - block.start), block.start):
            dest = insn.op_str.split(",", 1)[0].strip()
            if insn.mnemonic in ("mov", "push") and insn.imms and dest in ("ecx", "rcx", "edi", "rdi", "w0", "x0") or insn.mnemonic == "push":
                if insn.imms and insn.imms[-1] < 8:
                    value = insn.imms[-1]
        return value

    def _find_main(self) -> None:
        if any(f.name in ("main", "_main", "wmain", "WinMain", "wWinMain", "_WinMain@16") for f in self.functions.values()):
            return
        if self._find_main_by_arguments():
            return
        imports_markers = {"__p___argv", "__p___argc", "_get_initial_narrow_environment", "_get_initial_wide_environment", "__p___wargv", "__getmainargs", "__wgetmainargs"}
        winmain_markers = {"_get_narrow_winmain_command_line", "_get_wide_winmain_command_line"}
        for f in self.functions.values():
            labels = [(at, t, lab) for at, t, lab in sorted(f.calls)]
            names = {lab for _, _, lab in labels if lab}
            for markers, main_name in ((imports_markers, "main"), (winmain_markers, "WinMain")):
                if not names & markers:
                    continue
                last_marker = max(at for at, _, lab in labels if lab in markers)
                for at, t, lab in labels:
                    if at > last_marker and t is not None and lab is None and t in self.functions and not self.functions[t].is_thunk:
                        target = self.functions[t]
                        if target.name.startswith("sub_"):
                            target.name = main_name
                            target.source = target.source + "+heuristic_main"
                            return
                        break
        # ELF: __libc_start_main(main, ...) receives main as its first argument.
        for f in self.functions.values():
            for at, t, lab in f.calls:
                if lab == "__libc_start_main" or (t is not None and t in self.functions and self.functions[t].name == "__libc_start_main"):
                    main_va = self._first_arg_before(f, at)
                    if main_va and main_va in self.functions and self.functions[main_va].name.startswith("sub_"):
                        self.functions[main_va].name = "main"
                        return
                    if main_va and self._is_exec(main_va) and main_va not in self.functions:
                        nf = self._explore(main_va, "heuristic_main")
                        if nf:
                            nf.name = "main"
                        return

    def _find_main_by_arguments(self) -> bool:
        """MSVC CRT startup calls main(argc, argv, envp) right after loading all three.

        Look at functions within three direct calls of the entry point for a
        direct call immediately preceded by writes to the argc/argv/envp
        argument locations (ecx, rdx, r8 on x64; three pushes on x86).
        """
        if self.b.format != "PE" or self.b.entry not in self.functions or self.b.arch not in ("x86", "x64"):
            return False
        frontier, seen = [self.b.entry], {self.b.entry}
        for _depth in range(3):
            nxt: list[int] = []
            for start in frontier:
                f = self.functions.get(start)
                if f is None:
                    continue
                found = self._main_call_in(f)
                if found is not None and found in self.functions:
                    target = self.functions[found]
                    if target.name.startswith("sub_"):
                        target.name = "main"
                        target.source += "+heuristic_main"
                    return True
                for _, t, lab in f.calls:
                    if t is not None and lab is None and t not in seen:
                        seen.add(t)
                        nxt.append(t)
            frontier = nxt
        return False

    def _main_call_in(self, f: Function) -> int | None:
        want = {"ecx", "rdx", "r8"} if self.b.arch == "x64" else None
        for b in f.blocks.values():
            insns = self.block_insns(b)
            for idx, insn in enumerate(insns):
                if insn.flow != CALL or insn.target is None or idx < 3:
                    continue
                window = insns[max(0, idx - 5) : idx]
                if want is not None:
                    written = {w.op_str.split(",")[0].strip() for w in window if w.mnemonic == "mov"}
                    if want <= written:
                        return insn.target
                else:
                    # The three instructions before the call push argc, argv and envp (no immediates).
                    pushes = [w for w in window[-3:] if w.mnemonic == "push" and not w.imms]
                    if len(pushes) == 3:
                        return insn.target
        return None

    def block_insns(self, b: Block) -> list[Insn]:
        return list(self.dis.fast(self.b.read(b.start, b.end - b.start), b.start))

    def _first_arg_before(self, f: Function, call_at: int) -> int | None:
        block = next((b for b in f.blocks.values() if b.start <= call_at < b.end), None)
        if block is None:
            return None
        insns = [i for i in self.dis.fast(self.b.read(block.start, block.end - block.start), block.start) if i.address < call_at]
        if self.b.arch == "x86":
            # cdecl pushes arguments right to left, so the first argument is pushed last.
            pushes = [i.imms[0] for i in insns if i.mnemonic == "push" and i.imms]
            return pushes[-1] if pushes else None
        first_arg_regs = {"x64": ("rdi", "edi"), "arm64": ("x0",)}.get(self.b.arch, ())
        candidate = None
        adrp: dict[int, int] = {}
        for insn in insns:
            dest = insn.op_str.split(",")[0].strip()
            if self.b.arch == "arm64":
                ref = self._arm64_ref(insn, adrp)
                if dest in first_arg_regs and ref is not None:
                    candidate = ref
            elif dest in first_arg_regs:
                if insn.mem_ref is not None and insn.mnemonic == "lea":
                    candidate = insn.mem_ref
                elif insn.imms:
                    candidate = insn.imms[-1]
        return candidate


class SpanSet:
    """Disjoint, sorted address intervals with O(log n) membership tests."""

    def __init__(self) -> None:
        self.starts: list[int] = []
        self.ends: list[int] = []

    def add(self, start: int, end: int) -> None:
        i = bisect.bisect_left(self.ends, start)
        j = bisect.bisect_right(self.starts, end)
        if i < j:
            start = min(start, self.starts[i])
            end = max(end, self.ends[j - 1])
        self.starts[i:j] = [start]
        self.ends[i:j] = [end]

    def contains(self, va: int) -> bool:
        i = bisect.bisect_right(self.starts, va) - 1
        return i >= 0 and va < self.ends[i]

    def total(self) -> int:
        return sum(e - s for s, e in zip(self.starts, self.ends))


_A64_ADD_IMM = re.compile(r"(\w+), (\w+), #(-?(?:0x[0-9a-f]+|\d+))$")
_A64_MEM = re.compile(r"\[(\w+)(?:, #(-?(?:0x[0-9a-f]+|\d+)))?\]")
_A64_MEM_INDEX = re.compile(r"\[(\w+), \w+")


def _xreg(name: str) -> str:
    """Canonical 64-bit name for an AArch64 general register (w5 -> x5)."""
    name = name.strip()
    return "x" + name[1:] if name[:1] == "w" and name[1:].isdigit() else name


def _int(text: str | None) -> int | None:
    if text is None:
        return None
    neg = text.startswith("-")
    t = text[1:] if neg else text
    v = int(t, 16) if t.startswith("0x") else int(t)
    return -v if neg else v


def insns_end(insns: dict[int, Insn], branch: Insn) -> int:
    """Fall-through address after a branch and its delay slot."""
    delay = insns.get(branch.end)
    return delay.end if delay is not None else branch.end


def analyze(binary: Binary, **kwargs: Any) -> Analysis:
    return Analyzer(binary, **kwargs).run()
