"""Architecture-independent pieces shared by the instruction lifters."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from ..analysis import Analysis, Function
from .ir import Assign, Bin, Block, Call, Const, Expr, ExprStmt, Load, Stmt, Store, Sym, Var, negate, simplify, stmt_defs

# Fixed-arity functions; printf-style functions are counted from their format literal.
KNOWN_ARITY: dict[str, int] = {
    "puts": 1, "strlen": 1, "wcslen": 1, "strcmp": 2, "strncmp": 3, "strcpy": 2, "strncpy": 3, "strcat": 2, "strchr": 2,
    "strrchr": 2, "strstr": 2, "memcpy": 3, "memmove": 3, "memset": 3, "memcmp": 3, "malloc": 1, "calloc": 2, "realloc": 2,
    "free": 1, "fopen": 2, "fclose": 1, "fread": 4, "fwrite": 4, "fgets": 3, "fputs": 2, "exit": 1, "_exit": 1, "abort": 0,
    "atoi": 1, "atol": 1, "strtol": 3, "strtoul": 3, "getenv": 1, "system": 1, "time": 1, "rand": 0, "srand": 1, "toupper": 1,
    "tolower": 1, "isdigit": 1, "isalpha": 1, "putchar": 1, "getchar": 0, "qsort": 4, "bsearch": 5, "open": 3, "close": 1,
    "read": 3, "write": 3, "socket": 3, "connect": 3, "bind": 3, "listen": 2, "accept": 3, "send": 4, "recv": 4,
    "GetProcAddress": 2, "LoadLibraryA": 1, "LoadLibraryW": 1, "LoadLibraryExA": 3, "LoadLibraryExW": 3, "GetModuleHandleA": 1,
    "GetModuleHandleW": 1, "FreeLibrary": 1, "CreateFileA": 7, "CreateFileW": 7, "ReadFile": 5, "WriteFile": 5, "CloseHandle": 1,
    "VirtualAlloc": 4, "VirtualFree": 3, "VirtualProtect": 4, "HeapAlloc": 3, "HeapFree": 3, "GetProcessHeap": 0,
    "GetLastError": 0, "SetLastError": 1, "Sleep": 1, "GetTickCount": 0, "GetTickCount64": 0, "ExitProcess": 1,
    "MessageBoxA": 4, "MessageBoxW": 4, "RegOpenKeyExA": 5, "RegOpenKeyExW": 5, "RegQueryValueExA": 6, "RegQueryValueExW": 6,
    "RegSetValueExA": 6, "RegSetValueExW": 6, "RegCloseKey": 1, "CreateThread": 6, "WaitForSingleObject": 2,
    "GetCurrentProcess": 0, "GetCurrentProcessId": 0, "GetCurrentThreadId": 0, "QueryPerformanceCounter": 1,
    "GetSystemTimeAsFileTime": 1, "OutputDebugStringA": 1, "OutputDebugStringW": 1, "lstrlenA": 1, "lstrlenW": 1,
    "MultiByteToWideChar": 6, "WideCharToMultiByte": 8, "GetModuleFileNameA": 3, "GetModuleFileNameW": 3,
    "CreateProcessA": 10, "CreateProcessW": 10, "GetCommandLineA": 0, "GetCommandLineW": 0, "EnterCriticalSection": 1,
    "LeaveCriticalSection": 1, "InitializeCriticalSection": 1, "DeleteCriticalSection": 1, "TlsGetValue": 1, "TlsSetValue": 2,
}
_PRINTF_FIXED = {"printf": 1, "wprintf": 1, "scanf": 1, "fprintf": 2, "sprintf": 2, "swprintf": 2, "sscanf": 2, "fscanf": 2, "snprintf": 3, "_snprintf": 3, "wsprintfA": 2, "wsprintfW": 2, "__mingw_printf": 1, "__printf_chk": 2, "__fprintf_chk": 3, "__sprintf_chk": 4}
_FMT_SPEC = re.compile(r"%(?!%)[-+ #0]*(\*|\d+)?(?:\.(\*|\d+))?(?:hh|h|ll|l|L|z|j|t|I64|I32)?[diouxXeEfgGcspnaA]")

_CMP_OPS = {"eq": "==", "ne": "!=", "lt": "<", "le": "<=", "gt": ">", "ge": ">=", "ult": "u<", "ule": "u<=", "ugt": "u>", "uge": "u>="}


@dataclass
class FlagRec:
    kind: str  # cmp | test | res | bt
    a: Expr
    b: Expr | None
    stmts: list[Stmt]
    pos: int
    snapshot: tuple[Expr, Expr | None] | None = None
    alt: "FlagRec | None" = None  # result-based view used for ==/!=/sign tests after sub
    # AArch64 conditional compare: flags = prev_cc(prev) ? cmp(a, b) : nzcv
    prev: "FlagRec | None" = None
    prev_cc: str | None = None
    nzcv: int = 0
    # The most recent compare before this flag state (switch range checks survive later arithmetic).
    prev_cmp: "FlagRec | None" = None


def nzcv_holds(nzcv: int, cc: str) -> bool | None:
    """Evaluate a condition against literal NZCV flag bits."""
    n, z, c, v = (nzcv >> 3) & 1, (nzcv >> 2) & 1, (nzcv >> 1) & 1, nzcv & 1
    table = {
        "eq": z == 1, "ne": z == 0, "uge": c == 1, "ult": c == 0, "neg": n == 1, "nneg": n == 0,
        "ugt": c == 1 and z == 0, "ule": c == 0 or z == 1, "ge": n == v, "lt": n != v,
        "gt": z == 0 and n == v, "le": z == 1 or n != v,
    }
    return table.get(cc)


@dataclass
class FrameState:
    sp: int | None = 0
    fp: int | None = None  # frame pointer offset relative to the entry stack pointer
    alias: dict[str, int] = field(default_factory=dict)  # registers holding entry_sp + offset (mov rax, rsp)

    def copy(self) -> "FrameState":
        return FrameState(self.sp, self.fp, dict(self.alias))


@dataclass
class LiftResult:
    blocks: dict[int, Block]
    params: list[str]
    slot_sizes: dict[int, int]
    escaped_from: int | None
    widths: dict[str, int]
    conv: str
    notes: list[str] = field(default_factory=list)
    param_widths: dict[str, int] = field(default_factory=dict)  # width of each register's first read
    ret_width: int | None = None  # width written to the return register before returning


class CommonLifter:
    """Shared state helpers; subclasses set a, b, f, mask, cookie, temp_n, notes."""

    a: Analysis
    f: Function
    ret_reg = "rax"

    # ---- width bookkeeping for parameter and return types
    def _note_read(self, fam: str, size: int) -> None:
        written = self.__dict__.setdefault("_written", set())
        if fam not in written:
            pw = self.__dict__.setdefault("_param_widths", {})
            pw.setdefault(fam, size)

    def _note_write(self, fam: str, size: int) -> None:
        self.__dict__.setdefault("_written", set()).add(fam)
        self.__dict__.setdefault("_block_writes", {})[fam] = size

    def _begin_block(self) -> None:
        self._block_writes = {}

    def _end_block(self, returns: bool) -> None:
        if returns and self.ret_reg in self.__dict__.get("_block_writes", {}):
            size = self._block_writes[self.ret_reg]
            self._ret_width = max(getattr(self, "_ret_width", 0) or 0, size)

    def _switch_stmt(self, insn_address: int, flags: "FlagRec | None", stmts: list[Stmt], fallback_index: Expr | None, text: str) -> Stmt:
        """Terminator for a recovered jump table; the index is what the range check compared."""
        from .ir import AsmStmt, SwitchStmt

        entries = self.f.switches.get(insn_address)
        if not entries:
            return AsmStmt(f"switch jump via {text}", insn_address)
        index: Expr | None = None
        cmp = flags if flags is not None and flags.kind == "cmp" else (flags.prev_cmp if flags is not None else None)
        if cmp is not None and cmp.b is not None:
            index = self._flag_operands(cmp, stmts)[0]
        if index is None:
            index = fallback_index if fallback_index is not None else Sym("/* switch index */")
        cases: dict[int, list[int]] = {}
        for value, target in enumerate(entries):
            cases.setdefault(target, []).append(value)
        return SwitchStmt(index, cases, None, insn_address)

    # ---- calling conventions
    _ABI = {
        "sysv": (("rdi", "rsi", "rdx", "rcx", "r8", "r9"), tuple(f"xmm{i}" for i in range(8)), "separate"),
        "win64": (("rcx", "rdx", "r8", "r9"), ("xmm0", "xmm1", "xmm2", "xmm3"), "positional"),
        "aapcs64": (tuple(f"x{i}" for i in range(8)), tuple(f"v{i}" for i in range(8)), "separate"),
        "cdecl": ((), (), "stack"),
    }

    def _plan_call(self, name: str, reg_values: dict[str, Expr], defined: set[str], apple_variadic: bool = False) -> tuple[list[tuple[str, object]], Any]:
        """Where each argument of a call lives: ('reg', name) or ('stack', index).

        Prototypes give arity and floating-point positions; printf-style
        functions add one argument per conversion in a literal format string.
        Unknown callees fall back to the argument registers written since the
        previous call.
        """
        from ..prototypes import FLOAT_TYPES, format_kinds, lookup

        int_regs, fp_regs, style = self._ABI[self.conv]
        proto = lookup(name)
        kinds: list[str] | None = None
        named = 0
        if proto is not None:
            kinds = ["float" if t in FLOAT_TYPES else "int" for t, _ in proto.params]
            named = len(kinds)
            if proto.variadic:
                fmt_pos = next((i for i, (_t, n) in enumerate(proto.params) if n == "format"), len(proto.params) - 1)
                plan = self._locate(kinds, style, int_regs, fp_regs, 0, False)
                fmt_loc = plan[fmt_pos] if 0 <= fmt_pos < len(plan) else None
                fmt_value = reg_values.get(fmt_loc[1]) if fmt_loc and fmt_loc[0] == "reg" else None  # type: ignore[arg-type]
                text = _literal_text(fmt_value)
                if text is not None:
                    kinds += ["float" if k == "float" else "int" for k in format_kinds(text)]
                else:
                    extra = [r for r in int_regs[len([k for k in kinds if k != "float"]) :] if r in defined]
                    kinds += ["int"] * len(extra)
        if kinds is None:
            if style == "stack":
                return [("stack-auto", None)], proto
            count = 0
            for r in int_regs:
                if r in defined:
                    count += 1
                else:
                    break
            kinds = ["int"] * count
        variadic_on_stack = apple_variadic and proto is not None and proto.variadic
        return self._locate(kinds, style, int_regs, fp_regs, named, variadic_on_stack), proto

    def _call_stmt(self, target: Expr, args: list[Expr], proto: Any, addr: int, ret_reg: str, fp_ret_reg: str) -> Stmt:
        """The statement for a call: void calls define nothing; float results land in the FP register."""
        clobbers = frozenset(self.caller_saved)
        call = Call(target, tuple(args))
        if proto is not None and not proto.returns_value:
            return ExprStmt(call, clobbers, addr)
        dst = fp_ret_reg if proto is not None and proto.returns_float else ret_reg
        return Assign(Var(dst), call, clobbers - {dst}, addr)

    @staticmethod
    def _locate(kinds: list[str], style: str, int_regs: tuple[str, ...], fp_regs: tuple[str, ...], named: int, apple_variadic: bool) -> list[tuple[str, object]]:
        plan: list[tuple[str, object]] = []
        ni = nf = stack = 0
        for pos, kind in enumerate(kinds):
            if style == "stack" or (apple_variadic and pos >= named):
                plan.append(("stack", stack))
                stack += 2 if kind == "float" and style == "stack" else 1
            elif style == "positional":
                if pos < len(int_regs):
                    plan.append(("reg", fp_regs[pos] if kind == "float" else int_regs[pos]))
                else:
                    plan.append(("stack", stack))
                    stack += 1
            else:
                if kind == "float" and nf < len(fp_regs):
                    plan.append(("reg", fp_regs[nf]))
                    nf += 1
                elif kind != "float" and ni < len(int_regs):
                    plan.append(("reg", int_regs[ni]))
                    ni += 1
                else:
                    plan.append(("stack", stack))
                    stack += 1
        return plan

    @staticmethod
    def _chain_flags(old: "FlagRec | None", new: "FlagRec | None") -> "FlagRec | None":
        if new is not None and old is not None and new.kind != "cmp" and new.prev_cmp is None:
            new.prev_cmp = old if old.kind == "cmp" else old.prev_cmp
        return new

    def _finish_result(self, result: LiftResult) -> LiftResult:
        result.param_widths = dict(self.__dict__.get("_param_widths", {}))
        result.ret_width = getattr(self, "_ret_width", None)
        return result

    def _rpo(self) -> list[int]:
        seen: set[int] = set()
        order: list[int] = []
        stack = [(self.f.start, iter(self.f.blocks[self.f.start].succs if self.f.start in self.f.blocks else []))]
        if self.f.start not in self.f.blocks:
            return sorted(self.f.blocks)
        seen.add(self.f.start)
        while stack:
            node, it = stack[-1]
            nxt = next((s for s in it if s in self.f.blocks and s not in seen), None)
            if nxt is None:
                order.append(node)
                stack.pop()
            else:
                seen.add(nxt)
                stack.append((nxt, iter(self.f.blocks[nxt].succs)))
        order.reverse()
        order += [s for s in sorted(self.f.blocks) if s not in seen]
        return order

    def const_expr(self, value: int, size: int) -> Expr:
        value &= self.mask
        if value >= 0x1000 and self.b.is_mapped(value):
            if value in self.a.functions:
                return Sym(self.a.functions[value].name, value)
            imp = self.b.import_by_slot.get(value)
            if imp is not None:
                return Sym(f"&{imp.name}", value)
            s = self._string_at(value)
            if s is not None:
                return Sym(s, value)
            return Sym(f"&{self._global_name(value, size)}", value)
        return Const(value, size)

    def _global_name(self, addr: int, size: int) -> str:
        name = self.b.names_by_va.get(addr)
        if name:
            return name
        if self.cookie and addr == self.cookie:
            return "__security_cookie"
        prefix = {1: "byte", 2: "word", 4: "dword", 8: "qword", 16: "xmmword"}.get(size, "unk")
        return f"{prefix}_{addr:x}"

    def _string_at(self, addr: int) -> str | None:
        sec = self.b.section_at(addr)
        if sec is None or sec.executable:
            return None
        raw = self.b.read(addr, 256)
        n = 0
        while n < len(raw) and (32 <= raw[n] < 127 or raw[n] in (9, 10, 13)):
            n += 1
        if n >= 3 and n < len(raw) and raw[n] == 0:
            return _c_literal(raw[:n].decode("latin-1"))
        w = 0
        while w + 1 < len(raw) and raw[w + 1] == 0 and (32 <= raw[w] < 127 or raw[w] in (9, 10, 13)):
            w += 2
        if w >= 6 and raw[w : w + 2] == b"\x00\x00":
            return "L" + _c_literal(raw[:w].decode("utf-16le"))
        return None

    def new_temp(self) -> Var:
        self.temp_n += 1
        return Var(f"t{self.temp_n}")

    def _arity(self, name: str, first_args: list[Expr]) -> int | None:
        base = name.lstrip("_") if name not in KNOWN_ARITY and name not in _PRINTF_FIXED else name
        for key in (name, base, "_" + base):
            if key in KNOWN_ARITY:
                return KNOWN_ARITY[key]
            if key in _PRINTF_FIXED:
                fixed = _PRINTF_FIXED[key]
                if len(first_args) >= fixed and isinstance(first_args[fixed - 1], Sym) and first_args[fixed - 1].text.startswith(("\"", "L\"")):
                    return fixed + len(_FMT_SPEC.findall(first_args[fixed - 1].text))
                return None
        return None

    def _cond(self, flags: FlagRec | None, cc: str | None, cur_stmts: list[Stmt]) -> Expr:
        if flags is None or cc is None:
            return Sym(f"__flags_{cc or 'unknown'}")
        if cc == "always":
            return Const(1)
        if flags.kind == "ccmp":
            first = self._cond(flags.prev, flags.prev_cc, cur_stmts)
            second = self._cond(FlagRec("cmp", flags.a, flags.b, flags.stmts, flags.pos), cc, cur_stmts)
            fallback = nzcv_holds(flags.nzcv, cc)
            if fallback is None:
                return Sym(f"__flags_{cc}")
            # flags = first ? cmp : nzcv  ==>  cond = first ? second : fallback
            return simplify(Bin("||", negate(first), second)) if fallback else simplify(Bin("&&", first, second))
        if flags.alt is not None and cc in ("eq", "ne", "neg", "nneg"):
            return self._cond(flags.alt, cc, cur_stmts)
        a, b = self._flag_operands(flags, cur_stmts)
        kind = flags.kind
        if kind == "cmp" and b is not None:
            if cc == "neg":
                return Bin("<", Bin("-", a, b), Const(0))
            if cc == "nneg":
                return Bin(">=", Bin("-", a, b), Const(0))
            return simplify(Bin(_CMP_OPS[cc], a, b))
        if kind == "bt" and b is not None:
            bit = Bin("&", Bin(">>", a, b), Const(1))
            if cc == "ult":
                return Bin("!=", bit, Const(0))
            if cc == "uge":
                return Bin("==", bit, Const(0))
            return Sym(f"__flags_{cc}")
        x = a if kind == "res" or b is None or a == b else Bin("&", a, b)
        table = {"eq": ("==", 0), "ne": ("!=", 0), "neg": ("<", 0), "lt": ("<", 0), "nneg": (">=", 0), "ge": (">=", 0), "gt": (">", 0), "le": ("<=", 0), "ugt": ("!=", 0), "ule": ("==", 0)}
        if cc in table:
            op, z = table[cc]
            return simplify(Bin(op, x, Const(z)))
        if cc == "ult":
            return Const(0)
        if cc == "uge":
            return Const(1)
        return Sym(f"__flags_{cc}")

    def _flag_operands(self, flags: FlagRec, cur_stmts: list[Stmt]) -> tuple[Expr, Expr | None]:
        if flags.snapshot is not None:
            return flags.snapshot
        operands = [flags.a] + ([flags.b] if flags.b is not None else [])
        names: set[str] = set()
        has_mem = False
        for e in operands:
            names |= e.vars()
            has_mem = has_mem or e.has(Load)
        later = flags.stmts[flags.pos :] + (cur_stmts if cur_stmts is not flags.stmts else [])
        dirty = False
        for s in later:
            if stmt_defs(s) & names:
                dirty = True
            if has_mem and isinstance(s, (Store, ExprStmt)) or has_mem and isinstance(s, Assign) and s.src.has(Call):
                dirty = True
        if not dirty:
            return flags.a, flags.b
        snap: list[Expr] = []
        inserts: list[Stmt] = []
        for e in operands:
            if isinstance(e, (Const, Sym)):
                snap.append(e)
            else:
                t = self.new_temp()
                inserts.append(Assign(t, e))
                snap.append(t)
        flags.stmts[flags.pos : flags.pos] = inserts
        flags.snapshot = (snap[0], snap[1] if len(snap) > 1 else None)
        return flags.snapshot


def _literal_text(e: Any) -> str | None:
    """The text of a string-literal symbol produced by const_expr, if ``e`` is one."""
    if isinstance(e, Sym) and e.text[:1] in ('"', "L") and e.text.rstrip().endswith('"'):
        body = e.text[2:-1] if e.text.startswith("L") else e.text[1:-1]
        return body.replace("\\n", "\n").replace("\\t", "\t").replace('\\"', '"').replace("\\\\", "\\")
    return None


def _c_literal(s: str) -> str:
    out = s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
    if len(out) > 80:
        out = out[:77] + "..."
    return f'"{out}"'
