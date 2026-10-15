"""Read .NET (ECMA-335) assemblies: metadata, signatures, P/Invoke, user strings and IL.

Managed code is not machine code, so the native analyzer has little to say
about a .NET executable. This module reads the CLI metadata directly from the
PE image and disassembles method bodies with every token resolved to a name.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any

from .binary import Binary

# ------------------------------------------------------------------ table schemas
# Column kinds: "u1" "u2" "u4" fixed; "str" "guid" "blob" heap indexes;
# "t:NAME" simple index into table NAME; "c:CODED" coded index.
_TABLES: list[tuple[str, list[tuple[str, str]]]] = [
    ("Module", [("Generation", "u2"), ("Name", "str"), ("Mvid", "guid"), ("EncId", "guid"), ("EncBaseId", "guid")]),
    ("TypeRef", [("ResolutionScope", "c:ResolutionScope"), ("TypeName", "str"), ("TypeNamespace", "str")]),
    ("TypeDef", [("Flags", "u4"), ("TypeName", "str"), ("TypeNamespace", "str"), ("Extends", "c:TypeDefOrRef"), ("FieldList", "t:Field"), ("MethodList", "t:MethodDef")]),
    ("FieldPtr", [("Field", "t:Field")]),
    ("Field", [("Flags", "u2"), ("Name", "str"), ("Signature", "blob")]),
    ("MethodPtr", [("Method", "t:MethodDef")]),
    ("MethodDef", [("RVA", "u4"), ("ImplFlags", "u2"), ("Flags", "u2"), ("Name", "str"), ("Signature", "blob"), ("ParamList", "t:Param")]),
    ("ParamPtr", [("Param", "t:Param")]),
    ("Param", [("Flags", "u2"), ("Sequence", "u2"), ("Name", "str")]),
    ("InterfaceImpl", [("Class", "t:TypeDef"), ("Interface", "c:TypeDefOrRef")]),
    ("MemberRef", [("Class", "c:MemberRefParent"), ("Name", "str"), ("Signature", "blob")]),
    ("Constant", [("Type", "u1"), ("Padding", "u1"), ("Parent", "c:HasConstant"), ("Value", "blob")]),
    ("CustomAttribute", [("Parent", "c:HasCustomAttribute"), ("Type", "c:CustomAttributeType"), ("Value", "blob")]),
    ("FieldMarshal", [("Parent", "c:HasFieldMarshal"), ("NativeType", "blob")]),
    ("DeclSecurity", [("Action", "u2"), ("Parent", "c:HasDeclSecurity"), ("PermissionSet", "blob")]),
    ("ClassLayout", [("PackingSize", "u2"), ("ClassSize", "u4"), ("Parent", "t:TypeDef")]),
    ("FieldLayout", [("Offset", "u4"), ("Field", "t:Field")]),
    ("StandAloneSig", [("Signature", "blob")]),
    ("EventMap", [("Parent", "t:TypeDef"), ("EventList", "t:Event")]),
    ("EventPtr", [("Event", "t:Event")]),
    ("Event", [("EventFlags", "u2"), ("Name", "str"), ("EventType", "c:TypeDefOrRef")]),
    ("PropertyMap", [("Parent", "t:TypeDef"), ("PropertyList", "t:Property")]),
    ("PropertyPtr", [("Property", "t:Property")]),
    ("Property", [("Flags", "u2"), ("Name", "str"), ("Type", "blob")]),
    ("MethodSemantics", [("Semantics", "u2"), ("Method", "t:MethodDef"), ("Association", "c:HasSemantics")]),
    ("MethodImpl", [("Class", "t:TypeDef"), ("MethodBody", "c:MethodDefOrRef"), ("MethodDeclaration", "c:MethodDefOrRef")]),
    ("ModuleRef", [("Name", "str")]),
    ("TypeSpec", [("Signature", "blob")]),
    ("ImplMap", [("MappingFlags", "u2"), ("MemberForwarded", "c:MemberForwarded"), ("ImportName", "str"), ("ImportScope", "t:ModuleRef")]),
    ("FieldRVA", [("RVA", "u4"), ("Field", "t:Field")]),
    ("EncLog", [("Token", "u4"), ("FuncCode", "u4")]),
    ("EncMap", [("Token", "u4")]),
    ("Assembly", [("HashAlgId", "u4"), ("MajorVersion", "u2"), ("MinorVersion", "u2"), ("BuildNumber", "u2"), ("RevisionNumber", "u2"), ("Flags", "u4"), ("PublicKey", "blob"), ("Name", "str"), ("Culture", "str")]),
    ("AssemblyProcessor", [("Processor", "u4")]),
    ("AssemblyOS", [("OSPlatformID", "u4"), ("OSMajorVersion", "u4"), ("OSMinorVersion", "u4")]),
    ("AssemblyRef", [("MajorVersion", "u2"), ("MinorVersion", "u2"), ("BuildNumber", "u2"), ("RevisionNumber", "u2"), ("Flags", "u4"), ("PublicKeyOrToken", "blob"), ("Name", "str"), ("Culture", "str"), ("HashValue", "blob")]),
    ("AssemblyRefProcessor", [("Processor", "u4"), ("AssemblyRef", "t:AssemblyRef")]),
    ("AssemblyRefOS", [("OSPlatformId", "u4"), ("OSMajorVersion", "u4"), ("OSMinorVersion", "u4"), ("AssemblyRef", "t:AssemblyRef")]),
    ("File", [("Flags", "u4"), ("Name", "str"), ("HashValue", "blob")]),
    ("ExportedType", [("Flags", "u4"), ("TypeDefId", "u4"), ("TypeName", "str"), ("TypeNamespace", "str"), ("Implementation", "c:Implementation")]),
    ("ManifestResource", [("Offset", "u4"), ("Flags", "u4"), ("Name", "str"), ("Implementation", "c:Implementation")]),
    ("NestedClass", [("NestedClass", "t:TypeDef"), ("EnclosingClass", "t:TypeDef")]),
    ("GenericParam", [("Number", "u2"), ("Flags", "u2"), ("Owner", "c:TypeOrMethodDef"), ("Name", "str")]),
    ("MethodSpec", [("Method", "c:MethodDefOrRef"), ("Instantiation", "blob")]),
    ("GenericParamConstraint", [("Owner", "t:GenericParam"), ("Constraint", "c:TypeDefOrRef")]),
]
TABLE_IDS = {name: i for i, (name, _) in enumerate(_TABLES)}

_CODED: dict[str, tuple[int, list[str | None]]] = {
    "TypeDefOrRef": (2, ["TypeDef", "TypeRef", "TypeSpec"]),
    "HasConstant": (2, ["Field", "Param", "Property"]),
    "HasCustomAttribute": (5, ["MethodDef", "Field", "TypeRef", "TypeDef", "Param", "InterfaceImpl", "MemberRef", "Module", "DeclSecurity", "Property", "Event", "StandAloneSig", "ModuleRef", "TypeSpec", "Assembly", "AssemblyRef", "File", "ExportedType", "ManifestResource", "GenericParam", "GenericParamConstraint", "MethodSpec"]),
    "HasFieldMarshal": (1, ["Field", "Param"]),
    "HasDeclSecurity": (2, ["TypeDef", "MethodDef", "Assembly"]),
    "MemberRefParent": (3, ["TypeDef", "TypeRef", "ModuleRef", "MethodDef", "TypeSpec"]),
    "HasSemantics": (1, ["Event", "Property"]),
    "MethodDefOrRef": (1, ["MethodDef", "MemberRef"]),
    "MemberForwarded": (1, ["Field", "MethodDef"]),
    "Implementation": (2, ["File", "AssemblyRef", "ExportedType"]),
    "CustomAttributeType": (3, [None, None, "MethodDef", "MemberRef", None]),
    "ResolutionScope": (2, ["Module", "ModuleRef", "AssemblyRef", "TypeRef"]),
    "TypeOrMethodDef": (1, ["TypeDef", "MethodDef"]),
}

_ELEMENT = {
    0x01: "void", 0x02: "bool", 0x03: "char", 0x04: "sbyte", 0x05: "byte", 0x06: "short", 0x07: "ushort", 0x08: "int", 0x09: "uint",
    0x0A: "long", 0x0B: "ulong", 0x0C: "float", 0x0D: "double", 0x0E: "string", 0x16: "TypedReference", 0x18: "IntPtr", 0x19: "UIntPtr", 0x1C: "object",
}

# opcode -> (name, operand kind)
_OPS1: dict[int, tuple[str, str]] = {}
_OPS2: dict[int, tuple[str, str]] = {}


def _def_ops() -> None:
    simple = (
        "nop break ldarg.0 ldarg.1 ldarg.2 ldarg.3 ldloc.0 ldloc.1 ldloc.2 ldloc.3 stloc.0 stloc.1 stloc.2 stloc.3".split()
    )
    for i, n in enumerate(simple):
        _OPS1[i] = (n, "none")
    for i, n in zip(range(0x0E, 0x14), ["ldarg.s", "ldarga.s", "starg.s", "ldloc.s", "ldloca.s", "stloc.s"]):
        _OPS1[i] = (n, "var1")
    _OPS1[0x14] = ("ldnull", "none")
    _OPS1[0x15] = ("ldc.i4.m1", "none")
    for v in range(9):
        _OPS1[0x16 + v] = (f"ldc.i4.{v}", "none")
    _OPS1.update({0x1F: ("ldc.i4.s", "i1"), 0x20: ("ldc.i4", "i4"), 0x21: ("ldc.i8", "i8"), 0x22: ("ldc.r4", "r4"), 0x23: ("ldc.r8", "r8"),
                  0x25: ("dup", "none"), 0x26: ("pop", "none"), 0x27: ("jmp", "tok"), 0x28: ("call", "tok"), 0x29: ("calli", "tok"), 0x2A: ("ret", "none")})
    short_br = "br.s brfalse.s brtrue.s beq.s bge.s bgt.s ble.s blt.s bne.un.s bge.un.s bgt.un.s ble.un.s blt.un.s".split()
    for i, n in enumerate(short_br):
        _OPS1[0x2B + i] = (n, "br1")
    for i, n in enumerate(n[:-2] for n in short_br):
        _OPS1[0x38 + i] = (n, "br4")
    _OPS1[0x45] = ("switch", "switch")
    names = ("ldind.i1 ldind.u1 ldind.i2 ldind.u2 ldind.i4 ldind.u4 ldind.i8 ldind.i ldind.r4 ldind.r8 ldind.ref stind.ref stind.i1 stind.i2 stind.i4 "
             "stind.i8 stind.r4 stind.r8 add sub mul div div.un rem rem.un and or xor shl shr shr.un neg not conv.i1 conv.i2 conv.i4 conv.i8 conv.r4 "
             "conv.r8 conv.u4 conv.u8").split()
    for i, n in enumerate(names):
        _OPS1[0x46 + i] = (n, "none")
    _OPS1.update({0x6F: ("callvirt", "tok"), 0x70: ("cpobj", "tok"), 0x71: ("ldobj", "tok"), 0x72: ("ldstr", "str"), 0x73: ("newobj", "tok"),
                  0x74: ("castclass", "tok"), 0x75: ("isinst", "tok"), 0x76: ("conv.r.un", "none"), 0x79: ("unbox", "tok"), 0x7A: ("throw", "none"),
                  0x7B: ("ldfld", "tok"), 0x7C: ("ldflda", "tok"), 0x7D: ("stfld", "tok"), 0x7E: ("ldsfld", "tok"), 0x7F: ("ldsflda", "tok"),
                  0x80: ("stsfld", "tok"), 0x81: ("stobj", "tok")})
    for i, n in enumerate("conv.ovf.i1.un conv.ovf.i2.un conv.ovf.i4.un conv.ovf.i8.un conv.ovf.u1.un conv.ovf.u2.un conv.ovf.u4.un conv.ovf.u8.un conv.ovf.i.un conv.ovf.u.un".split()):
        _OPS1[0x82 + i] = (n, "none")
    _OPS1.update({0x8C: ("box", "tok"), 0x8D: ("newarr", "tok"), 0x8E: ("ldlen", "none"), 0x8F: ("ldelema", "tok")})
    for i, n in enumerate("ldelem.i1 ldelem.u1 ldelem.i2 ldelem.u2 ldelem.i4 ldelem.u4 ldelem.i8 ldelem.i ldelem.r4 ldelem.r8 ldelem.ref stelem.i stelem.i1 stelem.i2 stelem.i4 stelem.i8 stelem.r4 stelem.r8 stelem.ref".split()):
        _OPS1[0x90 + i] = (n, "none")
    _OPS1.update({0xA3: ("ldelem", "tok"), 0xA4: ("stelem", "tok"), 0xA5: ("unbox.any", "tok")})
    for i, n in enumerate("conv.ovf.i1 conv.ovf.u1 conv.ovf.i2 conv.ovf.u2 conv.ovf.i4 conv.ovf.u4 conv.ovf.i8 conv.ovf.u8".split()):
        _OPS1[0xB3 + i] = (n, "none")
    _OPS1.update({0xC2: ("refanyval", "tok"), 0xC3: ("ckfinite", "none"), 0xC6: ("mkrefany", "tok"), 0xD0: ("ldtoken", "tok")})
    for i, n in enumerate("conv.u2 conv.u1 conv.i conv.ovf.i conv.ovf.u add.ovf add.ovf.un mul.ovf mul.ovf.un sub.ovf sub.ovf.un endfinally".split()):
        _OPS1[0xD1 + i] = (n, "none")
    _OPS1.update({0xDD: ("leave", "br4"), 0xDE: ("leave.s", "br1"), 0xDF: ("stind.i", "none"), 0xE0: ("conv.u", "none")})
    _OPS2.update({0x00: ("arglist", "none"), 0x01: ("ceq", "none"), 0x02: ("cgt", "none"), 0x03: ("cgt.un", "none"), 0x04: ("clt", "none"),
                  0x05: ("clt.un", "none"), 0x06: ("ldftn", "tok"), 0x07: ("ldvirtftn", "tok"), 0x09: ("ldarg", "var2"), 0x0A: ("ldarga", "var2"),
                  0x0B: ("starg", "var2"), 0x0C: ("ldloc", "var2"), 0x0D: ("ldloca", "var2"), 0x0E: ("stloc", "var2"), 0x0F: ("localloc", "none"),
                  0x11: ("endfilter", "none"), 0x12: ("unaligned.", "i1"), 0x13: ("volatile.", "none"), 0x14: ("tail.", "none"),
                  0x15: ("initobj", "tok"), 0x16: ("constrained.", "tok"), 0x17: ("cpblk", "none"), 0x18: ("initblk", "none"),
                  0x19: ("no.", "i1"), 0x1A: ("rethrow", "none"), 0x1C: ("sizeof", "tok"), 0x1D: ("refanytype", "none"), 0x1E: ("readonly.", "none")})


_def_ops()


class NotDotNet(Exception):
    pass


@dataclass
class ILInsn:
    offset: int
    size: int
    name: str
    operand: Any = None
    text: str = ""  # resolved operand
    targets: list[int] = field(default_factory=list)


@dataclass
class MethodInfo:
    row: int
    token: int
    type_name: str
    name: str
    signature: str
    flags: int
    impl_flags: int
    rva: int
    params: list[str] = field(default_factory=list)

    @property
    def full_name(self) -> str:
        return f"{self.type_name}::{self.name}"

    @property
    def is_static(self) -> bool:
        return bool(self.flags & 0x10)


class Assembly:
    def __init__(self, binary: Binary):
        if binary.format != "PE" or not binary.info.get("dotnet"):
            raise NotDotNet("not a .NET assembly")
        self.b = binary
        pe = binary.native
        clr = next(d for d in pe.data_directories if str(d.type).endswith("CLR_RUNTIME_HEADER"))
        hdr = binary.read(binary.image_base + clr.rva, 72)
        (_cb, self.runtime_major, self.runtime_minor, md_rva, md_size, self.clr_flags, self.entry_token) = struct.unpack_from("<IHHIIII", hdr, 0)
        self.md_va = binary.image_base + md_rva
        md = binary.read(self.md_va, md_size)
        if md[:4] != b"BSJB":
            raise NotDotNet("metadata signature missing")
        vlen = struct.unpack_from("<I", md, 12)[0]
        self.runtime_version = md[16 : 16 + vlen].split(b"\x00", 1)[0].decode("ascii", "replace")
        pos = 16 + vlen + 2
        nstreams = struct.unpack_from("<H", md, pos)[0]
        pos += 2
        self.streams: dict[str, bytes] = {}
        for _ in range(nstreams):
            off, size = struct.unpack_from("<II", md, pos)
            pos += 8
            end = md.index(b"\x00", pos)
            name = md[pos:end].decode("ascii")
            pos = (end + 4) & ~3
            self.streams[name] = md[off : off + size]
        self._parse_tables(self.streams.get("#~") or self.streams.get("#-") or b"")
        self._type_names: dict[int, str] = {}
        self._method_owner = self._owners("MethodDef", "MethodList")
        self._field_owner = self._owners("Field", "FieldList")

    # ------------------------------------------------------------ heaps
    def string(self, index: int) -> str:
        heap = self.streams.get("#Strings", b"")
        end = heap.find(b"\x00", index)
        return heap[index : end if end >= 0 else None].decode("utf-8", "replace")

    def blob(self, index: int) -> bytes:
        heap = self.streams.get("#Blob", b"")
        length, n = _compressed(heap, index)
        return heap[index + n : index + n + length]

    def user_string(self, index: int) -> str:
        heap = self.streams.get("#US", b"")
        length, n = _compressed(heap, index)
        raw = heap[index + n : index + n + length - 1 if length else index + n]
        return raw.decode("utf-16le", "replace")

    def user_strings(self) -> list[tuple[int, str]]:
        heap = self.streams.get("#US", b"")
        out, pos = [], 1
        while pos < len(heap):
            length, n = _compressed(heap, pos)
            if length == 0:
                pos += n
                continue
            out.append((0x70000000 | pos, heap[pos + n : pos + n + length - 1].decode("utf-16le", "replace")))
            pos += n + length
        return out

    # ------------------------------------------------------------ tables
    def _parse_tables(self, data: bytes) -> None:
        if len(data) < 24:
            raise NotDotNet("metadata tables missing")
        heap_sizes = data[6]
        valid = struct.unpack_from("<Q", data, 8)[0]
        pos = 24
        self.rows: dict[str, int] = {}
        present = [i for i in range(64) if valid >> i & 1]
        if any(i >= len(_TABLES) for i in present):
            unknown = [hex(i) for i in present if i >= len(_TABLES)]
            raise NotDotNet(f"unsupported metadata tables {unknown}")
        for i in present:
            self.rows[_TABLES[i][0]] = struct.unpack_from("<I", data, pos)[0]
            pos += 4
        if heap_sizes & 0x20:  # extra data flag (EnC)
            pos += 4
        str_size = 4 if heap_sizes & 1 else 2
        guid_size = 4 if heap_sizes & 2 else 2
        blob_size = 4 if heap_sizes & 4 else 2

        def col_size(kind: str) -> int:
            if kind in ("u1", "u2", "u4"):
                return int(kind[1])
            if kind == "str":
                return str_size
            if kind == "guid":
                return guid_size
            if kind == "blob":
                return blob_size
            if kind.startswith("t:"):
                return 2 if self.rows.get(kind[2:], 0) < 0x10000 else 4
            bits, tables = _CODED[kind[2:]]
            biggest = max((self.rows.get(t, 0) for t in tables if t), default=0)
            return 2 if biggest < (1 << (16 - bits)) else 4

        self.tables: dict[str, list[dict[str, int]]] = {}
        for i in present:
            name, cols = _TABLES[i]
            sizes = [col_size(k) for _, k in cols]
            rows = []
            for _ in range(self.rows[name]):
                row = {}
                for (cname, _kind), sz in zip(cols, sizes):
                    row[cname] = int.from_bytes(data[pos : pos + sz], "little")
                    pos += sz
                rows.append(row)
            self.tables[name] = rows

    def table(self, name: str) -> list[dict[str, int]]:
        return self.tables.get(name, [])

    def _owners(self, child: str, list_col: str) -> list[int]:
        """Owning TypeDef row (1-based) for each row of ``child``."""
        types = self.table("TypeDef")
        count = len(self.table(child))
        owner = [0] * (count + 1)
        for t_index, t in enumerate(types, start=1):
            start = t[list_col]
            end = types[t_index][list_col] if t_index < len(types) else count + 1
            for r in range(start, min(end, count + 1)):
                owner[r] = t_index
        return owner

    @staticmethod
    def decode_coded(kind: str, value: int) -> tuple[str | None, int]:
        bits, tables = _CODED[kind]
        tag = value & ((1 << bits) - 1)
        return (tables[tag] if tag < len(tables) else None), value >> bits

    # ------------------------------------------------------------ names
    def type_name(self, table: str | None, row: int) -> str:
        if not row or table is None:
            return "?"
        if table == "TypeDef":
            key = row
            if key in self._type_names:
                return self._type_names[key]
            t = self.table("TypeDef")[row - 1]
            name = self.string(t["TypeName"])
            ns = self.string(t["TypeNamespace"])
            nested = next((n["EnclosingClass"] for n in self.table("NestedClass") if n["NestedClass"] == row), None)
            full = f"{self.type_name('TypeDef', nested)}/{name}" if nested else (f"{ns}.{name}" if ns else name)
            self._type_names[key] = full
            return full
        if table == "TypeRef":
            t = self.table("TypeRef")[row - 1]
            ns = self.string(t["TypeNamespace"])
            name = self.string(t["TypeName"])
            scope_table, scope_row = self.decode_coded("ResolutionScope", t["ResolutionScope"])
            if scope_table == "TypeRef":
                return f"{self.type_name('TypeRef', scope_row)}/{name}"
            return f"{ns}.{name}" if ns else name
        if table == "TypeSpec":
            sig = self.blob(self.table("TypeSpec")[row - 1]["Signature"])
            return _SigReader(self, sig).type()
        return f"{table}#{row}"

    def token_name(self, token: int) -> str:
        table_id, row = token >> 24, token & 0xFFFFFF
        if table_id == 0x70:
            return _quote(self.user_string(row))
        names = {0x01: "TypeRef", 0x02: "TypeDef", 0x1B: "TypeSpec"}
        if table_id in names:
            return self.type_name(names[table_id], row)
        if table_id == 0x06:
            m = self.table("MethodDef")[row - 1]
            return f"{self.type_name('TypeDef', self._method_owner[row])}::{self.string(m['Name'])}"
        if table_id == 0x04:
            f = self.table("Field")[row - 1]
            return f"{self.type_name('TypeDef', self._field_owner[row])}::{self.string(f['Name'])}"
        if table_id == 0x0A:
            r = self.table("MemberRef")[row - 1]
            parent_table, parent_row = self.decode_coded("MemberRefParent", r["Class"])
            if parent_table == "ModuleRef":
                parent = self.string(self.table("ModuleRef")[parent_row - 1]["Name"])
            elif parent_table == "MethodDef":
                parent = self.token_name(0x06000000 | parent_row)
            else:
                parent = self.type_name(parent_table, parent_row)
            return f"{parent}::{self.string(r['Name'])}"
        if table_id == 0x2B:
            ms = self.table("MethodSpec")[row - 1]
            mt, mr = self.decode_coded("MethodDefOrRef", ms["Method"])
            base = self.token_name((0x06 if mt == "MethodDef" else 0x0A) << 24 | mr)
            args = _SigReader(self, self.blob(ms["Instantiation"])).generic_inst()
            return f"{base}<{', '.join(args)}>"
        if table_id == 0x11:
            return f"sig#{row}"
        return f"token_{token:08x}"

    # ------------------------------------------------------------ high level
    def methods(self) -> list[MethodInfo]:
        out = []
        params = self.table("Param")
        mdefs = self.table("MethodDef")
        for row, m in enumerate(mdefs, start=1):
            sig = _SigReader(self, self.blob(m["Signature"])).method()
            start = m["ParamList"]
            end = mdefs[row]["ParamList"] if row < len(mdefs) else len(params) + 1
            pnames = [self.string(params[i - 1]["Name"]) for i in range(start, min(end, len(params) + 1)) if params[i - 1]["Sequence"] > 0]
            ret, ptypes = sig
            shown = ", ".join(f"{t} {pnames[i] if i < len(pnames) else 'arg' + str(i)}" for i, t in enumerate(ptypes))
            out.append(MethodInfo(row, 0x06000000 | row, self.type_name("TypeDef", self._method_owner[row]), self.string(m["Name"]), f"{ret} {self.string(m['Name'])}({shown})", m["Flags"], m["ImplFlags"], m["RVA"], pnames))
        return out

    def types(self) -> list[dict[str, Any]]:
        out = []
        methods = self.methods()
        by_owner: dict[int, list[MethodInfo]] = {}
        for mi in methods:
            by_owner.setdefault(self._method_owner[mi.row], []).append(mi)
        fields = self.table("Field")
        for row, t in enumerate(self.table("TypeDef"), start=1):
            name = self.type_name("TypeDef", row)
            if name == "<Module>":
                continue
            ext_table, ext_row = self.decode_coded("TypeDefOrRef", t["Extends"])
            base = self.type_name(ext_table, ext_row) if ext_row else None
            flags = t["Flags"]
            kind = "interface" if flags & 0x20 else "enum" if base == "System.Enum" else "struct" if base == "System.ValueType" else "class"
            visibility = ["internal", "public", "nested public", "nested private", "nested protected", "nested internal", "nested protected internal", "nested private protected"][flags & 7]
            f_start = t["FieldList"]
            f_end = self.table("TypeDef")[row]["FieldList"] if row < len(self.table("TypeDef")) else len(fields) + 1
            fl = []
            for fi in range(f_start, min(f_end, len(fields) + 1)):
                f = fields[fi - 1]
                ftype = _SigReader(self, self.blob(f["Signature"])).field()
                fl.append(f"{'static ' if f['Flags'] & 0x10 else ''}{ftype} {self.string(f['Name'])}")
            out.append({
                "name": name,
                "kind": kind,
                "visibility": visibility,
                "abstract": bool(flags & 0x80),
                "sealed": bool(flags & 0x100),
                "base": base,
                "fields": fl,
                "methods": [mi.signature for mi in by_owner.get(row, [])],
            })
        return out

    def pinvokes(self) -> list[dict[str, Any]]:
        out = []
        for im in self.table("ImplMap"):
            table, row = self.decode_coded("MemberForwarded", im["MemberForwarded"])
            if table != "MethodDef":
                continue
            module = self.string(self.table("ModuleRef")[im["ImportScope"] - 1]["Name"]) if im["ImportScope"] else "?"
            out.append({"managed": self.token_name(0x06000000 | row), "module": module, "entry_point": self.string(im["ImportName"])})
        return out

    def references(self) -> list[str]:
        out = []
        for r in self.table("AssemblyRef"):
            out.append(f"{self.string(r['Name'])}, Version={r['MajorVersion']}.{r['MinorVersion']}.{r['BuildNumber']}.{r['RevisionNumber']}")
        return out

    def summary(self) -> dict[str, Any]:
        asm = self.table("Assembly")
        name = self.string(asm[0]["Name"]) if asm else None
        version = f"{asm[0]['MajorVersion']}.{asm[0]['MinorVersion']}.{asm[0]['BuildNumber']}.{asm[0]['RevisionNumber']}" if asm else None
        entry = self.token_name(self.entry_token) if self.entry_token and self.entry_token >> 24 == 0x06 else None
        return {
            "assembly": name,
            "version": version,
            "runtime": self.runtime_version,
            "il_only": bool(self.clr_flags & 1),
            "entry_point": entry,
            "types": len([t for t in self.table("TypeDef")]) - 1,
            "methods": len(self.table("MethodDef")),
            "references": self.references(),
            "pinvokes": len(self.table("ImplMap")),
            "user_strings": len(self.user_strings()),
        }

    def find_method(self, ref: str) -> MethodInfo:
        ms = self.methods()
        for key in (lambda m: m.full_name == ref, lambda m: m.full_name.endswith("." + ref) or m.full_name.endswith("/" + ref), lambda m: m.name == ref, lambda m: hex(m.token) == ref.lower()):
            hits = [m for m in ms if key(m)]
            if hits:
                return sorted(hits, key=lambda m: m.rva == 0)[0]  # prefer methods with a body
        raise KeyError(f"no method {ref!r}")

    # ------------------------------------------------------------ IL
    def body(self, method: MethodInfo) -> tuple[bytes, int, list[dict[str, int]]]:
        """(IL bytes, max stack, exception clauses) of a method with a body."""
        if not method.rva:
            return b"", 0, []
        va = self.b.image_base + method.rva
        first = self.b.read(va, 1)[0]
        if first & 3 == 2:  # tiny header
            return self.b.read(va + 1, first >> 2), 8, []
        hdr = self.b.read(va, 12)
        flags_size, max_stack, code_size, _locals = struct.unpack("<HHII", hdr)
        header_size = (flags_size >> 12) * 4
        code = self.b.read(va + header_size, code_size)
        clauses = []
        if flags_size & 0x8:  # more sections: exception handling
            sect = (va + header_size + code_size + 3) & ~3
            kind = self.b.read(sect, 1)[0]
            if kind & 0x40:  # fat clauses
                size = int.from_bytes(self.b.read(sect + 1, 3), "little")
                for i in range((size - 4) // 24):
                    f, ts, tl, hs, hl, ct = struct.unpack("<IIIIII", self.b.read(sect + 4 + 24 * i, 24))
                    clauses.append({"kind": f, "try": ts, "try_end": ts + tl, "handler": hs, "handler_end": hs + hl, "class_or_filter": ct})
            else:
                size = self.b.read(sect + 1, 1)[0]
                for i in range((size - 4) // 12):
                    f, ts, tl, hs, hl, ct = struct.unpack("<HHBHBI", self.b.read(sect + 4 + 12 * i, 12))
                    clauses.append({"kind": f, "try": ts, "try_end": ts + tl, "handler": hs, "handler_end": hs + hl, "class_or_filter": ct})
        return code, max_stack, clauses

    def il(self, method: MethodInfo) -> list[ILInsn]:
        code, _, _ = self.body(method)
        out = []
        pos = 0
        while pos < len(code):
            start = pos
            op = code[pos]
            pos += 1
            if op == 0xFE and pos < len(code):
                name, kind = _OPS2.get(code[pos], (f"unknown_fe{code[pos]:02x}", "none"))
                pos += 1
            else:
                name, kind = _OPS1.get(op, (f"unknown_{op:02x}", "none"))
            insn = ILInsn(start, 0, name)
            if kind == "i1":
                insn.operand = struct.unpack_from("<b", code, pos)[0]
                pos += 1
            elif kind == "var1":
                insn.operand = code[pos]
                pos += 1
            elif kind == "var2":
                insn.operand = struct.unpack_from("<H", code, pos)[0]
                pos += 2
            elif kind == "i4":
                insn.operand = struct.unpack_from("<i", code, pos)[0]
                pos += 4
            elif kind == "i8":
                insn.operand = struct.unpack_from("<q", code, pos)[0]
                pos += 8
            elif kind == "r4":
                insn.operand = struct.unpack_from("<f", code, pos)[0]
                pos += 4
            elif kind == "r8":
                insn.operand = struct.unpack_from("<d", code, pos)[0]
                pos += 8
            elif kind in ("tok", "str"):
                insn.operand = struct.unpack_from("<I", code, pos)[0]
                pos += 4
                insn.text = self.token_name(insn.operand)
            elif kind == "br1":
                d = struct.unpack_from("<b", code, pos)[0]
                pos += 1
                insn.targets = [pos + d]
            elif kind == "br4":
                d = struct.unpack_from("<i", code, pos)[0]
                pos += 4
                insn.targets = [pos + d]
            elif kind == "switch":
                n = struct.unpack_from("<I", code, pos)[0]
                pos += 4
                deltas = struct.unpack_from(f"<{n}i", code, pos)
                pos += 4 * n
                insn.targets = [pos + d for d in deltas]
            insn.size = pos - start
            if insn.targets and not insn.text:
                insn.text = ", ".join(f"IL_{t:04x}" for t in insn.targets)
            elif insn.operand is not None and not insn.text:
                insn.text = str(insn.operand)
            out.append(insn)
        return out

    def il_text(self, method: MethodInfo) -> str:
        code, max_stack, clauses = self.body(method)
        lines = [f"// {method.signature}", f"// token 0x{method.token:08x}, RVA 0x{method.rva:x}, {len(code)} bytes of IL, maxstack {max_stack}"]
        for c in clauses:
            kind = {0: "catch", 1: "filter", 2: "finally", 4: "fault"}.get(c["kind"], "handler")
            what = f" {self.token_name(c['class_or_filter'])}" if kind == "catch" else ""
            lines.append(f"// .try IL_{c['try']:04x}..IL_{c['try_end']:04x} {kind}{what} IL_{c['handler']:04x}..IL_{c['handler_end']:04x}")
        for insn in self.il(method):
            lines.append(f"IL_{insn.offset:04x}: {insn.name:<14} {insn.text}".rstrip())
        return "\n".join(lines)


# ------------------------------------------------------------------ signatures
class _SigReader:
    def __init__(self, asm: Assembly, data: bytes):
        self.asm = asm
        self.data = data
        self.pos = 0

    def u(self) -> int:
        value, n = _compressed(self.data, self.pos)
        self.pos += n
        return value

    def byte(self) -> int:
        b = self.data[self.pos] if self.pos < len(self.data) else 0
        self.pos += 1
        return b

    def type_def_or_ref(self) -> str:
        coded = self.u()
        table = ("TypeDef", "TypeRef", "TypeSpec")[coded & 3] if coded & 3 < 3 else None
        return _short(self.asm.type_name(table, coded >> 2))

    def type(self) -> str:
        if self.pos >= len(self.data):
            return "?"
        et = self.byte()
        if et in _ELEMENT:
            return _ELEMENT[et]
        if et == 0x0F:
            return self.type() + "*"
        if et == 0x10:
            return "ref " + self.type()
        if et in (0x11, 0x12):
            return self.type_def_or_ref()
        if et == 0x13:
            return f"T{self.u()}"
        if et == 0x1E:
            return f"M{self.u()}"
        if et == 0x1D:
            return self.type() + "[]"
        if et == 0x14:
            elem = self.type()
            rank = self.u()
            for _ in range(self.u()):
                self.u()
            for _ in range(self.u()):
                self.u()
            return f"{elem}[{',' * (rank - 1)}]"
        if et == 0x15:
            self.byte()
            base = self.type_def_or_ref()
            args = [self.type() for _ in range(self.u())]
            return f"{base.split('`')[0]}<{', '.join(args)}>"
        if et == 0x1B:
            ret, params = self.method()
            return f"delegate*<{', '.join(params + [ret])}>"
        if et in (0x1F, 0x20):
            self.u()
            return self.type()
        if et == 0x45:
            return self.type()
        return f"et_{et:02x}"

    def method(self) -> tuple[str, list[str]]:
        conv = self.byte()
        if conv & 0x10:
            self.u()  # generic parameter count
        count = self.u()
        ret = self.type()
        params = []
        for _ in range(count):
            if self.pos < len(self.data) and self.data[self.pos] == 0x41:  # sentinel (varargs)
                self.pos += 1
            params.append(self.type())
        return ret, params

    def field(self) -> str:
        self.byte()  # FIELD (0x06)
        return self.type()

    def generic_inst(self) -> list[str]:
        self.byte()  # 0x0A
        return [self.type() for _ in range(self.u())]


def _compressed(data: bytes, pos: int) -> tuple[int, int]:
    if pos >= len(data):
        return 0, 1
    b = data[pos]
    if b & 0x80 == 0:
        return b, 1
    if b & 0xC0 == 0x80:
        return ((b & 0x3F) << 8) | data[pos + 1], 2
    return ((b & 0x1F) << 24) | (data[pos + 1] << 16) | (data[pos + 2] << 8) | data[pos + 3], 4


_SHORT = {"System.String": "string", "System.Object": "object", "System.Int32": "int", "System.Boolean": "bool", "System.Void": "void", "System.Double": "double", "System.Int64": "long", "System.Char": "char", "System.Byte": "byte"}


def _short(name: str) -> str:
    return _SHORT.get(name, name)


def _quote(s: str) -> str:
    s = s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
    return f'"{s[:200]}"'


class ManagedIndex:
    """Cross-references between managed methods, strings and fields, built from IL."""

    def __init__(self, asm: Assembly):
        self.asm = asm
        self.methods = asm.methods()
        self.by_token = {m.token: m for m in self.methods}
        self.callees: dict[int, list[str]] = {}
        self.callers: dict[str, set[int]] = {}
        self.strings: dict[int, list[str]] = {}
        self.string_users: dict[str, set[int]] = {}
        self.fields: dict[int, set[str]] = {}
        self.field_writes: dict[int, set[str]] = {}
        self.field_readers: dict[str, set[int]] = {}
        self.il_size: dict[int, int] = {}
        for m in self.methods:
            calls: list[str] = []
            strs: list[str] = []
            flds: set[str] = set()
            try:
                insns = asm.il(m)
            except Exception:
                insns = []
            self.il_size[m.token] = sum(i.size for i in insns)
            for i in insns:
                if i.name in ("call", "callvirt", "newobj", "ldftn", "ldvirtftn", "jmp") and i.text:
                    calls.append(i.text)
                    self.callers.setdefault(i.text, set()).add(m.token)
                elif i.name == "ldstr":
                    value = asm.user_string(i.operand & 0xFFFFFF)
                    strs.append(value)
                    self.string_users.setdefault(value, set()).add(m.token)
                elif i.name in ("ldfld", "stfld", "ldsfld", "stsfld", "ldflda", "ldsflda") and i.text:
                    flds.add(i.text)
                    if i.name in ("stfld", "stsfld"):
                        self.field_writes.setdefault(m.token, set()).add(i.text)
                    else:
                        self.field_readers.setdefault(i.text, set()).add(m.token)
            self.callees[m.token] = list(dict.fromkeys(calls))
            self.strings[m.token] = list(dict.fromkeys(strs))
            self.fields[m.token] = flds

    def resolve(self, ref: str) -> MethodInfo | None:
        try:
            return self.asm.find_method(ref)
        except KeyError:
            try:
                return self.by_token.get(int(ref, 16))
            except ValueError:
                return None

    def callers_of(self, method: MethodInfo) -> list[MethodInfo]:
        return [self.by_token[t] for t in sorted(self.callers.get(method.full_name, set())) if t in self.by_token]

    def path_from_entry(self, target: MethodInfo, max_depth: int = 12) -> list[str] | None:
        entry = self.asm.entry_token
        if not entry:
            return None
        prev: dict[int, int | None] = {target.token: None}
        queue = [(target.token, 0)]
        while queue:
            cur, depth = queue.pop(0)
            if cur == entry:
                path = [cur]
                while prev[path[-1]] is not None:
                    path.append(prev[path[-1]])  # type: ignore[arg-type]
                return [self.by_token[t].full_name for t in path]
            if depth >= max_depth:
                continue
            for caller in self.callers.get(self.by_token[cur].full_name, ()):
                if caller not in prev:
                    prev[caller] = cur
                    queue.append((caller, depth + 1))
        return None


def load(binary: Binary) -> Assembly:
    return Assembly(binary)
