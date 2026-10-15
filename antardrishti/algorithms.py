"""Identify well-known algorithms from their constants and lookup tables.

Each signature lists byte tables and/or integer constants. Integers are
searched in both byte orders, so the same signature finds a constant whether
it sits in a data table or is encoded as an instruction immediate (x86).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any, Callable

from .binary import Binary


@dataclass(frozen=True)
class Signature:
    name: str
    family: str  # checksum | hash | cipher | encoding | compression | prng | public-key
    tables: tuple[bytes, ...] = ()
    consts32: tuple[int, ...] = ()
    consts64: tuple[int, ...] = ()
    strings: tuple[bytes, ...] = ()
    min_matches: int = 1
    note: str = ""
    single_confidence: str = "low"  # confidence when exactly one marker is found


def _le32(*values: int) -> bytes:
    return b"".join(struct.pack("<I", v) for v in values)


# Field primes, big-endian; signatures also search the little-endian form.
_P256 = bytes.fromhex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff")
_K256 = bytes.fromhex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f")

SIGNATURES: tuple[Signature, ...] = (
    Signature("CRC-32 (IEEE 802.3)", "checksum", tables=(_le32(0x00000000, 0x77073096, 0xEE0E612C, 0x990951BA),), consts32=(0xEDB88320, 0x04C11DB7), single_confidence="medium"),
    Signature("CRC-32C (Castagnoli)", "checksum", tables=(_le32(0x00000000, 0xF26B8303, 0xE13B70F7, 0x1350F3F4),), consts32=(0x82F63B78,), single_confidence="medium"),
    Signature("CRC-64 (ECMA-182)", "checksum", consts64=(0xC96C5795D7870F42, 0x42F0E1EBA9EA3693)),
    Signature("MD5", "hash", consts32=(0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE, 0xF57C0FAF), min_matches=2),
    Signature("MD5/SHA-1/RIPEMD initial state", "hash", consts32=(0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476), min_matches=3, note="shared by MD4, MD5, SHA-1 and RIPEMD"),
    Signature("SHA-1", "hash", consts32=(0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xCA62C1D6, 0xC3D2E1F0), min_matches=3),
    Signature("SHA-256 / SHA-224", "hash", consts32=(0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A), min_matches=3, note="initial state is shared with BLAKE2s"),
    Signature("SHA-512 / SHA-384", "hash", consts64=(0x428A2F98D728AE22, 0x7137449123EF65CD, 0x6A09E667F3BCC908, 0xBB67AE8584CAA73B, 0xCBBB9D5DC1059ED8), min_matches=2, note="initial state is shared with BLAKE2b"),
    Signature("SHA-3 / Keccak", "hash", tables=(struct.pack("<4Q", 0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000),), consts64=(0x800000000000808A, 0x8000000080008000, 0x000000000000808B), min_matches=2),
    Signature("RIPEMD-160", "hash", consts32=(0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x8F1BBCDC), min_matches=3),
    Signature("SM3", "hash", consts32=(0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600, 0x79CC4519, 0x7A879D8A), min_matches=2),
    Signature("AES (Rijndael S-box)", "cipher", tables=(bytes.fromhex("637c777bf26b6fc53001672bfed7ab76"),)),
    Signature("AES (inverse S-box)", "cipher", tables=(bytes.fromhex("52096ad53036a538bf40a39e81f3d7fb"),)),
    Signature("AES (T-tables)", "cipher", tables=(_le32(0xC66363A5, 0xF87C7C84, 0xEE777799, 0xF67B7B8D), _le32(0xA56363C6, 0x847C7CF8, 0x997777EE, 0x8D7B7BF6))),
    Signature("AES (round constants)", "cipher", tables=(bytes.fromhex("01020408102040801b36"),), note="weak alone"),
    Signature("DES", "cipher", tables=(bytes.fromhex("0e040d01020f0b08030a060c05090007"), bytes.fromhex("3931292119110901"))),
    Signature("Blowfish", "cipher", consts32=(0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344, 0xD1310BA6), min_matches=3, note="P-array is the hex digits of pi"),
    Signature("Twofish", "cipher", tables=(bytes.fromhex("a967b3e804fda376"),)),
    Signature("Camellia", "cipher", consts64=(0xA09E667F3BCC908B, 0xB67AE8584CAA73B2)),
    Signature("SM4", "cipher", tables=(bytes.fromhex("d690e9fecce13db716b614c228fb2c05"),)),
    Signature("ChaCha20 / Salsa20", "cipher", strings=(b"expand 32-byte k", b"expand 16-byte k"), consts32=(0x61707865, 0x3320646E, 0x79622D32, 0x6B206574), min_matches=2),
    Signature("Poly1305", "hash", consts64=(0x0FFFFFFC0FFFFFFF, 0x0FFFFFFC0FFFFFFC), min_matches=1),
    Signature("TEA / XTEA / golden-ratio hashing", "cipher", consts32=(0x9E3779B9, 0x61C88647, 0xC6EF3720), min_matches=1, note="0x9E3779B9 also appears in hash mixing"),
    Signature("RC5 / RC6", "cipher", consts32=(0xB7E15163, 0x9E3779B9), min_matches=2),
    Signature("Base64 alphabet", "encoding", strings=(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")),
    Signature("zlib / DEFLATE", "compression", strings=(b"deflate 1.", b"inflate 1.", b"incorrect header check", b"invalid distance too far back"), tables=(struct.pack("<8H", 3, 4, 5, 6, 7, 8, 9, 10),), min_matches=2),
    Signature("Zstandard", "compression", consts32=(0xFD2FB528,), strings=(b"ZSTD_",)),
    Signature("LZ4", "compression", consts32=(0x184D2204,), strings=(b"LZ4_",)),
    Signature("LZMA / XZ", "compression", strings=(b"\xfd7zXZ\x00", b"LZMA"), min_matches=1),
    Signature("FNV-1a (32-bit)", "hash", consts32=(0x811C9DC5, 0x01000193), min_matches=2),
    Signature("FNV-1a (64-bit)", "hash", consts64=(0xCBF29CE484222325, 0x00000100000001B3), min_matches=1),
    Signature("MurmurHash3", "hash", consts32=(0xCC9E2D51, 0x1B873593, 0x85EBCA6B, 0xC2B2AE35), min_matches=2),
    Signature("xxHash32", "hash", consts32=(0x9E3779B1, 0x85EBCA77, 0xC2B2AE3D, 0x27D4EB2F, 0x165667B1), min_matches=3),
    Signature("xxHash64", "hash", consts64=(0x9E3779B185EBCA87, 0xC2B2AE3D27D4EB4F, 0x165667B19E3779F9), min_matches=2),
    Signature("SipHash", "hash", consts64=(0x736F6D6570736575, 0x646F72616E646F6D, 0x6C7967656E657261, 0x7465646279746573), min_matches=2),
    Signature("Mersenne Twister (MT19937)", "prng", consts32=(0x9908B0DF, 0x9D2C5680, 0xEFC60000, 0x6C078965), min_matches=2),
    Signature("PCG / Knuth LCG (64-bit)", "prng", consts64=(0x5851F42D4C957F2D,)),
    Signature("NIST P-256 curve", "public-key", tables=(_P256, _P256[::-1])),
    Signature("secp256k1 curve", "public-key", tables=(_K256, _K256[::-1])),
    Signature("RSA (PKCS#1 OID / PEM)", "public-key", tables=(bytes.fromhex("2a864886f70d010101"),), strings=(b"-----BEGIN RSA", b"-----BEGIN PUBLIC KEY")),
)


def _find_all(data: bytes, needle: bytes, limit: int = 8) -> list[int]:
    hits, pos = [], data.find(needle)
    while pos != -1 and len(hits) < limit:
        hits.append(pos)
        pos = data.find(needle, pos + 1)
    return hits


def identify(binary: Binary, function_namer: Callable[[int], str | None] | None = None) -> list[dict[str, Any]]:
    data = binary.data
    results: list[dict[str, Any]] = []
    for sig in SIGNATURES:
        markers: list[tuple[str, bytes]] = []
        for t in sig.tables:
            markers.append((f"table {t[:8].hex()}…", t))
        for s in sig.strings:
            markers.append((f"string {s.decode('latin-1')[:24]!r}", s))
        for c in sig.consts32:
            markers.append((f"0x{c:08X}", struct.pack("<I", c)))
            markers.append((f"0x{c:08X} (BE)", struct.pack(">I", c)))
        for c in sig.consts64:
            markers.append((f"0x{c:016X}", struct.pack("<Q", c)))
            markers.append((f"0x{c:016X} (BE)", struct.pack(">Q", c)))
        found: dict[str, list[int]] = {}
        for label, needle in markers:
            hits = _find_all(data, needle)
            if hits:
                found[label.replace(" (BE)", "")] = found.get(label.replace(" (BE)", ""), []) + hits
        if len(found) < sig.min_matches:
            continue
        table_hit = any(k.startswith("table") or k.startswith("string") for k in found)
        if table_hit or len(found) >= 3:
            confidence = "high"
        elif len(found) == 2:
            confidence = "medium"
        else:
            confidence = sig.single_confidence
        evidence = []
        functions: set[str] = set()
        for label, offsets in found.items():
            for off in offsets[:3]:
                va = binary.va_of_offset(off)
                sec = binary.section_at(va) if va is not None else None
                item: dict[str, Any] = {"marker": label, "offset": off, "va": va, "section": sec.name if sec else None}
                if va is not None and sec is not None and sec.executable and function_namer:
                    fname = function_namer(va)
                    if fname:
                        item["function"] = fname
                        functions.add(fname)
                evidence.append(item)
        result = {"algorithm": sig.name, "family": sig.family, "confidence": confidence, "markers_found": len(found), "evidence": evidence[:8]}
        if functions:
            result["functions"] = sorted(functions)
        if sig.note:
            result["note"] = sig.note
        results.append(result)
    order = {"high": 0, "medium": 1, "low": 2}
    results.sort(key=lambda r: (order[r["confidence"]], r["algorithm"]))
    return results
