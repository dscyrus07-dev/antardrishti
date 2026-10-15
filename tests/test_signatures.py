from __future__ import annotations

import struct

import pytest

from antardrishti import signatures as S
from antardrishti.project import Project

from .conftest import FIXTURES


@pytest.mark.parametrize("fixture", ["stress_musl_x64.elf", "stress_musl_arm64.elf"])
def test_bundled_musl_packs_name_a_stripped_static_binary(tmp_path, fixture):
    s = Project(tmp_path / "home").open(FIXTURES / fixture)
    names = {f.name for f in s.analysis.functions.values()}
    assert {"printf", "regcomp", "regexec", "regfree", "strtod", "mktime"} <= names
    assert "main" in names  # found through __libc_start_main once the library code has names
    pseudo = s.function_info("main", "pseudo")["pseudocode"]
    assert "regcomp(" in pseudo and '"([a-z]+)[0-9]*"' in pseudo and "printf(" in pseudo
    named = [f for f in s.analysis.functions.values() if "signature:" in f.source]
    assert len(named) > 60


def test_signatures_can_be_disabled(tmp_path):
    s = Project(tmp_path / "home").open(FIXTURES / "stress_musl_x64.elf", use_signatures=False)
    assert "regcomp" not in {f.name for f in s.analysis.functions.values()}


def test_learn_from_unstripped_and_apply_to_stripped(tmp_path):
    home = tmp_path / "home"
    project = Project(home)
    learned = S.learn_from_analysis(project.open(FIXTURES / "features_x64.elf", use_signatures=False).analysis, "features-demo")
    assert {"fnv1a", "bubble_sort", "op_apply"} <= {s.name for s in learned.sigs}
    learned.save(home / "sigs" / "features-demo.sig.gz")
    stripped = Project(home).open(FIXTURES / "features_x64_stripped.elf")
    names = {f.name for f in stripped.analysis.functions.values()}
    assert {"fnv1a", "bubble_sort", "op_apply", "count_vowels", "list_total"} <= names


def test_pack_roundtrip_and_matching(tmp_path):
    code = bytes(range(64))
    mask = bytearray(b"\xff" * 64)
    mask[10:14] = b"\x00" * 4
    sig = S._make_sig("demo", "lib", code, bytes(mask), 64)
    pack = S.Pack("demo", "x64", "test", [sig])
    loaded = S.Pack.load(pack.save(tmp_path / "demo.sig.gz"))
    assert loaded.sigs[0].mask == bytes(mask) and loaded.sigs[0].data[:10] == code[:10]
    matcher = S.Matcher([loaded])
    variant = bytearray(code)
    variant[10:14] = b"\xaa\xbb\xcc\xdd"  # relocated bytes may differ
    assert matcher.best(bytes(variant))[0] == "demo"
    variant[20] ^= 0xFF  # a fixed byte differs: no match
    assert matcher.best(bytes(variant)) is None


def test_too_generic_signatures_are_dropped():
    assert S._make_sig("tiny", "lib", b"\xc3" * 8, b"\xff" * 8, 8) is None


def test_ar_archive_reader_handles_gnu_and_msvc_long_names():
    def member(name: bytes, body: bytes) -> bytes:
        hdr = name.ljust(16) + b"0".ljust(12) + b"0".ljust(6) + b"0".ljust(6) + b"644".ljust(8) + str(len(body)).encode().ljust(10) + b"`\n"
        return hdr + body + (b"\n" if len(body) % 2 else b"")

    longnames = b"a_very_long_object_name.o/\nmsvc_style_name.obj\x00"
    data = b"!<arch>\n" + member(b"/", b"\x00" * 4) + member(b"//", longnames) + member(b"/0", b"ELF1") + member(b"/27", b"COF2") + member(b"short.o/", b"x")
    names = [n for n, _ in S.iter_archive(data)]
    assert names == ["a_very_long_object_name.o", "msvc_style_name.obj", "short.o"]


@pytest.mark.parametrize(
    "mangled, expected",
    [
        ("?__scrt_common_main_seh@@YAHXZ", "__scrt_common_main_seh"),
        ("??0bad_alloc@std@@QEAA@XZ", "std::bad_alloc::bad_alloc"),
        ("??1exception@std@@UEAA@XZ", "std::exception::~exception"),
        ("??2@YAPEAX_K@Z", "operator new"),
        ("?what@exception@std@@UEBAPEBDXZ", "std::exception::what"),
        ("printf", "printf"),
    ],
)
def test_msvc_demangle(mangled, expected):
    assert S.msvc_demangle(mangled) == expected


def test_wildcard_masks_cover_relocations():
    mask = S._wildcards(16, [(2, 4), (12, 8)])
    assert mask == b"\xff\xff" + b"\x00" * 4 + b"\xff" * 6 + b"\x00" * 4
    assert struct.calcsize("<I") == 4
