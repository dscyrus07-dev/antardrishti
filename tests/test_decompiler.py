from __future__ import annotations

import re

import pytest

from antardrishti.decompiler import UnsupportedArchitecture, decompile
from antardrishti.decompiler.ir import Bin, Const, Var, negate, simplify

from .conftest import FIXTURES, by_name


def code(analysis, name):
    return decompile(analysis, by_name(analysis, name)).code


def test_simplifier_rules():
    x = Var("x")
    assert simplify(Bin("+", x, Const(0))) == x
    assert simplify(Bin("^", x, x)) == Const(0)
    assert simplify(Bin("==", Bin("-", x, Var("y")), Const(0))) == Bin("==", x, Var("y"))
    assert negate(Bin("<", x, Const(3))) == Bin(">=", x, Const(3))
    assert negate(Bin("&&", Bin("==", x, Const(1)), Bin("!=", x, Const(2)))) == Bin("||", Bin("!=", x, Const(1)), Bin("==", x, Const(2)))


def test_elf_add_and_max(tiny_x64):
    assert "return a1 + a2;" in code(tiny_x64, "add")
    m = code(tiny_x64, "max")
    assert re.search(r"if \(a1 < a2\) \{\s+eax = a2;", m)


def test_elf_loop_becomes_do_while(tiny_x64):
    c = code(tiny_x64, "loop_sum")
    # The parameter register is decremented, so it is split from the parameter a1.
    assert "edi = a1;" in c
    assert "do {" in c and "} while (edi != 0);" in c
    assert "eax += edi;" in c and "edi--;" in c
    assert "goto" not in c


def test_elf_calls_get_arguments(tiny_x64):
    c = code(tiny_x64, "_start")
    assert "loop_sum(max(add(3, 4), 10));" in c


def test_crc32_compute(sample32):
    c = code(sample32, "_crc32_compute")
    assert "_crc_table[" in c
    assert "return ~eax;" in c
    assert "do {" in c and "goto" not in c


def test_crc_table_builder_is_void_with_nested_loops(sample32):
    c = code(sample32, "_build_crc_table")
    assert c.splitlines()[1].startswith("void _build_crc_table(")
    assert c.count("do {") == 2
    assert "0xedb88320" in c


def test_classify_returns(sample32):
    c = code(sample32, "_classify")
    assert "return -1;" in c
    assert "(a1 > 100)" in c and "if (a1 < 0)" in c
    assert "goto" not in c


def test_main_recovers_library_calls_and_strings(sample32):
    c = code(sample32, "_main")
    assert "strlen(esi)" in c
    assert '_printf("crc=%08x class=%d sum=%d\\n"' in c
    assert '_printf("config: %s\\n", _config_url)' in c
    # Call order is preserved: no statement nests two calls inside another call's arguments.
    for line in c.splitlines():
        assert line.count("(") - line.count("((") < 6


def test_msvc_x64_main(sample64):
    c = code(sample64, "main")
    assert c.splitlines()[1].startswith("int main(")
    assert '"crc=%08x class=%d sum=%d\\n"' in c
    assert "if (argc > 1)" in c and "(argc * 10)" in c


def test_no_function_crashes_the_decompiler(sample32, sample64, tiny_x64):
    for analysis in (sample32, sample64, tiny_x64):
        for f in analysis.functions.values():
            result = decompile(analysis, f)
            assert result.code.count("{") == result.code.count("}"), f.name


def _cross(name):
    from antardrishti.analysis import analyze
    from antardrishti.binary import Binary

    from .conftest import FIXTURES

    return analyze(Binary.load(FIXTURES / name))


@pytest.mark.parametrize("fixture", ["features_arm64.elf", "features_x64.elf", "features_x64.macho", "features_arm64.macho"])
def test_cross_platform_main_recovers_source_arithmetic(fixture):
    a = _cross(fixture)
    main = next(f for f in a.functions.values() if f.name in ("main", "_main"))
    c = decompile(a, main).code
    assert "day_name(" in c and "% 9)" in c, c          # argc % 9 from a magic-number division
    assert "clamp(" in c and "* 40, 0, 100)" in c, c    # argc * 40 from shift-and-add
    assert "!= 0 && " in c                               # if (a && b)
    assert '"total=%d day=%s hash=%08x vowels=%d clamp=%d first=%d\\n"' in c
    assert '"reverse engineering"' in c


def test_arm64_small_functions():
    a = _cross("tiny_arm64.elf")
    assert "return a1 + a2;" in code(a, "add")
    assert "return a1 >= a2 ? a1 : a2;" in code(a, "max")


def test_arm64_features():
    a = _cross("features_arm64.elf")
    assert "return a1 < a2 ? a2 : (a1 < a3 ? a1 : a3);" in code(a, "clamp")
    item = code(a, "item_new")
    assert "pool_used = " in item and "&pool" in item
    vowels = code(a, "count_vowels")
    assert "||" in vowels and "__flags" not in vowels and "__asm" not in vowels   # ccmp chain decoded
    fnv = code(a, "fnv1a")
    assert "0x811c9dc5" in fnv and "* 0x1000193" in fnv
    total = code(a, "list_total")
    assert "do {" in total and "while (x0 != 0);" in total
    sort = code(a, "bubble_sort")
    assert sort.count("do {") == 2 and sort.startswith("// bubble_sort") and "void bubble_sort(" in sort


def test_noreturn_stub_stops_fallthrough():
    for fixture in ("features_arm64.elf", "sample_arm64.elf"):
        a = _cross(fixture)
        start = next(f for f in a.functions.values() if f.name == "_start")
        assert start.noreturn and len(start.blocks) == 1


def test_every_cross_platform_function_decompiles():
    for fixture in ("features_arm64.elf", "features_x64.elf", "features_x64.macho", "features_arm64.macho", "sample_arm64.elf", "sample_x64.elf"):
        a = _cross(fixture)
        for f in a.functions.values():
            r = decompile(a, f)
            assert r.code.count("{") == r.code.count("}"), (fixture, f.name)


def test_unsupported_architecture_is_reported():
    a = _cross("features_riscv64.elf")
    f = next(f for f in a.functions.values() if f.name == "clamp")
    with pytest.raises(UnsupportedArchitecture):
        decompile(a, f)


@pytest.mark.parametrize("fixture", ["features_x64.elf", "features_x64.macho"])
def test_switch_recovers_cases_and_default(fixture):
    a = _cross(fixture)
    f = next(x for x in a.functions.values() if x.name.lstrip("_") == "op_apply")
    assert len(next(iter(f.switches.values()))) == 10      # case 0..9 from the jump table
    c = decompile(a, f).code
    assert "switch (a1) {" in c
    for label in ("case 0:", "case 2:", "case 9:", "default:"):
        assert label in c
    assert "return a2 - a3;" in c and "return a2 / a3;" in c
    assert "goto" not in c and "jump table" not in c


def test_struct_recovery_finds_a_linked_list():
    a = _cross("features_arm64.elf")
    c = code(a, "list_total")
    assert "struct list_total_s1 *field_10;" in c          # self-referential field = linked list
    assert "int list_total(struct list_total_s1 *a1)" in c
    assert "x0 = x0->field_10;" in c and "->field_4" in c


def test_struct_return_type_and_field_stores():
    a = _cross("features_arm64.elf")
    c = code(a, "item_new")
    assert "struct item_new_s1 *item_new(" in c
    assert "->field_8 = a3;" in c and "pool_used = " in c


def test_typed_pointer_indexing_and_scaled_steps():
    c = code(_cross("features_arm64.elf"), "bubble_sort")
    assert "int *x12;" in c and "x12[-1]" in c and "x12++;" in c and "+= 4" not in c


def test_entry_point_gets_argc_and_argv():
    c = code(_cross("features_arm64.elf"), "main")
    assert "int main(int argc, char **argv)" in c and "argv[1]" in c
    assert "day_name(argc % 9)" in c


def test_prototypes_drive_arguments_and_float_returns(tmp_path):
    from antardrishti.project import Project

    s = Project(tmp_path / "home").open(FIXTURES / "stress_musl_x64.elf")
    c = s.function_info("main", "pseudo")["pseudocode"]
    assert "regexec(&var_148, " in c and ", 2, &var_108, 0);" in c   # all five arguments
    assert "= strtod(\"3.25e2\", 0);" in c                             # double result kept
    assert "regex_t var_148;" in c                                      # type from regcomp's prototype
    printf = next(line for line in c.splitlines() if "printf(" in line)
    assert printf.count(",") >= 7                                       # 7 conversions incl. two doubles


def test_register_webs_split_reused_registers():
    c = code(_cross("features_arm64.elf"), "main")
    assert "x21_2 = count_vowels(" in c or "count_vowels(x21_2)" in c or "= count_vowels(" in c
    assert "char **x21" not in c
