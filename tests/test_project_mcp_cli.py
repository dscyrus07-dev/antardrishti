from __future__ import annotations

import json

import pytest

from antardrishti.cli import main as cli_main
from antardrishti.mcp_server import TOOLS, Server
from antardrishti.project import Project, AntardrishtiError
from antardrishti.search import PatternError

from .conftest import FIXTURES


def test_session_queries(project):
    s = project.open(FIXTURES / "sample32.exe")
    o = s.overview()
    assert o["main"] == "0x401516" and o["format"] == "PE"
    fn = s.function_info("_crc32_compute", "all")
    assert fn["callers"] == ["_main"] and "pseudocode" in fn and "asm" in fn and fn["cfg"]
    xr = s.xrefs("_classify")
    assert xr["count"] == 1 and xr["xrefs"][0]["function"] == "_main"
    imp = s.xrefs("printf")
    assert imp["count"] >= 1
    page = s.functions(limit=10, sort="size")
    assert len(page["items"]) == 10 and page["next_offset"] == 10
    with pytest.raises(AntardrishtiError):
        s.function_info("no_such_function")


def test_trace_reaches_strings_through_pointer_variables(project):
    s = project.open(FIXTURES / "sample32.exe")
    res = s.trace("example.com")
    assert res["results"] and res["results"][0]["function"] == "_main"
    crc = s.trace("crc")
    paths = {r["function"]: r["path_from_root"] for r in crc["results"]}
    assert paths["_crc32_compute"] == ["_main", "_crc32_compute"]


def test_annotations_persist_and_cache_is_reused(tmp_path):
    home = tmp_path / "home"
    s = Project(home).open(FIXTURES / "sample32.exe")
    s.annotate("_classify", name="classify_value", comment="maps an int to -1/0/1/2")
    assert "// maps an int to -1/0/1/2" in s.function_info("classify_value", "pseudo")["pseudocode"]
    with pytest.raises(AntardrishtiError):
        s.annotate("_sum_to", name="classify_value")
    with pytest.raises(AntardrishtiError):
        s.annotate("_sum_to", name="bad name!")
    again = Project(home).open(FIXTURES / "sample32.exe")
    assert again.analysis.stats.get("from_cache") is True
    assert again.function("classify_value").start == 0x4014D1
    assert again.annotations()["comments"]["0x4014d1"].startswith("maps")
    again.annotate("classify_value", name="")
    assert again.function(0x4014D1).name == "_classify"


def test_diff_between_builds(project):
    old = project.open(FIXTURES / "sample64_O0.exe")
    new = project.open(FIXTURES / "sample64.exe")
    d = old.diff(new)
    assert d["summary"]["matched"] > 450
    mains = [c for c in d["changed"] if c["old"]["name"] == "main"]
    assert mains and mains[0]["new"]["name"] == "main"
    same = old.diff(old)
    assert same["summary"]["changed"] == 0 and same["summary"]["identical"] == same["summary"]["matched"]


def test_mcp_catalog_is_small_and_flat():
    text = json.dumps(TOOLS)
    assert len(text) < 16_000, "the whole tool catalog must stay cheap for agents"
    assert '"$ref"' not in text and '"const"' not in text and "oneOf" not in text and "anyOf" not in text
    for tool in TOOLS:
        for prop in tool["inputSchema"]["properties"].values():
            assert prop["type"] in ("string", "integer", "boolean")


def test_mcp_protocol_and_tools(project):
    srv = Server(project)
    init = srv.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}})
    assert init["result"]["protocolVersion"] == "2025-03-26"
    assert srv.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    listed = srv.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert len(listed["result"]["tools"]) == len(TOOLS)
    target = str(FIXTURES / "sample32.exe")
    calls = {
        "triage": {"target": target},
        "list_functions": {"target": target, "sort": "complexity", "limit": 5},
        "get_function": {"target": target, "function": "_main", "view": "pseudo"},
        "xrefs": {"target": target, "address": "_crc32_compute"},
        "list_strings": {"target": target, "category": "url"},
        "list_imports": {"target": target, "area": "memory"},
        "trace_feature": {"target": target, "query": "config"},
        "call_graph": {"target": target, "function": "_main", "depth": 1},
        "search": {"target": target, "pattern": "0xEDB88320", "kind": "value"},
        "read_memory": {"target": target, "address": "0x40508c", "format": "string"},
        "annotate": {"target": target, "address": "_sum_to", "comment": "sums 1..n"},
        "diff_binaries": {"old": target, "new": target},
    }
    assert set(calls) == {t["name"] for t in TOOLS}
    for name, args in calls.items():
        res = srv.call_tool(name, args)
        assert res["isError"] is False, (name, res)
        json.loads(res["content"][0]["text"])
    bad = srv.call_tool("get_function", {"target": target, "function": "nope"})
    assert bad["isError"] is True and "cannot resolve" in bad["content"][0]["text"]
    missing = srv.call_tool("get_function", {"target": target})
    assert missing["isError"] is True
    unknown = srv.handle({"jsonrpc": "2.0", "id": 9, "method": "bogus"})
    assert unknown["error"]["code"] == -32601


def test_invalid_regex_is_a_clean_error(project):
    s = project.open(FIXTURES / "sample32.exe")
    with pytest.raises(AntardrishtiError, match="invalid regex"):
        s.functions(query="(")
    with pytest.raises(AntardrishtiError, match="invalid regex"):
        s.strings_query(query="(")
    with pytest.raises(PatternError, match="invalid regex"):
        s.search("(", "insn")
    srv = Server(project)
    bad = srv.call_tool("list_functions", {"target": str(FIXTURES / "sample32.exe"), "query": "("})
    assert bad["isError"] is True and "invalid regex" in bad["content"][0]["text"]


def test_sessions_respect_analysis_options(project):
    s1 = project.open(FIXTURES / "sample32.exe")
    assert project.open(FIXTURES / "sample32.exe") is s1
    s2 = project.open(FIXTURES / "sample32.exe", gap_scan=False)
    assert s2 is not s1
    s3 = project.open(FIXTURES / "sample32.exe", use_cache=False)
    assert s3 is not s1
    assert s3.analysis.stats.get("from_cache") is not True
    assert project.open(FIXTURES / "sample32.exe") is s3


def test_mcp_results_are_capped(project, monkeypatch):
    import antardrishti.mcp_server as m

    monkeypatch.setattr(m, "MAX_CHARS", 3000)
    srv = Server(project)
    res = srv.call_tool("list_strings", {"target": str(FIXTURES / "sample32.exe"), "limit": 500})
    text = res["content"][0]["text"]
    assert len(text) <= 3500
    assert "truncated" in json.loads(text)


def test_cli_commands(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ANTARDRISHTI_HOME", str(tmp_path / "home"))
    target = str(FIXTURES / "sample32.exe")
    assert cli_main(["info", target]) == 0
    assert "MinGW" in capsys.readouterr().out
    assert cli_main(["decompile", target, "_crc32_compute"]) == 0
    assert "_crc_table[" in capsys.readouterr().out
    assert cli_main(["funcs", target, "--json", "--limit", "3"]) == 0
    assert len(json.loads(capsys.readouterr().out)["items"]) == 3
    assert cli_main(["fn", target, "nope"]) == 2
    out = tmp_path / "r.html"
    assert cli_main(["report", target, "-o", str(out), "--pseudo-limit", "10"]) == 0
    html = out.read_text(encoding="utf-8")
    assert "<title>Antardrishti: sample32.exe</title>" in html and "_crc32_compute" in html
