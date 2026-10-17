from __future__ import annotations

import json
from html.parser import HTMLParser

import pytest

from antardrishti.cli import main
from antardrishti.guide import investigation_guide
from antardrishti.mcp_server import Server
from antardrishti.project import AntardrishtiError
from antardrishti.report import build_html

from .conftest import FIXTURES


@pytest.mark.parametrize("fixture", ["sample32.exe", "tiny_arm64.elf", "sample_dotnet.exe"])
def test_suggested_references_resolve(project, fixture):
    s = project.open(FIXTURES / fixture)
    brief = s.brief()
    assert brief["next_steps"] and brief["caveats"]
    for step in brief["next_steps"]:
        if step["command"] == "fn":
            assert s.function_info(step["ref"])["name"]
        elif step["command"] == "xrefs":
            assert s.xrefs(step["ref"])["count"] > 0
    assert brief["findings"] == s.triage()["guide"]["findings"]


def test_missing_evidence_and_truncated_analysis_are_explicit():
    t = {"overview": {"format": "raw", "arch": "x64", "bits": 64, "functions": 0, "strings": 0, "main": None},
         "analysis": {"truncated": True}, "feature_areas": [], "algorithms": [],
         "interesting_strings": [], "most_complex_functions": []}
    guide = investigation_guide(t)
    assert guide["findings"] == []
    assert guide["next_steps"][0]["command"] == "funcs"
    assert "truncated" in guide["caveats"][0]
    assert any("No application main" in c for c in guide["caveats"])


def test_compact_mcp_and_cli_match(project, capsys):
    target = str(FIXTURES / "sample32.exe")
    result = Server(project).call_tool("triage", {"target": target, "brief": True})
    brief = json.loads(result["content"][0]["text"])
    assert not result["isError"] and "sections" not in brief
    assert main(["brief", target, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["next_steps"] == brief["next_steps"]
    assert main(["brief", target]) == 0
    assert "antardrishti fn" in capsys.readouterr().out


class ReportLinks(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = []
        self.links = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if "id" in attrs:
            self.ids.append(attrs["id"])
        if tag == "a" and attrs.get("href", "").startswith("#"):
            self.links.append(attrs["href"][1:])


@pytest.mark.parametrize("fixture", ["sample32.exe", "sample_dotnet.exe"])
def test_report_links_and_managed_code(project, fixture):
    s = project.open(FIXTURES / fixture)
    html = build_html(s, 15)
    parser = ReportLinks()
    parser.feed(html)
    assert len(parser.ids) == len(set(parser.ids))
    assert set(parser.links) <= set(parser.ids)
    assert any(link.startswith("code-") for link in parser.links)
    assert "No matches. Try" in html and "aria-live='polite'" in html
    assert "What this analysis can and cannot tell you" in html
    if fixture == "sample_dotnet.exe":
        assert "Program::Main" in html and "code-0x600" in html


def test_report_escapes_annotations_and_shows_warnings(project, monkeypatch):
    s = project.open(FIXTURES / "tiny_x64.elf")
    original = s.function_info

    def with_warning(ref, view="summary"):
        result = original(ref, view)
        if view == "pseudo":
            result["warnings"] = ["<script>alert('warning')</script>"]
            result["pseudocode"] = "<img src=x onerror=alert(1)>"
        return result

    monkeypatch.setattr(s, "function_info", with_warning)
    html = build_html(s)
    assert "Analysis note: &lt;script&gt;" in html
    assert "<img src=x" not in html
    assert "&lt;img src=x" in html
    assert "No code included" in build_html(s, 0)
    with pytest.raises(AntardrishtiError, match="zero or greater"):
        build_html(s, -1)
