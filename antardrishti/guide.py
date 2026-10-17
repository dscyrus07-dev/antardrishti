"""Evidence-led starting points, shared by the CLI, MCP and offline reports."""

from __future__ import annotations

from typing import Any


def investigation_guide(triage: dict[str, Any]) -> dict[str, Any]:
    """Summarize existing facts without implying execution or a risk verdict."""
    o = triage["overview"]
    findings = []
    steps = []
    caveats = ["Static evidence describes possible behavior, not observed execution.",
               "Pseudocode and recovered types are heuristic; verify against disassembly."]
    if triage["analysis"].get("truncated"):
        caveats.insert(0, "Analysis was truncated; discovered functions and references are incomplete.")
    if o["main"]:
        steps.append({"title": "Start at the application entry", "reason": "An application entry was identified.",
                      "command": "fn", "ref": o["main"]})
    else:
        caveats.append("No application main was identified; startup and library code may dominate the results.")

    for area in triage["feature_areas"][:3]:
        findings.append({"title": area["description"], "evidence": ", ".join(area["apis"][:4]),
                         "basis": "Imported APIs; their presence does not prove use."})
    for alg in triage["algorithms"][:2]:
        findings.append({"title": alg["algorithm"],
                         "evidence": f"{alg['confidence']} confidence; " + (", ".join(alg.get("functions", [])) or "constant pattern in the binary"),
                         "basis": "Algorithm indicator; validate the surrounding code."})

    # Referenced strings are more useful starting points than unreferenced text.
    string = next((x for x in triage["interesting_strings"] if x.get("used_by") and x.get("va")), None)
    if string and "dotnet" not in triage:
        steps.append({"title": "Follow a string to its user", "reason": repr(string["value"]) + " used by " + ", ".join(string["used_by"]),
                      "command": "fn", "ref": string["used_by"][0]})
    if "dotnet" not in triage:
        algorithm = next((a for a in triage["algorithms"] if a.get("functions")), None)
        candidate = next((f for f in triage["most_complex_functions"]
                          if f["address"] != o["main"] and not f.get("thunk_to")), None)
        if algorithm:
            steps.append({"title": "Verify an algorithm indicator", "reason": f"{algorithm['algorithm']} constants referenced by {algorithm['functions'][0]}.",
                          "command": "fn", "ref": algorithm["functions"][0]})
        elif candidate:
            steps.append({"title": "Inspect a branch-heavy function", "reason": f"{candidate['name']}: complexity {candidate['complexity']}. May be runtime or library code.",
                          "command": "fn", "ref": candidate["address"]})
    if not steps:
        steps.append({"title": "Explore discovered functions", "reason": "Choose a named function or address before reading pseudocode.",
                      "command": "funcs", "ref": None})
    steps.append({"title": "Review the complete evidence", "reason": "Inspect sections, hardening, hashes and analysis details.",
                  "command": "triage", "ref": None})
    return {"summary": f"{o['format']} / {o['arch']} / {o['bits']}-bit. "
                       f"{o['functions']} functions and {o['strings']} strings discovered.",
            "findings": findings, "next_steps": steps, "caveats": caveats}
