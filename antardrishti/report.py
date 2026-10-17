"""Self-contained HTML report: one file, no network access needed to view it."""

from __future__ import annotations

from html import escape
from pathlib import Path
from typing import Any

from . import __version__
from .project import AntardrishtiError, Session

_CSS = """
:root{--bg:#f7f7f5;--panel:#fff;--ink:#1d1f23;--muted:#62666d;--line:#e3e3df;--accent:#2f5bd3;--good:#1f7a4d;--bad:#b42318;--code:#f2f2ef}
@media (prefers-color-scheme:dark){:root{--bg:#121316;--panel:#1a1c20;--ink:#e6e6e3;--muted:#9a9ea6;--line:#2a2d33;--accent:#7ea2ff;--good:#5fd39b;--bad:#ff8a80;--code:#15171a}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 system-ui,Segoe UI,Roboto,sans-serif}
main{max-width:1200px;margin:0 auto;padding:24px 24px 64px;min-width:0}
h1,h2,h3{overflow-wrap:anywhere;text-wrap:balance}p{max-width:72ch}
a{color:var(--accent);text-underline-offset:3px}
:focus-visible{outline:2px solid var(--accent);outline-offset:4px}
.masthead{border-bottom:1px solid var(--line);padding:16px 24px;display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap}
.masthead strong{letter-spacing:.02em}.masthead span{color:var(--muted)}
nav{display:flex;gap:20px;flex-wrap:wrap;padding:16px 0;border-bottom:1px solid var(--line)}
.intro{padding:24px 0 12px}.intro h1{font-size:30px}
.guide{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:32px;padding:8px 0 24px;border-bottom:1px solid var(--line)}
.guide h3{font-size:14px;margin:0 0 4px}.guide li{margin:0 0 20px;padding-left:4px}
.guide ol{padding-left:22px}.guide p{margin:4px 0 12px;overflow-wrap:anywhere}
.guide article{padding:12px 0;border-bottom:1px solid var(--line)}
.status{color:var(--muted);font-size:12px;display:block;margin-bottom:8px}
.limitations{padding:12px 0}.limitations li{margin:8px 0;max-width:75ch}
label{display:block;font-weight:600}input::placeholder{color:var(--muted);opacity:1}
.skip{position:absolute;left:16px;top:-100px;background:var(--panel);padding:8px}.skip:focus{top:8px}
[id]{scroll-margin-top:16px}
@media(max-width:640px){main{padding:16px 12px 40px}.guide{grid-template-columns:minmax(0,1fr);gap:0}.masthead{padding:12px}nav{gap:12px}.intro h1{font-size:24px}}
@media print{nav,input,label,.skip{display:none}body{background:white;color:black}.card{overflow:visible}pre{white-space:pre-wrap}.guide{display:block}}
h1{font-size:22px;margin:8px 0 4px}h2{font-size:17px;margin:28px 0 8px}
.muted{color:var(--muted)}.good{color:var(--good)}.bad{color:var(--bad)}
.card{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:12px 14px;margin:8px 0;overflow-x:auto}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:8px}
.kv b{display:block;font-size:12px;color:var(--muted);font-weight:500}
table{border-collapse:collapse;width:100%;font-size:13px}
th,td{text-align:left;padding:5px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:600}
code,pre{font-family:ui-monospace,Consolas,Menlo,monospace;font-size:12.5px}
pre{background:var(--code);padding:10px;border-radius:6px;overflow-x:auto;margin:6px 0}
.bar{height:8px;background:var(--line);border-radius:4px;min-width:80px}
.bar span{display:block;height:8px;border-radius:4px;background:var(--accent)}
.chip{display:inline-block;padding:1px 8px;margin:2px;border:1px solid var(--line);border-radius:12px;font-size:12px}
input{width:100%;padding:7px 10px;border:1px solid var(--line);border-radius:6px;background:var(--panel);color:var(--ink);margin:4px 0 8px}
details{border-bottom:1px solid var(--line);padding:4px 0}
summary{cursor:pointer}
"""

_JS = """
document.querySelectorAll('input[data-filter]').forEach(function(box){
  var rows = Array.from(document.querySelectorAll(box.dataset.filter));
  var text = rows.map(function(el){return el.textContent.toLowerCase();});
  function filter(){
    var q = box.value.trim().toLowerCase(), count = 0;
    rows.forEach(function(el, i){
      var match = text[i].indexOf(q) >= 0;
      el.hidden = !match;
      if(match) count++;
    });
    document.getElementById(box.id + '-status').textContent = count ? count + ' of ' + rows.length + ' included items shown' : 'No matches. Try a name, address or shorter search.';
  }
  box.addEventListener('input', filter);
  box.addEventListener('keydown', function(e){if(e.key === 'Escape'){box.value = '';filter();}});
  filter();
});
function revealCode(){
  var el = document.getElementById(location.hash.slice(1));
  if(el && el.matches('details.code')){el.hidden = false;el.open = true;el.scrollIntoView();}
}
window.addEventListener('hashchange', revealCode);
revealCode();
"""


def _e(v: Any) -> str:
    return escape("" if v is None else str(v))


def _filter(name: str, selector: str) -> str:
    return (f"<label for='filter-{name}'>Filter {name}</label>"
            f"<input id='filter-{name}' type='search' placeholder='Name, address or text; Escape to clear' data-filter='{selector}' aria-describedby='filter-{name}-status'>"
            f"<span class='status' id='filter-{name}-status' role='status' aria-live='polite'></span>")


def _table(rows: list[dict[str, Any]], cols: list[tuple[str, str]], row_class: str = "", code_addresses: set[str] | None = None) -> str:
    head = "".join(f"<th>{_e(label)}</th>" for _, label in cols)
    body = []
    for r in rows:
        cells = []
        for key, _ in cols:
            v = r.get(key)
            if isinstance(v, list):
                v = ", ".join(map(str, v))
            if key == "name" and r.get("address") in (code_addresses or set()):
                cells.append(f"<td><a href='#code-{_e(r['address'])}'>{_e(v)}</a></td>")
            else:
                cells.append(f"<td>{_e(v)}</td>")
        body.append(f"<tr class='{row_class}'>{''.join(cells)}</tr>")
    return f"<table><thead><tr>{head}</tr></thead><tbody>{''.join(body)}</tbody></table>"


def build_html(s: Session, pseudo_limit: int = 150) -> str:
    if pseudo_limit < 0:
        raise AntardrishtiError("pseudo_limit must be zero or greater")
    t = s.triage()
    o = t["overview"]
    name = Path(o["path"]).name
    # Session queries keep native and managed code on the same report path.
    ranked = s.functions(limit=1000, sort="complexity", include_thunks=False)["items"]
    priorities = {step["ref"] for step in t["guide"]["next_steps"] if step["command"] == "fn"}
    ranked = sorted(ranked, key=lambda f: (not priorities.intersection((f["address"], f["name"])), f["name"].startswith("sub_")))[:pseudo_limit]
    code_addresses = {f["address"] for f in ranked}
    code_refs = {ref: f["address"] for f in ranked for ref in (f["address"], f["name"])}
    parts: list[str] = []
    parts.append("<nav aria-label='Report sections'><a href='#guide'>Start here</a><a href='#evidence'>Evidence</a><a href='#strings'>Strings</a><a href='#functions'>Functions</a><a href='#code'>Code</a></nav><header class='intro'>")
    parts.append(f"<h1>{_e(name)}</h1><div class='muted'>{_e(o['format'])} {_e(o['kind'] or '')} · {_e(o['arch'])} {o['bits']}-bit · {o['size']:,} bytes · generated by Antardrishti {__version__}</div>")

    parts.append("</header>")
    guide = t["guide"]
    parts.append("<h2 id='guide'>Your investigation starts here</h2><p>Follow the evidence, then inspect the logic. These starting points are generated locally from static analysis.</p><div class='guide'><section><h2>What stands out</h2>")
    for finding in guide["findings"]:
        parts.append(f"<article><h3>{_e(finding['title'])}</h3><p>{_e(finding['evidence'])}</p><p class='muted'>{_e(finding['basis'])}</p></article>")
    if not guide["findings"]:
        parts.append("<p>No categorized import or algorithm indicators found. This is not a safety verdict.</p>")
    parts.append("</section><section><h2>Where to start</h2><ol>")
    for step in guide["next_steps"]:
        destination = {"fn": "functions", "xrefs": "strings", "funcs": "functions", "triage": "evidence"}[step["command"]]
        if step["command"] == "fn" and step["ref"] in code_refs:
            destination = "code-" + code_refs[step["ref"]]
        parts.append(f"<li><h3><a href='#{destination}'>{_e(step['title'])}</a></h3><p>{_e(step['reason'])}</p>" + (f"<code>{_e(step['ref'])}</code>" if step['ref'] else "") + "</li>")
    parts.append("</ol></section></div><details class='limitations' open><summary>What this analysis can and cannot tell you</summary><ul>" + "".join(f"<li>{_e(c)}</li>" for c in guide["caveats"]) + "</ul></details>")
    parts.append("<h2 id='evidence'>Binary evidence</h2>")
    facts = [
        ("Toolchain", o["toolchain"]),
        ("Entry", o["entry"]),
        ("main", o["main"] or "not identified"),
        ("Functions", o["functions"]),
        ("Imports / exports", f"{o['imports']} / {o['exports']}"),
        ("Strings", o["strings"]),
        ("Hardening", o["hardening"]),
    ]
    parts.append("<div class='grid'>" + "".join(f"<div class='card kv'><b>{_e(k)}</b>{_e(v)}</div>" for k, v in facts) + "</div>")

    parts.append("<h2>Hashes</h2><div class='card'><table>" + "".join(f"<tr><th>{_e(k)}</th><td><code>{_e(v)}</code></td></tr>" for k, v in t["hashes"].items()) + "</table></div>")

    rows = []
    for sec in t["sections"]:
        pct = min(100, int(sec["entropy"] / 8 * 100))
        rows.append(f"<tr><td>{_e(sec['name'])}</td><td><code>{_e(sec['va'])}</code></td><td>{sec['size']:,}</td><td><code>{_e(sec['perms'])}</code></td><td>{sec['entropy']:.2f}</td><td><div class='bar'><span style='width:{pct}%'></span></div></td></tr>")
    parts.append("<h2>Sections</h2><div class='card'><table><thead><tr><th>Name</th><th>Address</th><th>Size</th><th>Perms</th><th>Entropy</th><th></th></tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>")

    tc = t["toolchain"]
    parts.append("<h2>Toolchain</h2><div class='card'>" + (_table(tc, [("category", "Category"), ("name", "Name"), ("version", "Version"), ("confidence", "Confidence"), ("evidence", "Evidence")]) if tc else "<span class='muted'>No toolchain markers found.</span>") + "</div>")

    hard = t["hardening"]
    hrows = []
    for c in hard.get("checks", []):
        cls = "good" if c["status"] == "enabled" else "bad" if c["status"] == "disabled" else "muted"
        hrows.append(f"<tr><td>{_e(c['name'])}</td><td class='{cls}'>{_e(c['status'])}</td><td class='muted'>{_e(c['detail'])}</td></tr>")
    parts.append(f"<h2>Hardening <span class='muted'>{_e(hard.get('score', ''))}</span></h2><div class='card'><table>{''.join(hrows)}</table></div>")

    areas = t["feature_areas"]
    if areas:
        blocks = []
        for a in areas:
            chips = "".join(f"<span class='chip'>{_e(x.split('!')[-1])}</span>" for x in a["apis"])
            blocks.append(f"<details><summary><b>{_e(a['description'])}</b> <span class='muted'>({a['count']})</span></summary>{chips}</details>")
        parts.append("<h2>Feature areas (from imports)</h2><div class='card'>" + "".join(blocks) + "</div>")

    if t["algorithms"]:
        parts.append("<h2>Recognized algorithms</h2><div class='card'>" + _table(t["algorithms"], [("algorithm", "Algorithm"), ("family", "Family"), ("confidence", "Confidence"), ("functions", "Used in"), ("note", "Note")]) + "</div>")

    strings = s.strings_query(limit=1000)["items"]
    parts.append(f"<h2 id='strings'>Strings <span class='muted'>({len(strings)} of {o['strings']} included)</span></h2><div class='card'>" + _filter("strings", "tr.str") + _table(strings, [("va", "Address"), ("value", "Value"), ("categories", "Categories"), ("used_by", "Used by")], "str") + "</div>")

    funcs = s.functions(limit=1000, sort="address")["items"]
    parts.append(f"<h2 id='functions'>Functions <span class='muted'>({len(funcs)} of {o['functions']} included)</span></h2><div class='card'>" + _filter("functions", "tr.fn") + _table(funcs, [("address", "Address"), ("name", "Name"), ("size", "Size"), ("blocks", "Blocks"), ("complexity", "Complexity"), ("calls", "Calls"), ("callers", "Callers")], "fn", code_addresses) + "</div>")
    code_blocks = []
    for f in sorted(ranked, key=lambda f: f["address"]):
        result = s.function_info(f["address"], "pseudo")
        body = result.get("pseudocode")
        if not body:
            body = s.function_info(f["address"], "asm").get("asm") or "No code recovered."
        warnings = "".join(f"<p class='muted'>Analysis note: {_e(w)}</p>" for w in result.get("warnings", []))
        code_blocks.append(f"<details class='code' id='code-{_e(f['address'])}'><summary><code>{_e(f['address'])}</code> {_e(f['name'])} <span class='muted'>· {f['size']} bytes</span></summary>{warnings}<pre>{_e(body)}</pre></details>")
    parts.append(f"<h2 id='code'>Code <span class='muted'>({len(code_blocks)} functions included)</span></h2><p class='muted'>Pseudocode is reconstructed. When unavailable, disassembly is shown. Use the CLI to inspect functions omitted from this report.</p><div class='card'>" + _filter("code", "details.code") + ("".join(code_blocks) or "<p>No code included. Regenerate with a positive --pseudo-limit to include discovered functions.</p>") + "</div>")

    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width, initial-scale=1'>"
        f"<title>Antardrishti: {_e(name)}</title><style>{_CSS}</style></head><body><a class='skip' href='#guide'>Skip to investigation</a><div class='masthead'><strong>Antardrishti / Inner insight</strong><span>Local analysis · Offline report</span></div><main>"
        + "".join(parts)
        + f"</main><script>{_JS}</script></body></html>"
    )


def write_report(s: Session, path: str | Path, pseudo_limit: int = 150) -> str:
    out = Path(path)
    out.write_text(build_html(s, pseudo_limit), encoding="utf-8")
    return str(out.resolve())
