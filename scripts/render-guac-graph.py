"""Render the latest verified GUAC pilot graphs as a self-contained HTML page."""

import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PILOT = ROOT / "runs/pypi-pilot"


def latest_verification(folder: Path) -> Path:
    runs = sorted(
        (p for p in folder.glob("run-*") if (p / "verification.json").is_file()),
        key=lambda p: int(p.name.removeprefix("run-")),
    )
    if not runs:
        raise SystemExit(f"No GUAC verification report found under {folder}")
    return runs[-1] / "verification.json"


def make_graph(row: dict, evidence: dict) -> dict:
    graph = next(g for g in evidence["graphs"] if g["nodes"]["root"] == row["root"])
    expected = {tuple(edge) for edge in row["expected_edges"]}
    actual = {tuple(edge) for edge in row["guac_edges"]}
    if expected != actual or row["missing_edges"] or row["unexpected_edges"]:
        raise ValueError(f"GUAC graph is not verified for {row['root']}")

    nodes = set(graph["nodes"].values())
    edges = [list(edge) for edge in sorted(actual)]
    if {p for edge in edges for p in edge} - nodes:
        raise ValueError(f"GUAC returned a package outside the archived graph for {row['root']}")

    package_data = {}
    for purl in nodes:
        observation = evidence["components"].get(purl, {})
        repo = observation.get("repository")
        assessment = evidence["repositories"].get(repo, {}) if repo else {}
        score = assessment.get("score")
        advisories = observation.get("osv_ids")
        package_data[purl] = {
            "repository": repo,
            "score": score if isinstance(score, (float, int)) and score >= 0 else None,
            "checks": assessment.get("checks", {}),
            "osv_ids": advisories,
        }
    return {"root": row["root"], "edges": edges, "nodes": package_data}


PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>BEAR pilot · verified dependency graphs</title>
<style>
:root{color-scheme:light;--ink:#172b3a;--muted:#607384;--line:#d8e1e8;--paper:#f4f7f9;--panel:#fff;--blue:#145d78}
*{box-sizing:border-box}body{margin:0;background:var(--paper);color:var(--ink);font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
header{padding:24px clamp(18px,4vw,54px);background:#102d40;color:white}header h1{margin:0 0 5px;font-size:clamp(22px,3vw,32px)}header p{margin:0;color:#c6d8e3}
main{max-width:1440px;margin:24px auto;padding:0 18px}.toolbar{display:flex;gap:16px;align-items:center;flex-wrap:wrap;margin-bottom:16px}
label{font-weight:650}select{font:inherit;padding:9px 32px 9px 12px;border:1px solid var(--line);border-radius:8px;background:white;color:var(--ink)}
.status{padding:6px 10px;border-radius:999px;background:#e2f3e9;color:#17633a;font-weight:700;font-size:13px}
.layout{display:grid;grid-template-columns:minmax(0,1fr) 300px;gap:16px;align-items:start}.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;box-shadow:0 2px 8px #18354a0a}
.graph-card{overflow:auto;min-height:480px}.graph-head{padding:14px 18px;border-bottom:1px solid var(--line);display:flex;justify-content:space-between;gap:12px;align-items:center}.graph-head h2,.detail h2{font-size:16px;margin:0}.hint{font-size:13px;color:var(--muted)}svg{display:block;width:100%;min-width:720px;height:auto;min-height:430px}
.detail{padding:18px;position:sticky;top:14px}.detail h2{margin-bottom:12px}.detail p{margin:8px 0;color:var(--muted);overflow-wrap:anywhere}.detail strong{color:var(--ink)}.detail ul{padding-left:20px;margin:6px 0}.legend{display:flex;gap:14px;flex-wrap:wrap;padding:12px 18px;border-top:1px solid var(--line);font-size:13px;color:var(--muted)}.key{display:inline-flex;gap:6px;align-items:center}.swatch{width:11px;height:11px;border-radius:50%;display:inline-block}
.node{cursor:pointer}.node rect{stroke-width:2}.node:hover rect,.node:focus rect{stroke:#102d40;stroke-width:3}.node text{pointer-events:none}.edge{fill:none;stroke:#7990a0;stroke-width:2;opacity:.8}.edge-label{font-size:11px;fill:#607384}.empty{padding:65px 22px;text-align:center;color:var(--muted)}
@media(max-width:850px){.layout{grid-template-columns:1fr}.detail{position:static}.graph-card{min-height:360px}}
</style></head><body>
<header><h1>BEAR · inherited supply-chain risk pilot</h1><p>GUAC dependency edges, cross-checked against the archived PyPI resolution. Select a package to inspect its evidence.</p></header>
<main><div class="toolbar"><label for="root">Sampled release</label><select id="root"></select><span class="status" id="status"></span></div>
<div class="layout"><section class="card graph-card"><div class="graph-head"><h2 id="graph-title">Dependency graph</h2><span class="hint">Arrow direction: package → dependency</span></div><svg id="graph" role="img" aria-label="Interactive package dependency graph"></svg>
<div class="legend"><span class="key"><i class="swatch" style="background:#2d8a60"></i>Score ≥ 7</span><span class="key"><i class="swatch" style="background:#d29226"></i>Score 5–&lt;7</span><span class="key"><i class="swatch" style="background:#c64b48"></i>Score &lt;5</span><span class="key"><i class="swatch" style="background:#8898a5"></i>Score unavailable</span><span class="key">Red badge = OSV ID returned</span></div></section>
<aside class="card detail" id="detail"><h2>Package details</h2><p>Select a node to inspect its Scorecard and OSV evidence.</p></aside></div></main>
<script>
const DATA=__DATA__;
const NS="http://www.w3.org/2000/svg", select=document.getElementById("root"), svg=document.getElementById("graph");
for(const g of DATA){const o=document.createElement("option");o.value=g.root;o.textContent=g.root;select.append(o)}
function purlParts(p){const m=p.match(/^pkg:([^/]+)\/(.*)@([^@]+)$/);return m?{eco:m[1],name:m[2],version:m[3]}:{eco:"package",name:p,version:""}}
function scoreColor(s){return s===null?"#8898a5":s<5?"#c64b48":s<7?"#d29226":"#2d8a60"}
function add(tag,attrs,parent=svg){const e=document.createElementNS(NS,tag);for(const[k,v]of Object.entries(attrs))e.setAttribute(k,v);parent.append(e);return e}
function render(){const g=DATA.find(x=>x.root===select.value);svg.replaceChildren();document.getElementById("graph-title").textContent=`Dependency graph · ${g.edges.length} verified edge${g.edges.length===1?"":"s"}`;document.getElementById("status").textContent=`GUAC match: ${g.edges.length}/${g.edges.length} edges`;
if(!g.edges.length){svg.setAttribute("viewBox","0 0 900 430");const d=g.nodes[g.root],q=purlParts(g.root),color=scoreColor(d.score),group=add("g",{class:"node",tabindex:"0",role:"button","aria-label":`${q.name} version ${q.version}; Scorecard ${d.score??"unavailable"}`});add("rect",{x:331,y:105,width:238,height:94,rx:12,fill:"white",stroke:color,"stroke-width":2},group);add("rect",{x:331,y:105,width:7,height:94,rx:4,fill:color,stroke:"none"},group);let label=add("text",{x:348,y:132,fill:"#172b3a","font-size":15,"font-weight":700},group);label.textContent=q.name;label=add("text",{x:348,y:155,fill:"#607384","font-size":12},group);label.textContent=`${q.eco} · ${q.version}`;label=add("text",{x:348,y:180,fill:color,"font-size":13,"font-weight":700},group);label.textContent=`Scorecard ${d.score===null?"unavailable":d.score.toFixed(1)}`;group.addEventListener("click",()=>details(g.root,d));const t=add("text",{x:450,y:255,"text-anchor":"middle",fill:"#607384","font-size":15});t.textContent="No dependencies in this resolved release · verified empty by GUAC";return}
const nodes=Object.keys(g.nodes), level=Object.fromEntries(nodes.map(p=>[p,p===g.root?0:1]));
// Repeated relaxation gives each node its longest acyclic path from the root.
for(let i=0;i<nodes.length;i++){let changed=false;for(const[a,b]of g.edges){if(level[a]!==undefined&&level[b]!==undefined&&level[b]<level[a]+1){level[b]=level[a]+1;changed=true}}if(!changed)break}
const groups={};for(const p of nodes)(groups[level[p]]??=[]).push(p);for(const a of Object.values(groups))a.sort();
const maxLevel=Math.max(...Object.keys(groups).map(Number)), cardW=238,cardH=94,gapX=92,gapY=34,pad=34;const width=pad*2+(maxLevel+1)*(cardW+gapX)-gapX;const height=Math.max(430,pad*2+Math.max(...Object.values(groups).map(a=>a.length))*(cardH+gapY)-gapY);svg.setAttribute("viewBox",`0 0 ${width} ${height}`);svg.style.minHeight=height+"px";
const pos={};for(const [levText,arr]of Object.entries(groups)){const lev=Number(levText), colH=arr.length*(cardH+gapY)-gapY,start=(height-colH)/2;arr.forEach((p,i)=>pos[p]={x:pad+lev*(cardW+gapX),y:start+i*(cardH+gapY)})}
add("defs",{});const defs=svg.querySelector("defs"),marker=add("marker",{id:"arrow",viewBox:"0 0 10 10",refX:9,refY:5,markerWidth:7,markerHeight:7,orient:"auto-start-reverse"},defs);add("path",{d:"M 0 0 L 10 5 L 0 10 z",fill:"#7990a0"},marker);
for(const[a,b]of g.edges){const A=pos[a],B=pos[b],x1=A.x+cardW,y1=A.y+cardH/2,x2=B.x,y2=B.y+cardH/2,dx=Math.max(30,(x2-x1)/2);add("path",{class:"edge",d:`M ${x1} ${y1} C ${x1+dx} ${y1},${x2-dx} ${y2},${x2} ${y2}`,"marker-end":"url(#arrow)"})}
for(const p of nodes){const d=g.nodes[p],q=purlParts(p),P=pos[p],color=scoreColor(d.score),group=add("g",{class:"node",tabindex:"0",role:"button","aria-label":`${q.name} version ${q.version}; Scorecard ${d.score??"unavailable"}; ${d.osv_ids?.length??"unknown"} OSV IDs`});add("rect",{x:P.x,y:P.y,width:cardW,height:cardH,rx:12,fill:"white",stroke:color},group);add("rect",{x:P.x,y:P.y,width:7,height:cardH,rx:4,fill:color,stroke:"none"},group);
let t=add("text",{x:P.x+17,y:P.y+25,fill:"#172b3a","font-size":15,"font-weight":700},group);t.textContent=q.name.length>25?q.name.slice(0,22)+"…":q.name;
t=add("text",{x:P.x+17,y:P.y+47,fill:"#607384","font-size":12},group);t.textContent=`${q.eco} · ${q.version}`;
t=add("text",{x:P.x+17,y:P.y+72,fill:color,"font-size":13,"font-weight":700},group);t.textContent=`Scorecard ${d.score===null?"unavailable":d.score.toFixed(1)}`;
if(d.osv_ids?.length){const badge=add("circle",{cx:P.x+cardW-18,cy:P.y+17,r:8,fill:"#c64b48"},group);const title=add("title",{},badge);title.textContent=`${d.osv_ids.length} OSV ID(s)`}
group.addEventListener("click",()=>details(p,d));group.addEventListener("keydown",e=>{if(e.key==="Enter"||e.key===" "){e.preventDefault();details(p,d)}})}
}
function details(p,d){const q=purlParts(p),box=document.getElementById("detail");box.replaceChildren();const h=document.createElement("h2");h.textContent=q.name;box.append(h);function para(label,value){const x=document.createElement("p"),b=document.createElement("strong");b.textContent=label+": ";x.append(b,document.createTextNode(value));box.append(x)}para("Version",q.version);para("Package URL",p);para("Source repository",d.repository??"Not mapped");para("Scorecard",d.score===null?"No result available":"Overall score "+d.score.toFixed(1));para("OSV",d.osv_ids===null||d.osv_ids===undefined?"Not available":"No matching IDs returned");if(d.osv_ids?.length){const ul=document.createElement("ul");for(const id of d.osv_ids){const li=document.createElement("li");li.textContent=id;ul.append(li)}box.append(ul)}if(Object.keys(d.checks).length){const h3=document.createElement("h3");h3.textContent="Scorecard checks";box.append(h3);const ul=document.createElement("ul");for(const[k,v]of Object.entries(d.checks)){const li=document.createElement("li");li.textContent=`${k}: ${v===-1?"inconclusive":v}`;ul.append(li)}box.append(ul)}}
select.addEventListener("change",render);render();
</script></body></html>"""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--verification", type=Path, help="GUAC verification.json (defaults to latest run)"
    )
    parser.add_argument("--evidence", type=Path, default=PILOT / "live/evidence.json")
    parser.add_argument(
        "--out", type=Path, help="HTML output path (defaults beside verification.json)"
    )
    args = parser.parse_args()
    verification = args.verification or latest_verification(PILOT / "guac")
    output = args.out or verification.parent / "graph.html"
    evidence = json.loads(args.evidence.read_text())
    rows = json.loads(verification.read_text())
    graphs = [make_graph(row, evidence) for row in rows]
    data = json.dumps(graphs, ensure_ascii=False).replace("<", "\\u003c")
    page = PAGE.replace("__DATA__", data)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(page, encoding="utf-8")
    print(f"Wrote interactive graph viewer: {output}")
    print("Open that HTML file in your browser; it works offline and needs no extra packages.")


if __name__ == "__main__":
    main()
