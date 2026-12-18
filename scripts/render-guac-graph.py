"""Render archived PyPI, npm, and Cargo feasibility graphs as one offline viewer."""

import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def make_graph(row: dict, evidence: dict, ecosystem: str) -> dict:
    graph = next(g for g in evidence["graphs"] if g["nodes"].get("root") == row["root"])
    node_purls = set(graph["nodes"].values())
    if ecosystem == "pypi":
        edges = [list(edge) for edge in row["expected_edges"]]
        guac_ok = not row["missing_edges"] and not row["unexpected_edges"]
        guac_note = f"GUAC exact relationships: {len(row['guac_edges'])}/{len(edges)}"
    elif ecosystem == "npm":
        edges = [list(edge) for edge in row["normalized_sbom_edges"]]
        rel = row["package_relations"]
        guac_ok = not rel["missing_from_guac"] and not rel["unexpected_in_guac"]
        guac_note = f"GUAC package relations: {len(rel['guac_observed'])}/{len(rel['npm_expected'])}; exact install versions remain resolver-derived"
    else:
        edges = [list(edge) for edge in row["normalized_sbom_edges"]]
        rel = row["package_relations"]
        guac_ok = not rel["missing_from_guac"] and not rel["unexpected_in_guac"]
        guac_note = f"GUAC package relations: {len(rel['guac_observed'])}/{len(rel['cargo_expected'])}; exact versions remain resolver-derived"
    if set(p for edge in edges for p in edge) - node_purls:
        raise ValueError(
            f"An edge references a package outside the archived graph for {row['root']}"
        )
    package_data = {}
    for purl in node_purls:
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
    return {
        "root": row["root"],
        "ecosystem": ecosystem,
        "edges": edges,
        "nodes": package_data,
        "guac_ok": guac_ok,
        "guac_note": guac_note,
    }


def load_archived_runs() -> list[dict]:
    specs = [
        (
            "pypi",
            "pypi-feasibility",
            "guac/run-003/verification.json",
            "live-network/evidence.json",
        ),
        ("npm", "npm-feasibility", "guac/npm-run-002/verification.json", "live/evidence.json"),
        (
            "cargo",
            "cargo-feasibility-expanded",
            "guac/cargo-run-001/verification.json",
            "live/evidence.json",
        ),
    ]
    graphs = []
    for eco, folder, verification, evidence in specs:
        base = ROOT / "runs" / folder
        rows = json.loads((base / verification).read_text())
        observations = json.loads((base / evidence).read_text())
        graphs.extend(make_graph(row, observations, eco) for row in rows)
    return graphs


PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>BEAR · cross-ecosystem dependency viewer</title>
<style>
__CSS__
</style></head><body>
<header><h1>BEAR · inherited supply-chain risk pilot</h1><p>Explore archived PyPI, npm, and Cargo feasibility releases, resolver relationships, and Scorecard/OSV evidence.</p></header>
<main><div class="toolbar"><label for="root">Sampled release</label><select id="root"></select><span class="status" id="status"></span></div>
<div class="layout"><section class="card graph-card"><div class="graph-head"><h2 id="graph-title">Dependency graph</h2><span class="hint">Arrow direction: package → dependency</span></div><svg id="graph" role="img" aria-label="Interactive package dependency graph"></svg>
<div class="legend"><span class="key"><i class="swatch" style="background:#2d8a60"></i>Score ≥ 7</span><span class="key"><i class="swatch" style="background:#d29226"></i>Score 5–&lt;7</span><span class="key"><i class="swatch" style="background:#c64b48"></i>Score &lt;5</span><span class="key"><i class="swatch" style="background:#8898a5"></i>Score unavailable</span><span class="key">Red badge = OSV ID returned</span></div></section>
<aside class="card detail" id="detail"><h2>Package details</h2><p>Select a node to inspect its Scorecard and OSV evidence.</p></aside></div></main>
<script>
const DATA=__DATA__;
const NS="http://www.w3.org/2000/svg", select=document.getElementById("root"), svg=document.getElementById("graph");
for(const g of DATA){const o=document.createElement("option");o.value=g.root;o.textContent=`${g.ecosystem.toUpperCase()} · ${g.root}`;select.append(o)}
function purlParts(p){const m=p.match(/^pkg:([^/]+)\/(.*)@([^@]+)$/);return m?{eco:m[1],name:m[2],version:m[3]}:{eco:"package",name:p,version:""}}
function scoreColor(s){return s===null?"#8898a5":s<5?"#c64b48":s<7?"#d29226":"#2d8a60"}
function add(tag,attrs,parent=svg){const e=document.createElementNS(NS,tag);for(const[k,v]of Object.entries(attrs))e.setAttribute(k,v);parent.append(e);return e}
function render(){const g=DATA.find(x=>x.root===select.value);svg.replaceChildren();document.getElementById("graph-title").textContent=`${g.ecosystem.toUpperCase()} dependency graph · ${g.edges.length} resolver edges`;const badge=document.getElementById("status");badge.textContent=g.guac_note;badge.style.background=g.guac_ok?"#e2f3e9":"#fde8e7";badge.style.color=g.guac_ok?"#17633a":"#9b2925";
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
select.addEventListener("change",()=>{document.getElementById("detail").innerHTML="<h2>Package details</h2><p>Select a node to inspect its Scorecard and OSV evidence.</p>";render()});render();
</script></body></html>"""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT / "runs/cross-ecosystem-viewer.html")
    args = parser.parse_args()
    output = args.out
    graphs = load_archived_runs()
    data = json.dumps(graphs, ensure_ascii=False).replace("<", "\\u003c")
    css = (ROOT / "scripts/viewer.css").read_text(encoding="utf-8")
    page = PAGE.replace("__CSS__", css).replace("__DATA__", data)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(page, encoding="utf-8")
    print(f"Wrote interactive graph viewer: {output}")
    print("Open that HTML file in your browser; it works offline and needs no extra packages.")


if __name__ == "__main__":
    main()
