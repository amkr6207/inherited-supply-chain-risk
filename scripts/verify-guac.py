"""Ingest archived PyPI SBOMs and verify GUAC dependency edges via GraphQL."""

import argparse
import json
import os
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PILOT = ROOT / "runs/pypi-pilot"
GUAC = ROOT / "runs/tools/guac-v1.1.0/guacone-linux-amd64"
SYFT = ROOT / "runs/tools/syft-1.57.2/syft"
ENDPOINT = os.environ.get("GUAC_GRAPHQL_URL", "http://localhost:8080/query")


def request(query):
    payload = json.dumps({"query": query}).encode()
    req = urllib.request.Request(ENDPOINT, payload, {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as response:
            result = json.load(response)
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"GUAC GraphQL returned HTTP {exc.code}: {body}") from exc
    if result.get("errors"):
        raise RuntimeError(json.dumps(result["errors"], indent=2))
    return result["data"]


def parse_purl(purl):
    ecosystem, identity = purl.removeprefix("pkg:").split("/", 1)
    path, version = identity.rsplit("@", 1)
    namespace, slash, name = path.rpartition("/")
    return ecosystem, namespace if slash else "", name if slash else path, version


def gql_string(value):
    return json.dumps(value)


def query_edges(root):
    ecosystem, namespace, name, version = parse_purl(root)
    fields = {"type": ecosystem, "namespace": namespace, "name": name, "version": version}
    # GUAC filters IsDependency by a package identity, not a PackageVersion.
    # Filter the returned subject versions locally to select this exact release.
    package_fields = " ".join(
        f"{key}: {gql_string(value)}" for key, value in fields.items() if key != "version"
    )
    query = f"""{{ IsDependency(isDependencySpec: {{ package: {{ {package_fields} }} }}) {{
      package {{ type namespaces {{ namespace names {{ name versions {{ version }} }} }} }}
      dependencyPackage {{ type namespaces {{ namespace names {{ name versions {{ version }} }} }} }}
      dependencyType justification origin collector
    }} }}"""
    return request(query).get("IsDependency", [])


def package_name(package):
    entries = [n["name"] for ns in package.get("namespaces", []) for n in ns.get("names", [])]
    if len(entries) != 1:
        raise ValueError(f"expected one GUAC package name, got {entries}")
    ns = "/".join(x["namespace"] for x in package.get("namespaces", []))
    return package["type"], ns, entries[0]


def resolver_normalized_sbom(cdx, graph, destination):
    """Keep Syft's package inventory, but use the archived resolver's edges."""
    bom = json.loads(cdx.read_bytes())
    components = {}
    pending = list(bom.get("components", []))
    metadata_component = bom.get("metadata", {}).get("component", {})
    if metadata_component:
        pending.append(metadata_component)
    while pending:
        component = pending.pop()
        pending.extend(component.get("components", []))
        purl = component.get("purl")
        ref = component.get("bom-ref")
        if isinstance(purl, str) and purl.startswith("pkg:pypi/") and ref:
            if purl in components:
                raise ValueError(f"Syft SBOM has duplicate component PURL {purl}")
            components[purl] = ref
    expected_nodes = set(graph["nodes"].values())
    missing = expected_nodes - components.keys()
    if missing:
        raise ValueError(f"Syft SBOM is missing resolver components: {sorted(missing)}")
    edges = {(graph["nodes"][a], graph["nodes"][b]) for a, b in graph["edges"]}
    dependencies = {}
    for source, target in edges:
        dependencies.setdefault(components[source], set()).add(components[target])
    bom["dependencies"] = [
        {"ref": source, "dependsOn": sorted(targets)}
        for source, targets in sorted(dependencies.items())
    ]
    destination.write_text(json.dumps(bom, indent=2) + "\n")
    return destination


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=PILOT / "manifest.json")
    parser.add_argument("--collection", type=Path, default=PILOT / "live")
    parser.add_argument("--syft-dir", type=Path, default=PILOT / "syft")
    parser.add_argument("--out-dir", type=Path, default=PILOT / "guac")
    args = parser.parse_args()
    manifest_path = args.manifest.resolve()
    collection = args.collection.resolve()
    syft_dir = args.syft_dir.resolve()
    output_root = args.out_dir.resolve()
    if not GUAC.is_file():
        raise SystemExit("Run scripts/install-guac.sh first")
    if not SYFT.is_file():
        raise SystemExit("Run the Syft install steps in README.md first")
    for _ in range(60):
        try:
            with urllib.request.urlopen(ENDPOINT.rsplit("/query", 1)[0] + "/healthz", timeout=2):
                break
        except (urllib.error.URLError, TimeoutError):
            time.sleep(2)
    else:
        raise SystemExit("GUAC is not healthy. Run scripts/start-guac.sh")

    manifest = json.loads(manifest_path.read_text())
    selected = manifest["selected"]
    out = output_root
    out.mkdir(exist_ok=True)
    run_number = 1
    while (out / f"run-{run_number:03d}").exists():
        run_number += 1
    out = out / f"run-{run_number:03d}"
    out.mkdir()
    cdx_sboms = [syft_dir / f"{index}/wheel-metadata.cdx.json" for index in range(len(selected))]
    sboms = []
    graphs = []
    for index, cdx in enumerate(cdx_sboms):
        graph = json.loads((collection / str(index) / "graph.json").read_bytes())
        if graph.get("status") != "complete":
            raise SystemExit(f"Cannot verify incomplete graph for {selected[index]['purl']}")
        normalized = out / f"{index}-wheel-metadata-resolver-normalized.cdx.json"
        resolver_normalized_sbom(cdx, graph, normalized)
        graphs.append(graph)
        spdx = out / f"{index}-wheel-metadata-resolver-normalized.spdx.json"
        converted = subprocess.run(
            [str(SYFT), "convert", str(normalized), "-o", f"spdx-json={spdx}"],
            capture_output=True,
            text=True,
            timeout=180,
            env={**os.environ, "SYFT_CHECK_FOR_APP_UPDATE": "false"},
        )
        if converted.returncode or not spdx.is_file():
            raise SystemExit(f"Syft could not convert {cdx} to SPDX JSON:\n{converted.stderr}")
        sboms.append(spdx)
        ingested = subprocess.run(
            [str(GUAC), "collect", "files", str(spdx)],
            capture_output=True,
            text=True,
            timeout=180,
        )
        output = ingested.stdout + ingested.stderr
        (out / f"{index}-ingestion.log").write_text(output)
        if ingested.returncode or "0 of 1 were successful" in output:
            raise SystemExit(
                f"GUAC failed to ingest {spdx}; see {out / f'{index}-ingestion.log'}\n{output}"
            )

    report = []
    for index, _sbom in enumerate(sboms):
        graph = graphs[index]
        root = graph["nodes"]["root"]
        observed = set()
        expected = {(graph["nodes"][a], graph["nodes"][b]) for a, b in graph["edges"]}
        queried = []
        # Query each package that has outgoing edges. Querying only the root
        # finds direct dependencies and silently misses deeper tree edges.
        sources = sorted({source for source, _ in expected})
        for source in sources:
            source_identity = parse_purl(source)
            for edge in query_edges(source):
                pkg = edge["package"]
                ptype, pnamespace, pname = package_name(pkg)
                source_versions = [
                    version["version"]
                    for ns in pkg.get("namespaces", [])
                    for n in ns.get("names", [])
                    if n["name"] == pname
                    for version in n.get("versions", [])
                ]
                if (ptype, pnamespace, pname) != source_identity[:3] or source_identity[
                    3
                ] not in source_versions:
                    continue
                dependency = edge["dependencyPackage"]
                dtype, dns, dname = package_name(dependency)
                versions = [
                    version["version"]
                    for ns in dependency.get("namespaces", [])
                    for n in ns.get("names", [])
                    if n["name"] == dname
                    for version in n.get("versions", [])
                ]
                for version in versions:
                    observed.add(
                        (source, f"pkg:{dtype}/{dns + '/' if dns else ''}{dname}@{version}")
                    )
                queried.append({"queried_source": source, **edge})
        item = {
            "root": root,
            "input_sbom": f"{index}-wheel-metadata-resolver-normalized.cdx.json",
            "input_sbom_edge_provenance": (
                "Syft package inventory; directed edges copied from the archived "
                "PyPI resolver graph"
            ),
            "expected_edges": sorted(map(list, expected)),
            "guac_edges": sorted(map(list, observed)),
            "missing_edges": sorted(map(list, expected - observed)),
            "unexpected_edges": sorted(map(list, observed - expected)),
            "query_rows": queried,
        }
        report.append(item)
        print(
            f"{root}: {len(expected & observed)}/{len(expected)} resolver edges found; "
            f"{len(observed - expected)} unexpected GUAC edges"
        )
    (out / "verification.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"Saved {out / 'verification.json'}")
    mismatches = [
        {
            "root": item["root"],
            "missing": item["missing_edges"],
            "unexpected": item["unexpected_edges"],
        }
        for item in report
        if item["missing_edges"] or item["unexpected_edges"]
    ]
    if mismatches:
        raise SystemExit("GUAC edge comparison differs: " + json.dumps(mismatches))


if __name__ == "__main__":
    main()
