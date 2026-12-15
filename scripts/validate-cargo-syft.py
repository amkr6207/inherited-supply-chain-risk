"""Compare Cargo's locked normal graph with raw and resolver-normalized Syft SBOMs."""

import argparse
import json
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST = ROOT / "runs/cargo-feasibility/manifest.json"
DEFAULT_COLLECTION = ROOT / "runs/cargo-feasibility/live-003"
DEFAULT_OUTPUT = ROOT / "runs/cargo-feasibility/syft-run-001"
SYFT = ROOT / "runs/tools/syft-1.57.2/syft"


def inventory(bom):
    refs = {}
    pending = list(bom.get("components", []))
    metadata = bom.get("metadata", {}).get("component", {})
    if metadata:
        pending.append(metadata)
    while pending:
        component = pending.pop()
        pending.extend(component.get("components", []))
        ref = component.get("bom-ref")
        purl = component.get("purl")
        if ref:
            refs[ref] = purl if isinstance(purl, str) and purl.startswith("pkg:cargo/") else None
    components = {purl for purl in refs.values() if purl}
    edges = set()
    for dependency in bom.get("dependencies", []):
        source = refs.get(dependency.get("ref"))
        for target_ref in dependency.get("dependsOn", []):
            target = refs.get(target_ref)
            if source and target:
                edges.add((source, target))
    return refs, components, edges


def compare(expected_components, expected_edges, observed_components, observed_edges):
    return {
        "components": {
            "matched": sorted(expected_components & observed_components),
            "resolver_only": sorted(expected_components - observed_components),
            "syft_only": sorted(observed_components - expected_components),
        },
        "edges": {
            "matched": sorted(map(list, expected_edges & observed_edges)),
            "resolver_only": sorted(map(list, expected_edges - observed_edges)),
            "syft_only": sorted(map(list, observed_edges - expected_edges)),
        },
    }


def normalized_bom(raw, graph, destination):
    bom = json.loads(raw.read_text())
    refs, observed, _ = inventory(bom)
    expected = set(graph["nodes"].values())
    missing = expected - observed
    if missing:
        raise ValueError(f"Syft did not inventory resolver components: {sorted(missing)}")
    purl_to_ref = {purl: ref for ref, purl in refs.items() if purl}
    bom["components"] = [
        component for component in bom.get("components", []) if component.get("purl") in expected
    ]
    bom["dependencies"] = []
    edges = {(graph["nodes"][source], graph["nodes"][target]) for source, target in graph["edges"]}
    outgoing = {}
    for source, target in edges:
        outgoing.setdefault(source, set()).add(target)
    bom["dependencies"] = [
        {"ref": purl_to_ref[source], "dependsOn": sorted(purl_to_ref[target] for target in targets)}
        for source, targets in sorted(outgoing.items())
    ]
    destination.write_text(json.dumps(bom, indent=2) + "\n")
    return bom


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--collection", type=Path, default=DEFAULT_COLLECTION)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--syft", type=Path, default=SYFT)
    args = parser.parse_args()
    manifest_path = args.manifest.resolve()
    collection = args.collection.resolve()
    binary = args.syft.resolve()
    if not binary.is_file():
        raise SystemExit(f"Syft binary not found: {binary}")
    manifest = json.loads(manifest_path.read_text())
    record = json.loads((collection / "collection.json").read_text())
    import hashlib

    if hashlib.sha256(manifest_path.read_bytes()).hexdigest() != record["manifest_sha256"]:
        raise SystemExit("Manifest does not match the archived Cargo collection")
    args.out.mkdir(parents=True, exist_ok=False)
    rows = []
    for index, selection in enumerate(manifest["selected"]):
        graph = json.loads((collection / str(index) / "graph.json").read_text())
        row = {"root": graph["nodes"]["root"], "status": graph["status"]}
        if graph["status"] != "complete":
            row["skipped"] = graph.get("reason")
            rows.append(row)
            continue
        source = collection / str(index)
        raw_path = args.out / f"{index}-cargo-lock-raw.cdx.json"
        proc = subprocess.run(
            [
                str(binary),
                "scan",
                f"dir:{source}",
                "--source-name",
                selection["purl"],
                "-o",
                f"cyclonedx-json={raw_path}",
            ],
            capture_output=True,
            text=True,
            timeout=300,
            env={**os.environ, "SYFT_CHECK_FOR_APP_UPDATE": "false"},
        )
        (args.out / f"{index}-syft.log").write_text(proc.stderr + proc.stdout)
        if proc.returncode or not raw_path.is_file():
            row["error"] = "Syft scan failed; inspect the saved log"
            rows.append(row)
            continue
        raw_bom = json.loads(raw_path.read_text())
        refs, raw_components, raw_edges = inventory(raw_bom)
        expected_components = set(graph["nodes"].values())
        expected_edges = {(graph["nodes"][a], graph["nodes"][b]) for a, b in graph["edges"]}
        normalized_path = args.out / f"{index}-cargo-lock-resolver-normalized.cdx.json"
        normalized = normalized_bom(raw_path, graph, normalized_path)
        _, normalized_components, normalized_edges = inventory(normalized)
        row.update(
            raw_sbom=raw_path.name,
            normalized_sbom=normalized_path.name,
            raw_comparison=compare(expected_components, expected_edges, raw_components, raw_edges),
            normalized_comparison=compare(
                expected_components, expected_edges, normalized_components, normalized_edges
            ),
            normalized_edge_provenance=(
                "Syft package metadata for matched Cargo.lock components; exact normal edges "
                "from the archived cargo metadata resolution"
            ),
        )
        rows.append(row)
        print(
            f"{row['root']}: raw Syft components {len(expected_components & raw_components)}"
            f"/{len(expected_components)}, edges {len(expected_edges & raw_edges)}"
            f"/{len(expected_edges)}; normalized edges {len(expected_edges & normalized_edges)}"
            f"/{len(expected_edges)}"
        )
    result = {
        "manifest_sha256": hashlib.sha256(manifest_path.read_bytes()).hexdigest(),
        "syft_version": subprocess.check_output(
            [str(binary), "version", "-o", "json"],
            text=True,
            env={**os.environ, "SYFT_CHECK_FOR_APP_UPDATE": "false"},
        ),
        "roots": rows,
    }
    output = args.out / "validation.json"
    output.write_text(json.dumps(result, indent=2) + "\n")
    print(f"Saved {output}")
    failures = [
        r
        for r in rows
        if r.get("error")
        or r.get("normalized_comparison", {}).get("edges", {}).get("resolver_only")
    ]
    if failures:
        raise SystemExit("Cargo Syft validation incomplete; inspect validation.json")


if __name__ == "__main__":
    main()
