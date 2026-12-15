"""Compare Syft's npm lockfile SBOM with the archived npm resolver graphs."""

import argparse
import copy
import json
import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SYFT = ROOT / "runs/tools/syft-1.57.2/syft"
DEFAULT_MANIFEST = ROOT / "runs/npm-pilot/manifest.json"
DEFAULT_COLLECTION = ROOT / "runs/npm-pilot/live-docker-5"
DEFAULT_OUTPUT = ROOT / "runs/npm-pilot/syft"


def compare(graph, bom):
    refs = {}
    components = set()
    pending = list(bom.get("components", []))
    metadata = bom.get("metadata", {}).get("component", {})
    if metadata:
        pending.append(metadata)
    while pending:
        item = pending.pop()
        pending.extend(item.get("components", []))
        ref = item.get("bom-ref")
        purl = item.get("purl")
        if purl and purl.startswith("pkg:npm/"):
            components.add(purl)
        if ref:
            if ref in refs:
                raise ValueError(f"duplicate CycloneDX bom-ref: {ref}")
            refs[ref] = purl if purl and purl.startswith("pkg:npm/") else None

    edges = set()
    for item in bom.get("dependencies", []):
        source = refs.get(item.get("ref"))
        for target_ref in item.get("dependsOn", []):
            target = refs.get(target_ref)
            if source and target:
                edges.add((source, target))

    expected_components = set(graph["nodes"].values())
    expected_edges = {(graph["nodes"][a], graph["nodes"][b]) for a, b in graph["edges"]}
    # Syft scans the package-lock file itself, so the synthetic consumer is an
    # expected additional component and its edge to the selected root is excluded.
    components.discard("pkg:npm/bear-npm-pilot@1.0.0")
    root_edge = ("pkg:npm/bear-npm-pilot@1.0.0", graph["nodes"]["root"])
    edges.discard(root_edge)
    expected_relations = {
        (parse_purl(source)[:3], parse_purl(target)[:3]) for source, target in expected_edges
    }
    observed_relations = {
        (parse_purl(source)[:3], parse_purl(target)[:3]) for source, target in edges
    }
    return {
        "components": {
            "expected": len(expected_components),
            "matched": len(expected_components & components),
            "resolver_only": sorted(expected_components - components),
            "syft_only": sorted(components - expected_components),
        },
        "edges": {
            "expected": len(expected_edges),
            "matched": len(expected_edges & edges),
            "resolver_only": sorted(map(list, expected_edges - edges)),
            "syft_only": sorted(map(list, edges - expected_edges)),
        },
        "package_relations": {
            "expected": len(expected_relations),
            "matched": len(expected_relations & observed_relations),
            "resolver_only": sorted(map(list, expected_relations - observed_relations)),
            "syft_only": sorted(map(list, observed_relations - expected_relations)),
            "note": "Package-name links do not prove which versioned occurrence an edge targets.",
        },
        "syft_spec_version": bom.get("specVersion"),
    }


def resolver_normalized_bom(graph, bom):
    """Keep Syft package metadata, but rebuild edges from the npm occurrence graph."""
    by_purl = {}
    pending = list(bom.get("components", []))
    while pending:
        component = pending.pop()
        pending.extend(component.get("components", []))
        purl = component.get("purl")
        if purl and purl.startswith("pkg:npm/"):
            by_purl.setdefault(purl, []).append(component)

    expected = set(graph["nodes"].values())
    missing = expected - set(by_purl)
    if missing:
        raise ValueError(f"Syft inventory lacks npm resolver identities: {sorted(missing)}")

    # The temporary npm consumer is a lockfile-generation harness, not part of
    # the sampled release's dependency tree. Collapse repeated occurrences of
    # the same release PURL into one component and retain the resolver graph's
    # exact PURL links below.
    chosen = {
        purl: copy.deepcopy(sorted(items, key=lambda item: item.get("bom-ref", ""))[0])
        for purl, items in by_purl.items()
        if purl in expected
    }
    refs = {purl: item["bom-ref"] for purl, item in chosen.items()}
    if any(not ref for ref in refs.values()):
        raise ValueError("Syft npm component is missing bom-ref")
    dependencies = {}
    for source, target in {
        (graph["nodes"][parent], graph["nodes"][child]) for parent, child in graph["edges"]
    }:
        dependencies.setdefault(source, set()).add(target)
    normalized = copy.deepcopy(bom)
    normalized["components"] = sorted(chosen.values(), key=lambda item: item["purl"])
    normalized["dependencies"] = [
        {
            "ref": refs[purl],
            "dependsOn": sorted(refs[target] for target in dependencies.get(purl, set())),
        }
        for purl in sorted(expected)
    ]
    return normalized, sorted(set(by_purl) - expected)


def parse_purl(purl):
    ecosystem, identity = purl.removeprefix("pkg:").split("/", 1)
    path, _version = identity.rsplit("@", 1)
    namespace, slash, name = path.rpartition("/")
    return ecosystem, namespace if slash else "", name if slash else path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--collection", type=Path, default=DEFAULT_COLLECTION)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    manifest_path = args.manifest.resolve()
    collection = args.collection.resolve()
    output = args.out.resolve()
    manifest = json.loads(manifest_path.read_text())
    output.mkdir(parents=True, exist_ok=False)
    binary = SYFT if SYFT.is_file() else shutil.which("syft")
    if not binary:
        raise SystemExit("Install Syft 1.57.2 as described in README.md")
    binary = str(binary)
    env = {key: value for key, value in os.environ.items() if not key.startswith("SYFT_")}
    env["SYFT_CHECK_FOR_APP_UPDATE"] = "false"
    rows = []
    for index, selection in enumerate(manifest["selected"]):
        folder = collection / str(index)
        graph = json.loads((folder / "graph.json").read_text())
        if graph["status"] != "complete":
            rows.append({"root": selection["purl"], "skipped": graph.get("reason")})
            continue
        sbom = output / f"{index}-package-lock.cdx.json"
        proc = subprocess.run(
            [
                binary,
                "scan",
                f"file:{folder / 'package-lock.json'}",
                "-o",
                f"cyclonedx-json={sbom}",
                "--quiet",
            ],
            capture_output=True,
            text=True,
            timeout=300,
            env=env,
        )
        (output / f"{index}-syft.log").write_text(proc.stderr)
        if proc.returncode:
            raise SystemExit(f"Syft scan failed for {selection['purl']}: {proc.stderr}")
        raw_bom = json.loads(sbom.read_text())
        report = compare(graph, raw_bom)
        normalized, excluded = resolver_normalized_bom(graph, raw_bom)
        normalized_path = output / f"{index}-package-lock-normalized.cdx.json"
        normalized_path.write_text(json.dumps(normalized, indent=2, sort_keys=True) + "\n")
        report["resolver_normalized_sbom"] = {
            "sbom": normalized_path.name,
            "edge_provenance": "npm resolved occurrence graph; Syft supplies component metadata",
            "excluded_syft_npm_components": excluded,
            "comparison": compare(graph, normalized),
        }
        report.update({"root": selection["purl"], "sbom": sbom.name})
        rows.append(report)
    result = {
        "syft_version": subprocess.check_output(
            [binary, "version", "-o", "json"], text=True, env=env
        ).strip(),
        "roots": rows,
    }
    path = output / "validation.json"
    path.write_text(json.dumps(result, indent=2) + "\n")
    print(f"Saved {path}")
    for row in rows:
        if "edges" in row:
            normalized = row["resolver_normalized_sbom"]["comparison"]
            print(
                f"{row['root']}: raw Syft edges {row['edges']['matched']}/"
                f"{row['edges']['expected']} expected, "
                f"{len(row['edges']['syft_only'])} extra version pairings; "
                f"normalized edges {normalized['edges']['matched']}/"
                f"{normalized['edges']['expected']}"
            )


if __name__ == "__main__":
    main()
