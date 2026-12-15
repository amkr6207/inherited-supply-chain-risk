"""Ingest normalized Cargo SBOMs and compare GUAC relations with Cargo's graph."""

import argparse
import json
import os
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PILOT = ROOT / "runs/cargo-feasibility"
SYFT = ROOT / "runs/tools/syft-1.57.2/syft"
GUAC = ROOT / "runs/tools/guac-v1.1.0/guacone-linux-amd64"
ENDPOINT = os.environ.get("GUAC_GRAPHQL_URL", "http://localhost:8080/query")


def request(query):
    req = urllib.request.Request(
        ENDPOINT,
        json.dumps({"query": query}).encode(),
        {"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            result = json.load(response)
    except urllib.error.HTTPError as exc:
        raise RuntimeError(
            f"GUAC GraphQL HTTP {exc.code}: {exc.read().decode(errors='replace')}"
        ) from exc
    if result.get("errors"):
        raise RuntimeError(json.dumps(result["errors"], indent=2))
    return result["data"]


def parse_purl(purl):
    ecosystem, identity = purl.removeprefix("pkg:").split("/", 1)
    path, version = identity.rsplit("@", 1)
    namespace, slash, name = path.rpartition("/")
    return ecosystem, namespace if slash else "", name if slash else path, version


def package_identities(package):
    result = []
    for namespace in package.get("namespaces", []):
        for named in namespace.get("names", []):
            for version in named.get("versions", []):
                result.append(
                    (package["type"], namespace["namespace"], named["name"], version["version"])
                )
    return result


def query_edges(source):
    ecosystem, namespace, name, _ = parse_purl(source)
    package = {"type": ecosystem, "name": name}
    if namespace:
        package["namespace"] = namespace
    fields = " ".join(f"{key}: {json.dumps(value)}" for key, value in package.items())
    query = f"""{{ IsDependency(isDependencySpec: {{ package: {{ {fields} }} }}) {{
      package {{
        type namespaces {{ namespace names {{ name versions {{ version }} }} }}
      }}
      dependencyPackage {{
        type namespaces {{ namespace names {{ name versions {{ version }} }} }}
      }}
    }} }}"""
    expected_source = parse_purl(source)
    edges = set()
    for row in request(query).get("IsDependency", []):
        for subject in package_identities(row["package"]):
            if subject != expected_source:
                continue
            for dependency in package_identities(row["dependencyPackage"]):
                eco, ns, pkg, ver = dependency
                edges.add((source, f"pkg:{eco}/{ns + '/' if ns else ''}{pkg}@{ver}"))
    return edges


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=PILOT / "manifest.json")
    parser.add_argument("--collection", type=Path, default=PILOT / "live-003")
    parser.add_argument("--syft-dir", type=Path, default=PILOT / "syft-run-002")
    parser.add_argument("--out-dir", type=Path, default=PILOT / "guac")
    args = parser.parse_args()
    manifest = json.loads(args.manifest.read_text())
    collection = args.collection.resolve()
    syft_dir = args.syft_dir.resolve()
    output_root = args.out_dir.resolve()
    if not GUAC.is_file() or not SYFT.is_file():
        raise SystemExit("Install GUAC and Syft using the project README instructions")
    for _ in range(60):
        try:
            with urllib.request.urlopen(ENDPOINT.rsplit("/query", 1)[0] + "/healthz", timeout=2):
                break
        except (urllib.error.URLError, TimeoutError):
            time.sleep(2)
    else:
        raise SystemExit("GUAC is not healthy; run scripts/start-guac.sh")

    output_root.mkdir(parents=True, exist_ok=True)
    number = 1
    while (output_root / f"cargo-run-{number:03d}").exists():
        number += 1
    output = output_root / f"cargo-run-{number:03d}"
    output.mkdir()
    rows = []
    for index, selection in enumerate(manifest["selected"]):
        graph = json.loads((collection / str(index) / "graph.json").read_text())
        if graph["status"] != "complete":
            rows.append({"root": selection["purl"], "skipped": graph.get("reason")})
            continue
        cdx = syft_dir / f"{index}-cargo-lock-resolver-normalized.cdx.json"
        if not cdx.is_file():
            raise SystemExit(f"Missing resolver-normalized SBOM {cdx}")
        spdx = output / f"{index}-cargo-lock.spdx.json"
        converted = subprocess.run(
            [str(SYFT), "convert", str(cdx), "-o", f"spdx-json={spdx}"],
            capture_output=True,
            text=True,
            timeout=180,
            env={**os.environ, "SYFT_CHECK_FOR_APP_UPDATE": "false"},
        )
        if converted.returncode or not spdx.is_file():
            raise SystemExit(f"Syft SPDX conversion failed: {converted.stderr}")
        ingested = subprocess.run(
            [str(GUAC), "collect", "files", str(spdx)],
            capture_output=True,
            text=True,
            timeout=180,
        )
        log = ingested.stdout + ingested.stderr
        (output / f"{index}-ingestion.log").write_text(log)
        if ingested.returncode or "0 of 1 were successful" in log:
            raise SystemExit(f"GUAC ingestion failed; see {output / f'{index}-ingestion.log'}")

        expected = {(graph["nodes"][a], graph["nodes"][b]) for a, b in graph["edges"]}
        normalized = json.loads(cdx.read_text())
        refs = {}
        pending = list(normalized.get("components", []))
        metadata = normalized.get("metadata", {}).get("component", {})
        if metadata:
            pending.append(metadata)
        while pending:
            component = pending.pop()
            pending.extend(component.get("components", []))
            if component.get("bom-ref"):
                refs[component["bom-ref"]] = component.get("purl")
        sbom_edges = set()
        for dependency in normalized.get("dependencies", []):
            source = refs.get(dependency.get("ref"))
            for target in dependency.get("dependsOn", []):
                target_purl = refs.get(target)
                if source and target_purl:
                    sbom_edges.add((source, target_purl))
        observed = set()
        for source in sorted({parent for parent, _ in expected}):
            observed.update(query_edges(source))
        expected_relations = {(parse_purl(a)[:3], parse_purl(b)[:3]) for a, b in expected}
        observed_relations = {(parse_purl(a)[:3], parse_purl(b)[:3]) for a, b in observed}
        row = {
            "root": graph["nodes"]["root"],
            "input_sbom": cdx.name,
            "edge_provenance": "Cargo normal resolver graph; Syft package inventory metadata",
            "cargo_expected_edges": sorted(map(list, expected)),
            "normalized_sbom_edges": sorted(map(list, sbom_edges)),
            "sbom_missing_vs_cargo": sorted(map(list, expected - sbom_edges)),
            "sbom_extra_vs_cargo": sorted(map(list, sbom_edges - expected)),
            "guac_version_candidates": sorted(map(list, observed)),
            "candidate_missing_vs_cargo": sorted(map(list, expected - observed)),
            "candidate_extra_vs_cargo": sorted(map(list, observed - expected)),
            "package_relations": {
                "cargo_expected": sorted(map(list, expected_relations)),
                "guac_observed": sorted(map(list, observed_relations)),
                "missing_from_guac": sorted(map(list, expected_relations - observed_relations)),
                "unexpected_in_guac": sorted(map(list, observed_relations - expected_relations)),
            },
            "version_edge_limit": (
                "GUAC package endpoints may include enriched version candidates. Exact graph "
                "edges and depth remain sourced from the archived Cargo resolver output."
            ),
        }
        rows.append(row)
        matched = len(expected_relations & observed_relations)
        print(
            f"{row['root']}: package relations {matched}/{len(expected_relations)}; "
            f"Cargo expects {len(expected)} versioned edges, GUAC returns {len(observed)} "
            "version candidates"
        )
    report = output / "verification.json"
    report.write_text(json.dumps(rows, indent=2) + "\n")
    print(f"Saved {report}")
    if any(
        row.get("package_relations", {}).get("missing_from_guac")
        or row.get("package_relations", {}).get("unexpected_in_guac")
        or row.get("sbom_missing_vs_cargo")
        for row in rows
    ):
        raise SystemExit("GUAC/SBOM comparison differs; inspect verification.json")


if __name__ == "__main__":
    main()
