"""Check npm resolver -> Syft SBOM -> GUAC edge preservation."""

import argparse
import json
import os
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import quote, unquote

ROOT = Path(__file__).resolve().parents[1]
PILOT = ROOT / "runs/npm-pilot"
DEFAULT_MANIFEST = PILOT / "manifest.json"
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
    return ecosystem, unquote(namespace) if slash else "", name if slash else path, version


def sbom_edges(bom):
    refs = {}
    pending = list(bom.get("components", []))
    metadata = bom.get("metadata", {}).get("component", {})
    if metadata:
        pending.append(metadata)
    while pending:
        component = pending.pop()
        pending.extend(component.get("components", []))
        purl = component.get("purl")
        ref = component.get("bom-ref")
        if ref:
            refs[ref] = purl if isinstance(purl, str) and purl.startswith("pkg:npm/") else None
    edges = set()
    for dependency in bom.get("dependencies", []):
        source = refs.get(dependency.get("ref"))
        for ref in dependency.get("dependsOn", []):
            target = refs.get(ref)
            if source and target:
                edges.add((source, target))
    return edges


def query_edges(source):
    ecosystem, namespace, name, version = parse_purl(source)
    fields = {"type": ecosystem, "namespace": namespace, "name": name}
    package_fields = " ".join(f"{key}: {json.dumps(value)}" for key, value in fields.items())
    query = f"""{{ IsDependency(isDependencySpec: {{ package: {{ {package_fields} }} }}) {{
      package {{ type namespaces {{ namespace names {{ name versions {{ version }} }} }} }}
      dependencyPackage {{ type namespaces {{ namespace names {{ name versions {{ version }} }} }} }}
    }} }}"""
    rows = request(query).get("IsDependency", [])
    result = set()
    for row in rows:

        def identities(package):
            ptype = package["type"]
            parts = []
            for ns in package.get("namespaces", []):
                namespace = ns["namespace"]
                for named in ns.get("names", []):
                    for item in named.get("versions", []):
                        parts.append((ptype, namespace, named["name"], item["version"]))
            return parts

        for subject in identities(row["package"]):
            if subject != parse_purl(source):
                continue
            for dependency in identities(row["dependencyPackage"]):
                eco, ns, pkg, ver = dependency
                encoded_ns = quote(ns, safe="/")
                result.add(
                    (source, f"pkg:{eco}/{encoded_ns + '/' if encoded_ns else ''}{pkg}@{ver}")
                )
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--collection", type=Path, default=PILOT / "live-docker-5")
    parser.add_argument("--syft-dir", type=Path, default=PILOT / "syft")
    parser.add_argument("--out-dir", type=Path, default=PILOT / "guac")
    args = parser.parse_args()
    manifest_path = args.manifest.resolve()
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

    base = output_root
    base.mkdir(exist_ok=True)
    run_number = 1
    while (base / f"npm-run-{run_number:03d}").exists():
        run_number += 1
    output = base / f"npm-run-{run_number:03d}"
    output.mkdir()
    rows = []
    manifest = json.loads(manifest_path.read_text())
    for index, selection in enumerate(manifest["selected"]):
        graph_path = collection / str(index) / "graph.json"
        graph = json.loads(graph_path.read_text())
        if graph["status"] != "complete":
            rows.append({"root": selection["purl"], "skipped": graph.get("reason")})
            continue
        cdx = syft_dir / f"{index}-package-lock-normalized.cdx.json"
        if not cdx.is_file():
            raise SystemExit(
                f"Missing resolver-normalized SBOM {cdx}; run scripts/validate-npm-syft.py first"
            )
        spdx = output / f"{index}-package-lock.spdx.json"
        convert = subprocess.run(
            [str(SYFT), "convert", str(cdx), "-o", f"spdx-json={spdx}"],
            capture_output=True,
            text=True,
            timeout=180,
            env={**os.environ, "SYFT_CHECK_FOR_APP_UPDATE": "false"},
        )
        if convert.returncode or not spdx.is_file():
            raise SystemExit(f"Syft SPDX conversion failed: {convert.stderr}")
        ingestion = subprocess.run(
            [str(GUAC), "collect", "files", str(spdx)],
            capture_output=True,
            text=True,
            timeout=180,
        )
        log = ingestion.stdout + ingestion.stderr
        (output / f"{index}-ingestion.log").write_text(log)
        if ingestion.returncode or "0 of 1 were successful" in log:
            raise SystemExit(f"GUAC ingestion failed; see {output / f'{index}-ingestion.log'}")

        expected = {(graph["nodes"][a], graph["nodes"][b]) for a, b in graph["edges"]}
        normalized_edges = sbom_edges(json.loads(cdx.read_text()))
        observed = set()
        for source in sorted({edge[0] for edge in expected}):
            observed.update(query_edges(source))
        expected_relations = {
            (parse_purl(source)[:3], parse_purl(target)[:3]) for source, target in expected
        }
        observed_relations = {
            (parse_purl(source)[:3], parse_purl(target)[:3]) for source, target in observed
        }
        normalized_relations = {
            (parse_purl(source)[:3], parse_purl(target)[:3]) for source, target in normalized_edges
        }
        row = {
            "root": graph["nodes"]["root"],
            "input_sbom": cdx.name,
            "input_sbom_edge_provenance": "npm resolved occurrence graph",
            "npm_expected_versioned_edges": sorted(map(list, expected)),
            "normalized_sbom_edges": sorted(map(list, normalized_edges)),
            "normalized_sbom_missing_vs_npm": sorted(map(list, expected - normalized_edges)),
            "normalized_sbom_extra_vs_npm": sorted(map(list, normalized_edges - expected)),
            "guac_version_candidates": sorted(map(list, observed)),
            "version_candidates_missing_vs_normalized_sbom": sorted(
                map(list, normalized_edges - observed)
            ),
            "version_candidates_extra_vs_normalized_sbom": sorted(
                map(list, observed - normalized_edges)
            ),
            "version_candidates_missing_vs_npm": sorted(map(list, expected - observed)),
            "version_candidates_extra_vs_npm": sorted(map(list, observed - expected)),
            "package_relations": {
                "npm_expected": sorted(map(list, expected_relations)),
                "normalized_sbom": sorted(map(list, normalized_relations)),
                "guac_observed": sorted(map(list, observed_relations)),
                "missing_from_guac": sorted(map(list, expected_relations - observed_relations)),
                "unexpected_in_guac": sorted(map(list, observed_relations - expected_relations)),
            },
            "version_edge_limit": (
                "GUAC IsDependency returns Package endpoints with version lists; it does not "
                "identify which exact package-installation occurrence each edge targets. This "
                "report compares candidate versioned PURL pairs with the npm reference for "
                "diagnostics only. Background enrichment can change these candidates; the "
                "package-level relation comparison is the GUAC verification result."
            ),
        }
        rows.append(row)
        relation_count = len(expected_relations & observed_relations)
        print(
            f"{row['root']}: package relations {relation_count}/{len(expected_relations)}; "
            f"npm expects {len(expected)} versioned PURL edges, normalized SBOM has "
            f"{len(normalized_edges)}, GUAC returns {len(observed)} version candidates "
            f"({len(observed - expected)} extra candidates; not exact-edge evidence)"
        )

    report = output / "verification.json"
    report.write_text(json.dumps(rows, indent=2) + "\n")
    print(f"Saved {report}")
    if any(
        row.get("package_relations", {}).get("missing_from_guac")
        or row.get("package_relations", {}).get("unexpected_in_guac")
        for row in rows
    ):
        raise SystemExit("GUAC package-level relations differ; inspect verification.json")


if __name__ == "__main__":
    main()
