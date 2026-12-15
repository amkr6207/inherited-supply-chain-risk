"""Collect exact crates.io release graphs using Cargo's locked resolver metadata."""

import json
import re
import shutil
import subprocess
from collections import deque
from datetime import UTC, datetime
from hashlib import sha256 as digest
from pathlib import Path
from urllib.parse import quote

from packageurl import PackageURL

from .collection import Assessment, Evidence, Manifest, Observation, Resolution, fetch, osv, save
from .sampling import sha256

CARGO_IMAGE = "rust:1.100.1-bookworm"
TARGET = "x86_64-unknown-linux-gnu"
CRATES_IO_SOURCE = "registry+https://github.com/rust-lang/crates.io-index"


def _purl(name: str, version: str) -> str:
    return PackageURL(type="cargo", name=name, version=version).to_string()


def _github_repository(value: str | None) -> str | None:
    if not isinstance(value, str):
        return None
    match = re.search(
        r"(?:github\.com[:/])([\w.-]+/[\w.-]+?)(?:\.git)?(?:[#/].*)?$",
        value.removeprefix("git+"),
        re.IGNORECASE,
    )
    return match[1].removesuffix(".git") if match else None


def _is_crates_io(package: dict) -> bool:
    return package.get("source") == CRATES_IO_SOURCE


def graph_from_metadata(root_purl: str, metadata: dict) -> Resolution:
    """Build normal-dependency edges for one target from `cargo metadata` JSON.

    The temporary consumer and its edge to the selected root are excluded. Cargo
    package IDs are retained as local occurrence IDs; PURLs identify exact releases.
    Build and dev edges are excluded. Unsupported normal dependencies make the graph
    partial rather than disappearing from a supposedly complete graph.
    """
    requested = PackageURL.from_string(root_purl)
    packages = {item["id"]: item for item in metadata.get("packages", [])}
    resolve = metadata.get("resolve")
    if not isinstance(resolve, dict) or not isinstance(resolve.get("nodes"), list):
        raise ValueError("Cargo metadata omitted its resolved dependency graph")
    resolve_nodes = {node["id"]: node for node in resolve["nodes"]}
    consumer_id = resolve.get("root")
    if consumer_id not in packages or consumer_id not in resolve_nodes:
        raise ValueError("Cargo metadata omitted the synthetic consumer root")

    root_candidates = [
        package_id
        for package_id, package in packages.items()
        if package.get("name") == requested.name
        and package.get("version") == requested.version
        and _is_crates_io(package)
    ]
    if len(root_candidates) != 1:
        raise ValueError(
            f"expected one crates.io resolution for {root_purl}, found {len(root_candidates)}"
        )
    root_id = root_candidates[0]

    def normal_dependency_ids(node: dict) -> list[str]:
        result = []
        for dependency in node.get("deps", []):
            kinds = dependency.get("dep_kinds", [])
            if any(kind.get("kind") is None for kind in kinds):
                result.append(dependency["pkg"])
        return sorted(set(result))

    if root_id not in normal_dependency_ids(resolve_nodes[consumer_id]):
        raise ValueError("synthetic consumer does not resolve the requested crate as normal")

    nodes = {"root": root_purl}
    local_id = {root_id: "root"}
    edges = set()
    unsupported = set()
    queue = deque([root_id])
    while queue:
        parent_id = queue.popleft()
        if parent_id not in resolve_nodes or parent_id not in packages:
            raise ValueError(f"Cargo graph references missing package metadata: {parent_id}")
        parent_local = local_id[parent_id]
        for child_id in normal_dependency_ids(resolve_nodes[parent_id]):
            package = packages.get(child_id)
            if package is None:
                raise ValueError(f"Cargo graph references unknown package: {child_id}")
            if not _is_crates_io(package):
                unsupported.add(
                    f"{package.get('name')}@{package.get('version')} ({package.get('source')})"
                )
                continue
            purl = _purl(package["name"], package["version"])
            child_local = local_id.get(child_id)
            if child_local is None:
                child_local = "cargo/" + digest(child_id.encode()).hexdigest()[:20]
                local_id[child_id] = child_local
                nodes[child_local] = purl
                queue.append(child_id)
            edges.add((parent_local, child_local))

    if unsupported:
        reason = "unsupported non-crates.io normal dependencies: " + ", ".join(sorted(unsupported))
        return Resolution(status="partial", reason=reason, nodes=nodes, edges=sorted(edges))
    return Resolution(status="complete", nodes=nodes, edges=sorted(edges))


def _resolve(
    root_purl: str, docker: str, folder: Path, cargo_cache: Path
) -> tuple[Resolution, dict, dict]:
    requested = PackageURL.from_string(root_purl)
    app_name = "bear-cargo-pilot"
    manifest_text = (
        "[package]\n"
        f"name = {json.dumps(app_name)}\n"
        'version = "0.1.0"\n'
        'edition = "2024"\n\n'
        "[dependencies]\n"
        f"{json.dumps(requested.name)} = {json.dumps('=' + requested.version)}\n"
    )
    (folder / "Cargo.toml").write_text(manifest_text, encoding="utf-8")
    (folder / "src").mkdir()
    (folder / "src/main.rs").write_text("fn main() {}\n", encoding="utf-8")
    command_text = (
        "cargo generate-lockfile --manifest-path /work/Cargo.toml && "
        "cargo metadata --manifest-path /work/Cargo.toml --format-version=1 "
        f"--locked --filter-platform={TARGET} > /work/cargo-metadata.json && "
        "cargo --version && rustc --version"
    )
    result = subprocess.run(
        [
            docker,
            "run",
            "--rm",
            "--network=bridge",
            "-v",
            f"{folder.resolve()}:/work",
            "-v",
            f"{cargo_cache.resolve()}:/usr/local/cargo/registry",
            "-w",
            "/work",
            CARGO_IMAGE,
            "sh",
            "-c",
            command_text,
        ],
        capture_output=True,
        text=True,
        timeout=1200,
    )
    (folder / "resolver.log").write_text(result.stderr + result.stdout, encoding="utf-8")
    if result.returncode:
        raise ValueError(f"Docker/Cargo resolution failed; inspect {folder / 'resolver.log'}")
    metadata_path = folder / "cargo-metadata.json"
    lock_path = folder / "Cargo.lock"
    if not metadata_path.is_file() or not lock_path.is_file():
        raise ValueError("Cargo did not produce metadata and Cargo.lock")
    metadata = json.loads(metadata_path.read_bytes())
    graph = graph_from_metadata(root_purl, metadata)

    repos = {}
    for package in metadata["packages"]:
        if _is_crates_io(package):
            purl = _purl(package["name"], package["version"])
            if purl in graph.nodes.values():
                repos[purl] = _github_repository(package.get("repository"))
    if set(graph.nodes.values()) - repos.keys():
        raise ValueError("Cargo metadata is missing repository mapping rows for graph nodes")
    resolver = {
        "image": CARGO_IMAGE,
        "target": TARGET,
        "cargo_version": result.stdout.splitlines()[0] if result.stdout.splitlines() else None,
        "rustc_version": result.stdout.splitlines()[1]
        if len(result.stdout.splitlines()) > 1
        else None,
        "cargo_lock_sha256": sha256(lock_path),
        "metadata_sha256": sha256(metadata_path),
        "features": (
            "default features enabled; target-specific graph filtered to x86_64-unknown-linux-gnu"
        ),
        "dependency_kinds": "normal dependencies only; build and dev dependencies excluded",
    }
    return graph, repos, resolver


def collect_cargo(manifest_path: Path, output: Path, cache: Path):
    manifest = Manifest.model_validate_json(manifest_path.read_bytes())
    if any(
        PackageURL.from_string(selection.purl).type != "cargo" for selection in manifest.selected
    ):
        raise ValueError("Cargo collector requires a Cargo-only manifest")
    docker = shutil.which("docker")
    if docker is None:
        raise ValueError("Docker must be on PATH to run the pinned Rust/Cargo container")
    cache.mkdir(parents=True, exist_ok=True)
    output.mkdir(parents=True, exist_ok=False)
    (output / "metadata").mkdir()
    record = {
        "started": datetime.now(UTC).isoformat(),
        "manifest_sha256": sha256(manifest_path),
        "resolver_image": CARGO_IMAGE,
        "target": TARGET,
        "dependency_scope": "normal dependencies; default features; Linux x86_64",
        "errors": {},
        "lookups": [],
        "roots": [],
    }
    graphs, mappings = [], {}
    for index, selection in enumerate(manifest.selected):
        folder = output / str(index)
        folder.mkdir()
        try:
            graph, links, resolver = _resolve(selection.purl, docker, folder, cache)
            mappings.update(links)
            record["roots"].append({"purl": selection.purl, **resolver})
        except (ValueError, OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
            graph = Resolution(
                nodes={"root": selection.purl}, edges=[], status="failed", reason=str(exc)
            )
            mappings.setdefault(selection.purl, None)
            record["errors"][selection.purl] = str(exc)
            record["roots"].append({"purl": selection.purl, "resolver_error": str(exc)})
        graphs.append(graph)
        mappings.setdefault(selection.purl, None)
        save(folder / "graph.json", graph.model_dump())

    components, repositories = {}, {}
    for index, (purl, repo) in enumerate(sorted(mappings.items())):
        archive = output / f"osv-{index}"
        archive.mkdir()
        record["lookups"].append({"purl": purl, "directory": archive.name})
        try:
            ids = osv(purl, archive)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            record["errors"]["osv/" + purl] = str(exc)
            ids = None
        components[purl] = Observation(repository=repo, osv_ids=ids)

    for index, repo in enumerate(sorted({repo for repo in mappings.values() if repo})):
        path = output / f"scorecard-{index}.json"
        record["lookups"].append({"repository": repo, "file": path.name})
        try:
            data = json.loads(fetch("https://api.scorecard.dev/projects/github.com/" + quote(repo)))
            save(path, data)
            if data["repo"]["name"].lower() != "github.com/" + repo.lower():
                raise ValueError("Scorecard repository mismatch")
            repositories[repo] = Assessment(
                score=data["score"],
                checks={check["name"]: check["score"] for check in data["checks"]},
            )
        except (OSError, KeyError, ValueError, TypeError) as exc:
            record["errors"]["scorecard/" + repo] = str(exc)

    evidence = Evidence(
        source="Cargo.lock and cargo metadata, OSV and OpenSSF Scorecard",
        synthetic=False,
        repositories=repositories,
        components=components,
        graphs=graphs,
    )
    record["finished"] = datetime.now(UTC).isoformat()
    save(output / "collection.json", record)
    save(output / "evidence.json", evidence.model_dump())
    return evidence, record
