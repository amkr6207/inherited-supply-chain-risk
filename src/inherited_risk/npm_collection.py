"""Collect exact npm release graphs using a pinned Node container and npm lockfile."""

import json
import re
import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote

from packageurl import PackageURL

from .collection import fetch, osv, save
from .models import Assessment, Evidence, Manifest, Observation, Resolution
from .sampling import sha256

NODE_IMAGE = "node:22.24.0-bookworm-slim"


def _purl(name: str, version: str) -> str:
    namespace, slash, leaf = name.rpartition("/")
    return PackageURL(
        type="npm",
        namespace=namespace if slash else None,
        name=leaf if slash else name,
        version=version,
    ).to_string()


def _json_document(output: str) -> dict:
    decoder = json.JSONDecoder()
    for index, char in enumerate(output):
        if char != "{":
            continue
        try:
            value, _ = decoder.raw_decode(output[index:])
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            return value
    raise ValueError("npm did not print a JSON dependency tree")


def _repository(name: str, version: str, cache: Path) -> str | None:
    path = cache / (quote(name, safe="") + "-" + version + ".json")
    if path.is_file():
        data = json.loads(path.read_bytes())
    else:
        data = json.loads(
            fetch(f"https://registry.npmjs.org/{quote(name, safe='@/')}/{quote(version, safe='')}")
        )
        save(path, data)
    value = data.get("repository")
    if isinstance(value, dict):
        url = value.get("url", "")
    elif isinstance(value, str):
        url = value
    else:
        return None
    match = re.search(r"(?:github\.com[:/])([\w.-]+/[\w.-]+?)(?:\.git)?(?:[#/].*)?$", url, re.I)
    return match[1].removesuffix(".git") if match else None


def _walk_tree(root_purl: str, consumer_tree: dict, root_name: str) -> Resolution:
    nodes = {"root": root_purl}
    edges = set()
    roots = consumer_tree.get("dependencies", {})
    selected = roots.get(root_name) if isinstance(roots, dict) else None
    if not isinstance(selected, dict):
        raise ValueError(f"npm tree omitted requested root package {root_name}")
    selected_version = selected.get("version")
    if selected_version != PackageURL.from_string(root_purl).version:
        raise ValueError("npm resolved a different version than the requested root")
    queue = [("root", selected)]
    visited = set()
    while queue:
        parent_id, parent = queue.pop(0)
        dependencies = parent.get("dependencies", {})
        if not isinstance(dependencies, dict):
            raise ValueError("npm ls returned invalid dependencies data")
        for name, package in sorted(dependencies.items()):
            if not isinstance(package, dict):
                raise ValueError(f"npm returned invalid dependency entry for {name}")
            version = package.get("version")
            if not isinstance(version, str):
                raise ValueError(f"npm dependency has no selected version: {name}")
            occurrence = package.get("path") or f"{parent_id}/node_modules/{name}"
            node_id = "npm/" + occurrence
            purl = _purl(name, version)
            prior = nodes.get(node_id)
            if prior is not None and prior != purl:
                raise ValueError(f"npm occurrence changed identity: {occurrence}")
            nodes[node_id] = purl
            edges.add((parent_id, node_id))
            if node_id not in visited:
                visited.add(node_id)
                queue.append((node_id, package))
    return Resolution(status="complete", nodes=nodes, edges=sorted(edges))


def _resolve(
    root: str, docker: str, folder: Path, cache: Path
) -> tuple[Resolution, dict[str, str | None], dict]:
    p = PackageURL.from_string(root)
    name = (p.namespace + "/" if p.namespace else "") + p.name
    package_json = {
        "name": "bear-npm-pilot",
        "version": "1.0.0",
        "private": True,
        "dependencies": {name: p.version},
    }
    (folder / "package.json").write_text(json.dumps(package_json, indent=2) + "\n")
    mount = str(folder.resolve())
    command = [
        docker,
        "run",
        "--rm",
        "--network=bridge",
        "-v",
        f"{mount}:/work",
        "-w",
        "/work",
        NODE_IMAGE,
        "sh",
        "-lc",
        "npm install --package-lock-only --ignore-scripts --omit=dev --no-audit --no-fund "
        "--lockfile-version=3 && npm ls --all --json --package-lock-only --omit=dev",
    ]
    result = subprocess.run(command, capture_output=True, text=True, timeout=900)
    (folder / "resolver.log").write_text(result.stderr + result.stdout)
    if result.returncode:
        raise ValueError(f"Docker/npm resolution failed; inspect {folder / 'resolver.log'}")
    try:
        tree = _json_document(result.stdout)
        lock = json.loads((folder / "package-lock.json").read_bytes())
    except (json.JSONDecodeError, OSError) as exc:
        raise ValueError("npm did not produce valid JSON tree and lockfile") from exc
    lock_packages = lock.get("packages", {})
    if not isinstance(lock_packages, dict) or not lock_packages:
        raise ValueError("npm lockfile has no package inventory")
    package_meta = {}
    for path, item in lock_packages.items():
        if not path or not isinstance(item, dict) or not item.get("version"):
            continue
        package_name = item.get("name")
        if not package_name:
            marker = "/node_modules/"
            if marker in path:
                package_name = path.rsplit(marker, 1)[1]
            elif path.startswith("node_modules/"):
                package_name = path.removeprefix("node_modules/")
        if package_name:
            package_meta[_purl(package_name, item["version"])] = (package_name, item["version"])
    graph = _walk_tree(root, tree, name)
    graph_purls = set(graph.nodes.values())
    if root not in graph_purls:
        raise ValueError("npm tree did not contain the requested root release")
    lock_purls = set(package_meta)
    if graph_purls - lock_purls:
        # The root package is represented by the consumer's top-level lock entry.
        missing = graph_purls - lock_purls - {root}
        if missing:
            raise ValueError(f"npm tree packages absent from lockfile: {sorted(missing)}")
    mappings = {}
    for purl in graph_purls:
        package_name, version = package_meta.get(purl, (name, p.version))
        mappings[purl] = _repository(package_name, version, cache)
    return (
        graph,
        mappings,
        {"image": NODE_IMAGE, "npm_lock_sha256": sha256(folder / "package-lock.json")},
    )


def collect_npm(manifest_path: Path, output: Path, cache: Path):
    manifest = Manifest.model_validate_json(manifest_path.read_bytes())
    if any(PackageURL.from_string(s.purl).type != "npm" for s in manifest.selected):
        raise ValueError("npm collector requires an npm-only manifest")
    docker = shutil.which("docker")
    if docker is None:
        raise ValueError("Docker must be on PATH to run the pinned Node/npm container")
    cache.mkdir(parents=True, exist_ok=True)
    output.mkdir(parents=True, exist_ok=False)
    (output / "metadata").mkdir()
    record = {
        "started": datetime.now(UTC).isoformat(),
        "manifest_sha256": sha256(manifest_path),
        "resolver_image": NODE_IMAGE,
        "errors": {},
        "lookups": [],
        "roots": [],
    }
    graphs, mapping = [], {}
    for i, selected in enumerate(manifest.selected):
        folder = output / str(i)
        folder.mkdir()
        try:
            graph, links, resolver = _resolve(selected.purl, docker, folder, output / "metadata")
            mapping.update(links)
            record["roots"].append({"purl": selected.purl, **resolver})
        except (ValueError, OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
            graph = Resolution(
                nodes={"root": selected.purl}, edges=[], status="failed", reason=str(exc)
            )
            record["errors"][selected.purl] = str(exc)
            record["roots"].append({"purl": selected.purl, "resolver_error": str(exc)})
        graphs.append(graph)
        mapping.setdefault(selected.purl, None)
        save(folder / "graph.json", graph.model_dump())

    components, repositories = {}, {}
    for i, (purl, repo) in enumerate(sorted(mapping.items())):
        archive = output / f"osv-{i}"
        archive.mkdir()
        record["lookups"].append({"purl": purl, "directory": archive.name})
        try:
            ids = osv(purl, archive)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            record["errors"]["osv/" + purl] = str(exc)
            ids = None
        components[purl] = Observation(repository=repo, osv_ids=ids)
    for i, repo in enumerate(sorted({r for r in mapping.values() if r})):
        path = output / f"scorecard-{i}.json"
        record["lookups"].append({"repository": repo, "file": path.name})
        try:
            data = json.loads(fetch("https://api.scorecard.dev/projects/github.com/" + quote(repo)))
            save(path, data)
            if data["repo"]["name"].lower() != "github.com/" + repo.lower():
                raise ValueError("Scorecard repository mismatch")
            repositories[repo] = Assessment(
                score=data["score"], checks={c["name"]: c["score"] for c in data["checks"]}
            )
        except (OSError, KeyError, ValueError, TypeError) as exc:
            record["errors"]["scorecard/" + repo] = str(exc)
    evidence = Evidence(
        source="npm lockfile, OSV and OpenSSF Scorecard",
        synthetic=False,
        repositories=repositories,
        components=components,
        graphs=graphs,
    )
    record["finished"] = datetime.now(UTC).isoformat()
    save(output / "collection.json", record)
    save(output / "evidence.json", evidence.model_dump())
    return evidence, record
