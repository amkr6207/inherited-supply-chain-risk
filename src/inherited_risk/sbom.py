"""Validate Syft CycloneDX inventories against one frozen PyPI resolution at a time."""

import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import tomllib
import zipfile
from hashlib import sha256 as digest
from pathlib import Path
from urllib.parse import urlsplit

from packageurl import PackageURL

from .collection import fetch, save
from .models import Manifest, Resolution, canonical_purl
from .sampling import sha256

SYFT_VERSION = "1.57.2"


def diff(expected, observed):
    return {
        "matched": sorted(expected & observed),
        "resolver_only": sorted(expected - observed),
        "sbom_only": sorted(observed - expected),
        "recall": len(expected & observed) / len(expected) if expected else None,
    }


def compare(graph: Resolution, bom: dict) -> dict:
    """Match versioned PyPI components and directed dependsOn edges by bom-ref."""
    if graph.status != "complete":
        raise ValueError("comparison requires a complete reference graph")
    if bom.get("bomFormat") != "CycloneDX" or not bom.get("specVersion"):
        raise ValueError("expected a CycloneDX JSON SBOM")
    refs = {}
    components = set()
    unscoped = []
    source = bom.get("metadata", {}).get("component", {})
    pending = list(bom.get("components", []))
    if source:
        pending.append(source)
    while pending:
        component = pending.pop()
        pending.extend(component.get("components", []))
        ref = component.get("bom-ref")
        purl = component.get("purl", "")
        if purl.startswith("pkg:pypi/"):
            identity = canonical_purl(purl)
            components.add(identity)
        else:
            identity = None
            if component is not source:
                unscoped.append(purl or component.get("name"))
        if ref is not None:
            if ref in refs:
                raise ValueError(f"duplicate CycloneDX bom-ref {ref}")
            refs[ref] = identity
    edges = set()
    excluded = []
    for item in bom.get("dependencies", []):
        parent = item["ref"]
        for child in item.get("dependsOn", []):
            if refs.get(parent) and refs.get(child):
                edges.add((refs[parent], refs[child]))
            else:
                excluded.append([parent, child])
    expected = set(graph.nodes.values())
    expected_edges = {(graph.nodes[a], graph.nodes[b]) for a, b in graph.edges}
    return {
        "root": graph.root,
        "root_present": graph.root in components,
        "components": diff(expected, components),
        "edges": diff(expected_edges, edges),
        "dependencies_field_present": "dependencies" in bom,
        "out_of_scope_components": unscoped,
        "edges_without_two_scoped_endpoints": sorted(excluded),
    }


def stage_metadata(packages, stage, cache, offline):
    for package in packages:
        (wheel,) = package["wheels"]
        checksum = wheel["hashes"]["sha256"]
        if not re.fullmatch("[a-f0-9]{64}", checksum):
            raise ValueError("invalid locked wheel SHA-256")
        path = cache / f"{checksum}.whl"
        if path.exists():
            data = path.read_bytes()
        else:
            if offline:
                raise ValueError(f"missing cached wheel for {package['name']}")
            url = urlsplit(wheel["url"])
            if (url.scheme, url.netloc) != ("https", "files.pythonhosted.org"):
                raise ValueError("expected a public PyPI wheel URL")
            data = fetch(wheel["url"])
        if digest(data).hexdigest() != checksum:
            raise ValueError(f"wheel checksum mismatch for {package['name']}")
        if not path.exists():
            cache.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=cache, delete=False) as stream:
                stream.write(data)
            Path(stream.name).replace(path)
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = [
                f
                for f in archive.infolist()
                if re.fullmatch(r"[\w.+-]+\.dist-info/METADATA", f.filename)
            ]
            if len(infos) != 1 or infos[0].file_size > 4_000_000:
                raise ValueError("expected one wheel METADATA file under 4 MB")
            target = stage / infos[0].filename
            target.parent.mkdir()
            target.write_bytes(archive.read(infos[0]))


def scan(binary, stage, dest, env):
    proc = subprocess.run(
        [
            binary,
            "scan",
            "dir:" + str(stage.resolve()),
            "--source-name",
            "pilot-workspace",
            "--source-version",
            "1",
            "-o",
            "cyclonedx-json=" + str(dest.resolve()),
        ],
        capture_output=True,
        text=True,
        env=env,
        cwd=stage,
        timeout=300,
    )
    dest.with_suffix(".log").write_text(proc.stderr)
    if proc.returncode:
        raise ValueError(f"Syft failed with exit {proc.returncode}, see {dest.with_suffix('.log')}")
    return json.loads(dest.read_bytes())


def validate(manifest_path, live, output, syft, wheel_cache, offline=False):
    manifest = Manifest.model_validate_json(manifest_path.read_bytes())
    collection = json.loads((live / "collection.json").read_bytes())
    if sha256(manifest_path) != collection["manifest_sha256"]:
        raise ValueError("manifest differs from the archived collection")
    binary = shutil.which(syft)
    if not binary:
        raise ValueError("supply a Syft executable using --syft")
    binary = str(Path(binary).resolve())
    env = {k: v for k, v in os.environ.items() if not k.startswith("SYFT_")}
    # Explicit isolated config and cache prevent local settings changing the catalogers.
    with tempfile.TemporaryDirectory() as temp:
        config = Path(temp) / "syft.yaml"
        config.write_text("{}\n")
        env.update(
            SYFT_CONFIG=str(config),
            SYFT_CHECK_FOR_APP_UPDATE="false",
            XDG_CACHE_HOME=temp,
            XDG_CONFIG_HOME=temp,
        )
        tool = json.loads(
            subprocess.check_output(
                [binary, "version", "-o", "json"], env=env, cwd=temp, timeout=30
            )
        )
        if tool.get("version") != SYFT_VERSION:
            raise ValueError(f"expected Syft {SYFT_VERSION}, got {tool.get('version')}")
        output.mkdir(parents=True, exist_ok=False)
        report = {
            "syft": tool,
            "binary_sha256": sha256(Path(binary)),
            "manifest_sha256": sha256(manifest_path),
            "roots": [],
        }
        for i, selection in enumerate(manifest.selected):
            source = live / str(i)
            graph_path = source / "graph.json"
            graph = Resolution.model_validate_json(graph_path.read_bytes())
            if graph.root != selection.purl:
                raise ValueError(f"root mismatch at collection index {i}")
            row = {"root": graph.root, "graph_sha256": sha256(graph_path), "scans": {}}
            report["roots"].append(row)
            if graph.status != "complete":
                row["skipped"] = graph.reason
                continue
            folder = output / str(i)
            folder.mkdir()
            lock = source / "pylock.toml"
            row["lock_sha256"] = sha256(lock)
            packages = tomllib.loads(lock.read_text())["packages"]
            locked = {
                canonical_purl(
                    PackageURL(type="pypi", name=p["name"], version=p["version"]).to_string()
                )
                for p in packages
            }
            if locked != set(graph.nodes.values()):
                raise ValueError(f"lock and reference graph disagree for {graph.root}")
            for kind in ("lockfile", "wheel-metadata"):
                status = row["scans"][kind] = {}
                try:
                    with tempfile.TemporaryDirectory(dir=temp) as directory:
                        stage = Path(directory)
                        if kind == "lockfile":
                            shutil.copyfile(lock, stage / "pylock.toml")
                        else:
                            stage_metadata(packages, stage, wheel_cache, offline)
                        dest = folder / f"{kind}.cdx.json"
                        bom = scan(binary, stage, dest, env)
                        status.update(
                            sbom=str(dest.relative_to(output)),
                            sha256=sha256(dest),
                            spec_version=bom["specVersion"],
                            comparison=compare(graph, bom),
                        )
                except (
                    OSError,
                    ValueError,
                    KeyError,
                    zipfile.BadZipFile,
                    subprocess.TimeoutExpired,
                ) as exc:
                    status["error"] = str(exc)
        save(output / "validation.json", report)
        return report
