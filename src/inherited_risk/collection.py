"""Collect an exact PyPI consumer resolution and public security observations."""

import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import time
import tomllib
import zipfile
from collections import deque
from datetime import UTC, datetime
from email.parser import BytesParser
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen

from packageurl import PackageURL
from packaging.markers import default_environment
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

from .models import Assessment, Evidence, Manifest, Observation, Resolution, canonical_purl
from .sampling import sha256


def save(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def fetch(url, data=None, limit=80_000_000):
    request = Request(
        url,
        data=json.dumps(data).encode() if data is not None else None,
        headers={"User-Agent": "bear-research-pilot/0.1", "Content-Type": "application/json"},
    )
    for attempt in range(3):
        try:
            with urlopen(request, timeout=30) as response:
                body = response.read(limit + 1)
            if len(body) > limit:
                raise ValueError("download size limit exceeded")
            return body
        except (URLError, TimeoutError) as exc:
            if attempt == 2 or (isinstance(exc, HTTPError) and exc.code < 500 and exc.code != 429):
                raise
            time.sleep(2**attempt)
    raise AssertionError("unreachable")


def wheel_metadata(wheel, cache):
    digest = wheel["hashes"]["sha256"]
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("invalid wheel hash")
    path = cache / (digest + ".json")
    if path.exists():
        return json.loads(path.read_bytes())
    url = urlsplit(wheel["url"])
    if (url.scheme, url.netloc) != ("https", "files.pythonhosted.org"):
        raise ValueError("expected a public PyPI wheel")
    body = fetch(wheel["url"])
    if hashlib.sha256(body).hexdigest() != digest:
        raise ValueError("wheel checksum mismatch")
    with zipfile.ZipFile(io.BytesIO(body)) as archive:
        files = [
            f for f in archive.infolist() if re.fullmatch(r"[^/]+\.dist-info/METADATA", f.filename)
        ]
        if len(files) != 1 or files[0].file_size > 4_000_000:
            raise ValueError("invalid wheel metadata")
        msg = BytesParser().parsebytes(archive.read(files[0]))
    if not msg["Name"] or not msg["Version"]:
        raise ValueError("wheel metadata lacks distribution identity")
    value = {
        "name": msg["Name"],
        "version": msg["Version"],
        "requirements": msg.get_all("Requires-Dist", []),
        "project_urls": msg.get_all("Project-URL", []),
    }
    save(path, value)
    return value


def graph_from_metadata(root, packages, environment):
    package = PackageURL.from_string(root)
    name = package.name
    versions = {n: Version(m["version"]) for n, m in packages.items()}
    if versions.get(name) != Version(package.version):
        raise ValueError("resolved root version mismatch")
    ids = {n: "root" if n == name else "dist/" + n for n in packages}
    nodes = {"root": root}
    edges = set()
    todo = deque([(name, "")])
    seen = set()
    while todo:
        parent, extra = todo.popleft()
        if (parent, extra) in seen:
            continue
        seen.add((parent, extra))
        for raw in packages[parent]["requirements"]:
            req = Requirement(raw)
            if req.marker and not req.marker.evaluate({**environment, "extra": extra}):
                continue
            child = canonicalize_name(req.name)
            if (
                req.url
                or child not in versions
                or not req.specifier.contains(versions[child], prereleases=True)
            ):
                raise ValueError(f"locked metadata cannot satisfy {parent} -> {raw}")
            edges.add((ids[parent], ids[child]))
            if child != name:
                nodes[ids[child]] = canonical_purl(f"pkg:pypi/{child}@{versions[child]}")
            todo.extend((child, feature) for feature in ("", *sorted(req.extras)))
    if len(nodes) != len(packages):
        raise ValueError("resolved inventory differs from reachable wheel requirements")
    return Resolution(status="complete", nodes=nodes, edges=sorted(edges))


def repository(urls):
    candidates = set()
    for entry in urls:
        label, _, value = entry.partition(",")
        if label.strip().lower() not in {"source", "source code", "repository", "code", "github"}:
            continue
        match = re.fullmatch(r"https://github\.com/([\w.-]+/[\w.-]+)/?", value.strip(), re.I)
        if match:
            candidates.add(match[1].removesuffix(".git"))
    return candidates.pop() if len(candidates) == 1 else None


def resolve(root, uv, folder, cache, environment):
    p = PackageURL.from_string(root)
    requirements = folder / "requirements.in"
    requirements.write_text(f"{p.name}=={p.version}\n")
    lock = folder / "pylock.toml"
    env = {k: v for k, v in os.environ.items() if not k.startswith(("UV_", "PIP_"))}
    args = [
        uv,
        "pip",
        "compile",
        "--no-config",
        "--no-python-downloads",
        "--no-progress",
        "--only-binary",
        ":all:",
        "--python",
        sys.executable,
        "--default-index",
        "https://pypi.org/simple",
        "--cache-dir",
        str(cache),
        "--output-file",
        str(lock),
        str(requirements),
    ]
    result = subprocess.run(args, env=env, capture_output=True, text=True, timeout=180)
    (folder / "resolver.log").write_text(result.stderr)
    if result.returncode:
        raise ValueError("uv failed to resolve wheels; see resolver.log")
    packages = {}
    for item in tomllib.loads(lock.read_text())["packages"]:
        wheels = item.get("wheels", [])
        if len(wheels) != 1:
            raise ValueError("expected one compatible wheel per locked distribution")
        metadata = wheel_metadata(wheels[0], folder.parent / "metadata")
        name = canonicalize_name(metadata["name"])
        if (
            name != item["name"]
            or Version(metadata["version"]) != Version(item["version"])
            or name in packages
        ):
            raise ValueError("inconsistent distribution identity")
        packages[name] = metadata
    graph = graph_from_metadata(root, packages, environment)
    return graph, {
        v: repository(packages[PackageURL.from_string(v).name]["project_urls"])
        for v in graph.nodes.values()
    }


def osv(purl, archive):
    token = None
    seen = set()
    groups = []
    while True:
        query = {"package": {"purl": purl}}
        if token:
            query["page_token"] = token
        page = json.loads(fetch("https://api.osv.dev/v1/query", query))
        save(archive / f"{len(seen)}.json", page)
        if not isinstance(page, dict) or page.keys() - {"vulns", "next_page_token"}:
            raise ValueError("unexpected OSV response")
        advisories = page.get("vulns", [])
        if not isinstance(advisories, list):
            raise ValueError("invalid OSV advisory list")
        for advisory in advisories:
            if not isinstance(advisory, dict) or not isinstance(advisory.get("id"), str):
                raise ValueError("invalid OSV advisory")
            if advisory.get("withdrawn"):
                continue
            aliases = advisory.get("aliases", [])
            if not isinstance(aliases, list) or not all(isinstance(a, str) for a in aliases):
                raise ValueError("invalid OSV aliases")
            identifiers = {advisory["id"], *aliases}
            primary = {advisory["id"]}
            # Alias links may connect two groups observed on earlier pages.
            remaining = []
            for known, ids in groups:
                if known & identifiers:
                    identifiers.update(known)
                    primary.update(ids)
                else:
                    remaining.append((known, ids))
            groups = [*remaining, (identifiers, primary)]
        token = page.get("next_page_token")
        if token is not None and not isinstance(token, str):
            raise ValueError("invalid OSV pagination token")
        if not token:
            return sorted(min(primary) for _, primary in groups)
        if token in seen:
            raise ValueError("repeated OSV pagination token")
        seen.add(token)


def collect(manifest_path: Path, output: Path, cache: Path):
    manifest = Manifest.model_validate_json(manifest_path.read_bytes())
    if any(PackageURL.from_string(s.purl).type != "pypi" for s in manifest.selected):
        raise ValueError("this collector supports PyPI manifests")
    uv = shutil.which("uv")
    if uv is None:
        raise ValueError("uv must be on PATH")
    environment = default_environment()
    record = {
        "started": datetime.now(UTC).isoformat(),
        "environment": environment,
        "uv": subprocess.check_output([uv, "--version"], text=True).strip(),
        "manifest_sha256": sha256(manifest_path),
        "errors": {},
        "lookups": [],
    }
    output.mkdir(parents=True, exist_ok=False)
    (output / "metadata").mkdir()
    graphs, mappings = [], {}
    for index, selected in enumerate(manifest.selected):
        folder = output / str(index)
        folder.mkdir()
        try:
            graph, links = resolve(selected.purl, uv, folder, cache, environment)
            mappings.update(links)
        except (
            ValueError,
            KeyError,
            OSError,
            zipfile.BadZipFile,
            subprocess.TimeoutExpired,
        ) as exc:
            graph = Resolution(
                nodes={"root": selected.purl}, edges=[], status="failed", reason=str(exc)
            )
            record["errors"][selected.purl] = str(exc)
        graphs.append(graph)
        mappings.setdefault(selected.purl, None)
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
    for index, repo in enumerate(sorted({r for r in mappings.values() if r})):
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
        source="PyPI wheel metadata, OSV and OpenSSF Scorecard",
        synthetic=False,
        repositories=repositories,
        components=components,
        graphs=graphs,
    )
    record["finished"] = datetime.now(UTC).isoformat()
    save(output / "collection.json", record)
    save(output / "evidence.json", evidence.model_dump())
    return evidence, record
