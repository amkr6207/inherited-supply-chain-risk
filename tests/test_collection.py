import hashlib
import io
import json
import zipfile
from urllib.error import URLError

import pytest
from packaging.markers import default_environment

from inherited_risk import collection as c
from inherited_risk.analysis import analyze
from inherited_risk.models import Evidence, Manifest
from inherited_risk.sampling import sample


def test_graph_handles_transitive_extras_and_markers():
    packages = {
        "a": {"version": "1", "requirements": ["b[opt]", "windows; sys_platform == 'win32'"]},
        "b": {"version": "1", "requirements": ["c; extra == 'opt'"]},
        "c": {"version": "1", "requirements": ["b"]},
    }
    env = {**default_environment(), "sys_platform": "linux"}
    graph = c.graph_from_metadata("pkg:pypi/a@1", packages, env)
    assert set(graph.edges) == {("root", "dist/b"), ("dist/b", "dist/c"), ("dist/c", "dist/b")}
    packages["b"]["version"] = "2"
    packages["a"]["requirements"] = ["b<2"]
    with pytest.raises(ValueError, match="cannot satisfy"):
        c.graph_from_metadata("pkg:pypi/a@1", packages, env)


def test_wheel_identity_and_hash(monkeypatch, tmp_path):
    body = io.BytesIO()
    with zipfile.ZipFile(body, "w") as archive:
        archive.writestr("a-1.dist-info/METADATA", b"Name: a\nVersion: 1\nRequires-Dist: b\n")
    raw = body.getvalue()
    monkeypatch.setattr(c, "fetch", lambda url: raw)
    wheel = {"url": "https://files.pythonhosted.org/a.whl", "hashes": {"sha256": "0" * 64}}
    with pytest.raises(ValueError, match="checksum"):
        c.wheel_metadata(wheel, tmp_path)
    wheel["hashes"]["sha256"] = hashlib.sha256(raw).hexdigest()
    assert c.wheel_metadata(wheel, tmp_path)["requirements"] == ["b"]


def test_osv_merges_paginated_aliases_and_ignores_withdrawals(monkeypatch, tmp_path):
    pages = [
        {"vulns": [{"id": "A"}, {"id": "B"}], "next_page_token": "abc"},
        {"vulns": [{"id": "C", "aliases": ["A", "B"]}, {"id": "D", "withdrawn": "2025-01-01"}]},
    ]

    def fetch(url, query):
        assert query["package"]["purl"] == "pkg:pypi/a@1"
        return json.dumps(pages[int(query.get("page_token") == "abc")]).encode()

    monkeypatch.setattr(c, "fetch", fetch)
    assert c.osv("pkg:pypi/a@1", tmp_path) == ["A"]
    assert json.loads((tmp_path / "1.json").read_text()) == pages[1]


@pytest.mark.parametrize("page", [{"vulns": {}}, {"next_page_token": "again"}, {"error": "failed"}])
def test_osv_errors_do_not_count_as_clean(monkeypatch, tmp_path, page):
    monkeypatch.setattr(c, "fetch", lambda *args: json.dumps(page).encode())
    with pytest.raises(ValueError):
        c.osv("pkg:pypi/a@1", tmp_path)


def test_failing_resolution_and_provider_preserve_root(tmp_path, monkeypatch, study):
    frame = tmp_path / "frame.csv"
    frame.write_text("purl,direct_dependents\npkg:pypi/example@1,\n")
    manifest = sample(study.sampling, frame, tmp_path / "order.csv")
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(manifest.model_dump_json())

    def fail(*args):
        raise URLError("offline")

    monkeypatch.setattr(c.shutil, "which", lambda tool: "uv")
    monkeypatch.setattr(c.subprocess, "check_output", lambda *args, **kwargs: "uv fixture")
    monkeypatch.setattr(c, "resolve", fail)
    monkeypatch.setattr(c, "fetch", fail)
    out = tmp_path / "live"
    _, record = c.collect(manifest_path, out, tmp_path / "cache")
    evidence = Evidence.model_validate_json((out / "evidence.json").read_bytes())
    assert len(record["errors"]) == 2
    assert evidence.graphs[0].status == "failed"
    assert evidence.components["pkg:pypi/example@1"].osv_ids is None
    result = analyze(
        Manifest.model_validate_json(manifest_path.read_bytes()), evidence, study.analysis
    )
    assert result["pypi"]["verified_empty"] == 0
