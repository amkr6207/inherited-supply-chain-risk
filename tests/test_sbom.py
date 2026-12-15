import hashlib
import io
import zipfile

import pytest

from inherited_risk.models import Resolution
from inherited_risk.sbom import compare, stage_metadata


@pytest.fixture
def graph():
    return Resolution(
        nodes={"root": "pkg:pypi/demo@1", "a": "pkg:pypi/shared-lib@1.2"},
        edges=[("root", "a")],
        status="complete",
    )


def bom(components, deps):
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "metadata": {"component": {"type": "file", "name": "scan", "bom-ref": "dir"}},
        "components": components,
        "dependencies": deps,
    }


def test_edges_require_explicit_direction_and_exact_version(graph):
    result = compare(
        graph,
        bom(
            [
                {
                    "bom-ref": "r",
                    "purl": graph.root,
                    "components": [
                        {"bom-ref": "s", "purl": "pkg:pypi/Shared_Lib@1.2"},
                        {"bom-ref": "x", "purl": "pkg:pypi/shared-lib@2"},
                    ],
                }
            ],
            [{"ref": "dir", "dependsOn": ["r"]}, {"ref": "s", "dependsOn": ["r"]}],
        ),
    )
    assert result["components"]["recall"] == 1
    assert result["components"]["sbom_only"] == ["pkg:pypi/shared-lib@2"]
    assert result["edges"]["matched"] == []
    assert result["edges"]["sbom_only"] == [("pkg:pypi/shared-lib@1.2", graph.root)]
    assert result["edges_without_two_scoped_endpoints"] == [["dir", "r"]]


def test_empty_inventory_and_verified_empty_graph():
    graph = Resolution(nodes={"root": "pkg:pypi/example@1"}, edges=[], status="complete")
    report = compare(graph, {"bomFormat": "CycloneDX", "specVersion": "1.7"})
    assert report["root_present"] is False
    assert report["components"]["recall"] == 0
    assert report["edges"]["recall"] is None
    assert not report["dependencies_field_present"]


def test_duplicate_ref_rejected(graph):
    with pytest.raises(ValueError, match="duplicate"):
        compare(graph, bom([{"bom-ref": "r", "purl": p} for p in graph.nodes.values()], []))


def test_stage_only_original_metadata_and_check_cache(tmp_path):
    raw = b"Name: example\nVersion: 1\nRequires-Dist: other\n"
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as f:
        f.writestr("example-1.dist-info/METADATA", raw)
        f.writestr("example/__init__.py", b"raise AssertionError()")
    contents = data.getvalue()
    digest = hashlib.sha256(contents).hexdigest()
    wheel = tmp_path / (digest + ".whl")
    stage = tmp_path / "scan"
    stage.mkdir()
    packages = [{"name": "example", "wheels": [{"hashes": {"sha256": digest}}]}]
    with pytest.raises(ValueError, match="missing cached wheel"):
        stage_metadata(packages, stage, tmp_path, True)
    wheel.write_bytes(b"incorrect")
    with pytest.raises(ValueError, match="checksum mismatch"):
        stage_metadata(packages, stage, tmp_path, True)
    wheel.write_bytes(contents)
    stage_metadata(packages, stage, tmp_path, True)
    assert [p.read_bytes() for p in stage.rglob("*") if p.is_file()] == [raw]
