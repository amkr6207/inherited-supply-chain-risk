from datetime import date

import pytest

from inherited_risk.models import Manifest, Sampling, canonical_purl
from inherited_risk.sampling import sample


def draw(tmp_path, rows, prefix="one"):
    frame = tmp_path / f"{prefix}.csv"
    frame.write_text("purl,direct_dependents\n" + "\n".join(rows))
    return sample(
        Sampling(snapshot=date(2026, 12, 14), seed="test", per_band=1),
        frame,
        tmp_path / f"{prefix}-order.csv",
    )


def test_frame_order_does_not_change_selection(tmp_path):
    rows = [f"pkg:npm/a{i}@1.0.0,{n}" for i, n in enumerate([0, 0, 1, 2, 2, 4, 5, 6, ""])]
    first = draw(tmp_path, rows)
    second = draw(tmp_path, reversed(rows), "two")
    assert first.selected == second.selected
    assert first.frame_sha256 != second.frame_sha256
    assert first.order_sha256 == second.order_sha256
    assert first.strata["npm"].positive_median == 3
    assert {s.band: s.weight for s in first.selected} == {
        "zero": 2,
        "lower": 3,
        "higher": 3,
        "unknown": 1,
    }


def test_independent_ecosystems_and_missing_coverage(tmp_path):
    rows = [f"pkg:pypi/project{i}@1.0," for i in range(7)]
    rows += [f"pkg:cargo/lib{i}@1.0.0,2" for i in range(4)]
    result = draw(tmp_path, rows)
    assert result.strata["pypi"].bands["unstratified"].drawn == 3
    cargo = result.strata["cargo"]
    assert cargo.merged_positive and cargo.median_ties == 4
    assert cargo.bands["positive"].population == 4
    assert len(result.selected) == 4


def test_purl_identity():
    assert canonical_purl("pkg:pypi/Example.Lib@1.0") == "pkg:pypi/example-lib@1.0"
    assert canonical_purl("pkg:npm/%40team/lib@1.0.0") == "pkg:npm/%40team/lib@1.0.0"


@pytest.mark.parametrize(
    "rows",
    [
        [],
        ["pkg:npm/demo,0"],
        ["pkg:npm/demo@latest,0"],
        ["pkg:pypi/demo@latest,0"],
        ["pkg:npm/x@1.2.3,-1"],
        ["pkg:pypi/x.y@1,2", "pkg:pypi/x_y@2,3"],
        ["pkg:npm/x@1.0.0,1", "pkg:npm/x@1.0.1,2"],
    ],
)
def test_invalid_frame(tmp_path, rows):
    with pytest.raises(ValueError):
        draw(tmp_path, rows)


def test_manifest_cannot_drop_a_selected_root(manifest):
    raw = manifest.model_dump()
    raw["selected"].pop()
    with pytest.raises(ValueError, match="selection counts"):
        Manifest.model_validate(raw)
