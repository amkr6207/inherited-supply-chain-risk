import json
from pathlib import Path

from inherited_risk.analysis import analyze
from inherited_risk.models import Evidence, Manifest, Thresholds

BASE = Path(__file__).resolve().parents[1]


def test_cargo_known_answer_fixture():
    fixture = json.loads((BASE / "examples/cargo-analysis-fixture.json").read_text())
    manifest = Manifest.model_validate_json(json.dumps(fixture["manifest"]))
    evidence = Evidence.model_validate_json(json.dumps(fixture["evidence"]))
    thresholds = Thresholds(high=7, low=5, high_grid=[6, 7, 8], low_grid=[3, 4, 5])

    result = analyze(manifest, evidence, thresholds)["cargo"]

    assert result["sampled"] == 3
    assert result["rq1"]["roots"]["checks"]["Code-Review"]["zero_rate"] == 0.5
    assert result["rq1"]["dependencies"]["mapped_repositories"] == 2
    assert result["rq1"]["dependencies"]["assessed_repositories"] == 1
    assert result["rq1"]["dependencies"]["unmapped_versions"] == 1

    low = result["rq2"]["outcomes"]["low"]
    assert low["counts"] == {"yes": 2, "no": 0, "unknown": 1}
    assert low["weighted_lower"] == 2 / 3
    assert low["weighted_upper"] == 1
    assert result["rq2"]["outcomes"]["osv"]["counts"] == {
        "yes": 2,
        "no": 0,
        "unknown": 1,
    }
    unknown_root = next(
        root for root in result["roots"] if root["root"] == "pkg:cargo/demo-unknown@1.0.0"
    )
    assert unknown_root["outcomes"] == {
        "low": "unknown",
        "osv": "unknown",
        "both": "unknown",
        "same_version": "unknown",
    }

    # The two versions collapse to one package identity for shared-reach reporting,
    # while RQ2 keeps each version's score and advisory state separate.
    assert result["rq3"]["low"]["packages"] == 1
    assert result["rq3"]["low"]["top"]["1"]["roots"] == 2
    assert result["rq3"]["osv"]["top"]["1"]["roots"] == 2
