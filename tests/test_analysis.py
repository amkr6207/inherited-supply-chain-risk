import pytest

from inherited_risk.analysis import Root, analyze, depths, exposure
from inherited_risk.models import Resolution


@pytest.fixture
def result(study, manifest, evidence):
    return analyze(manifest, evidence, study.analysis)["npm"]


def test_hand_calculated_outcomes(result):
    assert result["sampled"] == 6
    assert result["verified_empty"] == 1
    assert result["root_score_unknown"] == 1
    assert result["rq2"]["eligible"] == 4
    outcomes = result["rq2"]["outcomes"]
    assert outcomes["low"] == {
        "counts": {"yes": 1, "no": 1, "unknown": 2},
        "weighted_lower": 0.25,
        "weighted_upper": 0.75,
    }
    assert outcomes["osv"]["counts"] == {"yes": 2, "no": 1, "unknown": 1}
    assert result["roots"][3]["outcomes"]["low"] == "unknown"
    assert result["roots"][5]["outcomes"]["osv"] == "yes"
    assert len(result["sensitivity"]) == 9


def test_cycle_diamond_and_version_specificity(result):
    a, _, _, _, e, _ = result["roots"]
    assert a["depths"] == {
        "pkg:npm/left@1.0.0": 1,
        "pkg:npm/right@1.0.0": 1,
        "pkg:npm/shared@1.0.0": 2,
        "pkg:npm/shared@2.0.0": 3,
    }
    assert a["outcomes"]["same_version"] == "yes"
    assert e["outcomes"]["osv"] == "no"
    direct = result["cumulative_depth"]["1"]["outcomes"]
    assert direct["low"]["counts"]["yes"] == 0
    assert direct["osv"]["counts"]["yes"] == 1


def test_repo_dedup_and_reach(result):
    checks = result["rq1"]["dependencies"]["checks"]["Code-Review"]
    assert checks["conclusive"] == 2 and checks["zero_rate"] == 0.5
    roots = result["rq1"]["roots"]["checks"]["Code-Review"]
    assert roots["counts"]["omitted"] == roots["counts"]["inconclusive"] == 1
    assert roots["zero_rate"] == pytest.approx(1 / 3)
    assert result["rq3"]["low"]["top"]["1"]["roots"] == 3
    assert result["rq3"]["osv"]["top"]["1"]["roots"] == 2
    assert result["rq3"]["osv"]["top"]["5"]["roots"] == 3
    assert result["rq3"]["all"]["top"]["5"]["roots"] == 4


def test_weighted_bounds_separate_signals_and_empty_group(evidence):
    graph = evidence.graphs[0]
    a, b = "pkg:npm/left@1.0.0", "pkg:npm/right@1.0.0"
    one = Root(graph, 7, 3, {a: 1, b: 1}, {a: 4, b: 5}, {a: False, b: True})
    two = Root(evidence.graphs[1], 7, 1, {a: 1}, {a: 5}, {a: None})
    outcomes = exposure([one, two], 7, 5)["outcomes"]
    assert outcomes["both"]["weighted_lower"] == 0.75
    assert outcomes["low"]["weighted_upper"] == 0.75
    assert outcomes["osv"]["weighted_upper"] == 1
    assert outcomes["same_version"]["counts"]["no"] == 2
    assert exposure([one, two], 8, 5)["outcomes"]["low"]["weighted_lower"] is None


def test_duplicate_occurrences_keep_distinct_children(evidence):
    graph = evidence.graphs[0]
    graph.nodes["right"] = graph.nodes["left"]
    graph.edges = [("root", "left"), ("left", "right"), ("right", "first"), ("first", "second")]
    distances = depths(graph)
    assert distances[graph.nodes["left"]] == 1
    assert distances[graph.nodes["first"]] == 3


def test_no_silent_substitution(study, manifest, evidence):
    evidence.graphs.pop()
    with pytest.raises(ValueError, match="1 missing"):
        analyze(manifest, evidence, study.analysis)


def test_bad_edges_and_unreachable_nodes(evidence):
    graph = evidence.graphs[0]
    graph.edges.clear()
    with pytest.raises(ValueError, match="unreachable"):
        depths(graph)
    graph.edges.append(("root", "absent"))
    with pytest.raises(ValueError, match="absent node"):
        Resolution.model_validate(graph.model_dump())
