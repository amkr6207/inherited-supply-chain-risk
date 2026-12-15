"""Compute descriptive statistics over frozen observations without network access."""

from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from itertools import product
from math import fsum

from packageurl import PackageURL

from .models import Evidence, Manifest, Resolution, Thresholds, package_id


def depths(graph: Resolution) -> dict[str, int]:
    """Traverse occurrences before merging versions, so peer contexts stay separate."""
    children = defaultdict(list)
    for parent, child in graph.edges:
        children[parent].append(child)
    queue = deque([("root", 0)])
    visited = {"root"}
    result = {}
    while queue:
        node, depth = queue.popleft()
        purl = graph.nodes[node]
        if purl != graph.root:
            result.setdefault(purl, depth)
        for child in children[node]:
            if child not in visited:
                visited.add(child)
                queue.append((child, depth + 1))
    if len(visited) != len(graph.nodes):
        raise ValueError(f"{graph.root}: unreachable occurrence in normalized graph")
    return result


@dataclass
class Root:
    graph: Resolution
    score: float | None
    weight: float
    depths: dict[str, int]
    scores: dict[str, float | None]
    advisory: dict[str, bool | None]

    def outcomes(self, low: float, limit: int | None = None) -> dict[str, str]:
        signals = set()
        uncertain = set()
        for purl, depth in self.depths.items():
            if limit is not None and depth > limit:
                continue
            score = self.scores[purl]
            lower = None if score is None else score < low
            match = self.advisory[purl]
            for key, value in (("low", lower), ("osv", match)):
                if value:
                    signals.add(key)
                elif value is None:
                    uncertain.add(key)
            if lower and match:
                signals.add("same_version")
            elif lower is not False and match is not False:
                uncertain.add("same_version")

        def status(key: str) -> str:
            if key in signals:
                return "yes"
            if key in uncertain or self.graph.status != "complete":
                return "unknown"
            return "no"

        low_status, osv_status = status("low"), status("osv")
        both = "yes" if low_status == osv_status == "yes" else "unknown"
        if "no" in (low_status, osv_status):
            both = "no"
        return {
            "low": low_status,
            "osv": osv_status,
            "both": both,
            "same_version": status("same_version"),
        }


def _root(graph: Resolution, evidence: Evidence, weight: float) -> Root:
    distances = depths(graph)
    advisory = {}
    for purl in distances:
        obs = evidence.components.get(purl)
        advisory[purl] = None if obs is None or obs.osv_ids is None else bool(obs.osv_ids)
    return Root(
        graph,
        evidence.score(graph.root),
        weight,
        distances,
        {p: evidence.score(p) for p in distances},
        advisory,
    )


def check_gaps(purls: set[str], evidence: Evidence) -> dict:
    """Each mapped repository contributes at most once per ecosystem and role."""
    repositories = set()
    unmapped = 0
    for purl in purls:
        obs = evidence.components.get(purl)
        if obs and obs.repository:
            repositories.add(obs.repository)
        else:
            unmapped += 1
    assessments = [
        evidence.repositories[r] for r in sorted(repositories) if r in evidence.repositories
    ]
    checks = {}
    for name in sorted({c for a in assessments for c in a.checks}):
        counts = Counter()
        for a in assessments:
            score = a.checks.get(name)
            if score is None:
                counts["omitted"] += 1
            elif score == "inapplicable":
                counts["inapplicable"] += 1
            elif score == -1:
                counts["inconclusive"] += 1
            elif score == 0:
                counts["zero"] += 1
            elif score == 10:
                counts["full"] += 1
            else:
                counts["partial"] += 1
        denominator = counts["zero"] + counts["partial"] + counts["full"]
        checks[name] = {
            "counts": dict(counts),
            "conclusive": denominator,
            "zero_rate": counts["zero"] / denominator if denominator else None,
        }
    return {
        "mapped_repositories": len(repositories),
        "assessed_repositories": len(assessments),
        "unmapped_versions": unmapped,
        "checks": checks,
    }


def exposure(roots: list[Root], high: float, low: float, limit: int | None = None) -> dict:
    included = [r for r in roots if r.score is not None and r.score >= high]
    results = [(r.weight, r.outcomes(low, limit)) for r in included]
    total = fsum(w for w, _ in results)
    outcomes = {}
    for key in ("low", "osv", "both", "same_version"):
        counts = Counter(v[key] for _, v in results)
        yes = fsum(w for w, v in results if v[key] == "yes")
        possible = fsum(w for w, v in results if v[key] != "no")
        outcomes[key] = {
            "counts": {s: counts[s] for s in ("yes", "no", "unknown")},
            "weighted_lower": yes / total if total else None,
            "weighted_upper": possible / total if total else None,
        }
    return {"high": high, "low": low, "eligible": len(results), "outcomes": outcomes}


def concentration(roots: list[Root], low: float) -> dict:
    """Compute union reach without publishing a package leaderboard."""
    reach = {signal: defaultdict(set) for signal in ("all", "low", "osv")}
    for root in roots:
        for purl in root.depths:
            pkg = package_id(purl)
            reach["all"][pkg].add(root.graph.root)
            score = root.scores[purl]
            if score is not None and score < low:
                reach["low"][pkg].add(root.graph.root)
            if root.advisory[purl]:
                reach["osv"][pkg].add(root.graph.root)
    report = {}
    for signal, by_package in reach.items():
        ordered = sorted(by_package, key=lambda p: (-len(by_package[p]), p))
        affected = set().union(*by_package.values())
        top = {}
        for k in (1, 5, 10, 20):
            n = len(set().union(*(by_package[p] for p in ordered[:k])))
            top[str(k)] = {
                "roots": n,
                "share_of_observed": n / len(affected) if affected else None,
                "share_of_sample": n / len(roots),
            }
        report[signal] = {"packages": len(ordered), "observed_roots": len(affected), "top": top}
    return report


def _summarize(roots: list[Root], evidence: Evidence, t: Thresholds) -> dict:
    details = []
    for r in roots:
        details.append(
            {
                "root": r.graph.root,
                "status": r.graph.status,
                "reason": r.graph.reason,
                "root_score": r.score,
                "weight": r.weight,
                "depths": r.depths,
                "missing_scores": sum(s is None for s in r.scores.values()),
                "missing_osv": sum(s is None for s in r.advisory.values()),
                "outcomes": r.outcomes(t.low),
            }
        )
    return {
        "sampled": len(roots),
        "root_score_unknown": sum(r.score is None for r in roots),
        "verified_empty": sum(r.graph.status == "complete" and not r.depths for r in roots),
        "roots": details,
        "rq1": {
            "roots": check_gaps({r.graph.root for r in roots}, evidence),
            "dependencies": check_gaps({p for r in roots for p in r.depths}, evidence),
        },
        "rq2": exposure(roots, t.high, t.low),
        "sensitivity": [
            exposure(roots, high, low) for high, low in product(t.high_grid, t.low_grid)
        ],
        "cumulative_depth": {str(d): exposure(roots, t.high, t.low, d) for d in (1, 2, 3)},
        "rq3": concentration(roots, t.low),
    }


def analyze(manifest: Manifest, evidence: Evidence, t: Thresholds) -> dict:
    weights = {s.purl: s.weight for s in manifest.selected}
    observed = {graph.root for graph in evidence.graphs}
    if observed != weights.keys():
        raise ValueError(
            f"roots differ from sample: {len(weights.keys() - observed)} missing, "
            f"{len(observed - weights.keys())} unexpected"
        )
    grouped = defaultdict(list)
    for graph in sorted(evidence.graphs, key=lambda g: g.root):
        ecosystem = PackageURL.from_string(graph.root).type
        grouped[ecosystem].append(_root(graph, evidence, weights[graph.root]))
    return {eco: _summarize(roots, evidence, t) for eco, roots in grouped.items()}
