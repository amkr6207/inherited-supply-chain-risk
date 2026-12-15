"""Contracts for frozen input data. Resolver node IDs are local to one graph."""

import re
from collections import Counter
from datetime import date
from typing import Annotated, Literal, Self

from packageurl import PackageURL
from packaging.utils import canonicalize_name
from packaging.version import Version
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, field_validator, model_validator


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, strict=True)


Name = Annotated[str, Field(min_length=1, pattern=r"^\S+$")]
Score = Annotated[float, Field(ge=0, le=10)]


def canonical_purl(value: str) -> str:
    p = PackageURL.from_string(value)
    if p.type not in {"npm", "pypi", "cargo"} or not p.version:
        raise ValueError("expected a versioned npm, pypi or cargo PURL")
    if p.qualifiers or p.subpath or (p.namespace and p.type != "npm"):
        raise ValueError("only public registry packages are supported")
    if p.type == "pypi":
        p = p._replace(
            name=canonicalize_name(p.name, validate=True), version=str(Version(p.version))
        )
    elif not re.fullmatch(r"\d+\.\d+\.\d+(?:-[\w.-]+)?(?:\+[\w.-]+)?", p.version):
        raise ValueError("expected an exact npm or Cargo version")
    return p.to_string()


Purl = Annotated[str, AfterValidator(canonical_purl)]


def package_id(purl: str) -> str:
    return PackageURL.from_string(purl)._replace(version=None).to_string()


class Sampling(Model):
    snapshot: date
    seed: Name
    per_band: int = Field(gt=0)


class Thresholds(Model):
    high: Score
    low: Score
    high_grid: list[Score] = Field(min_length=1)
    low_grid: list[Score] = Field(min_length=1)

    @model_validator(mode="after")
    def ordered(self) -> Self:
        if self.low >= self.high or max(self.low_grid) >= min(self.high_grid):
            raise ValueError("low cutoffs must be below high cutoffs")
        if any(len(set(grid)) != len(grid) for grid in (self.high_grid, self.low_grid)):
            raise ValueError("duplicate threshold")
        return self


class Study(Model):
    sampling: Sampling
    analysis: Thresholds


class Selection(Model):
    purl: Purl
    band: Name
    population: int = Field(gt=0)
    drawn: int = Field(gt=0)

    @property
    def weight(self) -> float:
        return self.population / self.drawn


class Band(Model):
    population: int = Field(gt=0)
    drawn: int = Field(gt=0)


class Strata(Model):
    positive_median: float | None
    median_ties: int = Field(ge=0)
    merged_positive: bool
    bands: dict[Name, Band]


class Manifest(Model):
    sampling: Sampling
    frame_sha256: str
    order_sha256: str
    strata: dict[str, Strata]
    selected: list[Selection] = Field(min_length=1)

    @model_validator(mode="after")
    def check_selection(self) -> Self:
        if len({package_id(s.purl) for s in self.selected}) != len(self.selected):
            raise ValueError("a root package was selected twice")
        if any(s.drawn > s.population for s in self.selected):
            raise ValueError("sample exceeds population")
        expected = {
            (eco, k): v for eco, strata in self.strata.items() for k, v in strata.bands.items()
        }
        counts = Counter()
        for s in self.selected:
            key = PackageURL.from_string(s.purl).type, s.band
            band = expected.get(key)
            if not band or (s.population, s.drawn) != (band.population, band.drawn):
                raise ValueError("selection weights disagree with sampling bands")
            counts[key] += 1
        if any(counts[k] != band.drawn for k, band in expected.items()):
            raise ValueError("selection counts disagree with sampling bands")
        return self


class Assessment(Model):
    score: Score | Literal[-1] | None
    checks: dict[Name, Score | Literal[-1, "inapplicable"]] = Field(default_factory=dict)


class Observation(Model):
    repository: Name | None = None
    # Null means lookup incomplete or missing. Only [] means a completed negative lookup.
    osv_ids: list[Name] | None = None


class Resolution(Model):
    status: Literal["complete", "partial", "failed"]
    reason: str | None = None
    nodes: dict[Name, Purl]
    edges: list[tuple[Name, Name]]

    @model_validator(mode="after")
    def check_graph(self) -> Self:
        if "root" not in self.nodes:
            raise ValueError("missing root node")
        if self.status != "complete" and not (self.reason or "").strip():
            raise ValueError("an incomplete graph requires a reason")
        if self.status == "failed" and (self.edges or len(self.nodes) > 1):
            raise ValueError("failed graphs can only contain the root")
        if any(node not in self.nodes for edge in self.edges for node in edge):
            raise ValueError("edge references an absent node")
        return self

    @property
    def root(self) -> str:
        return self.nodes["root"]


class Evidence(Model):
    source: str = Field(min_length=1)
    synthetic: bool
    repositories: dict[Name, Assessment]
    components: dict[Purl, Observation]
    graphs: list[Resolution] = Field(min_length=1)

    @field_validator("components", mode="before")
    @classmethod
    def distinct_components(cls, value: object) -> object:
        if isinstance(value, dict) and len({canonical_purl(k) for k in value}) != len(value):
            raise ValueError("component keys collide after PURL normalization")
        return value

    @model_validator(mode="after")
    def check_roots(self) -> Self:
        if len({graph.root for graph in self.graphs}) != len(self.graphs):
            raise ValueError("duplicate root resolution")
        return self

    def assessment(self, purl: str) -> Assessment | None:
        component = self.components.get(purl)
        if component and component.repository:
            return self.repositories.get(component.repository)
        return None

    def score(self, purl: str) -> float | None:
        result = self.assessment(purl)
        if result and result.score is not None and result.score >= 0:
            return result.score
        return None
