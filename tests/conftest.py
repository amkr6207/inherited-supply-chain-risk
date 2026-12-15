import tomllib
from pathlib import Path

import pytest

from inherited_risk.models import Evidence, Study
from inherited_risk.sampling import sample

BASE = Path(__file__).resolve().parents[1]


@pytest.fixture
def study():
    with (BASE / "configs/example.toml").open("rb") as stream:
        return Study.model_validate(tomllib.load(stream))


@pytest.fixture
def evidence():
    return Evidence.model_validate_json((BASE / "examples/evidence.json").read_bytes())


@pytest.fixture
def manifest(tmp_path, study):
    return sample(study.sampling, BASE / "examples/frame.csv", tmp_path / "order.csv")
