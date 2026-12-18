# Inherited Supply Chain Risk

## Pilot demo

Watch the short demo of the feasibility pilot:

https://github.com/user-attachments/assets/130898de-7cf8-45f7-affd-9a5961b13637

A feasibility implementation for studying whether projects with strong security practices still inherit risk through their dependencies. It brings together dependency resolution, OpenSSF Scorecard, OSV, Syft SBOMs, GUAC, and offline analysis across PyPI, npm, and crates.io.

This repository contains an engineering feasibility sample of **10 selected releases**. The releases were chosen to exercise different collection and dependency-graph cases; they are **not a representative sample**, and their results do not support ecosystem-wide prevalence claims.

## Research questions

1. Which Scorecard checks have the most gaps, and how do observed gaps differ by ecosystem?
2. How often do high-scoring roots have lower-scoring or OSV-matched dependencies?
3. Which weak or publicly vulnerable dependencies are shared by multiple sampled roots?

## What is implemented

- **Choose and analyze releases:** a Python tool selects package releases and summarizes their dependency and security evidence. Missing information is kept visible as unknown.
- **Collect evidence:** the project resolves dependencies for PyPI, npm, and Cargo, then collects Scorecard, OSV, and Syft data where available.
- **Compare and verify:** Syft SBOMs and GUAC dependency queries are compared with the ecosystem resolver results, so differences can be reviewed.
- **Explore results:** an offline viewer displays dependency relationships and available Scorecard and OSV evidence.
- **Check the analysis:** synthetic examples and automated tests check the calculations. GitHub Actions runs the tests and code-quality checks.

## Feasibility sample

| Ecosystem | Selected releases |
| --- | --- |
| PyPI | `fastapi@0.168.0`, `packaging@26.4`, `pydantic@2.14.4` |
| npm | `express@4.21.2`, `fastify@5.12.9`, `is-number@7.0.0` |
| crates.io | `serde_json@1.0.157`, `log@0.4.35`, `clap@4.5.54`, `regex@1.12.2` |

The selected releases and collection settings are in `examples/*-feasibility.csv` and `configs/*-feasibility.toml`. They include empty and non-empty dependency graphs and trees of different sizes. The pilot CSVs in `examples/*-pilot.csv` are smaller initial examples.

## Example output

The offline viewer shows dependency relationships and available security evidence. FastAPI has a dependency tree; packaging has no dependencies in this resolved release.

![FastAPI dependency graph in the offline viewer](docs/images/fastapi-dependency-view.png)

![Packaging release with no resolved dependencies in the offline viewer](docs/images/packaging-dependency-view.png)


## Set up

Requirements: Python 3.12, [uv](https://docs.astral.sh/uv/), and Git. Docker is also needed for npm and Cargo collection and for running the local GUAC services.

```sh
uv sync --locked --all-groups
```

## Try the offline example

This example uses fictional packages and evidence to demonstrate sampling and analysis. After setup, it works offline.

```sh
uv run --locked bear sample \
  --config configs/example.toml \
  --frame examples/frame.csv \
  --out runs/demo

uv run --locked bear analyze \
  --config configs/example.toml \
  --manifest runs/demo/manifest.json \
  --evidence examples/evidence.json \
  --out runs/demo/report.json
```

The report is saved to `runs/demo/report.json`. Generated runs and caches are ignored by Git. To repeat the full example, replace `runs/demo` with a new directory name in both commands.

## Collect the feasibility releases

These commands collect data from external services and need internet access. npm and Cargo also require Docker. Use a new output directory for each run.

### PyPI

```sh
uv run --locked bear sample \
  --config configs/pypi-feasibility.toml \
  --frame examples/pypi-feasibility.csv \
  --out runs/pypi-feasibility-readme

uv run --locked bear collect-pypi \
  --manifest runs/pypi-feasibility-readme/manifest.json \
  --out runs/pypi-feasibility-readme/live-network
```

### npm

```sh
uv run --locked bear sample \
  --config configs/npm-feasibility.toml \
  --frame examples/npm-feasibility.csv \
  --out runs/npm-feasibility-readme

uv run --locked bear collect-npm \
  --manifest runs/npm-feasibility-readme/manifest.json \
  --out runs/npm-feasibility-readme/live \
  --cache-dir runs/npm-feasibility-readme/cache
```

### crates.io

```sh
uv run --locked bear sample \
  --config configs/cargo-feasibility.toml \
  --frame examples/cargo-feasibility.csv \
  --out runs/cargo-feasibility-readme

uv run --locked bear collect-cargo \
  --manifest runs/cargo-feasibility-readme/manifest.json \
  --out runs/cargo-feasibility-readme/live \
  --cache-dir runs/cargo-feasibility-readme/cache
```

Each collection saves `collection.json` and `evidence.json`. Check the reports for errors: missing Scorecard data is **unknown**, and a failed resolution does not mean the release has no dependencies.

## SBOMs, GUAC, and the graph viewer

Install Syft 1.57.2 for SBOM validation. Use these scripts to compare SBOMs and verify dependency relationships in GUAC:

- PyPI: `bear validate-syft` and `scripts/verify-guac.py`
- npm: `scripts/validate-npm-syft.py` and `scripts/verify-guac-npm.py`
- Cargo: `scripts/validate-cargo-syft.py` and `scripts/verify-guac-cargo.py`

Run `scripts/install-guac.sh` to install the GUAC v1.1.0 demo tools, then `scripts/start-guac.sh` to start the required services. The optional `scripts/start-guac-full.sh` starts extra services and uses more memory. GUAC's demo graph is temporary; saved inputs and reports remain under `runs/`.

The viewer uses the archived feasibility verification and evidence files under `runs/`. Generate those files locally before rendering it; generated runs are not included in the repository.

```sh
uv run python scripts/render-guac-graph.py
```

Open the printed HTML path in a browser to explore the graph and security evidence. Detailed results remain in the JSON reports.

## Sampling status and limitations

The ten releases were chosen to test the pipeline. They cannot tell us how common inherited risk is across entire ecosystems. The repository includes SQL for building a larger sample from deps.dev, but that data has not yet been exported from BigQuery.

Some packages have missing Scorecard or OSV results, and Syft and GUAC may show less dependency detail than the ecosystem resolvers. The pipeline records these gaps so they remain visible in the analysis. The synthetic examples check the calculations; they are not findings about real packages.

## Development

Run the local checks with:

```sh
uv run --locked pytest -q
uv run --locked ruff check .
uv run --locked ruff format --check .
```

The implementation is in `src/inherited_risk/`; tests are in `tests/`. Live collection, Syft validation, GUAC ingestion, sampling, and analysis are separate steps so each stage's inputs, status, and outputs can be inspected.
