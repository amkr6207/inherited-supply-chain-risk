"""Command line for sampling and replaying a frozen study."""

import argparse
import csv
import json
import sqlite3
import tomllib
from pathlib import Path

from .analysis import analyze
from .cargo_collection import collect_cargo
from .collection import collect
from .models import Evidence, Manifest, Study
from .npm_collection import collect_npm
from .sampling import sample, sha256
from .sbom import validate


def _run(args: argparse.Namespace, config: Study) -> None:
    if args.command == "sample":
        args.out.mkdir(parents=True, exist_ok=False)
        manifest = sample(config.sampling, args.frame, args.out / "order.csv")
        path = args.out / "manifest.json"
        path.write_text(manifest.model_dump_json(indent=2) + "\n", encoding="utf-8")
        print(f"Selected {len(manifest.selected)} roots. Saved {path}")
        return

    manifest = Manifest.model_validate_json(args.manifest.read_bytes())
    if manifest.sampling != config.sampling:
        raise ValueError("sampling settings differ from the frozen draw")
    evidence = Evidence.model_validate_json(args.evidence.read_bytes())
    report = {
        "schema_version": 1,
        "source": evidence.source,
        "synthetic": evidence.synthetic,
        "inputs": {
            name: sha256(getattr(args, name)) for name in ("config", "manifest", "evidence")
        },
        "study": config.model_dump(mode="json"),
        "ecosystems": analyze(manifest, evidence, config.analysis),
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, sort_keys=True, allow_nan=False)
        stream.write("\n")
    print(f"Saved {args.out} ({evidence.source})")
    for eco, summary in report["ecosystems"].items():
        rq2 = summary["rq2"]
        print(f"{eco}: {summary['sampled']} sampled, {rq2['eligible']} high-scoring")
        for key in ("low", "osv"):
            counts = rq2["outcomes"][key]["counts"]
            print(f"  {key}: {counts['yes']} yes, {counts['no']} no, {counts['unknown']} unknown")


def main() -> None:
    parser = argparse.ArgumentParser(prog="bear", description=__doc__)
    commands = parser.add_subparsers(required=True, dest="command")
    draw = commands.add_parser("sample", help="draw a stratified sample from a frozen CSV")
    draw.add_argument("--frame", required=True, type=Path)
    replay = commands.add_parser("analyze", help="measure a frozen sample using offline evidence")
    replay.add_argument("--manifest", required=True, type=Path)
    replay.add_argument("--evidence", required=True, type=Path)
    for cmd, target in ((draw, "new sample directory"), (replay, "new report JSON file")):
        cmd.add_argument("--config", required=True, type=Path)
        cmd.add_argument("--out", required=True, type=Path, help=target)
    live = commands.add_parser(
        "collect-pypi", help="resolve selected PyPI releases and collect evidence"
    )
    live.add_argument("--manifest", required=True, type=Path)
    live.add_argument("--out", required=True, type=Path)
    live.add_argument("--cache-dir", type=Path, default=Path(".uv-cache"))
    npm_live = commands.add_parser(
        "collect-npm", help="resolve npm releases in a pinned Node container and collect evidence"
    )
    npm_live.add_argument("--manifest", required=True, type=Path)
    npm_live.add_argument("--out", required=True, type=Path)
    npm_live.add_argument("--cache-dir", type=Path, default=Path("runs/npm-cache"))
    cargo_live = commands.add_parser(
        "collect-cargo", help="resolve crates.io releases in a pinned Rust container"
    )
    cargo_live.add_argument("--manifest", required=True, type=Path)
    cargo_live.add_argument("--out", required=True, type=Path)
    cargo_live.add_argument("--cache-dir", type=Path, default=Path("runs/cargo-cache"))
    sbom = commands.add_parser("validate-syft", help="scan and compare archived PyPI resolutions")
    sbom.add_argument("--manifest", required=True, type=Path)
    sbom.add_argument("--collection", required=True, type=Path)
    sbom.add_argument("--out", required=True, type=Path)
    sbom.add_argument("--syft", default="syft")
    sbom.add_argument("--wheel-cache", type=Path, default=Path("runs/syft-wheels"))
    sbom.add_argument("--offline", action="store_true", help="require cached, hash-verified wheels")
    args = parser.parse_args()
    try:
        if args.command == "validate-syft":
            report = validate(
                args.manifest,
                args.collection,
                args.out,
                args.syft,
                args.wheel_cache,
                offline=args.offline,
            )
            print(f"Saved {args.out / 'validation.json'}")
            for row in report["roots"]:
                for kind, scan in row["scans"].items():
                    if "comparison" in scan:
                        counts = []
                        for key in ("components", "edges"):
                            delta = scan["comparison"][key]
                            n = len(delta["matched"])
                            counts.append(f"{n}/{n + len(delta['resolver_only'])} {key}")
                        print(row["root"], kind, ", ".join(counts))
            if any("error" in scan for r in report["roots"] for scan in r["scans"].values()):
                raise ValueError("some scans failed; inspect validation.json")
            return
        if args.command == "collect-pypi":
            evidence, record = collect(args.manifest, args.out, args.cache_dir.resolve())
            complete = sum(g.status == "complete" for g in evidence.graphs)
            print(
                f"{complete}/{len(evidence.graphs)} complete graphs, "
                f"{len(record['errors'])} collection errors. See {args.out}/collection.json"
            )
            return
        if args.command == "collect-npm":
            evidence, record = collect_npm(args.manifest, args.out, args.cache_dir.resolve())
            complete = sum(g.status == "complete" for g in evidence.graphs)
            print(
                f"{complete}/{len(evidence.graphs)} complete graphs, "
                f"{len(record['errors'])} collection errors. See {args.out}/collection.json"
            )
            return
        if args.command == "collect-cargo":
            evidence, record = collect_cargo(args.manifest, args.out, args.cache_dir.resolve())
            complete = sum(graph.status == "complete" for graph in evidence.graphs)
            partial = sum(graph.status == "partial" for graph in evidence.graphs)
            print(
                f"{complete}/{len(evidence.graphs)} complete graphs, {partial} partial graphs, "
                f"{len(record['errors'])} collection errors. See {args.out}/collection.json"
            )
            return
        with args.config.open("rb") as stream:
            config = Study.model_validate(tomllib.load(stream))
        _run(args, config)
    except (ValueError, OSError, sqlite3.Error, csv.Error) as exc:
        parser.error(str(exc))
