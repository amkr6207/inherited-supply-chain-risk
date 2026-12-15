import json
import subprocess
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]


def run_cli(*args):
    return subprocess.run(
        [Path(sys.executable).with_name("bear"), *args, "--config", BASE / "configs/example.toml"],
        capture_output=True,
        text=True,
    )


def test_offline_replay(tmp_path):
    folder = tmp_path / "draw"
    draw = run_cli("sample", "--frame", BASE / "examples/frame.csv", "--out", folder)
    assert draw.returncode == 0, draw.stderr
    assert (folder / "order.csv").exists()
    args = (
        "analyze",
        "--manifest",
        folder / "manifest.json",
        "--evidence",
        BASE / "examples/evidence.json",
    )
    reports = [tmp_path / "first.json", tmp_path / "second.json"]
    for output in reports:
        replay = run_cli(*args, "--out", output)
        assert replay.returncode == 0, replay.stderr
    assert reports[0].read_bytes() == reports[1].read_bytes()
    report = json.loads(reports[0].read_bytes())
    assert report["synthetic"] is True
    assert report["ecosystems"]["npm"]["rq2"]["eligible"] == 4
    assert run_cli(*args, "--out", reports[0]).returncode != 0
