"""Draw from a prefiltered snapshot with disk-backed sorting and reproducible ranks."""

import csv
import hashlib
import sqlite3
from pathlib import Path

from packageurl import PackageURL

from .models import Manifest, Sampling, Selection, canonical_purl, package_id


def sha256(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def _load(db: sqlite3.Connection, frame: Path, seed: str) -> None:
    db.execute("""CREATE TABLE candidates (
        ecosystem TEXT, package TEXT PRIMARY KEY, purl TEXT, reuse INTEGER, rank TEXT
    )""")
    with frame.open(encoding="utf-8-sig", newline="") as stream:
        rows = csv.DictReader(stream, strict=True)
        if rows.fieldnames != ["purl", "direct_dependents"]:
            raise ValueError("expected CSV columns purl,direct_dependents")
        for row in rows:
            try:
                raw = row["direct_dependents"]
                if None in row or raw is None or (raw and not raw.isdecimal()):
                    raise ValueError("expected a nonnegative count or a blank field")
                purl = canonical_purl(row["purl"])
                rank = hashlib.sha256(f"{seed}\0{purl}".encode()).hexdigest()
                db.execute(
                    "INSERT INTO candidates VALUES (?,?,?,?,?)",
                    (
                        PackageURL.from_string(purl).type,
                        package_id(purl),
                        purl,
                        int(raw) if raw else None,
                        rank,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError(f"line {rows.line_num}: duplicate package") from exc
            except (ValueError, OverflowError) as exc:
                raise ValueError(f"line {rows.line_num}: {exc}") from exc
    db.execute("CREATE INDEX counts ON candidates(ecosystem,reuse)")


def _bands(db: sqlite3.Connection, ecosystem: str, target: int) -> dict:
    query = "SELECT reuse FROM candidates WHERE ecosystem=? AND reuse>0"
    positives = db.execute(f"SELECT count(*) FROM ({query})", (ecosystem,)).fetchone()[0]
    median = None
    if positives:
        middle = db.execute(
            query + " ORDER BY reuse LIMIT ? OFFSET ?",
            (ecosystem, 2 - positives % 2, (positives - 1) // 2),
        ).fetchall()
        median = sum(row[0] for row in middle) / len(middle)
    ties = db.execute(
        "SELECT count(*) FROM candidates WHERE ecosystem=? AND reuse=?", (ecosystem, median)
    ).fetchone()[0]
    db.execute(
        """UPDATE candidates SET band=CASE
        WHEN reuse IS NULL THEN 'unknown'
        WHEN reuse=0 THEN 'zero'
        WHEN reuse<=? THEN 'lower' ELSE 'higher' END WHERE ecosystem=?""",
        (median, ecosystem),
    )
    counts = dict(
        db.execute(
            "SELECT band,count(*) FROM candidates WHERE ecosystem=? GROUP BY band", (ecosystem,)
        )
    )
    if set(counts) == {"unknown"}:
        counts["unstratified"] = counts.pop("unknown")
        db.execute("UPDATE candidates SET band='unstratified' WHERE ecosystem=?", (ecosystem,))
        target *= 3
    merged = positives > 0 and "higher" not in counts
    if merged:
        counts["positive"] = counts.pop("lower")
        db.execute(
            "UPDATE candidates SET band='positive' WHERE ecosystem=? AND band='lower'", (ecosystem,)
        )
    return {
        "positive_median": median,
        "median_ties": ties,
        "merged_positive": merged,
        "bands": {band: {"population": n, "drawn": min(n, target)} for band, n in counts.items()},
    }


def sample(config: Sampling, frame: Path, order: Path) -> Manifest:
    frame_hash = sha256(frame)
    # The empty filename gives SQLite a private, automatically removed temporary database.
    db = sqlite3.connect("")
    try:
        _load(db, frame, config.seed)
        ecosystems = [
            e for (e,) in db.execute("SELECT DISTINCT ecosystem FROM candidates ORDER BY ecosystem")
        ]
        if not ecosystems:
            raise ValueError("sampling frame is empty")
        db.execute("ALTER TABLE candidates ADD COLUMN band TEXT")
        strata = {e: _bands(db, e, config.per_band) for e in ecosystems}
        selected = []
        with order.open("x", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream)
            writer.writerow(["ecosystem", "band", "rank", "purl", "direct_dependents", "selected"])
            ranks = {}
            for eco, band, purl, reuse in db.execute("""
                SELECT ecosystem,band,purl,reuse FROM candidates ORDER BY ecosystem,band,rank,purl
            """):
                position = ranks.get((eco, band), 0) + 1
                ranks[eco, band] = position
                counts = strata[eco]["bands"][band]
                chosen = position <= counts["drawn"]
                writer.writerow([eco, band, position, purl, reuse, int(chosen)])
                if chosen:
                    selected.append(Selection(purl=purl, band=band, **counts))
        return Manifest(
            sampling=config,
            frame_sha256=frame_hash,
            order_sha256=sha256(order),
            strata=strata,
            selected=selected,
        )
    finally:
        db.close()
